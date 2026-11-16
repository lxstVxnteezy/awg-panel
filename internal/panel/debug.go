package panel

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
)

// The debug archive: everything a developer needs to see what happened on
// the server, in one zip the administrator can send. Keys never go in;
// public client addresses are masked (a.b.x.x) in every file.

// DebugCore is what the real core offers for debugging; test fakes need
// not implement it.
type DebugCore interface {
	DebugLog() bool
	SetDebugLog(ctx context.Context, on bool) error
	Journal(ctx context.Context, unit string) string
	CoreUnit() string
}

// PanelUnit is the panel's own systemd unit.
const PanelUnit = "awg-panel"

// DebugLogOn reports whether the core runs with its verbose log; ok is
// false when the core cannot tell (no systemd, a test fake).
func (p *Panel) DebugLogOn() (on, ok bool) {
	d, isDebug := p.Core.(DebugCore)
	if !isDebug {
		return false, false
	}
	return d.DebugLog(), true
}

// SetDebugLog turns the core's verbose log on or off (the interface
// restarts for a moment).
func (p *Panel) SetDebugLog(ctx context.Context, on bool) error {
	d, ok := p.Core.(DebugCore)
	if !ok {
		return fmt.Errorf("ядро не поддерживает подробный лог")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return d.SetDebugLog(ctx, on)
}

var (
	ipv4Re   = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b`)
	secretRe = regexp.MustCompile(`(?m)^(\s*(PrivateKey|PresharedKey|HeaderProtectionKey)\s*=\s*).*$`)
)

// maskText hides public IPv4 addresses (private, loopback and the tunnel's
// own stay readable) and key lines.
func maskText(s string) string {
	s = secretRe.ReplaceAllString(s, "${1}<скрыт>")
	return ipv4Re.ReplaceAllStringFunc(s, func(m string) string {
		a, err := netip.ParseAddr(m)
		if err != nil || a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() {
			return m
		}
		return MaskIP(a)
	})
}

// DebugBundle collects the debug archive.
func (p *Panel) DebugBundle(ctx context.Context, panelVersion string) ([]byte, error) {
	now := time.Now()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, content string) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now})
		if err != nil {
			return err
		}
		_, err = w.Write([]byte(maskText(content)))
		return err
	}
	var errs []string
	section := func(name string, fn func() (string, error)) {
		s, err := fn()
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", name, err))
		}
		if s != "" {
			if err := add(name, s); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", name, err))
			}
		}
	}

	info := p.Core.Detect(ctx)
	debugOn, debugKnown := p.DebugLogOn()
	section("README.txt", func() (string, error) {
		var w strings.Builder
		fmt.Fprintf(&w, "Отладочный архив awg-panel\nСобран: %s\nПанель: %s\nЯдро: %s; утилиты: %s\nИнтерфейс работает: %v\n",
			now.Format(time.RFC3339), panelVersion, info.Kind(), info.Tools, p.Core.IsUp(ctx))
		if debugKnown {
			fmt.Fprintf(&w, "Подробный лог ядра: %v\n", debugOn)
		}
		w.WriteString("\nВнутри: журналы панели и ядра за сутки, состояние интерфейса, стадии и журнал соединений клиентов, счётчики ядра, конфиг сервера, настройки, система.\n" +
			"Ключи не попадают; публичные адреса клиентов замаскированы (a.b.x.x).\n")
		return w.String(), nil
	})
	if d, ok := p.Core.(DebugCore); ok {
		section("journal-panel.txt", func() (string, error) { return d.Journal(ctx, PanelUnit), nil })
		section("journal-core.txt", func() (string, error) { return d.Journal(ctx, d.CoreUnit()), nil })
	}
	section("server.conf", func() (string, error) { return p.Core.ReadConfig() })
	section("settings.json", func() (string, error) {
		sv, err := p.Store.Server(ctx)
		if err != nil {
			return "", err
		}
		sv.Keys.Private = ""
		sv.Obf.HeaderProtectionKey = ""
		b := p.BlockList(ctx)
		out := map[string]any{
			"server": sv, "fallback": p.FallbackStatus(ctx), "health": p.ServerHealth(ctx),
			"block_list": map[string]any{"source": b.Source(), "names": len(b.Names), "fetched": b.Fetched, "err": b.Err},
		}
		j, err := json.MarshalIndent(out, "", "  ")
		return string(j), err
	})
	section("clients.txt", func() (string, error) { return p.debugClients(ctx, now) })
	section("core-diag.json", func() (string, error) {
		d, err := p.Core.Diag(ctx)
		if err != nil {
			if err == awg.ErrNoDiag {
				return "", nil
			}
			return "", err
		}
		j, err := json.MarshalIndent(d, "", "  ")
		return string(j), err
	})
	if p.Host != nil {
		section("system.json", func() (string, error) {
			j, err := json.MarshalIndent(p.Host.Info(ctx), "", "  ")
			return string(j), err
		})
	}
	section("neighbours.json", func() (string, error) {
		n, sum := p.Neighbours(ctx)
		j, err := json.MarshalIndent(map[string]any{"listeners": n, "addresses": sum}, "", "  ")
		return string(j), err
	})
	if len(errs) > 0 {
		add("errors.txt", strings.Join(errs, "\n")+"\n")
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// debugClients: every client's settings, stage, evidence and the last
// day of its connection journal.
func (p *Panel) debugClients(ctx context.Context, now time.Time) (string, error) {
	clients, err := p.Store.Clients(ctx)
	if err != nil {
		return "", err
	}
	var w strings.Builder
	for _, c := range clients {
		cd := p.DiagnoseClient(ctx, c)
		mode, preset, extra := SplitOf(c)
		fmt.Fprintf(&w, "=== %s (id %d) %s\n", c.Name, c.ID, c.Address)
		fmt.Fprintf(&w, "включён: %v; форк: %v (смена порта %q); раздельное туннелирование: %s, готовый список %v, свои домены %q; короткие I-пакеты: %v\n",
			c.Enabled, c.PortRotation != "", c.PortRotation, mode, preset, extra, c.CompactIPackets)
		fmt.Fprintf(&w, "последний хендшейк: %s; откуда: %s; трафик: получено %s, отправлено %s\n",
			fmtTime(cd.LastHandshake(c)), c.Endpoint, kb(c.RxTotal), kb(c.TxTotal))
		fmt.Fprintf(&w, "стадия: %s — %s\n", cd.Stage.Code, cd.Stage.Title)
		for _, e := range cd.Stage.Evidence {
			fmt.Fprintf(&w, "  - %s\n", e)
		}
		if changes, err := p.Store.StageChanges(ctx, c.ID, 200); err == nil {
			for _, ch := range changes {
				if now.Sub(ch.At) > 24*time.Hour {
					break
				}
				fmt.Fprintf(&w, "  %s %s %s\n", ch.At.Format("2006-01-02 15:04:05"), ch.Code, ch.Title)
			}
		}
		w.WriteString("\n")
	}
	return w.String(), nil
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "никогда"
	}
	return t.Format("2006-01-02 15:04:05")
}
