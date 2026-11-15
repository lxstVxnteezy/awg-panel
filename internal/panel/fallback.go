package panel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/gen"
)

// FallbackH3 is where the cover site answers HTTP/3 for the fork's
// fallback: loopback only, reachable through the VPN port (install.sh
// --domain sets Caddy up there).
const FallbackH3 = "127.0.0.1:8443"

// FallbackCore is a Core that can turn the fork's fallback on and off.
type FallbackCore interface {
	SavedFallback() string
	SetFallback(ctx context.Context, target string) error
}

// Fallback is the state of the answer to probes at the VPN port.
type Fallback struct {
	Fork      bool   // the core has a fallback at all
	Running   string // target of the running core, "" = off
	Saved     string // target after the next start of the interface
	CanToggle bool   // the panel can change it (fork, systemd)
	Port      int
	Checks    []AddressCheck
}

// Prober sends a QUIC Initial flight to addr and reports whether a QUIC
// long header packet comes back; replaced in tests.
type Prober func(ctx context.Context, addr string, flight [][]byte) (bool, error)

// probeQUIC answers whether something speaks QUIC at addr.
func probeQUIC(ctx context.Context, addr string, flight [][]byte) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return false, err
	}
	defer c.Close()
	dl, _ := ctx.Deadline()
	c.SetDeadline(dl)
	for _, p := range flight {
		if _, err := c.Write(p); err != nil {
			return false, err
		}
	}
	buf := make([]byte, 2048)
	for {
		n, err := c.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return false, nil
			}
			// ICMP port unreachable: nothing listens
			return false, nil
		}
		// a long header of QUIC v1: Initial, Handshake or Retry from the server
		if n >= 5 && buf[0]&0xc0 == 0xc0 && binary.BigEndian.Uint32(buf[1:5]) == 1 {
			return true, nil
		}
	}
}

// FallbackStatus reports whether the VPN port answers a probe like a
// website and what the panel can do about it.
func (p *Panel) FallbackStatus(ctx context.Context) Fallback {
	sv, err := p.Store.Server(ctx)
	if err != nil {
		return Fallback{}
	}
	info := p.Core.Detect(ctx)
	fb := Fallback{Fork: info.Fork && !info.KernelModule, Port: sv.ListenPort}
	quic := sv.Obf.Level.HasIPackets()
	if !fb.Fork {
		level := "info"
		if quic {
			level = "warn"
		}
		fb.Checks = append(fb.Checks, AddressCheck{Level: level, Text: fmt.Sprintf(
			"Ядро без fallback: на всё, что не AWG, порт %d/UDP молчит. Зонд, отправивший туда QUIC Initial, видит не сайт, а тишину. "+
				"Fallback есть только в ядре-форке: install.sh --update --core go-fork --domain ваш.домен.", sv.ListenPort)})
		return fb
	}
	fc, canSave := p.Core.(FallbackCore)
	if canSave {
		fb.Saved = fc.SavedFallback()
		fb.CanToggle = info.Systemd
	}
	if d, err := p.Core.Diag(ctx); err == nil {
		fb.Running = d.Fallback
	}
	up := p.Core.IsUp(ctx)

	switch {
	case !up:
		fb.Checks = append(fb.Checks, AddressCheck{Level: "info", Text: "Интерфейс остановлен: проверить ответ порта нельзя."})
	case fb.Running == "":
		level, text := "info", fmt.Sprintf("Fallback выключен: на всё, что не AWG, порт %d/UDP молчит.", sv.ListenPort)
		if quic {
			level = "warn"
			text = fmt.Sprintf("Маскировка под QUIC без fallback: клиенты начинают поток с QUIC Initial, а на такой же Initial от зонда порт %d/UDP не отвечает. "+
				"Настоящий HTTP/3-сайт ответил бы. Включите fallback (нужен сайт на домене сервера: install.sh --domain).", sv.ListenPort)
		}
		fb.Checks = append(fb.Checks, AddressCheck{Level: level, Text: text})
	default:
		fb.Checks = append(fb.Checks, p.probeFallback(ctx, sv.ListenPort, sv.SNI, fb.Running)...)
	}
	if canSave && fb.Saved != fb.Running && (up || fb.Saved != "") {
		next := "выключен"
		if fb.Saved != "" {
			next = fb.Saved
		}
		fb.Checks = append(fb.Checks, AddressCheck{Level: "info", Text: "После перезапуска интерфейса fallback будет: " + next + "."})
	}
	return fb
}

// probeFallback sends a QUIC Initial to the VPN port from this machine,
// the way an outside probe would, and if nothing answers asks the site
// directly to tell "the site is down" from "the relay does not work".
func (p *Panel) probeFallback(ctx context.Context, port int, sni, target string) []AddressCheck {
	probe := p.Probe
	if probe == nil {
		probe = probeQUIC
	}
	flight, err := gen.ProbeInitials(sni)
	if err != nil {
		return []AddressCheck{{Level: "warn", Text: "Не удалось собрать QUIC Initial для проверки: " + err.Error()}}
	}
	vpn := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port)).String()
	if ok, _ := probe(ctx, vpn, flight); ok {
		return []AddressCheck{{Level: "ok", Text: fmt.Sprintf(
			"Порт %d/UDP отвечает на QUIC как сайт: всё, что не AWG, уходит на %s, и оттуда приходит ответ HTTP/3.", port, target)}}
	}
	if ok, _ := probe(ctx, target, flight); ok {
		return []AddressCheck{{Level: "warn", Text: fmt.Sprintf(
			"Сайт на %s отвечает по HTTP/3, но через порт %d/UDP ответа нет. Перезапустите интерфейс; если не поможет — проверьте журнал awg-quick@.", target, port)}}
	}
	return []AddressCheck{{Level: "warn", Text: fmt.Sprintf(
		"Fallback включён, но на %s никто не отвечает по HTTP/3: зонд всё равно получает тишину. "+
			"Проверьте Caddy (systemctl status caddy) и Caddyfile — его пишет install.sh --domain.", target)}}
}

// SetFallback turns the fork's fallback on (to the site at FallbackH3) or
// off.
func (p *Panel) SetFallback(ctx context.Context, on bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	info := p.Core.Detect(ctx)
	if !info.Fork || info.KernelModule {
		return errors.New("fallback есть только в ядре-форке amneziawg-go")
	}
	fc, ok := p.Core.(FallbackCore)
	if !ok {
		return errors.New("это ядро панель не настраивает")
	}
	target := ""
	if on {
		target = FallbackH3
	}
	ctx, cancel := detached(ctx)
	defer cancel()
	if err := fc.SetFallback(ctx, target); err != nil {
		if errors.Is(err, awg.ErrFallbackNeedsSystemd) {
			return err
		}
		return fmt.Errorf("fallback: %w", err)
	}
	return nil
}

// the real core can switch the fallback
var _ FallbackCore = (*awg.Manager)(nil)
