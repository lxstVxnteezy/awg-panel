package awg

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The fork's fallback: datagrams at the VPN port that are not AWG go to a
// real HTTP/3 site on this machine, so a probe sees a website. The fork
// takes the target from AWG_FALLBACK when awg-quick starts it (the
// systemd drop-in below, written by install.sh --domain) or over UAPI
// ("fallback=ip:port"); amneziawg-tools does not know the key.

// SystemdDir holds the unit drop-ins; replaced in tests.
var SystemdDir = "/etc/systemd/system"

// ErrFallbackNeedsSystemd: without systemd awg-quick takes AWG_FALLBACK
// from the panel's own environment, which the panel cannot change.
var ErrFallbackNeedsSystemd = errors.New("без systemd fallback задаётся переменной AWG_FALLBACK в /etc/default/awg-panel (install.sh --domain), панель её не меняет")

func (m *Manager) fallbackDropIn() string {
	return filepath.Join(SystemdDir, "awg-quick@"+m.Interface+".service.d", "fallback.conf")
}

// SavedFallback is the target the interface gets at its next start
// (AWG_FALLBACK in the drop-in), "" when there is none.
func (m *Manager) SavedFallback() string {
	b, err := os.ReadFile(m.fallbackDropIn())
	if err != nil {
		return ""
	}
	target := ""
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		v, ok := strings.CutPrefix(line, "Environment=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		if t, ok := strings.CutPrefix(v, "AWG_FALLBACK="); ok {
			target = t
		}
	}
	return target
}

// SetFallback turns the fallback on (target "ip:port") or off (""): in the
// drop-in for later starts and, when the interface runs, in the core right
// away. Only the fork understands it.
func (m *Manager) SetFallback(ctx context.Context, target string) error {
	if !m.Systemd {
		return ErrFallbackNeedsSystemd
	}
	if target != "" {
		if _, err := netip.ParseAddrPort(target); err != nil {
			return fmt.Errorf("адрес fallback %q: нужен ip:port", target)
		}
	}
	path := m.fallbackDropIn()
	if target == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		content := "# awg-panel: whatever is not AWG at the VPN port goes to the site\n" +
			"[Service]\nEnvironment=AWG_FALLBACK=" + target + "\n"
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if _, err := m.Run.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if !m.IsUp(ctx) {
		return nil // the drop-in applies at the next start
	}
	value := target
	if value == "" {
		value = "off"
	}
	return m.uapiSet(ctx, "fallback="+value+"\n")
}

// uapiSet sends a set operation straight to the userspace core.
func (m *Manager) uapiSet(ctx context.Context, body string) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", filepath.Join(SocketDir, m.Interface+".sock"))
	if err != nil {
		return fmt.Errorf("нет UAPI-сокета ядра (%w): изменение вступит в силу после перезапуска интерфейса", err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	} else {
		c.SetDeadline(time.Now().Add(5 * time.Second))
	}
	if _, err := c.Write([]byte("set=1\n" + body + "\n")); err != nil {
		return err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return fmt.Errorf("ядро не ответило: %w", err)
	}
	if strings.TrimSpace(line) != "errno=0" {
		return fmt.Errorf("ядро отклонило настройку: %s", strings.TrimSpace(line))
	}
	return nil
}
