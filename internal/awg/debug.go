package awg

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Debug log of the core. amneziawg-go (official and fork) logs every
// handshake, keepalive and, in the fork, each connection attempt, the
// site's answer, the fallback relay and split tunneling decisions when
// LOG_LEVEL=verbose is set at its start; awg-quick@ then sends that to
// the journal. The kernel module has no such log.

// ErrDebugNeedsSystemd: without systemd the panel cannot set the core's
// environment.
var ErrDebugNeedsSystemd = errors.New("без systemd подробный лог ядра включается переменной LOG_LEVEL=verbose в окружении awg-quick, панель её не меняет")

func (m *Manager) debugDropIn() string {
	return filepath.Join(SystemdDir, "awg-quick@"+m.Interface+".service.d", "debug.conf")
}

// DebugLog reports whether the core starts with the verbose log.
func (m *Manager) DebugLog() bool {
	b, err := os.ReadFile(m.debugDropIn())
	return err == nil && strings.Contains(string(b), "LOG_LEVEL=verbose")
}

// SetDebugLog turns the core's verbose log on or off for its next start
// and restarts the interface when it runs, so it applies now.
func (m *Manager) SetDebugLog(ctx context.Context, on bool) error {
	if !m.Systemd {
		return ErrDebugNeedsSystemd
	}
	path := m.debugDropIn()
	if on {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		content := "# awg-panel: verbose log of the core for debugging\n[Service]\nEnvironment=LOG_LEVEL=verbose\n"
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return err
		}
	} else if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	Verbose.Store(on)
	if _, err := m.Run.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if !m.IsUp(ctx) {
		return nil
	}
	return m.Restart(ctx)
}

// Journal returns the last day of a unit's journal ("" without systemd).
func (m *Manager) Journal(ctx context.Context, unit string) string {
	if !m.Systemd {
		return ""
	}
	out, err := m.Run.Run(ctx, "journalctl", "-u", unit, "--since", "-24h", "--no-pager", "-o", "short-iso", "-n", "50000")
	if err != nil {
		return out + "\n(journalctl: " + err.Error() + ")"
	}
	return out
}

// CoreUnit is the systemd unit that runs the interface.
func (m *Manager) CoreUnit() string { return "awg-quick@" + m.Interface }
