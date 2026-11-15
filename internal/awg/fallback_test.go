package awg

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFallbackDropIn(t *testing.T) {
	SystemdDir = t.TempDir()
	SocketDir = t.TempDir() // no socket: the interface is down
	t.Cleanup(func() { SystemdDir, SocketDir = "/etc/systemd/system", "/var/run/amneziawg" })
	run := &fakeRunner{fail: map[string]bool{"awg show": true}}
	m := &Manager{Interface: "awg0", Run: run, Systemd: true}

	if got := m.SavedFallback(); got != "" {
		t.Fatalf("saved fallback without a drop-in: %q", got)
	}
	if err := m.SetFallback(context.Background(), "127.0.0.1:8443"); err != nil {
		t.Fatal(err)
	}
	if got := m.SavedFallback(); got != "127.0.0.1:8443" {
		t.Fatalf("saved fallback %q", got)
	}
	if !strings.Contains(strings.Join(run.calls, ";"), "systemctl daemon-reload") {
		t.Fatalf("no daemon-reload: %v", run.calls)
	}

	// what install.sh --domain writes reads the same
	path := filepath.Join(SystemdDir, "awg-quick@awg0.service.d", "fallback.conf")
	os.WriteFile(path, []byte("# awg-panel install.sh --domain\n[Service]\nEnvironment=AWG_FALLBACK=127.0.0.1:9443\n"), 0o644)
	if got := m.SavedFallback(); got != "127.0.0.1:9443" {
		t.Fatalf("install.sh drop-in: %q", got)
	}

	if err := m.SetFallback(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("drop-in left after turning the fallback off: %v", err)
	}
	if err := m.SetFallback(context.Background(), "vpn.example.com"); err == nil {
		t.Fatal("a target that is not ip:port was accepted")
	}

	m.Systemd = false
	if err := m.SetFallback(context.Background(), "127.0.0.1:8443"); !errors.Is(err, ErrFallbackNeedsSystemd) {
		t.Fatalf("without systemd: %v", err)
	}
}
