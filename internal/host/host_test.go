package host

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type fakeRun struct {
	mu    sync.Mutex
	calls [][]string
	out   map[string]string
}

func (f *fakeRun) Run(_ context.Context, name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string{name}, args...))
	return f.out[name], nil
}

func write(t *testing.T, root, p, content string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInfo(t *testing.T) {
	root := t.TempDir()
	write(t, root, "proc/sys/kernel/osrelease", "6.8.0-48-generic\n")
	write(t, root, "proc/uptime", "93784.21 180000.00\n")
	write(t, root, "etc/os-release", "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n")
	write(t, root, "etc/debian_version", "trixie/sid\n")
	write(t, root, "usr/bin/unattended-upgrade", "")
	write(t, root, "var/run/reboot-required", "*** System restart required ***\n")
	write(t, root, "var/run/reboot-required.pkgs", "linux-image-6.8.0-49-generic\nlinux-base\nlinux-base\n")
	run := &fakeRun{out: map[string]string{"apt-config": "V='1'\n"}}
	h := &Host{Root: root, Run: run, Systemd: true}

	in := h.Info(context.Background())
	if in.Kernel != "6.8.0-48-generic" || in.OS != "Ubuntu 24.04.1 LTS" || in.Uptime != 26*time.Hour+3*time.Minute+4*time.Second {
		t.Fatalf("basic info: %+v", in)
	}
	if !in.RebootRequired || len(in.RebootPackages) != 2 || in.RebootPackages[0] != "linux-image-6.8.0-49-generic" {
		t.Fatalf("reboot: %+v", in)
	}
	if in.AutoUpdates != AutoOn || !in.CanReboot {
		t.Fatalf("auto updates: %+v", in)
	}

	run.out["apt-config"] = "V='0'\n"
	if got := h.Info(context.Background()).AutoUpdates; got != AutoOff {
		t.Fatalf("disabled: %s", got)
	}
	os.Remove(filepath.Join(root, "usr/bin/unattended-upgrade"))
	if got := h.Info(context.Background()).AutoUpdates; got != AutoMissing {
		t.Fatalf("not installed: %s", got)
	}
	os.Remove(filepath.Join(root, "etc/debian_version"))
	if got := h.Info(context.Background()).AutoUpdates; got != AutoUnknown {
		t.Fatalf("not debian: %s", got)
	}
}

func TestReboot(t *testing.T) {
	run := &fakeRun{}
	h := &Host{Root: t.TempDir(), Run: run, Delay: time.Millisecond}
	if err := h.Reboot(context.Background()); err != ErrNoSystemd {
		t.Fatalf("without systemd: %v", err)
	}
	h.Systemd = true
	if err := h.Reboot(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		run.mu.Lock()
		n := len(run.calls)
		run.mu.Unlock()
		if n > 0 {
			if c := run.calls[0]; c[0] != "systemctl" || c[1] != "reboot" {
				t.Fatalf("ran %v", c)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("systemctl reboot was not run")
}
