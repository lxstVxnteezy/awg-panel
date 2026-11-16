package awg

import (
	"context"
	"strings"
	"testing"
)

// The debug mode is a drop-in with LOG_LEVEL=verbose; turning it on or
// off restarts a running interface so the core picks it up, and turns
// the panel's own command log on and off.
func TestDebugLogDropIn(t *testing.T) {
	SystemdDir = t.TempDir()
	t.Cleanup(func() { SystemdDir = "/etc/systemd/system"; Verbose.Store(false) })
	run := &fakeRunner{} // "awg show" succeeds: the interface runs
	m := &Manager{Interface: "awg0", Run: run, Systemd: true}

	if m.DebugLog() {
		t.Fatal("debug on without a drop-in")
	}
	if err := m.SetDebugLog(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if !m.DebugLog() || !Verbose.Load() {
		t.Fatal("debug drop-in or panel verbose log missing")
	}
	calls := strings.Join(run.calls, ";")
	if !strings.Contains(calls, "systemctl daemon-reload") || !strings.Contains(calls, "systemctl restart awg-quick@awg0") {
		t.Fatalf("no reload and restart: %v", run.calls)
	}
	if err := m.SetDebugLog(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if m.DebugLog() || Verbose.Load() {
		t.Fatal("debug still on after turning it off")
	}

	if err := (&Manager{Interface: "awg0", Run: run}).SetDebugLog(context.Background(), true); err != ErrDebugNeedsSystemd {
		t.Fatalf("without systemd: %v", err)
	}
}
