package awg

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeTools puts scripts named awg and awg-quick first in PATH. awg
// records what syncconf was given; awg-quick strip prints stripOut and
// exits with stripExit.
func fakeTools(t *testing.T, stripOut string, stripExit int) (log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs bash")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("needs bash")
	}
	dir := t.TempDir()
	log = filepath.Join(dir, "syncconf.log")
	write := func(name, script string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("awg", `case "$1" in
show) exit 0 ;;
syncconf) { echo "syncconf $2"; cat "$3"; } >>"`+log+`" ;;
*) exit 2 ;;
esac
`)
	if err := os.WriteFile(filepath.Join(dir, "strip.out"), []byte(stripOut), 0o644); err != nil {
		t.Fatal(err)
	}
	write("awg-quick", `[ "$1" = strip ] || exit 2
cat "`+filepath.Join(dir, "strip.out")+`"
echo "awg-quick: strip went wrong" >&2
exit `+string(rune('0'+stripExit))+"\n")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

// Sync runs the real shell line against fake tools: the stripped config
// reaches awg syncconf unchanged.
func TestSyncPassesTheStrippedConfig(t *testing.T) {
	conf := "[Interface]\nPrivateKey = x\nI1 = <b 0x00> $HOME `id` 100%\n\n[Peer]\nPublicKey = y\nAllowedIPs = 10.66.66.2/32\n"
	log := fakeTools(t, conf, 0)
	m := &Manager{Interface: "awg0", Run: ExecRunner{}}
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("awg syncconf was not run: %v", err)
	}
	if string(got) != "syncconf awg0\n"+conf {
		t.Fatalf("awg syncconf got:\n%s\nwant:\nsyncconf awg0\n%s", got, conf)
	}
}

// A failing awg-quick strip must fail Sync before awg syncconf runs: an
// empty config given to syncconf removes every peer of the interface.
func TestSyncStopsWhenStripFails(t *testing.T) {
	for name, tc := range map[string]struct {
		out  string
		exit int
	}{
		"strip fails":                   {"", 1},
		"strip fails after some output": {"[Interface]\nPrivateKey = x\n", 1},
		"strip succeeds without output": {"", 0},
	} {
		t.Run(name, func(t *testing.T) {
			log := fakeTools(t, tc.out, tc.exit)
			m := &Manager{Interface: "awg0", Run: ExecRunner{}}
			err := m.Sync(context.Background())
			if err == nil {
				t.Fatal("Sync succeeded although awg-quick strip gave no usable config")
			}
			if b, rerr := os.ReadFile(log); rerr == nil {
				t.Fatalf("awg syncconf ran anyway with:\n%s", b)
			}
			if tc.exit != 0 && !strings.Contains(err.Error(), "strip went wrong") {
				t.Fatalf("the error does not carry the tool's message: %v", err)
			}
		})
	}
}
