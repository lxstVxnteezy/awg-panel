package awg

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRunner struct {
	calls []string
	fail  map[string]bool // command prefix -> fail
	out   map[string]string
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	call := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.calls = append(f.calls, call)
	for prefix := range f.fail {
		if strings.HasPrefix(call, prefix) {
			return "", errors.New("failed: " + call)
		}
	}
	return f.out[call], nil
}

// A dump as printed by amneziawg-tools 3.1 (interface line has all the AWG
// fields; peers end with handshake, rx, tx, keepalive).
const dump31 = "PRIV\tPUB\t443\t4\t40\t300\t50\t60\t20\t16\t100-200\t300-400\t500-600\t700-800\t(null)\t(null)\t(null)\t(null)\t(null)\tHPK\t4-50\t100-120\t3-7\t150-180\t5-15\t15-20\ton\toff\toff\n" +
	"peerA=\tpskA=\t198.51.100.7:51234\t10.66.66.2/32\t1762650000\t1200\t3400\toff\n" +
	"peerB=\t(none)\t(none)\t10.66.66.3/32\t0\t0\t0\t20-30\n"

// The same peers as printed by amneziawg-tools 1.x: fewer interface fields.
const dump10 = "PRIV\tPUB\t443\t4\t40\t300\t50\t60\t1\t2\t3\t4\toff\n" +
	"peerA=\tpskA=\t198.51.100.7:51234\t10.66.66.2/32\t1762650000\t1200\t3400\t25\n"

func TestParseDump(t *testing.T) {
	for name, d := range map[string]string{"3.1": dump31, "1.0": dump10} {
		stats, err := ParseDump(d)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		a := stats[0]
		if a.PublicKey != "peerA=" || a.Endpoint != "198.51.100.7:51234" || a.Rx != 1200 || a.Tx != 3400 || a.LastHandshake.Unix() != 1762650000 {
			t.Fatalf("%s: peer A %+v", name, a)
		}
	}
	stats, _ := ParseDump(dump31)
	if b := stats[1]; b.Endpoint != "" || !b.LastHandshake.IsZero() {
		t.Fatalf("idle peer %+v", b)
	}
	if _, err := ParseDump("PRIV\tPUB\n garbage\n"); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestManagerCommands(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	f := &fakeRunner{fail: map[string]bool{}}
	m := &Manager{Interface: "awg0", ConfDir: filepath.Join(dir, "amneziawg"), Run: f}

	if err := m.WriteConfig("[Interface]\nPrivateKey = x\n"); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(m.ConfPath())
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(m.ConfPath()); !strings.Contains(string(b), "PrivateKey") {
		t.Fatal("config not written")
	}
	_ = st // permission bits are not meaningful on Windows

	// running interface: syncconf through awg-quick strip
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if last := f.calls[len(f.calls)-1]; !strings.HasPrefix(last, "bash -c ") ||
		!strings.Contains(last, "awg-quick strip awg0") || !strings.Contains(last, "awg syncconf awg0 ") {
		t.Fatalf("sync ran %q", last)
	}

	// stopped interface: Sync does nothing
	f.calls = nil
	f.fail["awg show awg0"] = true
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 {
		t.Fatalf("sync on a stopped interface ran %v", f.calls)
	}

	f.calls = nil
	m.Systemd = true
	m.Up(ctx)
	m.Down(ctx)
	m.Systemd = false
	m.Up(ctx)
	want := []string{"systemctl enable --now awg-quick@awg0", "systemctl disable --now awg-quick@awg0", "awg-quick up awg0"}
	if strings.Join(f.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %v", f.calls)
	}
}

func TestDetect(t *testing.T) {
	f := &fakeRunner{out: map[string]string{
		"awg --version":          "amneziawg-tools v3.1.20260812 - https://amnezia.org\n",
		"amneziawg-go --version": "amneziawg-go 0.0.20250522 (lxstVxnteezy fork)\n\nUserspace AmneziaWG daemon\n",
	}}
	m := &Manager{Interface: "awg0", Run: f}
	c := m.Detect(context.Background())
	if !strings.HasPrefix(c.Tools, "amneziawg-tools v3.1") || !c.Fork || c.Kind() != "amneziawg-go 0.0.20250522 (форк)" {
		t.Fatalf("%+v %q", c, c.Kind())
	}
}
