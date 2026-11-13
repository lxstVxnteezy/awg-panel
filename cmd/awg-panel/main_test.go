package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/gen"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// A panel moved to a new machine keeps the server and client keys and the
// administrators; the machine's own previous database is kept aside.
func TestRestore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "etc", "panel.json")
	listen := freeAddr(t)
	if err := initCmd([]string{"-config", cfgPath, "-data-dir", filepath.Join(dir, "data"), "-no-tls", "-listen", listen}); err != nil {
		t.Fatal(err)
	}

	// the backup from the old server
	src := filepath.Join(dir, "old.db")
	old, err := store.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	old.UpsertAdmin(ctx, "admin", "$2a$10$hash")
	admin, err := old.AdminByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	token, err := old.NewSession(ctx, admin, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	obf, _ := gen.NewObfuscation(gen.Level31)
	sv := store.Server{Interface: "awg0", Endpoint: "vpn.example.com", ListenPort: 443, Subnet: "10.66.66.0/24",
		MTU: 1280, SNI: "vpn.example.com", Keys: gen.NewKeyPair(), Obf: obf}
	if err := old.SaveServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	if _, err := old.AddClient(ctx, store.Client{Name: "phone", Keys: gen.NewKeyPair(), PSK: gen.NewPSK(),
		Address: netip.MustParseAddr("10.66.66.2"), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	old.Close()

	// garbage is refused and nothing changes
	junk := filepath.Join(dir, "junk.db")
	os.WriteFile(junk, []byte("not a database"), 0o600)
	if err := restore([]string{"-config", cfgPath, junk}); err == nil {
		t.Fatal("garbage restored")
	}
	// a running panel (busy port) is refused
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	if err := restore([]string{"-config", cfgPath, src}); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("restored under a running panel: %v", err)
	}
	ln.Close()

	if err := restore([]string{"-config", cfgPath, src}); err != nil {
		t.Fatal(err)
	}
	cfg, _ := loadConfig(cfgPath)
	st, err := store.Open(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.SessionAdmin(ctx, token); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("restored browser session: %v", err)
	}
	got, err := st.Server(ctx)
	if err != nil || got.Keys != sv.Keys || got.Endpoint != "vpn.example.com" {
		t.Fatalf("server not restored: %v", err)
	}
	if cs, _ := st.Clients(ctx); len(cs) != 1 || cs[0].Name != "phone" {
		t.Fatalf("clients: %+v", cs)
	}
	if a, err := st.AdminByName(ctx, "admin"); err != nil || a.PasswordHash != "$2a$10$hash" {
		t.Fatalf("admin of the old server not restored: %v", err)
	}
	backups, _ := filepath.Glob(filepath.Join(filepath.Dir(cfg.DB), "backups", "panel-before-restore-*.db"))
	if len(backups) != 1 {
		t.Fatalf("the replaced database was not kept: %v", backups)
	}
}
