package panel

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/gen"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// fakeCore records what the panel does to the interface.
type fakeCore struct {
	conf    string
	up      bool
	actions []string
}

func (f *fakeCore) WriteConfig(c string) error { f.conf = c; return nil }
func (f *fakeCore) IsUp(context.Context) bool  { return f.up }
func (f *fakeCore) Up(context.Context) error {
	f.up = true
	f.actions = append(f.actions, "up")
	return nil
}
func (f *fakeCore) Down(context.Context) error {
	f.up = false
	f.actions = append(f.actions, "down")
	return nil
}
func (f *fakeCore) Restart(context.Context) error {
	f.actions = append(f.actions, "restart")
	return nil
}
func (f *fakeCore) Sync(context.Context) error {
	f.actions = append(f.actions, "sync")
	return nil
}
func (f *fakeCore) Dump(context.Context) ([]store.PeerStat, error) { return nil, nil }
func (f *fakeCore) Detect(context.Context) awg.CoreInfo            { return awg.CoreInfo{} }

func newPanel(t *testing.T) (*Panel, *fakeCore) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	core := &fakeCore{}
	return &Panel{Store: s, Core: core}, core
}

func setupInput() SetupInput {
	return SetupInput{Endpoint: "vpn.example.com", ListenPort: 443, Subnet: "10.66.66.0/24",
		DNS: "1.1.1.1", MTU: 1280, Level: gen.Level31}
}

func TestSetupAndClients(t *testing.T) {
	ctx := context.Background()
	p, core := newPanel(t)

	if _, err := p.AddClient(ctx, "a"); err == nil {
		t.Fatal("client added before setup")
	}
	warns, err := p.Setup(ctx, setupInput())
	if err != nil || len(warns) != 0 {
		t.Fatalf("setup: %v %v", warns, err)
	}
	if !core.up || !strings.Contains(core.conf, "ListenPort = 443") {
		t.Fatalf("interface not brought up: %v\n%s", core.actions, core.conf)
	}
	sv, _ := p.Store.Server(ctx)
	if sv.SNI != "vpn.example.com" || sv.Interface != "awg0" {
		t.Fatalf("server %+v", sv)
	}

	id1, err := p.AddClient(ctx, "phone")
	if err != nil {
		t.Fatal(err)
	}
	id2, _ := p.AddClient(ctx, "laptop")
	if _, err := p.AddClient(ctx, "phone"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate name: %v", err)
	}
	if _, err := p.AddClient(ctx, "bad\nname"); err == nil {
		t.Fatal("name with newline accepted")
	}
	if core.actions[len(core.actions)-1] != "sync" {
		t.Fatalf("adding a client did not sync: %v", core.actions)
	}
	if strings.Count(core.conf, "[Peer]") != 2 {
		t.Fatalf("server config:\n%s", core.conf)
	}

	c1, conf, err := p.ClientConfig(ctx, id1)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Address = 10.66.66.2/32", "Endpoint = vpn.example.com:443", "PublicKey = " + sv.Keys.Public, "I1 = <b 0x", "RandomTrailers = on"} {
		if !strings.Contains(conf, want) {
			t.Errorf("client config lacks %q", want)
		}
	}

	// disabled clients leave the server config
	if err := p.SetClientEnabled(ctx, id1, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(core.conf, c1.Keys.Public) || strings.Count(core.conf, "[Peer]") != 1 {
		t.Fatal("disabled client still in server config")
	}
	if err := p.DeleteClient(ctx, id2); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(core.conf, "[Peer]") {
		t.Fatal("deleted client still in server config")
	}
}

func TestRegenerateAndLevelChange(t *testing.T) {
	ctx := context.Background()
	p, core := newPanel(t)
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	id, _ := p.AddClient(ctx, "phone")
	before, _ := p.Store.Client(ctx, id)
	svBefore, _ := p.Store.Server(ctx)

	if err := p.RegenerateObfuscation(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := p.Store.Client(ctx, id)
	svAfter, _ := p.Store.Server(ctx)
	if svAfter.Obf == svBefore.Obf || after.IPackets[0] == before.IPackets[0] {
		t.Fatal("regenerate kept the old parameters")
	}
	if svAfter.Keys != svBefore.Keys || after.Keys != before.Keys {
		t.Fatal("regenerate changed keys")
	}
	if core.actions[len(core.actions)-1] != "restart" {
		t.Fatalf("regenerate did not restart: %v", core.actions)
	}

	// downgrade to 1.0 for old clients: no I-packets, fixed H values
	in := setupInput()
	in.Level = gen.Level10
	_, changed, err := p.UpdateServer(ctx, in)
	if err != nil || !changed {
		t.Fatalf("update: %v %v", changed, err)
	}
	_, conf, _ := p.ClientConfig(ctx, id)
	if strings.Contains(conf, "I1 =") || strings.Contains(conf, "S3 =") || strings.Contains(core.conf, "HeaderProtectionKey") {
		t.Fatalf("1.0 config has newer keys:\n%s", conf)
	}

	in.Subnet = "10.77.0.0/24"
	if _, _, err := p.UpdateServer(ctx, in); err == nil {
		t.Fatal("subnet change accepted")
	}
}

func TestSetupValidation(t *testing.T) {
	ctx := context.Background()
	p, _ := newPanel(t)
	bad := []func(*SetupInput){
		func(in *SetupInput) { in.Endpoint = "" },
		func(in *SetupInput) { in.ListenPort = 70000 },
		func(in *SetupInput) { in.Subnet = "fd00::/64" },
		func(in *SetupInput) { in.MTU = 9000 },
		func(in *SetupInput) { in.WAN = "eth0; reboot" },
		func(in *SetupInput) { in.Level = "9.9" },
		func(in *SetupInput) { in.SNI = "1.2.3.4" },
	}
	for i, mod := range bad {
		in := setupInput()
		mod(&in)
		if _, err := p.Setup(ctx, in); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	in := setupInput()
	in.Endpoint = "203.0.113.5"
	warns, err := p.Setup(ctx, in)
	if err != nil || len(warns) != 1 {
		t.Fatalf("IP endpoint: %v %v", warns, err)
	}
}
