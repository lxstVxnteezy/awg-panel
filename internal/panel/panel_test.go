package panel

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/gen"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// fakeCore records what the panel does to the interface.
type fakeCore struct {
	conf    string
	up      bool
	actions []string
	// reject makes Up, Sync and Restart fail for configs it matches, like
	// an old core that does not know a key; a failed restart leaves the
	// interface down, as systemctl restart does
	reject func(conf string) bool
}

func (f *fakeCore) rejected() error {
	if f.reject != nil && f.reject(f.conf) {
		return errors.New("Line unrecognized")
	}
	return nil
}

func (f *fakeCore) Diag(context.Context) (*awg.Diag, error) { return nil, awg.ErrNoDiag }
func (f *fakeCore) ReadConfig() (string, error)             { return f.conf, nil }
func (f *fakeCore) WriteConfig(c string) error              { f.conf = c; return nil }
func (f *fakeCore) IsUp(context.Context) bool               { return f.up }
func (f *fakeCore) Up(context.Context) error {
	f.actions = append(f.actions, "up")
	if err := f.rejected(); err != nil {
		return err
	}
	f.up = true
	return nil
}
func (f *fakeCore) Down(context.Context) error {
	f.up = false
	f.actions = append(f.actions, "down")
	return nil
}
func (f *fakeCore) Restart(context.Context) error {
	f.actions = append(f.actions, "restart")
	f.up = false
	if err := f.rejected(); err != nil {
		return err
	}
	f.up = true
	return nil
}
func (f *fakeCore) Sync(context.Context) error {
	f.actions = append(f.actions, "sync")
	return f.rejected()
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
	if _, err := p.AddClient(ctx, "phone"); err == nil || !strings.Contains(err.Error(), "уже есть") {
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
	// a legacy level is accepted with a warning
	warns, _, err = p.UpdateServer(ctx, func() SetupInput { in := setupInput(); in.Level = gen.Level20; return in }())
	if err != nil || len(warns) != 1 || !strings.Contains(string(warns[0]), "уязвим") {
		t.Fatalf("legacy level: %v %v", warns, err)
	}
}

// The core rejects the new config: the database change is rolled back and
// the previous config is put back on the interface.
func TestRollbackWhenCoreRejects(t *testing.T) {
	ctx := context.Background()
	p, core := newPanel(t)
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	id, _ := p.AddClient(ctx, "phone")
	good := core.conf
	svBefore, _ := p.Store.Server(ctx)

	// an old core that does not know AWG 3.x keys
	core.reject = func(conf string) bool { return conf != good && !strings.Contains(conf, "HeaderProtectionKey") }
	in := setupInput()
	in.Level = gen.Level10
	_, _, err := p.UpdateServer(ctx, in)
	var applyErr *ApplyError
	if !errors.As(err, &applyErr) {
		t.Fatalf("update with a rejected config: %v", err)
	}
	if sv, _ := p.Store.Server(ctx); sv.Obf != svBefore.Obf {
		t.Fatal("level change survived the rollback")
	}
	if core.conf != good {
		t.Fatal("previous config not restored")
	}
	// the failed restart stopped the interface: the rollback starts it again
	if !core.up || core.actions[len(core.actions)-1] != "up" || applyErr.Restore != nil {
		t.Fatalf("VPN left down after the rollback: up=%v actions=%v restore=%v", core.up, core.actions, applyErr.Restore)
	}
	if strings.Contains(err.Error(), "выключен") {
		t.Fatalf("restored, but the message says the VPN is off: %v", err)
	}

	// a rejected client add leaves no client behind
	core.reject = func(conf string) bool { return strings.Count(conf, "[Peer]") > 1 }
	if _, err := p.AddClient(ctx, "laptop"); !errors.As(err, &applyErr) {
		t.Fatalf("add with a rejected config: %v", err)
	}
	if clients, _ := p.Store.Clients(ctx); len(clients) != 1 {
		t.Fatalf("%d clients after a rejected add", len(clients))
	}
	if strings.Count(core.conf, "[Peer]") != 1 {
		t.Fatal("rejected peer left in the config file")
	}
	core.reject = nil
	if _, err := p.AddClient(ctx, "laptop"); err != nil {
		t.Fatalf("add after the core accepts again: %v", err)
	}
	_ = id
}

// The previous config cannot be brought back up either: the error says the
// VPN is off instead of only "changes cancelled".
func TestRollbackReportsVPNDown(t *testing.T) {
	ctx := context.Background()
	p, core := newPanel(t)
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	core.reject = func(string) bool { return true } // e.g. the core binary broke
	in := setupInput()
	in.MTU = 1300
	_, _, err := p.UpdateServer(ctx, in)
	var applyErr *ApplyError
	if !errors.As(err, &applyErr) || applyErr.Restore == nil || !strings.Contains(err.Error(), "сейчас он выключен") {
		t.Fatalf("rollback that could not restart: %v", err)
	}
}

// A stopped interface stays stopped after a rejected change.
func TestRollbackKeepsStoppedInterfaceDown(t *testing.T) {
	ctx := context.Background()
	p, core := newPanel(t)
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	core.up = false
	core.reject = func(string) bool { return true }
	if _, err := p.AddClient(ctx, "phone"); err == nil {
		t.Fatal("rejected sync accepted")
	}
	if core.up {
		t.Fatalf("rollback started a stopped interface: %v", core.actions)
	}
}

func TestReissueClient(t *testing.T) {
	ctx := context.Background()
	p, core := newPanel(t)
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	id, _ := p.AddClient(ctx, "phone")
	before, _ := p.Store.Client(ctx, id)
	if err := p.ReissueClient(ctx, id); err != nil {
		t.Fatal(err)
	}
	after, _ := p.Store.Client(ctx, id)
	if after.Keys == before.Keys || after.PSK == before.PSK || after.IPackets[0] == before.IPackets[0] {
		t.Fatal("reissue kept old secrets")
	}
	if after.Name != before.Name || after.Address != before.Address {
		t.Fatal("reissue changed name or address")
	}
	if strings.Contains(core.conf, before.Keys.Public) || !strings.Contains(core.conf, after.Keys.Public) {
		t.Fatal("server config still has the old key")
	}
}

func TestClientPortRotation(t *testing.T) {
	ctx := context.Background()
	p, core := newPanel(t)
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	id, _ := p.AddClient(ctx, "phone")
	serverConf := core.conf

	for _, bad := range []string{"5", "abc", "300-120", "10-100000"} {
		if err := p.SetClientPortRotation(ctx, id, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := p.SetClientPortRotation(ctx, id, " 120 - 300 "); err != nil {
		t.Fatal(err)
	}
	_, conf, _ := p.ClientConfig(ctx, id)
	if !strings.Contains(conf, "PortRotation = 120-300\n") {
		t.Fatalf("client config lacks PortRotation:\n%s", conf)
	}
	// a fork client builds its own Initials: one tag instead of fixed bytes
	if !strings.Contains(conf, "\nI1 = <quic sni=vpn.example.com>\n") || strings.Contains(conf, "I2 =") || strings.Contains(conf, "<b 0x") {
		t.Fatalf("fork client I-packets:\n%s", conf)
	}
	if core.conf != serverConf {
		t.Fatal("port rotation changed the server config")
	}
	if err := p.SetClientPortRotation(ctx, id, ""); err != nil {
		t.Fatal(err)
	}
	if _, conf, _ = p.ClientConfig(ctx, id); strings.Contains(conf, "PortRotation") || !strings.Contains(conf, "I1 = <b 0x") {
		t.Fatal("fork settings left after turning them off")
	}
}

// An IP endpoint without SNI: the I-packets carry no SNI at all (never a
// borrowed popular domain), and fork clients get "<quic>".
func TestIPEndpointWithoutSNI(t *testing.T) {
	ctx := context.Background()
	p, _ := newPanel(t)
	in := setupInput()
	in.Endpoint = "203.0.113.5"
	warns, err := p.Setup(ctx, in)
	if err != nil || len(warns) != 1 || !strings.Contains(string(warns[0]), "без SNI") {
		t.Fatalf("setup: %v %v", warns, err)
	}
	sv, _ := p.Store.Server(ctx)
	if sv.SNI != "" {
		t.Fatalf("SNI %q for an IP endpoint", sv.SNI)
	}
	id, _ := p.AddClient(ctx, "phone")
	c, _ := p.Store.Client(ctx, id)
	if len(c.IPackets) == 0 || !strings.HasPrefix(c.IPackets[0], "<b 0x") {
		t.Fatalf("I-packets %q", c.IPackets)
	}
	if err := p.SetClientPortRotation(ctx, id, "120-300"); err != nil {
		t.Fatal(err)
	}
	if _, conf, _ := p.ClientConfig(ctx, id); !strings.Contains(conf, "\nI1 = <quic>\n") || strings.Contains(conf, "<b 0x") {
		t.Fatalf("fork client I-packets:\n%s", conf)
	}
}

func TestProbeView(t *testing.T) {
	ctx := context.Background()
	p, _ := newPanel(t)
	if p.ProbeURL(ctx) != "" {
		t.Fatal("probe URL before setup")
	}
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	if p.ProbeURL(ctx) != "" {
		t.Fatal("probe URL while the probe is off")
	}
	p.ProbePort = 8088
	if got := p.ProbeURL(ctx); got != "http://10.66.66.1:8088/" {
		t.Fatalf("probe URL %q", got)
	}
	id, _ := p.AddClient(ctx, "phone")
	start := time.Now().Add(-time.Hour)
	runs := []store.ProbeRun{
		{ClientID: id, StartedAt: start, Duration: 20*time.Second + 400*time.Millisecond, Requested: 50 << 20, Acked: 16 << 10,
			Progress: 400 * time.Millisecond, Result: store.ProbeStalled},
		{ClientID: id, StartedAt: start.Add(time.Minute), Duration: 10 * time.Second, Requested: 50 << 20, Acked: 50 << 20,
			Progress: 10 * time.Second, Result: store.ProbeComplete},
	}
	for _, r := range runs {
		if err := p.Store.AddProbeRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	v := p.ClientProbe(ctx, id)
	if len(v.Runs) != 2 || v.Runs[0].Level != "ok" || v.Runs[1].Level != "bad" {
		t.Fatalf("runs: %+v", v.Runs)
	}
	if v.Runs[0].Text != "Загрузка на устройство: дошло всё: 50.0 МБ за 10.0 с, 41.9 Мбит/с" {
		t.Errorf("complete: %q", v.Runs[0].Text)
	}
	if v.Runs[1].Text != "Загрузка на устройство: встала на 16.0 КБ из 50.0 МБ через 0.4 с после начала и не продолжилась 20.0 с" {
		t.Errorf("stalled: %q", v.Runs[1].Text)
	}
	c, _ := p.Store.Client(ctx, id)
	if r := p.DiagnoseClient(ctx, c).Report; !strings.Contains(r, "встала на 16.0 КБ") {
		t.Errorf("report lacks the stalled run:\n%s", r)
	}
	if _, text := DescribeProbe(store.ProbeRun{Requested: 1 << 20, Duration: 21 * time.Second, Result: store.ProbeStalled}); !strings.Contains(text, "не дошло ничего") {
		t.Errorf("nothing acked: %q", text)
	}
}

// Restored on a new machine: no config file yet, the interface comes up.
// An existing config is never touched.
func TestBootstrap(t *testing.T) {
	ctx := context.Background()
	p, core := newPanel(t)
	if err := p.Bootstrap(ctx); err != nil || core.up {
		t.Fatalf("not set up: %v up=%v", err, core.up)
	}
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	core.up, core.actions = false, nil
	if err := p.Bootstrap(ctx); err != nil || core.up || len(core.actions) != 0 {
		t.Fatalf("existing config touched: %v %v", err, core.actions)
	}
	core.conf = ""
	if err := p.Bootstrap(ctx); err != nil || !core.up || !strings.Contains(core.conf, "ListenPort = 443") {
		t.Fatalf("restored machine: %v up=%v", err, core.up)
	}
}

func TestDirectDomains(t *testing.T) {
	for in, want := range map[string]string{
		"preset:ru, Example.ORG.":  "preset:ru, example.org",
		" *.vk.com\nya.ru, ya.ru ": "vk.com, ya.ru",
		"":                         "",
		"кинопоиск.рф":             "кинопоиск.рф",
	} {
		if got, err := NormalizeDirectDomains(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"a=b.ru", "x<y>.ru", "q"} {
		if _, err := NormalizeDirectDomains(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}

	ctx := context.Background()
	p, _ := newPanel(t)
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	id, _ := p.AddClient(ctx, "phone")
	if err := p.SetClientDirectDomains(ctx, id, "preset:ru"); err != nil {
		t.Fatal(err)
	}
	// official apps reject the key: only fork clients get it
	if _, conf, _ := p.ClientConfig(ctx, id); strings.Contains(conf, "DirectDomains") {
		t.Fatal("DirectDomains in a config for official apps")
	}
	p.SetClientPortRotation(ctx, id, "120-300")
	if _, conf, _ := p.ClientConfig(ctx, id); !strings.Contains(conf, "\nDirectDomains = preset:ru\n") {
		t.Fatalf("fork client lacks DirectDomains:\n%s", conf)
	}
}

// DisableCookies exists only from 3.1: on older levels it is dropped and
// does not warn.
func TestDisableCookiesOnlyOn31(t *testing.T) {
	ctx := context.Background()
	p, _ := newPanel(t)
	in := setupInput()
	in.Level, in.DisableCookies = gen.Level20, true
	warns, err := p.Setup(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range warns {
		if strings.Contains(string(w), "Cookies") {
			t.Fatalf("cookie warning on 2.0: %v", warns)
		}
	}
	if sv, _ := p.Store.Server(ctx); sv.DisableCookies {
		t.Fatal("DisableCookies stored for level 2.0")
	}
	in.Level = gen.Level31
	warns, _, err = p.UpdateServer(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if sv, _ := p.Store.Server(ctx); !sv.DisableCookies {
		t.Fatal("DisableCookies not kept on 3.1")
	}
	found := false
	for _, w := range warns {
		found = found || strings.Contains(string(w), "Cookies")
	}
	if !found {
		t.Fatal("no cookie warning on 3.1")
	}
}

// Official apps send junk right after the QUIC Initial, which a browser
// never does: their configs get Jc = 0. Fork clients hold the junk until
// the server answers and keep it.
func TestJunkOnlyForForkClients(t *testing.T) {
	p, _ := newPanel(t)
	ctx := context.Background()
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	sv, err := p.Store.Server(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sv.Obf.Jc == 0 {
		t.Fatal("the server has no junk to begin with")
	}
	id, err := p.AddClient(ctx, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if _, conf, _ := p.ClientConfig(ctx, id); !strings.Contains(conf, "Jc = 0\n") {
		t.Fatalf("official client config has junk:\n%s", conf)
	}
	if err := p.SetClientPortRotation(ctx, id, "120-300"); err != nil {
		t.Fatal(err)
	}
	if _, conf, _ := p.ClientConfig(ctx, id); !strings.Contains(conf, fmt.Sprintf("Jc = %d\n", sv.Obf.Jc)) {
		t.Fatalf("fork client config lost its junk:\n%s", conf)
	}
}
