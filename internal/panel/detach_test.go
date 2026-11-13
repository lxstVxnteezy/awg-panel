package panel

import (
	"context"
	"strings"
	"testing"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// ctxCore behaves like the real Manager with a context: a command run with
// a cancelled context is killed and fails. hook runs inside Restart, Up,
// Down and Sync, before the "command": the test cancels the request there.
type ctxCore struct {
	*fakeCore
	hook func()
}

func (c *ctxCore) IsUp(ctx context.Context) bool {
	return ctx.Err() == nil && c.fakeCore.IsUp(ctx)
}
func (c *ctxCore) run(ctx context.Context, f func(context.Context) error) error {
	if c.hook != nil {
		c.hook()
	}
	if err := ctx.Err(); err != nil {
		c.up = false // killed halfway: the interface is gone
		return err
	}
	return f(ctx)
}
func (c *ctxCore) Restart(ctx context.Context) error { return c.run(ctx, c.fakeCore.Restart) }
func (c *ctxCore) Up(ctx context.Context) error      { return c.run(ctx, c.fakeCore.Up) }
func (c *ctxCore) Down(ctx context.Context) error    { return c.run(ctx, c.fakeCore.Down) }
func (c *ctxCore) Sync(ctx context.Context) error    { return c.run(ctx, c.fakeCore.Sync) }

func newCtxPanel(t *testing.T) (*Panel, *ctxCore) {
	t.Helper()
	p, fc := newPanel(t)
	core := &ctxCore{fakeCore: fc}
	p.Core = core
	if _, err := p.Setup(context.Background(), setupInput()); err != nil {
		t.Fatal(err)
	}
	return p, core
}

// The browser goes away (closed tab, second click) while the interface
// restarts: the change must still be carried through, not killed halfway.
func TestChangeSurvivesACancelledRequest(t *testing.T) {
	p, core := newCtxPanel(t)
	before, _ := p.Store.Server(context.Background())

	ctx, cancel := context.WithCancel(context.Background())
	core.hook = cancel
	if err := p.RegenerateObfuscation(ctx); err != nil {
		t.Fatalf("the change failed when the request was cancelled: %v", err)
	}
	core.hook = nil
	after, err := p.Store.Server(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if after.Obf.H1 == before.Obf.H1 {
		t.Fatal("the new parameters were not saved")
	}
	if !core.up {
		t.Fatal("the interface is down after the change")
	}
	if !strings.Contains(core.conf, "H1 = "+after.Obf.H1) {
		t.Fatal("the interface config and the database disagree")
	}
}

// The same for peers: the request is cancelled while awg syncconf runs.
func TestClientChangesSurviveACancelledRequest(t *testing.T) {
	p, core := newCtxPanel(t)
	bg := context.Background()
	ctx, cancel := context.WithCancel(bg)
	core.hook = cancel
	id, err := p.AddClient(ctx, "phone")
	if err != nil {
		t.Fatalf("AddClient with a request cancelled during the sync: %v", err)
	}
	c, err := p.Store.Client(bg, id)
	if err != nil {
		t.Fatalf("the client is not in the database: %v", err)
	}
	if !strings.Contains(core.conf, c.Keys.Public) {
		t.Fatal("the client is in the database but not in the interface config")
	}

	ctx, cancel = context.WithCancel(bg)
	core.hook = cancel
	if err := p.SetClientEnabled(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	if c, _ = p.Store.Client(bg, id); c.Enabled {
		t.Fatal("the client is still enabled in the database")
	}
	if strings.Contains(core.conf, c.Keys.Public) {
		t.Fatal("a disabled client is still in the interface config")
	}

	// a request that is gone before anything started changes nothing
	core.hook = nil
	ctx, cancel = context.WithCancel(bg)
	cancel()
	conf := core.conf
	if _, err := p.AddClient(ctx, "late"); err == nil {
		t.Fatal("a request cancelled before the change was carried out")
	}
	if clients, _ := p.Store.Clients(bg); len(clients) != 1 || core.conf != conf {
		t.Fatalf("a failed change left traces: %d clients", len(clients))
	}
}

// Start, Stop and Restart from the server page.
func TestInterfaceControlSurvivesACancelledRequest(t *testing.T) {
	p, core := newCtxPanel(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.Stop(ctx); err != nil || core.up {
		t.Fatalf("Stop: %v, up=%v", err, core.up)
	}
	if err := p.Start(ctx); err != nil || !core.up {
		t.Fatalf("Start: %v, up=%v", err, core.up)
	}
	if err := p.Restart(ctx); err != nil || !core.up {
		t.Fatalf("Restart: %v, up=%v", err, core.up)
	}
}

// A core that really rejects the config is still rolled back, also when
// the request is gone by then: database and interface as before, VPN up.
func TestRollbackSurvivesACancelledRequest(t *testing.T) {
	p, core := newCtxPanel(t)
	bg := context.Background()
	before, _ := p.Store.Server(bg)
	prevConf := core.conf
	core.reject = func(conf string) bool { return !strings.Contains(conf, "H1 = "+before.Obf.H1) }

	ctx, cancel := context.WithCancel(bg)
	core.hook = cancel
	err := p.RegenerateObfuscation(ctx)
	core.hook = nil
	if err == nil {
		t.Fatal("a rejected config was accepted")
	}
	after, _ := p.Store.Server(bg)
	if after.Obf.H1 != before.Obf.H1 {
		t.Fatal("the database kept the rejected parameters")
	}
	if core.conf != prevConf {
		t.Fatal("the previous config file was not restored")
	}
	if !core.up {
		t.Fatalf("the VPN stayed down after the rollback: %v", err)
	}
}

// The interface comes from panel.json, not from the form or an old row.
func TestInterfaceNameComesFromThePanelConfig(t *testing.T) {
	ctx := context.Background()
	p, _ := newPanel(t)
	p.Interface = "awg7"
	in := setupInput()
	in.Interface = "awg0" // what the form sends
	if _, err := p.Setup(ctx, in); err != nil {
		t.Fatal(err)
	}
	sv, _ := p.Store.Server(ctx)
	if sv.Interface != "awg7" {
		t.Fatalf("saved interface %q, the panel drives awg7", sv.Interface)
	}

	// a database from before: it says awg0; the next save corrects it
	sv.Interface = "awg0"
	if err := p.Store.SaveServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	if got := p.InterfaceName(sv); got != "awg7" {
		t.Fatalf("InterfaceName = %q", got)
	}
	in = setupInput()
	in.Interface = "whatever"
	if _, _, err := p.UpdateServer(ctx, in); err != nil {
		t.Fatal(err)
	}
	if sv, _ = p.Store.Server(ctx); sv.Interface != "awg7" {
		t.Fatalf("after an update: %q", sv.Interface)
	}

	// without a configured name the stored one stands
	p.Interface = ""
	if got := p.InterfaceName(store.Server{Interface: "awg3"}); got != "awg3" {
		t.Fatalf("InterfaceName without a configured name = %q", got)
	}
}
