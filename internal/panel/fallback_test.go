package panel

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
)

// forkCore is the fork under systemd: it reports its fallback and can
// change it.
type forkCore struct {
	*fakeCore
	running, saved string
	set            []string
}

func (c *forkCore) Detect(context.Context) awg.CoreInfo {
	return awg.CoreInfo{Userspace: "amneziawg-go v0.0.0 (lxstVxnteezy fork)", Fork: true, Systemd: true}
}
func (c *forkCore) Diag(context.Context) (*awg.Diag, error) {
	return &awg.Diag{Peers: map[string]awg.PeerDiag{}, Fallback: c.running}, nil
}
func (c *forkCore) SavedFallback() string { return c.saved }
func (c *forkCore) SetFallback(_ context.Context, target string) error {
	c.set = append(c.set, target)
	c.saved, c.running = target, target
	return nil
}

func fallbackPanel(t *testing.T) (*Panel, *forkCore) {
	t.Helper()
	p, core := newPanel(t)
	if _, err := p.Setup(context.Background(), setupInput()); err != nil {
		t.Fatal(err)
	}
	fc := &forkCore{fakeCore: core}
	p.Core = fc
	return p, fc
}

func checkText(t *testing.T, fb Fallback, level, want string) {
	t.Helper()
	for _, c := range fb.Checks {
		if c.Level == level && strings.Contains(c.Text, want) {
			return
		}
	}
	t.Fatalf("no %s check with %q: %+v", level, want, fb.Checks)
}

func TestFallbackStatusOfficialCore(t *testing.T) {
	p, _ := newPanel(t)
	if _, err := p.Setup(context.Background(), setupInput()); err != nil {
		t.Fatal(err)
	}
	fb := p.FallbackStatus(context.Background())
	if fb.Fork || fb.CanToggle {
		t.Fatalf("official core: %+v", fb)
	}
	checkText(t, fb, "warn", "Ядро без fallback")
	if err := p.SetFallback(context.Background(), true); err == nil {
		t.Fatal("fallback turned on with an official core")
	}
}

func TestFallbackStatusFork(t *testing.T) {
	ctx := context.Background()
	p, core := fallbackPanel(t)

	fb := p.FallbackStatus(ctx)
	if !fb.Fork || !fb.CanToggle {
		t.Fatalf("fork: %+v", fb)
	}
	checkText(t, fb, "warn", "Маскировка под QUIC без fallback")

	if err := p.SetFallback(ctx, true); err != nil {
		t.Fatal(err)
	}
	if len(core.set) != 1 || core.set[0] != FallbackH3 {
		t.Fatalf("core got %v", core.set)
	}

	answering := map[string]bool{}
	p.Probe = func(_ context.Context, addr string, flight [][]byte) (bool, error) {
		if len(flight) == 0 {
			t.Fatal("empty probe")
		}
		return answering[addr], nil
	}
	checkText(t, p.FallbackStatus(ctx), "warn", "никто не отвечает")
	answering[FallbackH3] = true
	checkText(t, p.FallbackStatus(ctx), "warn", "через порт 443/UDP ответа нет")
	answering["127.0.0.1:443"] = true
	checkText(t, p.FallbackStatus(ctx), "ok", "отвечает на QUIC как сайт")

	// turned on for the running core, but the drop-in says otherwise
	core.saved = ""
	checkText(t, p.FallbackStatus(ctx), "info", "После перезапуска интерфейса fallback будет: выключен")

	if err := p.SetFallback(ctx, false); err != nil || core.set[len(core.set)-1] != "" {
		t.Fatalf("off: %v %v", err, core.set)
	}
}

// probeQUIC needs a QUIC long header back; anything else, or silence, is
// not a website.
func TestProbeQUIC(t *testing.T) {
	listen := func(reply []byte) string {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		go func() {
			buf := make([]byte, 2048)
			for {
				_, from, err := c.ReadFrom(buf)
				if err != nil {
					return
				}
				if reply != nil {
					c.WriteTo(reply, from)
				}
			}
		}()
		return c.LocalAddr().String()
	}
	flight := [][]byte{make([]byte, 1250)}
	ctx := context.Background()

	if ok, err := probeQUIC(ctx, listen([]byte{0xc1, 0, 0, 0, 1, 8, 1, 2, 3}), flight); !ok || err != nil {
		t.Fatalf("QUIC server: %v %v", ok, err)
	}
	if ok, _ := probeQUIC(ctx, listen([]byte("HTTP/1.1 400")), flight); ok {
		t.Fatal("a non-QUIC answer counted")
	}
	if ok, _ := probeQUIC(ctx, listen(nil), flight); ok {
		t.Fatal("silence counted")
	}
}
