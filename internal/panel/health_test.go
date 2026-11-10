package panel

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

func TestServerHealth(t *testing.T) {
	now := time.Date(2026, 11, 10, 15, 0, 0, 0, time.UTC)
	client := func(key string, hsAgo time.Duration) store.Client {
		c := store.Client{Name: key, Enabled: true}
		c.Keys.Public = key
		if hsAgo > 0 {
			c.LastHandshake = now.Add(-hsAgo)
		}
		return c
	}

	if h := ServerHealth(nil, nil, false, now); h.Code != "down" {
		t.Fatalf("down: %+v", h)
	}
	// one client still works: fine
	cs := []store.Client{client("a", time.Minute), client("b", 40*time.Minute)}
	if h := ServerHealth(cs, nil, true, now); h.Code != "ok" {
		t.Fatalf("one active: %+v", h)
	}
	// everybody dropped within a few minutes of each other
	cs = []store.Client{client("a", 20*time.Minute), client("b", 22*time.Minute), client("c", 25*time.Minute)}
	h := ServerHealth(cs, nil, true, now)
	if h.Code != "all-lost" || h.Level != "bad" || !strings.Contains(h.Title, "(3,") {
		t.Fatalf("all lost: %+v", h)
	}
	// left one by one over the evening: not an event
	cs = []store.Client{client("a", 20*time.Minute), client("b", 90*time.Minute)}
	if h := ServerHealth(cs, nil, true, now); h.Code != "idle" {
		t.Fatalf("one by one: %+v", h)
	}
	// a single client proves nothing; long-gone and disabled ones do not count
	off := client("c", 21*time.Minute)
	off.Enabled = false
	cs = []store.Client{client("a", 20*time.Minute), client("b", 5*time.Hour), off}
	if h := ServerHealth(cs, nil, true, now); h.Code != "idle" {
		t.Fatalf("single client: %+v", h)
	}

	// with the fork's counters the verdict says what still arrives
	cs = []store.Client{client("a", 20*time.Minute), client("b", 21*time.Minute)}
	d := &awg.Diag{At: now, Peers: map[string]awg.PeerDiag{
		"a": {LastTransport: now.Add(-19 * time.Minute)},
		"b": {LastTransport: now.Add(-20 * time.Minute)},
	}}
	if h := ServerHealth(cs, d, true, now); h.Code != "all-lost" || !strings.Contains(h.Detail, "не доходит вообще ничего") {
		t.Fatalf("silence: %+v", h)
	}
	d.Peers["a"] = awg.PeerDiag{LastTransport: now.Add(-19 * time.Minute), LastInit: now.Add(-time.Minute)}
	if h := ServerHealth(cs, d, true, now); !strings.Contains(h.Detail, "Хендшейки клиентов доходят") {
		t.Fatalf("inits only: %+v", h)
	}
	d.Peers["a"] = awg.PeerDiag{LastTransport: now.Add(-19 * time.Minute)}
	d.Sources = []awg.SourceStat{{IP: netip.MustParseAddr("203.0.113.9"), Unknown: 40, Last: now.Add(-time.Minute)}}
	if h := ServerHealth(cs, d, true, now); !strings.Contains(h.Detail, "порт не молчит") {
		t.Fatalf("foreign only: %+v", h)
	}
	// data from the fork counts as activity even between handshakes
	d.Peers["b"] = awg.PeerDiag{LastTransport: now.Add(-30 * time.Second)}
	if h := ServerHealth(cs, d, true, now); h.Code != "ok" {
		t.Fatalf("fork data: %+v", h)
	}
}
