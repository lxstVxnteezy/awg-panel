package store

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/gen"
)

func TestTrafficHistory(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	clock := time.Date(2026, 11, 15, 10, 20, 0, 0, time.UTC)
	nowFunc = func() time.Time { return clock }
	t.Cleanup(func() { nowFunc = time.Now })

	a := Client{Name: "a", Keys: gen.NewKeyPair(), PSK: "p", Address: netip.MustParseAddr("10.0.0.2")}
	b := Client{Name: "b", Keys: gen.NewKeyPair(), PSK: "p", Address: netip.MustParseAddr("10.0.0.3")}
	var err error
	if a.ID, err = s.AddClient(ctx, a); err != nil {
		t.Fatal(err)
	}
	if b.ID, err = s.AddClient(ctx, b); err != nil {
		t.Fatal(err)
	}
	stat := func(c Client, rx, tx int64) PeerStat { return PeerStat{PublicKey: c.Keys.Public, Rx: rx, Tx: tx} }

	s.UpdateStats(ctx, []PeerStat{stat(a, 100, 1000), stat(b, 5, 5)})
	clock = clock.Add(10 * time.Minute)
	s.UpdateStats(ctx, []PeerStat{stat(a, 300, 3000), stat(b, 5, 5)}) // b idle: no row
	clock = clock.Add(time.Hour)
	s.UpdateStats(ctx, []PeerStat{stat(a, 50, 60)}) // interface restarted: counters from zero

	pts, err := s.Traffic(ctx, a.ID, clock.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(pts) != 2 || pts[0].Rx != 300 || pts[0].Tx != 3000 || pts[1].Rx != 50 || pts[1].Tx != 60 {
		t.Fatalf("client a per hour: %+v", pts)
	}
	all, _ := s.Traffic(ctx, 0, clock.Add(-24*time.Hour))
	if len(all) != 2 || all[0].Rx != 305 {
		t.Fatalf("all clients per hour: %+v", all)
	}
	by, _ := s.TrafficByClient(ctx, clock.Add(-24*time.Hour))
	if by[a.ID].Tx != 3060 || by[b.ID].Rx != 5 {
		t.Fatalf("by client: %+v", by)
	}

	// old hours go away
	clock = clock.Add(TrafficKeep + 2*time.Hour)
	s.UpdateStats(ctx, nil)
	if pts, _ := s.Traffic(ctx, 0, time.Time{}); len(pts) != 0 {
		t.Fatalf("old traffic kept: %+v", pts)
	}
}

func TestStageChanges(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := Client{Name: "a", Keys: gen.NewKeyPair(), PSK: "p", Address: netip.MustParseAddr("10.0.0.2")}
	id, err := s.AddClient(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().Add(-time.Hour)
	for i, code := range []string{"ok", "stalled", "ok"} {
		if err := s.AddStageChange(ctx, StageChange{ClientID: id, At: t0.Add(time.Duration(i) * time.Minute), Code: code, Level: "ok", Title: code}); err != nil {
			t.Fatal(err)
		}
	}
	last, err := s.LastStages(ctx)
	if err != nil || last[id] != "ok/ok" {
		t.Fatalf("last stages: %v %v", last, err)
	}
	h, _ := s.StageChanges(ctx, id, 2)
	if len(h) != 2 || h[0].Code != "ok" || h[1].Code != "stalled" {
		t.Fatalf("history: %+v", h)
	}
	if err := s.DeleteClient(ctx, id); err != nil {
		t.Fatal(err)
	}
	if h, _ := s.StageChanges(ctx, id, 10); len(h) != 0 {
		t.Fatal("history outlives the client")
	}
}
