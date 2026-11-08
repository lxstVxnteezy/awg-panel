package store

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/gen"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSessions(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if err := s.UpsertAdmin(ctx, "admin", "h1"); err != nil {
		t.Fatal(err)
	}
	a, err := s.AdminByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.NewSession(ctx, a.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := s.SessionAdmin(ctx, tok); err != nil || id != a.ID {
		t.Fatalf("session: %d %v", id, err)
	}
	if _, err := s.SessionAdmin(ctx, tok+"x"); !errors.Is(err, ErrNotFound) {
		t.Fatal("wrong token accepted")
	}
	expired, _ := s.NewSession(ctx, a.ID, -time.Minute)
	if _, err := s.SessionAdmin(ctx, expired); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired session accepted")
	}
	if err := s.DeleteAdminSessions(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionAdmin(ctx, tok); !errors.Is(err, ErrNotFound) {
		t.Fatal("session survived logout everywhere")
	}
	// password change keeps a single admin row
	if err := s.UpsertAdmin(ctx, "admin", "h2"); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.AdminCount(ctx); n != 1 {
		t.Fatalf("%d admins", n)
	}
}

func TestClientsAndStats(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	subnet := netip.MustParsePrefix("10.0.0.0/29") // .1 server, .2-.6 clients, .7 broadcast
	var ids []int64
	for i := 0; ; i++ {
		addr, err := s.NextAddress(ctx, subnet)
		if err != nil {
			if i != 5 {
				t.Fatalf("subnet full after %d clients: %v", i, err)
			}
			break
		}
		id, err := s.AddClient(ctx, Client{Name: "c" + string(rune('a'+i)), Keys: gen.NewKeyPair(), PSK: gen.NewPSK(),
			Address: addr, IPackets: []string{"<b 0x01>"}, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	c, err := s.Client(ctx, ids[0])
	if err != nil || c.Address.String() != "10.0.0.2" || len(c.IPackets) != 1 || !c.Enabled {
		t.Fatalf("client: %+v %v", c, err)
	}

	// freed addresses are reused
	if err := s.DeleteClient(ctx, ids[1]); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.NextAddress(ctx, subnet); a.String() != "10.0.0.3" {
		t.Fatalf("next address %s", a)
	}

	pub := c.Keys.Public
	now := time.Now().Truncate(time.Second)
	steps := []struct{ rx, tx, wantRx, wantTx int64 }{
		{100, 50, 100, 50},
		{300, 70, 300, 70},
		{20, 10, 320, 80}, // interface restarted: counters went down
	}
	for _, st := range steps {
		if err := s.UpdateStats(ctx, []PeerStat{{PublicKey: pub, Rx: st.rx, Tx: st.tx, LastHandshake: now, Endpoint: "1.2.3.4:5555"},
			{PublicKey: "unknown", Rx: 1}}); err != nil {
			t.Fatal(err)
		}
		c, _ = s.Client(ctx, ids[0])
		if c.RxTotal != st.wantRx || c.TxTotal != st.wantTx {
			t.Fatalf("totals %d/%d, want %d/%d", c.RxTotal, c.TxTotal, st.wantRx, st.wantTx)
		}
	}
	if !c.LastHandshake.Equal(now) || c.Endpoint != "1.2.3.4:5555" {
		t.Fatalf("handshake %v endpoint %q", c.LastHandshake, c.Endpoint)
	}

	if err := s.SetClientEnabled(ctx, ids[0], false); err != nil {
		t.Fatal(err)
	}
	if c, _ = s.Client(ctx, ids[0]); c.Enabled {
		t.Fatal("client still enabled")
	}
	if err := s.SetClientEnabled(ctx, 9999, false); !errors.Is(err, ErrNotFound) {
		t.Fatal("missing client not reported")
	}
}

func TestServerSetting(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if _, err := s.Server(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatal("server exists before setup")
	}
	obf, _ := gen.NewObfuscation(gen.Level31)
	sv := Server{Interface: "awg0", Endpoint: "vpn.example.com", ListenPort: 443, Subnet: "10.66.66.0/24",
		MTU: 1280, Keys: gen.NewKeyPair(), Obf: obf}
	if err := s.SaveServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	got, err := s.Server(ctx)
	if err != nil || got.Obf != sv.Obf || got.Keys != sv.Keys {
		t.Fatalf("server round trip: %v", err)
	}
	if a, _ := got.Address(); a.String() != "10.66.66.1/24" {
		t.Fatalf("server address %s", a)
	}
}
