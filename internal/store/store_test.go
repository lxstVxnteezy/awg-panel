package store

import (
	"context"
	"database/sql"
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
	tok, err := s.NewSession(ctx, a, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := s.SessionAdmin(ctx, tok); err != nil || id != a.ID {
		t.Fatalf("session: %d %v", id, err)
	}
	if _, err := s.SessionAdmin(ctx, tok+"x"); !errors.Is(err, ErrNotFound) {
		t.Fatal("wrong token accepted")
	}
	expired, _ := s.NewSession(ctx, a, -time.Minute)
	if _, err := s.SessionAdmin(ctx, expired); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired session accepted")
	}
	if err := s.UpsertAdmin(ctx, "admin", "h2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionAdmin(ctx, tok); !errors.Is(err, ErrNotFound) {
		t.Fatal("session survived logout everywhere")
	}
	if _, err := s.NewSession(ctx, a, time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatalf("login with superseded password hash: %v", err)
	}
	if err := s.ChangePassword(ctx, a, "stale-password-change"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("changed password after a concurrent reset: %v", err)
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

// A database created by the first release (schema 1 without user_version)
// opens with the new code and keeps its clients.
func TestMigrateFirstReleaseDatabase(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(migrations[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO clients(name, private_key, public_key, psk, address, created_at)
		VALUES('old', 'priv', 'pub', 'psk', '10.66.66.2', 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	clients, err := s.Clients(ctx)
	if err != nil || len(clients) != 1 || clients[0].Name != "old" || clients[0].PortRotation != "" {
		t.Fatalf("clients after migration: %+v %v", clients, err)
	}
	var v int
	s.db.QueryRow(`PRAGMA user_version`).Scan(&v)
	if v != len(migrations) {
		t.Fatalf("user_version %d, want %d", v, len(migrations))
	}
	if err := s.RecordAudit(ctx, AuditEvent{Actor: "admin", Action: "client.delete", ClientID: clients[0].ID, Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteClient(ctx, clients[0].ID); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// opening again is a no-op
	if s2, err := Open(path); err != nil {
		t.Fatalf("reopen: %v", err)
	} else {
		defer s2.Close()
		events, err := s2.AuditEvents(ctx, 0, 10)
		if err != nil || len(events) != 1 || events[0].ClientID != clients[0].ID || events[0].At.IsZero() {
			t.Fatalf("audit after client deletion and reopen: %+v, %v", events, err)
		}
	}
}

func TestAuditPagination(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	at := time.Unix(1700000000, 0)
	record := func(action string, success bool) {
		t.Helper()
		if err := s.RecordAudit(ctx, AuditEvent{At: at, Actor: "operator", Action: action, Success: success}); err != nil {
			t.Fatal(err)
		}
	}
	record("login", true)
	record("setup", false)
	record("setup", true)
	page, err := s.AuditEvents(ctx, 0, 2)
	if err != nil || len(page) != 2 || !page[0].Success || page[1].Success || page[0].ID <= page[1].ID {
		t.Fatalf("first page: %+v, %v", page, err)
	}
	record("logout", true)
	next, err := s.AuditEvents(ctx, page[1].ID, 2)
	if err != nil || len(next) != 1 || next[0].Actor != "operator" || next[0].Action != "login" || !next[0].At.Equal(at) {
		t.Fatalf("second page after concurrent append: %+v, %v", next, err)
	}
}

func TestRefuseNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.db")
	db, _ := sql.Open("sqlite", "file:"+path)
	db.Exec(`PRAGMA user_version = 999`)
	db.Close()
	if _, err := Open(path); err == nil {
		t.Fatal("database from a newer panel accepted")
	}
}

func TestInTxRollsBack(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	boom := errors.New("boom")
	err := s.InTx(ctx, func(s *Store) error {
		if _, err := s.AddClient(ctx, Client{Name: "x", Keys: gen.NewKeyPair(), PSK: "p", Address: netip.MustParseAddr("10.0.0.2")}); err != nil {
			return err
		}
		if c, _ := s.Clients(ctx); len(c) != 1 {
			t.Error("client not visible inside the transaction")
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if c, _ := s.Clients(ctx); len(c) != 0 {
		t.Fatal("rolled back client survived")
	}
}

func TestBackupIsComplete(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.UpsertAdmin(ctx, "admin", "hash")
	id, err := s.AddClient(ctx, Client{Name: "phone", Keys: gen.NewKeyPair(), PSK: "psk", Address: netip.MustParseAddr("10.0.0.2"), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "backup.db")
	if err := s.Backup(ctx, path); err != nil {
		t.Fatal(err)
	}
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if c, err := b.Client(ctx, id); err != nil || c.Name != "phone" {
		t.Fatalf("client in backup: %+v %v", c, err)
	}
	if _, err := b.AdminByName(ctx, "admin"); err != nil {
		t.Fatal("admin missing from backup")
	}
	if err := s.Backup(ctx, path); err == nil {
		t.Fatal("backup overwrote an existing file")
	}
}

func TestProbeRuns(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	id, err := s.AddClient(ctx, Client{Name: "phone", Keys: gen.NewKeyPair(), PSK: gen.NewPSK(),
		Address: netip.MustParseAddr("10.66.66.2"), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := s.ClientByAddress(ctx, netip.MustParseAddr("10.66.66.2")); err != nil || c.ID != id {
		t.Fatalf("by address: %v %v", c.ID, err)
	}
	if _, err := s.ClientByAddress(ctx, netip.MustParseAddr("10.66.66.3")); err != ErrNotFound {
		t.Fatalf("unknown address: %v", err)
	}
	start := time.UnixMilli(1_800_000_000_000)
	for i := 0; i < MaxProbeRuns+5; i++ {
		r := ProbeRun{ClientID: id, StartedAt: start.Add(time.Duration(i) * time.Minute), Duration: 21 * time.Second,
			Requested: 50 << 20, Acked: int64(i) * 1000, Progress: 1500 * time.Millisecond, Result: ProbeStalled}
		if err := s.AddProbeRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	runs, err := s.ProbeRuns(ctx, id, 100)
	if err != nil || len(runs) != MaxProbeRuns {
		t.Fatalf("kept %d runs: %v", len(runs), err)
	}
	last := runs[0]
	if last.Acked != int64(MaxProbeRuns+4)*1000 || last.Progress != 1500*time.Millisecond || last.Result != ProbeStalled ||
		!last.StartedAt.Equal(start.Add(time.Duration(MaxProbeRuns+4)*time.Minute)) {
		t.Fatalf("newest run: %+v", last)
	}
	if err := s.DeleteClient(ctx, id); err != nil {
		t.Fatal(err)
	}
	if runs, _ := s.ProbeRuns(ctx, id, 100); len(runs) != 0 {
		t.Fatal("runs survived the client")
	}
}

// Runs recorded before migration 8 were all downloads: after the upgrade
// they read as such, and new runs keep their direction.
func TestMigrateProbeDirection(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v7.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for v := 0; v < 7; v++ {
		if _, err := db.Exec(migrations[v]); err != nil {
			t.Fatalf("migration %d: %v", v+1, err)
		}
	}
	if _, err := db.Exec(`PRAGMA user_version = 7`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO clients(id, name, private_key, public_key, psk, address, created_at)
		VALUES(1, 'old', 'priv', 'pub', 'psk', '10.66.66.2', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO probe_runs(client_id, started_at, duration_ms, requested, acked, progress_ms, result)
		VALUES(1, 1000, 21000, 52428800, 16384, 400, 'stalled')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.AddProbeRun(ctx, ProbeRun{ClientID: 1, Direction: ProbeUp, StartedAt: time.UnixMilli(2000),
		Duration: time.Second, Requested: 1 << 20, Acked: 1 << 20, Progress: time.Second, Result: ProbeComplete}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProbeRun(ctx, ProbeRun{ClientID: 1, StartedAt: time.UnixMilli(3000), Result: ProbeAborted}); err != nil {
		t.Fatal(err)
	}
	runs, err := s.ProbeRuns(ctx, 1, 10)
	if err != nil || len(runs) != 3 {
		t.Fatalf("runs: %+v %v", runs, err)
	}
	// newest first: unset direction, upload, the old run
	if runs[0].Direction != ProbeDown || runs[1].Direction != ProbeUp || runs[2].Direction != ProbeDown || runs[2].Acked != 16384 {
		t.Fatalf("directions: %q %q %q", runs[0].Direction, runs[1].Direction, runs[2].Direction)
	}
	if err := s.AddProbeRun(ctx, ProbeRun{ClientID: 1, Direction: "sideways", StartedAt: time.UnixMilli(4000), Result: ProbeAborted}); err == nil {
		t.Fatal("an unknown direction was stored")
	}
}
