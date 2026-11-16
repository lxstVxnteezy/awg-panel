// Package store keeps the panel state in SQLite.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/gen"
	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")

// querier is what *sql.DB and *sql.Tx have in common.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type Store struct {
	db *sql.DB
	q  querier // db, or the transaction of InTx
	tx *sql.Tx // non-nil inside InTx
}

// migrations[i] brings the schema from version i to i+1. Never edit an
// applied migration: append a new one. PRAGMA user_version holds the
// version; databases of the first release have 0 and all tables of
// migration 0 already, which CREATE ... IF NOT EXISTS tolerates.
var migrations = []string{
	// 1: initial schema
	`
CREATE TABLE IF NOT EXISTS admins (
	id            INTEGER PRIMARY KEY,
	username      TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
	token_hash TEXT PRIMARY KEY,
	admin_id   INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
	id             INTEGER PRIMARY KEY,
	name           TEXT NOT NULL UNIQUE,
	private_key    TEXT NOT NULL,
	public_key     TEXT NOT NULL UNIQUE,
	psk            TEXT NOT NULL,
	address        TEXT NOT NULL UNIQUE,
	ipackets       TEXT NOT NULL DEFAULT '[]',
	enabled        INTEGER NOT NULL DEFAULT 1,
	created_at     INTEGER NOT NULL,
	rx_total       INTEGER NOT NULL DEFAULT 0,
	tx_total       INTEGER NOT NULL DEFAULT 0,
	rx_last        INTEGER NOT NULL DEFAULT 0,
	tx_last        INTEGER NOT NULL DEFAULT 0,
	last_handshake INTEGER NOT NULL DEFAULT 0,
	endpoint       TEXT NOT NULL DEFAULT ''
);
`,
	// 2: per-client local port rotation for clients on the fork
	`ALTER TABLE clients ADD COLUMN port_rotation TEXT NOT NULL DEFAULT '';`,
	// 3: subscription links: a client fetches its own config by token
	`ALTER TABLE clients ADD COLUMN sub_token TEXT NOT NULL DEFAULT '';
	CREATE UNIQUE INDEX clients_sub_token ON clients(sub_token) WHERE sub_token != '';`,
	// 4: diagnostic samples of the core's counters, kept for a day
	`CREATE TABLE client_samples (
		client_id      INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
		at             INTEGER NOT NULL,
		rx             INTEGER NOT NULL,
		tx             INTEGER NOT NULL,
		inits          INTEGER NOT NULL,
		last_transport INTEGER NOT NULL,
		session_start  INTEGER NOT NULL
	);
	CREATE INDEX client_samples_client_at ON client_samples(client_id, at);`,
	// 5: long transfer tests run by clients from inside the tunnel
	`CREATE TABLE probe_runs (
		id          INTEGER PRIMARY KEY,
		client_id   INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
		started_at  INTEGER NOT NULL,
		duration_ms INTEGER NOT NULL,
		requested   INTEGER NOT NULL,
		acked       INTEGER NOT NULL,
		progress_ms INTEGER NOT NULL,
		result      TEXT NOT NULL
	);
	CREATE INDEX probe_runs_client ON probe_runs(client_id, started_at);`,
	// 6: split tunneling by domain for clients on the fork
	`ALTER TABLE clients ADD COLUMN direct_domains TEXT NOT NULL DEFAULT '';`,
	// 7: administrator activity survives removal of the affected client
	`CREATE TABLE audit_events (
		id        INTEGER PRIMARY KEY,
		at        INTEGER NOT NULL,
		actor     TEXT NOT NULL,
		action    TEXT NOT NULL,
		client_id INTEGER NOT NULL,
		success   INTEGER NOT NULL CHECK (success IN (0, 1))
	);`,
	// 8: long transfer tests in both directions
	`ALTER TABLE probe_runs ADD COLUMN direction TEXT NOT NULL DEFAULT 'down';`,
	// 9: traffic per client and hour; the history of connection stages
	`CREATE TABLE traffic_hourly (
		client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
		hour      INTEGER NOT NULL,
		rx        INTEGER NOT NULL DEFAULT 0,
		tx        INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (client_id, hour)
	);
	CREATE INDEX traffic_hourly_hour ON traffic_hourly(hour);
	CREATE TABLE stage_changes (
		id        INTEGER PRIMARY KEY,
		client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
		at        INTEGER NOT NULL,
		code      TEXT NOT NULL,
		level     TEXT NOT NULL,
		title     TEXT NOT NULL
	);
	CREATE INDEX stage_changes_client_at ON stage_changes(client_id, at);`,
	// 10: tunnel-only split tunneling for clients on the fork
	`ALTER TABLE clients ADD COLUMN tunnel_domains TEXT NOT NULL DEFAULT '';`,
	// 11: one-datagram I-packets for routers and the Linux kernel module
	`ALTER TABLE clients ADD COLUMN compact_ipackets INTEGER NOT NULL DEFAULT 0;`,
}

func migrate(db *sql.DB) error {
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version > len(migrations) {
		return fmt.Errorf("database schema %d is newer than this awg-panel (%d): upgrade the panel", version, len(migrations))
	}
	for v := version; v < len(migrations); v++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[v]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
		// PRAGMA does not take parameters
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: one writer, keeps things simple
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("database: %w", err)
	}
	return &Store{db: db, q: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Backup writes a consistent copy of the database to path (which must
// not exist), safe while the panel is running.
func (s *Store) Backup(ctx context.Context, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, path); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// InTx runs fn on a Store bound to one transaction: everything fn does is
// committed if it returns nil and rolled back otherwise. With a single
// connection, fn must use only the Store it is given.
func (s *Store) InTx(ctx context.Context, fn func(*Store) error) error {
	if s.tx != nil {
		return fn(s) // already inside one
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(&Store{db: s.db, q: tx, tx: tx}); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ---- admins and sessions ----

type Admin struct {
	ID           int64
	Username     string
	PasswordHash string
}

func (s *Store) AdminCount(ctx context.Context) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins`).Scan(&n)
	return n, err
}

// UpsertAdmin creates the admin or replaces its password hash.
func (s *Store) UpsertAdmin(ctx context.Context, username, hash string) error {
	return s.InTx(ctx, func(tx *Store) error {
		var id int64
		err := tx.q.QueryRowContext(ctx, `INSERT INTO admins(username, password_hash) VALUES(?, ?)
			ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash RETURNING id`, username, hash).Scan(&id)
		if err != nil {
			return err
		}
		return tx.DeleteAdminSessions(ctx, id)
	})
}

// ChangePassword replaces only the password the caller actually verified.
func (s *Store) ChangePassword(ctx context.Context, admin Admin, hash string) error {
	return s.InTx(ctx, func(tx *Store) error {
		if err := tx.exec1(ctx, "UPDATE admins SET password_hash = ? WHERE id = ? AND password_hash = ?", hash, admin.ID, admin.PasswordHash); err != nil {
			return err
		}
		return tx.DeleteAdminSessions(ctx, admin.ID)
	})
}

func (s *Store) AdminByName(ctx context.Context, username string) (Admin, error) {
	var a Admin
	err := s.q.QueryRowContext(ctx, `SELECT id, username, password_hash FROM admins WHERE username = ?`, username).
		Scan(&a.ID, &a.Username, &a.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

func (s *Store) AdminByID(ctx context.Context, id int64) (Admin, error) {
	var a Admin
	err := s.q.QueryRowContext(ctx, `SELECT id, username, password_hash FROM admins WHERE id = ?`, id).
		Scan(&a.ID, &a.Username, &a.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// NewSession returns a random session token; only its hash is stored.
func (s *Store) NewSession(ctx context.Context, admin Admin, ttl time.Duration) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	// A password reset can complete while bcrypt is verifying the previous hash.
	err := s.exec1(ctx, `INSERT INTO sessions(token_hash, admin_id, expires_at)
		SELECT ?, id, ? FROM admins WHERE id = ? AND password_hash = ?`,
		hashToken(token), time.Now().Add(ttl).Unix(), admin.ID, admin.PasswordHash)
	if err != nil {
		return "", err
	}
	return token, nil
}

// SessionAdmin returns the admin of a valid session.
func (s *Store) SessionAdmin(ctx context.Context, token string) (int64, error) {
	var id, exp int64
	err := s.q.QueryRowContext(ctx, `SELECT admin_id, expires_at FROM sessions WHERE token_hash = ?`, hashToken(token)).Scan(&id, &exp)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && time.Now().Unix() > exp) {
		return 0, ErrNotFound
	}
	return id, err
}

func (s *Store) DeleteSession(ctx context.Context, token string) error {
	_, err := s.q.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hashToken(token))
	return err
}

// DeleteAdminSessions logs an admin out everywhere (after a password change).
func (s *Store) DeleteAdminSessions(ctx context.Context, adminID int64) error {
	_, err := s.q.ExecContext(ctx, `DELETE FROM sessions WHERE admin_id = ? OR expires_at < ?`, adminID, time.Now().Unix())
	return err
}

// ClearSessions prevents a database restore from reviving logged-out browsers.
func (s *Store) ClearSessions(ctx context.Context) error {
	_, err := s.q.ExecContext(ctx, `DELETE FROM sessions`)
	return err
}

// ---- server ----

// Server is the VPN server configuration.
type Server struct {
	Interface      string          `json:"interface"`
	Endpoint       string          `json:"endpoint"` // public host or IP clients connect to
	ListenPort     int             `json:"listen_port"`
	Subnet         string          `json:"subnet"` // e.g. 10.66.66.0/24, server takes the first address
	DNS            string          `json:"dns"`
	MTU            int             `json:"mtu"`
	WAN            string          `json:"wan"` // "" = detect from the default route
	SNI            string          `json:"sni"`
	DisableCookies bool            `json:"disable_cookies"`
	Keys           gen.KeyPair     `json:"keys"`
	Obf            gen.Obfuscation `json:"obf"`
}

func (sv Server) Prefix() (netip.Prefix, error) {
	p, err := netip.ParsePrefix(sv.Subnet)
	if err != nil {
		return p, err
	}
	return p.Masked(), nil
}

func (sv Server) Address() (netip.Prefix, error) {
	p, err := sv.Prefix()
	if err != nil {
		return p, err
	}
	return netip.PrefixFrom(p.Addr().Next(), p.Bits()), nil
}

// Setting reads a JSON setting into v; ErrNotFound when it is not set.
func (s *Store) Setting(ctx context.Context, key string, v any) error {
	return s.getSetting(ctx, key, v)
}

// SetSetting stores v as a JSON setting.
func (s *Store) SetSetting(ctx context.Context, key string, v any) error {
	return s.setSetting(ctx, key, v)
}

func (s *Store) getSetting(ctx context.Context, key string, v any) error {
	var raw string
	err := s.q.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(raw), v)
}

func (s *Store) setSetting(ctx context.Context, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.q.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, string(raw))
	return err
}

// Server returns ErrNotFound until the server has been set up.
func (s *Store) Server(ctx context.Context) (Server, error) {
	var sv Server
	err := s.getSetting(ctx, "server", &sv)
	return sv, err
}

func (s *Store) SaveServer(ctx context.Context, sv Server) error {
	return s.setSetting(ctx, "server", sv)
}

// ---- clients ----

type Client struct {
	ID            int64
	Name          string
	Keys          gen.KeyPair
	PSK           string
	Address       netip.Addr
	IPackets      []string
	Enabled       bool
	CreatedAt     time.Time
	RxTotal       int64
	TxTotal       int64
	LastHandshake time.Time
	Endpoint      string
	// PortRotation ("120-300" seconds) is added to the config of clients
	// that run the lxstVxnteezy fork; "" for official apps, which reject
	// the key.
	PortRotation string
	// DirectDomains bypass the tunnel on fork clients ("preset:ru, ...").
	DirectDomains string
	// TunnelDomains are the only sites that go into the tunnel on fork
	// clients ("preset:blocked, ..."); exclusive with DirectDomains.
	TunnelDomains string
	// SubToken is the secret of the client's subscription link; "" = no link.
	SubToken string
	// CompactIPackets: the client runs the Linux kernel module (a router,
	// awg-quick with the module), which takes only a short I1-I5 chain, so
	// its I-packets are one classic QUIC Initial (gen.KernelChainBudget).
	CompactIPackets bool
}

const clientCols = `id, name, private_key, public_key, psk, address, ipackets, enabled, created_at,
	rx_total, tx_total, last_handshake, endpoint, port_rotation, sub_token, direct_domains, tunnel_domains, compact_ipackets`

func scanClient(row interface{ Scan(...any) error }) (Client, error) {
	var c Client
	var addr, ipk string
	var created, hs int64
	err := row.Scan(&c.ID, &c.Name, &c.Keys.Private, &c.Keys.Public, &c.PSK, &addr, &ipk, &c.Enabled,
		&created, &c.RxTotal, &c.TxTotal, &hs, &c.Endpoint, &c.PortRotation, &c.SubToken, &c.DirectDomains, &c.TunnelDomains, &c.CompactIPackets)
	if err != nil {
		return c, err
	}
	if c.Address, err = netip.ParseAddr(addr); err != nil {
		return c, err
	}
	if err = json.Unmarshal([]byte(ipk), &c.IPackets); err != nil {
		return c, err
	}
	c.CreatedAt = time.Unix(created, 0)
	if hs > 0 {
		c.LastHandshake = time.Unix(hs, 0)
	}
	return c, nil
}

func (s *Store) Clients(ctx context.Context) ([]Client, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT `+clientCols+` FROM clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) Client(ctx context.Context, id int64) (Client, error) {
	c, err := scanClient(s.q.QueryRowContext(ctx, `SELECT `+clientCols+` FROM clients WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// NextAddress returns the first free client address in the subnet.
func (s *Store) NextAddress(ctx context.Context, subnet netip.Prefix) (netip.Addr, error) {
	used := map[netip.Addr]bool{}
	clients, err := s.Clients(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, c := range clients {
		used[c.Address] = true
	}
	server := subnet.Masked().Addr().Next()
	for a := server.Next(); subnet.Contains(a); a = a.Next() {
		if !subnet.Contains(a.Next()) {
			break // broadcast address
		}
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("subnet %s is full", subnet)
}

func (s *Store) AddClient(ctx context.Context, c Client) (int64, error) {
	ipk, err := json.Marshal(c.IPackets)
	if err != nil {
		return 0, err
	}
	res, err := s.q.ExecContext(ctx, `INSERT INTO clients(name, private_key, public_key, psk, address, ipackets, enabled, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)`, c.Name, c.Keys.Private, c.Keys.Public, c.PSK, c.Address.String(), string(ipk), c.Enabled, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) SetClientEnabled(ctx context.Context, id int64, enabled bool) error {
	return s.exec1(ctx, `UPDATE clients SET enabled = ? WHERE id = ?`, enabled, id)
}

// SetClientCompactIPackets marks a client as running the kernel module and
// stores the I-packets made for that.
func (s *Store) SetClientCompactIPackets(ctx context.Context, id int64, compact bool, ipackets []string) error {
	ipk, err := json.Marshal(ipackets)
	if err != nil {
		return err
	}
	return s.exec1(ctx, `UPDATE clients SET compact_ipackets = ?, ipackets = ? WHERE id = ?`, compact, string(ipk), id)
}

func (s *Store) SetClientIPackets(ctx context.Context, id int64, ipackets []string) error {
	ipk, err := json.Marshal(ipackets)
	if err != nil {
		return err
	}
	return s.exec1(ctx, `UPDATE clients SET ipackets = ? WHERE id = ?`, string(ipk), id)
}

// SetClientSubToken sets ("" removes) the subscription link token.
func (s *Store) SetClientSubToken(ctx context.Context, id int64, token string) error {
	return s.exec1(ctx, `UPDATE clients SET sub_token = ? WHERE id = ?`, token, id)
}

// ClientBySubToken finds the client of a subscription link.
func (s *Store) ClientBySubToken(ctx context.Context, token string) (Client, error) {
	if token == "" {
		return Client{}, ErrNotFound
	}
	c, err := scanClient(s.q.QueryRowContext(ctx, `SELECT `+clientCols+` FROM clients WHERE sub_token = ?`, token))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// RandomToken returns n random bytes as URL-safe text.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// SubPath returns the secret URL path of subscription links, creating it
// on first use. It differs from the admin path, so handing out a link does
// not reveal where the panel lives.
func (s *Store) SubPath(ctx context.Context) (string, error) {
	var p string
	err := s.getSetting(ctx, "sub_path", &p)
	if errors.Is(err, ErrNotFound) {
		p = "/" + RandomToken(9) + "/"
		err = s.setSetting(ctx, "sub_path", p)
	}
	return p, err
}

func (s *Store) SetClientDirectDomains(ctx context.Context, id int64, domains string) error {
	return s.exec1(ctx, `UPDATE clients SET direct_domains = ? WHERE id = ?`, domains, id)
}

// SetClientSplit sets both lists of split tunneling at once (one of them
// is empty).
func (s *Store) SetClientSplit(ctx context.Context, id int64, direct, tunnel string) error {
	return s.exec1(ctx, `UPDATE clients SET direct_domains = ?, tunnel_domains = ? WHERE id = ?`, direct, tunnel, id)
}

func (s *Store) SetClientPortRotation(ctx context.Context, id int64, rang string) error {
	return s.exec1(ctx, `UPDATE clients SET port_rotation = ? WHERE id = ?`, rang, id)
}

// SetClientKeys replaces a client's keys, PSK and I-packets (reissue).
func (s *Store) SetClientKeys(ctx context.Context, id int64, keys gen.KeyPair, psk string, ipackets []string) error {
	ipk, err := json.Marshal(ipackets)
	if err != nil {
		return err
	}
	return s.exec1(ctx, `UPDATE clients SET private_key = ?, public_key = ?, psk = ?, ipackets = ?,
		rx_last = 0, tx_last = 0, last_handshake = 0 WHERE id = ?`, // endpoint stays: diagnostics match the old config's packets by it
		keys.Private, keys.Public, psk, string(ipk), id)
}

func (s *Store) DeleteClient(ctx context.Context, id int64) error {
	return s.exec1(ctx, `DELETE FROM clients WHERE id = ?`, id)
}

func (s *Store) exec1(ctx context.Context, q string, args ...any) error {
	res, err := s.q.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// PeerStat is one peer of `awg show <if> dump`.
type PeerStat struct {
	PublicKey     string
	Endpoint      string
	LastHandshake time.Time
	Rx, Tx        int64
}

// UpdateStats folds interface counters into the clients' totals. The core
// resets its counters when the interface restarts; a counter smaller than
// the last one seen is treated as a restart.
func (s *Store) UpdateStats(ctx context.Context, stats []PeerStat) error {
	return s.InTx(ctx, func(s *Store) error { return s.updateStats(ctx, stats) })
}

func (s *Store) updateStats(ctx context.Context, stats []PeerStat) error {
	tx := s.q
	for _, st := range stats {
		var id, rxLast, txLast int64
		err := tx.QueryRowContext(ctx, `SELECT id, rx_last, tx_last FROM clients WHERE public_key = ?`, st.PublicKey).Scan(&id, &rxLast, &txLast)
		if errors.Is(err, sql.ErrNoRows) {
			continue // not ours
		}
		if err != nil {
			return err
		}
		drx, dtx := st.Rx-rxLast, st.Tx-txLast
		if drx < 0 || dtx < 0 { // interface restarted
			drx, dtx = st.Rx, st.Tx
		}
		var hs int64
		if !st.LastHandshake.IsZero() {
			hs = st.LastHandshake.Unix()
		}
		if _, err := tx.ExecContext(ctx, `UPDATE clients SET rx_total = rx_total + ?, tx_total = tx_total + ?,
			rx_last = ?, tx_last = ?, last_handshake = MAX(last_handshake, ?),
			endpoint = CASE WHEN ? != '' THEN ? ELSE endpoint END
			WHERE public_key = ?`, drx, dtx, st.Rx, st.Tx, hs, st.Endpoint, st.Endpoint, st.PublicKey); err != nil {
			return err
		}
		if drx > 0 || dtx > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_hourly(client_id, hour, rx, tx) VALUES(?, ?, ?, ?)
				ON CONFLICT(client_id, hour) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx`,
				id, s.now().Unix()/3600, drx, dtx); err != nil {
				return err
			}
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM traffic_hourly WHERE hour < ?`, s.now().Add(-TrafficKeep).Unix()/3600)
	return err
}

// nowFunc is the clock of the traffic and stage history; tests move it.
var nowFunc = time.Now

func (s *Store) now() time.Time { return nowFunc() }

// TrafficKeep is how long the hourly traffic is kept.
const TrafficKeep = 35 * 24 * time.Hour

// TrafficPoint is the traffic of one hour (or one day), from the server's
// side: Rx is what the clients sent, Tx what they received.
type TrafficPoint struct {
	At     time.Time
	Rx, Tx int64
}

// Traffic returns the traffic of one client (clientID > 0) or of all of
// them (0) since a time, per hour, oldest first; hours without traffic
// are left out.
func (s *Store) Traffic(ctx context.Context, clientID int64, since time.Time) ([]TrafficPoint, error) {
	q := `SELECT hour, SUM(rx), SUM(tx) FROM traffic_hourly WHERE hour >= ? AND (? = 0 OR client_id = ?) GROUP BY hour ORDER BY hour`
	rows, err := s.q.QueryContext(ctx, q, since.Unix()/3600, clientID, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficPoint
	for rows.Next() {
		var h int64
		var p TrafficPoint
		if err := rows.Scan(&h, &p.Rx, &p.Tx); err != nil {
			return nil, err
		}
		p.At = time.Unix(h*3600, 0)
		out = append(out, p)
	}
	return out, rows.Err()
}

// TrafficByClient sums each client's traffic since a time.
func (s *Store) TrafficByClient(ctx context.Context, since time.Time) (map[int64]TrafficPoint, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT client_id, SUM(rx), SUM(tx) FROM traffic_hourly WHERE hour >= ? GROUP BY client_id`,
		since.Unix()/3600)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]TrafficPoint{}
	for rows.Next() {
		var id int64
		var p TrafficPoint
		if err := rows.Scan(&id, &p.Rx, &p.Tx); err != nil {
			return nil, err
		}
		out[id] = p
	}
	return out, rows.Err()
}

// StageChange is a change of a client's connection stage.
type StageChange struct {
	ClientID int64
	At       time.Time
	Code     string
	Level    string
	Title    string
}

// StageChangeKeep is how long the history of stages is kept.
const StageChangeKeep = 30 * 24 * time.Hour

// AddStageChange records a new stage; the caller only calls it when the
// stage differs from the last one.
func (s *Store) AddStageChange(ctx context.Context, c StageChange) error {
	if _, err := s.q.ExecContext(ctx, `INSERT INTO stage_changes(client_id, at, code, level, title) VALUES(?, ?, ?, ?, ?)`,
		c.ClientID, c.At.Unix(), c.Code, c.Level, c.Title); err != nil {
		return err
	}
	_, err := s.q.ExecContext(ctx, `DELETE FROM stage_changes WHERE at < ?`, s.now().Add(-StageChangeKeep).Unix())
	return err
}

// LastStages returns the latest stage of every client that has one, as
// "code/level" (the stage without the fork's counters has one code and two
// levels: a recent handshake or an old one).
func (s *Store) LastStages(ctx context.Context) (map[int64]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT client_id, code || '/' || level FROM stage_changes s
		WHERE id = (SELECT MAX(id) FROM stage_changes WHERE client_id = s.client_id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var code string
		if err := rows.Scan(&id, &code); err != nil {
			return nil, err
		}
		out[id] = code
	}
	return out, rows.Err()
}

// StageChanges returns a client's stage history, newest first.
func (s *Store) StageChanges(ctx context.Context, clientID int64, limit int) ([]StageChange, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT at, code, level, title FROM stage_changes WHERE client_id = ?
		ORDER BY at DESC, id DESC LIMIT ?`, clientID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StageChange
	for rows.Next() {
		var at int64
		c := StageChange{ClientID: clientID}
		if err := rows.Scan(&at, &c.Code, &c.Level, &c.Title); err != nil {
			return nil, err
		}
		c.At = time.Unix(at, 0)
		out = append(out, c)
	}
	return out, rows.Err()
}

// ResetCounterBaseline forgets the last seen counters, e.g. after the
// interface was brought up again by the panel.
func (s *Store) ResetCounterBaseline(ctx context.Context) error {
	_, err := s.q.ExecContext(ctx, `UPDATE clients SET rx_last = 0, tx_last = 0`)
	return err
}

// Sample is one reading of a client's core counters (raw, not totals).
type Sample struct {
	ClientID      int64
	At            time.Time
	Rx, Tx        int64
	Inits         int64
	LastTransport time.Time
	SessionStart  time.Time
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func timeOrZero(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

// AddSamples stores readings and forgets the ones older than keep.
func (s *Store) AddSamples(ctx context.Context, samples []Sample, keep time.Duration) error {
	return s.InTx(ctx, func(s *Store) error {
		for _, x := range samples {
			if _, err := s.q.ExecContext(ctx, `INSERT INTO client_samples(client_id, at, rx, tx, inits, last_transport, session_start)
				VALUES(?, ?, ?, ?, ?, ?, ?)`, x.ClientID, x.At.Unix(), x.Rx, x.Tx, x.Inits,
				unixOrZero(x.LastTransport), unixOrZero(x.SessionStart)); err != nil {
				return err
			}
		}
		_, err := s.q.ExecContext(ctx, `DELETE FROM client_samples WHERE at < ?`, time.Now().Add(-keep).Unix())
		return err
	})
}

// Samples returns a client's readings since a time, oldest first.
func (s *Store) Samples(ctx context.Context, clientID int64, since time.Time) ([]Sample, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT at, rx, tx, inits, last_transport, session_start FROM client_samples
		WHERE client_id = ? AND at >= ? ORDER BY at`, clientID, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sample
	for rows.Next() {
		var at, lt, ss int64
		x := Sample{ClientID: clientID}
		if err := rows.Scan(&at, &x.Rx, &x.Tx, &x.Inits, &lt, &ss); err != nil {
			return nil, err
		}
		x.At, x.LastTransport, x.SessionStart = time.Unix(at, 0), timeOrZero(lt), timeOrZero(ss)
		out = append(out, x)
	}
	return out, rows.Err()
}

// ClientByAddress finds a client by its tunnel address.
func (s *Store) ClientByAddress(ctx context.Context, addr netip.Addr) (Client, error) {
	c, err := scanClient(s.q.QueryRowContext(ctx, `SELECT `+clientCols+` FROM clients WHERE address = ?`, addr.String()))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// ProbeResult is how a long transfer test ended.
type ProbeResult string

const (
	ProbeComplete ProbeResult = "complete" // everything was acknowledged
	ProbeStalled  ProbeResult = "stalled"  // acknowledgements stopped: the path stalls
	ProbeAborted  ProbeResult = "aborted"  // the client closed the connection while data flowed
)

// ProbeDirection is which way a long transfer test sent its data.
type ProbeDirection string

const (
	ProbeDown ProbeDirection = "down" // server to device: what the device received
	ProbeUp   ProbeDirection = "up"   // device to server: what the server received
)

// ProbeRun is one long transfer test: how much of Requested arrived (for
// a download, what the client's TCP acknowledged; for an upload, what the
// server read), and when the last progress happened.
type ProbeRun struct {
	ClientID  int64
	Direction ProbeDirection // "" is ProbeDown
	StartedAt time.Time
	Duration  time.Duration // until the end or the stall was declared
	Requested int64
	Acked     int64
	Progress  time.Duration // from the start to the last acknowledged byte
	Result    ProbeResult
}

// MaxProbeRuns is how many runs are kept per client.
const MaxProbeRuns = 20

func (s *Store) AddProbeRun(ctx context.Context, r ProbeRun) error {
	return s.InTx(ctx, func(s *Store) error {
		dir := r.Direction
		if dir == "" {
			dir = ProbeDown
		}
		if dir != ProbeDown && dir != ProbeUp {
			return fmt.Errorf("probe direction %q", dir)
		}
		if _, err := s.q.ExecContext(ctx, `INSERT INTO probe_runs(client_id, started_at, duration_ms, requested, acked, progress_ms, result, direction)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?)`, r.ClientID, r.StartedAt.UnixMilli(), r.Duration.Milliseconds(), r.Requested,
			r.Acked, r.Progress.Milliseconds(), string(r.Result), string(dir)); err != nil {
			return err
		}
		_, err := s.q.ExecContext(ctx, `DELETE FROM probe_runs WHERE client_id = ? AND id NOT IN
			(SELECT id FROM probe_runs WHERE client_id = ? ORDER BY started_at DESC, id DESC LIMIT ?)`, r.ClientID, r.ClientID, MaxProbeRuns)
		return err
	})
}

// ProbeRuns returns a client's latest runs, newest first.
func (s *Store) ProbeRuns(ctx context.Context, clientID int64, limit int) ([]ProbeRun, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT started_at, duration_ms, requested, acked, progress_ms, result, direction FROM probe_runs
		WHERE client_id = ? ORDER BY started_at DESC, id DESC LIMIT ?`, clientID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProbeRun
	for rows.Next() {
		var at, dur, prog int64
		var res, dir string
		r := ProbeRun{ClientID: clientID}
		if err := rows.Scan(&at, &dur, &r.Requested, &r.Acked, &prog, &res, &dir); err != nil {
			return nil, err
		}
		r.StartedAt, r.Duration, r.Progress, r.Result = time.UnixMilli(at), time.Duration(dur)*time.Millisecond,
			time.Duration(prog)*time.Millisecond, ProbeResult(res)
		r.Direction = ProbeDirection(dir)
		out = append(out, r)
	}
	return out, rows.Err()
}
