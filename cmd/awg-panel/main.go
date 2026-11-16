// Command awg-panel is a web panel for AmneziaWG servers.
//
//	awg-panel init   -config /etc/awg-panel/panel.json   # first run: config + admin
//	awg-panel serve  -config /etc/awg-panel/panel.json
//	awg-panel passwd -config /etc/awg-panel/panel.json   # reset the admin password
//	awg-panel caddyfile -domain vpn.example.com          # cover site + subscription links for Caddy
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/host"
	"github.com/lxstVxnteezy/awg-panel/internal/panel"
	"github.com/lxstVxnteezy/awg-panel/internal/probe"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
	"github.com/lxstVxnteezy/awg-panel/internal/tlsutil"
	"github.com/lxstVxnteezy/awg-panel/internal/web"
)

var version = "dev"

// Config is /etc/awg-panel/panel.json.
type Config struct {
	Listen    string `json:"listen"`    // e.g. ":54321"
	BasePath  string `json:"base_path"` // secret path, e.g. "/k3J9x2Qa/"
	DB        string `json:"db"`
	TLSCert   string `json:"tls_cert,omitempty"`
	TLSKey    string `json:"tls_key,omitempty"`
	Interface string `json:"interface"` // awg0
	ConfDir   string `json:"conf_dir"`  // /etc/amnezia/amneziawg
	// StatsIntervalSec is how often counters are polled (default 30).
	StatsIntervalSec int `json:"stats_interval_sec,omitempty"`
	// ProbePort is the TCP port of the long transfer test on the server's
	// tunnel address (default 8088, -1 turns it off).
	ProbePort int `json:"probe_port,omitempty"`
	// PublicURL is where subscription links are reachable from outside,
	// e.g. https://vpn.example.com behind Caddy (install.sh --domain).
	PublicURL string `json:"public_url,omitempty"`
}

func loadConfig(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if c.Interface == "" {
		c.Interface = "awg0"
	}
	if c.ConfDir == "" {
		c.ConfDir = "/etc/amnezia/amneziawg"
	}
	switch {
	case c.ProbePort == 0:
		c.ProbePort = probe.DefaultPort
	case c.ProbePort < 0:
		c.ProbePort = 0
	case c.ProbePort > 65535:
		return c, fmt.Errorf("%s: probe_port %d out of range", path, c.ProbePort)
	}
	if c.Listen == "" || c.DB == "" {
		return c, fmt.Errorf("%s: listen and db are required", path)
	}
	return c, nil
}

func randomString(n int) string {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			panic(err)
		}
		b[i] = alphabet[k.Int64()]
	}
	return string(b)
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("awg-panel: ")
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "init":
		err = initCmd(args)
	case "passwd":
		err = passwd(args)
	case "backup":
		err = backup(args)
	case "restore":
		err = restore(args)
	case "caddyfile":
		err = caddyCmd(args)
	case "version", "--version", "-v":
		fmt.Println("awg-panel", version)
	default:
		usage()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: awg-panel {serve|init|passwd|backup|restore|caddyfile|version} [-config /etc/awg-panel/panel.json]")
	os.Exit(2)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/awg-panel/panel.json", "panel config")
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DB)
	if err != nil {
		return err
	}
	defer st.Close()

	p := &panel.Panel{Store: st, Core: awg.New(cfg.Interface, cfg.ConfDir), Host: host.New(awg.ExecRunner{}),
		ProbePort: cfg.ProbePort, Interface: cfg.Interface}
	secure := cfg.TLSCert != ""
	ui, err := web.New(p, cfg.BasePath, secure)
	if err != nil {
		return err
	}
	ui.PublicURL = cfg.PublicURL
	ui.Version = version

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	interval := 30 * time.Second
	if cfg.StatsIntervalSec > 0 {
		interval = time.Duration(cfg.StatsIntervalSec) * time.Second
	}
	if err := p.Bootstrap(ctx); err != nil {
		log.Printf("bringing the restored interface up: %v", err)
	}
	go p.CollectStats(ctx, interval)
	go p.KeepBlockList(ctx)
	if d, ok := p.Core.(panel.DebugCore); ok && d.DebugLog() {
		awg.Verbose.Store(true) // the debug mode survives a restart
		log.Printf("debug mode: verbose log of the panel and the core")
	}
	if cfg.ProbePort > 0 {
		go probe.New(st, cfg.ProbePort).Run(ctx, p.ServerTunnelAddr)
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           ui.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         tlsutil.ServerConfig(),
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	scheme := "http"
	if secure {
		scheme = "https"
	}
	log.Printf("listening on %s://%s%s", scheme, ln.Addr(), "/"+strings.Trim(cfg.BasePath, "/")+"/")
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	if secure {
		err = srv.ServeTLS(ln, cfg.TLSCert, cfg.TLSKey)
	} else {
		err = srv.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// initCmd writes the config and creates the admin. Prints the login data.
func initCmd(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/awg-panel/panel.json", "panel config to create")
	listen := fs.String("listen", "", "listen address (default: random port on all interfaces)")
	base := fs.String("base-path", "", "secret URL path (default: random)")
	user := fs.String("username", "admin", "admin login")
	dataDir := fs.String("data-dir", "/var/lib/awg-panel", "database directory")
	iface := fs.String("interface", "awg0", "AmneziaWG interface")
	confDir := fs.String("conf-dir", "/etc/amnezia/amneziawg", "awg-quick config directory")
	force := fs.Bool("force", false, "overwrite an existing config")
	noTLS := fs.Bool("no-tls", false, "serve plain HTTP (behind a TLS proxy, or for a local demo)")
	extraIP := fs.String("public-ip", "", "extra IP for the self-signed certificate (behind NAT)")
	fs.Parse(args)

	if _, err := os.Stat(*cfgPath); err == nil && !*force {
		return fmt.Errorf("%s exists; use passwd to reset the password or -force to start over", *cfgPath)
	}
	if *listen == "" {
		n, _ := rand.Int(rand.Reader, big.NewInt(20000))
		*listen = fmt.Sprintf(":%d", 20000+n.Int64())
	}
	if *base == "" {
		*base = "/" + randomString(12) + "/"
	}
	cfg := Config{Listen: *listen, BasePath: *base, DB: filepath.Join(*dataDir, "panel.db"),
		Interface: *iface, ConfDir: *confDir}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*cfgPath), 0o700); err != nil {
		return err
	}
	var fingerprint string
	if !*noTLS {
		// self-signed until a real certificate is configured: still
		// encrypts the password and the configs on the way
		ips := tlsutil.LocalAddresses()
		if ip := net.ParseIP(*extraIP); ip != nil {
			ips = append(ips, ip)
		}
		names := []string{"localhost"}
		if h, err := os.Hostname(); err == nil && h != "" {
			names = append([]string{h}, names...)
		}
		cfg.TLSCert = filepath.Join(filepath.Dir(*cfgPath), "tls.crt")
		cfg.TLSKey = filepath.Join(filepath.Dir(*cfgPath), "tls.key")
		var err error
		if fingerprint, err = tlsutil.SelfSigned(cfg.TLSCert, cfg.TLSKey, ips, names); err != nil {
			return fmt.Errorf("self-signed certificate: %w", err)
		}
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(*cfgPath, append(b, '\n'), 0o600); err != nil {
		return err
	}

	pw := randomString(20)
	if err := setPassword(cfg, *user, pw, "Инициализация панели"); err != nil {
		return err
	}
	_, port, _ := net.SplitHostPort(cfg.Listen)
	scheme := "https"
	if *noTLS {
		scheme = "http"
	}
	fmt.Printf("Panel:    %s://<server-ip>:%s%s\nLogin:    %s\nPassword: %s\n", scheme, port, cfg.BasePath, *user, pw)
	if fingerprint != "" {
		fmt.Printf("TLS:      self-signed certificate, SHA-256 %s\n", fingerprint)
		fmt.Println("          The browser warns about it once; check that the fingerprint it shows matches this one.")
	}
	fmt.Println("Save these now: the password is not stored in plain text. Change it in the panel (Аккаунт).")
	return nil
}

func recordCLI(ctx context.Context, st *store.Store, action string) error {
	return st.RecordAudit(ctx, store.AuditEvent{At: time.Now(), Actor: "Локальная CLI", Action: action, Success: true})
}

func setPassword(cfg Config, user, pw, action string) error {
	hash, err := web.HashPassword(pw)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DB)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	return st.InTx(ctx, func(tx *store.Store) error {
		if err := tx.UpsertAdmin(ctx, user, hash); err != nil {
			return err
		}
		return recordCLI(ctx, tx, action)
	})
}

// backup writes a consistent copy of the database (server and client keys,
// settings). Restore: stop the panel, put the file in place of the db,
// start it, press "Перезапустить" on the server page.
func backup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/awg-panel/panel.json", "panel config")
	out := fs.String("out", "", "backup file (default: <db dir>/backups/panel-<time>.db)")
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if *out == "" {
		dir := filepath.Join(filepath.Dir(cfg.DB), "backups")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		*out = filepath.Join(dir, "panel-"+time.Now().Format("20060102-150405")+".db")
	}
	st, err := store.Open(cfg.DB)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.Backup(ctx, *out); err != nil {
		return err
	}
	if err := recordCLI(ctx, st, "Создание резервной копии"); err != nil {
		return fmt.Errorf("backup saved to %s, but recording the audit event failed: %w", *out, err)
	}
	fmt.Println(*out)
	return nil
}

// restore puts a backup in place of the database: moving the panel with
// every key to a new server when the old IP is blocked. The panel must be
// stopped. The current database, if any, is backed up first. On the next
// start the panel writes the interface config and brings it up.
func restore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/awg-panel/panel.json", "panel config")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: awg-panel restore [-config panel.json] <backup.db>")
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if ln, err := net.Listen("tcp", cfg.Listen); err != nil {
		return fmt.Errorf("the panel seems to be running (%s is busy): stop it first (systemctl stop awg-panel)", cfg.Listen)
	} else {
		ln.Close()
	}
	src, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	dir := filepath.Dir(cfg.DB)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// check the copy where it will live: it opens, migrates to this
	// version's schema and has an administrator
	tmp := filepath.Join(dir, ".restore-"+randomString(8)+".db")
	if err := os.WriteFile(tmp, src, 0o600); err != nil {
		return err
	}
	defer func() {
		for _, suf := range []string{"", "-wal", "-shm"} {
			os.Remove(tmp + suf)
		}
	}()
	st, err := store.Open(tmp)
	if err != nil {
		return fmt.Errorf("%s is not an awg-panel database: %w", fs.Arg(0), err)
	}
	ctx := context.Background()
	admins, err := st.AdminCount(ctx)
	if err == nil && admins == 0 {
		err = errors.New("it has no administrator")
	}
	var clients []store.Client
	if err == nil {
		clients, err = st.Clients(ctx)
	}
	if err == nil {
		// the counters of the new machine's interface start from zero
		err = st.ResetCounterBaseline(ctx)
	}
	if err == nil {
		err = st.ClearSessions(ctx)
	}
	if err == nil {
		// The event becomes visible only if this prepared database is installed.
		err = recordCLI(ctx, st, "Восстановление резервной копии")
	}
	_, svErr := st.Server(ctx)
	if closeErr := st.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("%s: %w", fs.Arg(0), err)
	}

	if _, err := os.Stat(cfg.DB); err == nil {
		cur, err := store.Open(cfg.DB)
		if err != nil {
			return fmt.Errorf("current database: %w", err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "backups"), 0o700); err != nil {
			cur.Close()
			return err
		}
		old := filepath.Join(dir, "backups", "panel-before-restore-"+time.Now().Format("20060102-150405")+".db")
		err = cur.Backup(ctx, old)
		cur.Close()
		if err != nil {
			return fmt.Errorf("backing up the current database: %w", err)
		}
		fmt.Println("previous database saved to", old)
	}
	// a stale WAL of the old database must not be replayed onto the new one
	for _, suf := range []string{"-wal", "-shm"} {
		os.Remove(cfg.DB + suf)
	}
	if err := os.Rename(tmp, cfg.DB); err != nil {
		return err
	}
	if svErr != nil {
		fmt.Printf("restored: %d clients; the server is not set up in this backup\n", len(clients))
	} else {
		fmt.Printf("restored: server and %d clients. Start the panel: it brings the interface up with the old keys\n", len(clients))
	}
	return nil
}

// passwd resets a password: from stdin, or a new random one.
func passwd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/awg-panel/panel.json", "panel config")
	user := fs.String("username", "admin", "admin login")
	stdin := fs.Bool("stdin", false, "read the new password from stdin instead of generating one")
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	pw := randomString(20)
	if *stdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return err
		}
		pw = strings.TrimRight(line, "\r\n")
	}
	if err := setPassword(cfg, *user, pw, "Сброс пароля администратора"); err != nil {
		return err
	}
	if !*stdin {
		fmt.Printf("Login:    %s\nPassword: %s\n", *user, pw)
	} else {
		fmt.Println("password updated")
	}
	return nil
}
