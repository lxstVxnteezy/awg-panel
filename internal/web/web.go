// Package web serves the panel UI: server-rendered pages, plain HTML forms
// and a few lines of JavaScript for live stats.
package web

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/gen"
	"github.com/lxstVxnteezy/awg-panel/internal/host"
	"github.com/lxstVxnteezy/awg-panel/internal/panel"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const (
	sessionCookie = "awgp_session"
	flashCookie   = "awgp_flash"
	sessionTTL    = 12 * time.Hour
)

type Server struct {
	p              *panel.Panel
	base           string // always starts and ends with "/"
	secure         bool   // served over TLS: Secure cookies
	pages          map[string]*template.Template
	subPage        *template.Template
	sub            string // secret path of subscription links, not the admin path
	limiter        *loginLimiter
	passwordChecks chan struct{}
	now            func() time.Time
	// PublicURL is where clients reach the subscription links, e.g.
	// https://vpn.example.com (Caddy on 443, install.sh --domain). Empty:
	// the host the admin reached the panel by.
	PublicURL string
	// Version is the panel's version, for the debug archive.
	Version string
}

// New builds the UI. basePath is the secret path the panel lives under.
func New(p *panel.Panel, basePath string, secure bool) (*Server, error) {
	base := "/" + strings.Trim(basePath, "/") + "/"
	if base == "//" {
		base = "/"
	}
	s := &Server{p: p, base: base, secure: secure, pages: map[string]*template.Template{},
		limiter: newLoginLimiter(), passwordChecks: make(chan struct{}, 4), now: time.Now}
	funcs := template.FuncMap{
		"base":       func() string { return s.base },
		"icon":       func(name string) template.HTML { return iconHTML(s.base+"static/", name) },
		"deviceIcon": deviceIcon,
		"date":       ruDate,
		"uptime":     uptime,
		"clock":      clock,
		"bytes":      humanBytes,
		"int64":      func(n uint64) int64 { return int64(n) },
		"ago":        func(t time.Time) string { return ago(s.now(), t) },
		"online": func(c store.Client) bool {
			return panel.Online(c, s.now())
		},
		// chart geometry for inline SVG (the CSP allows no inline styles)
		"num":    func(f float64) string { return strconv.FormatFloat(f, 'f', 2, 64) },
		"chartW": func(b []panel.TrafficBar) int { return len(b) * 10 },
		"sum":    func(p store.TrafficPoint) int64 { return p.Rx + p.Tx },
		"pct":    func(f float64) string { return strconv.FormatFloat(f, 'f', 0, 64) + " %" },
	}
	for _, page := range []string{"login", "setup", "clients", "client", "server", "account", "diagnostics", "audit"} {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/partials.html", "templates/"+page+".html")
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", page, err)
		}
		s.pages[page] = t
	}
	sub, err := p.Store.SubPath(context.Background())
	if err != nil {
		return nil, fmt.Errorf("subscription path: %w", err)
	}
	s.sub = sub
	// standalone: it must not link to anything under the admin path
	s.subPage, err = template.New("sub.html").Funcs(template.FuncMap{
		"bytes": humanBytes,
		"icon":  func(name string) template.HTML { return iconHTML(s.sub+"s/", name) },
	}).ParseFS(templateFS, "templates/sub.html")
	if err != nil {
		return nil, fmt.Errorf("template sub: %w", err)
	}
	return s, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	b := s.base
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET "+b+"static/", http.StripPrefix(b+"static/", http.FileServerFS(static)))

	mux.HandleFunc("GET "+b+"login", s.loginPage)
	mux.HandleFunc("POST "+b+"login", s.login)
	mux.HandleFunc("POST "+b+"logout", s.auth(s.logout))

	mux.HandleFunc("GET "+b+"{$}", s.auth(s.clientsPage))
	mux.HandleFunc("GET "+b+"setup", s.auth(s.setupPage))
	mux.HandleFunc("POST "+b+"setup", s.auth(s.setup))
	mux.HandleFunc("POST "+b+"clients", s.auth(s.addClient))
	mux.HandleFunc("GET "+b+"clients/configs.zip", s.auth(s.configsZip))
	mux.HandleFunc("GET "+b+"clients/{id}", s.auth(s.clientPage))
	mux.HandleFunc("GET "+b+"clients/{id}/config", s.auth(s.clientConfig))
	mux.HandleFunc("GET "+b+"clients/{id}/qr.png", s.auth(s.clientQR))
	mux.HandleFunc("POST "+b+"clients/{id}/{action}", s.auth(s.clientAction))
	mux.HandleFunc("GET "+b+"server", s.auth(s.serverPage))
	mux.HandleFunc("POST "+b+"server", s.auth(s.updateServer))
	mux.HandleFunc("POST "+b+"server/{action}", s.auth(s.serverAction))
	mux.HandleFunc("GET "+b+"server/backup.db", s.auth(s.downloadBackup))
	mux.HandleFunc("GET "+b+"server/debug.zip", s.auth(s.downloadDebug))
	mux.HandleFunc("GET "+b+"diagnostics", s.auth(s.diagnosticsPage))
	mux.HandleFunc("GET "+b+"audit", s.auth(s.auditPage))
	mux.HandleFunc("GET "+b+"account", s.auth(s.accountPage))
	mux.HandleFunc("POST "+b+"account", s.auth(s.changePassword))
	mux.HandleFunc("GET "+b+"api/clients", s.auth(s.apiClients))

	// subscription links: public, no login, separate secret path
	sb := s.sub
	mux.Handle("GET "+sb+"s/", http.StripPrefix(sb+"s/", http.FileServerFS(static)))
	mux.HandleFunc("GET "+sb+"c/{token}", s.subscription)
	mux.HandleFunc("GET "+sb+"c/{token}/config", s.subscriptionConfig)
	mux.HandleFunc("GET "+sb+"c/{token}/qr.png", s.subscriptionQR)
	mux.HandleFunc("GET "+sb+"c/{token}/{list}", s.subscriptionList)

	return securityHeaders(s.sameOrigin(mux))
}

// ---- middleware ----

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: with no-referrer browsers send
		// "Origin: null" on form posts and sameOrigin could not check them
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// sameOrigin rejects cross-site POSTs (CSRF). Session cookies are also
// SameSite=Strict; this is the second layer. Browsers send Sec-Fetch-Site
// themselves; Origin/Referer are the fallback for older ones and tools.
func (s *Server) sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
				if site != "same-origin" {
					http.Error(w, "cross-origin request rejected", http.StatusForbidden)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			src := r.Header.Get("Origin")
			if src == "" || src == "null" {
				src = r.Header.Get("Referer")
			}
			u, err := url.Parse(src)
			if src == "" || err != nil || u.Host != r.Host {
				http.Error(w, "cross-origin request rejected", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type ctxKey struct{}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err == nil {
			if id, err := s.p.Store.SessionAdmin(r.Context(), c.Value); err == nil {
				next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, s.base+"api/") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, s.base+"login", http.StatusSeeOther)
	}
}

func adminID(r *http.Request) int64 { id, _ := r.Context().Value(ctxKey{}).(int64); return id }

// ---- flash messages ----

type flash struct {
	OK    string   `json:"ok,omitempty"`
	Err   string   `json:"err,omitempty"`
	Warns []string `json:"warns,omitempty"`
}

// maxFlashValue bounds the flash cookie's value. Browsers drop a cookie
// whose name and value exceed 4096 bytes, and with it the whole message:
// an error with the long output of awg-quick would show nothing at all.
const maxFlashValue = 3600

func encodeFlash(f flash) string {
	b, _ := json.Marshal(f)
	return base64.RawURLEncoding.EncodeToString(b)
}

// cut shortens s to about three quarters of its runes and marks the cut.
func cut(s string) string {
	r := []rune(strings.TrimSuffix(s, "…"))
	return string(r[:len(r)*3/4]) + "…"
}

// fitFlash shortens the longest text of f until its cookie fits.
func fitFlash(f flash) (string, flash) {
	f.Warns = append([]string(nil), f.Warns...)
	for {
		v := encodeFlash(f)
		if len(v) <= maxFlashValue {
			return v, f
		}
		longest := &f.Err
		if len(f.OK) > len(*longest) {
			longest = &f.OK
		}
		for i := range f.Warns {
			if len(f.Warns[i]) > len(*longest) {
				longest = &f.Warns[i]
			}
		}
		if len(*longest) <= len("…") {
			if len(f.Warns) == 0 {
				return v, f // nothing left to shorten
			}
			// many tiny warnings: drop the last one
			f.Warns = f.Warns[:len(f.Warns)-1]
			continue
		}
		*longest = cut(*longest)
	}
}

func (s *Server) setFlash(w http.ResponseWriter, f flash) {
	value, short := fitFlash(f)
	if short.Err != f.Err {
		// the page shows the beginning; the rest is in the log
		log.Printf("error shown shortened: %s", f.Err)
	}
	http.SetCookie(w, &http.Cookie{Name: flashCookie, Value: value, Path: s.base,
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode, MaxAge: 60})
}

func (s *Server) takeFlash(w http.ResponseWriter, r *http.Request) flash {
	var f flash
	c, err := r.Cookie(flashCookie)
	if err != nil {
		return f
	}
	if b, err := base64.RawURLEncoding.DecodeString(c.Value); err == nil {
		json.Unmarshal(b, &f)
	}
	http.SetCookie(w, &http.Cookie{Name: flashCookie, Path: s.base, MaxAge: -1, HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode})
	return f
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request, path string, f flash) {
	if f.OK != "" || f.Err != "" || len(f.Warns) > 0 {
		s.setFlash(w, f)
	}
	http.Redirect(w, r, s.base+strings.TrimPrefix(path, "/"), http.StatusSeeOther)
}

func warnStrings(ws []panel.Warning) []string {
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = string(w)
	}
	return out
}

// ---- rendering ----

type pageData struct {
	Page   string // template name, for the active menu item
	Title  string
	Flash  flash
	Authed bool
	Data   any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, page, title string, authed bool, data any) error {
	nav := page
	switch page {
	case "client":
		nav = "clients"
	case "setup":
		nav = "server"
	}
	pd := pageData{Page: nav, Title: title, Flash: s.takeFlash(w, r), Authed: authed, Data: data}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages[page].Execute(w, pd); err != nil {
		log.Printf("render %s: %v", page, err)
		return err
	}
	return nil
}

// ---- login ----

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "login", "Вход", false, nil)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	select {
	case s.passwordChecks <- struct{}{}:
		defer func() { <-s.passwordChecks }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Слишком много одновременных попыток входа.", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			http.Error(w, "Слишком большая форма входа.", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "Некорректная форма входа.", http.StatusBadRequest)
		}
		return
	}
	ip := clientIP(r)
	if wait := s.limiter.blocked(ip, s.now()); wait > 0 {
		s.redirect(w, r, "login", flash{Err: fmt.Sprintf("Слишком много попыток. Подождите %s.", wait.Round(time.Second))})
		return
	}
	user := r.PostFormValue("username")
	pass := r.PostFormValue("password")
	a, err := s.p.Store.AdminByName(r.Context(), user)
	// compare even for unknown users so timing does not reveal them
	hash := dummyHash()
	if err == nil {
		hash = []byte(a.PasswordHash)
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(pass)) != nil || err != nil {
		s.limiter.fail(ip, s.now())
		s.redirect(w, r, "login", flash{Err: "Неверный логин или пароль."})
		return
	}
	s.limiter.reset(ip)
	token, err := s.p.Store.NewSession(r.Context(), a, sessionTTL)
	if errors.Is(err, store.ErrNotFound) {
		s.redirect(w, r, "login", flash{Err: "Пароль изменился. Войдите заново."})
		return
	}
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: s.base, HttpOnly: true,
		Secure: s.secure, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	s.recordAdminAction(r, a.ID, "Вход в панель", 0, true)
	s.redirect(w, r, "", flash{})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(sessionCookie)
	if err == nil {
		err = s.p.Store.DeleteSession(r.Context(), c.Value)
	}
	s.recordAdminAction(r, adminID(r), "Выход из панели", 0, err == nil)
	if err != nil {
		http.Error(w, "Не удалось завершить сессию.", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: s.base, MaxAge: -1, HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode})
	s.redirect(w, r, "login", flash{})
}

// dummyHash is compared against for unknown users, at the same cost as a
// real hash.
var dummyHash = sync.OnceValue(func() []byte {
	h, _ := bcrypt.GenerateFromPassword([]byte("awg-panel unknown user"), 12)
	return h
})

// loginLimiter blocks an IP after repeated failures, doubling the wait.
type loginLimiter struct {
	mu sync.Mutex
	m  map[string]*limitEntry
}

type limitEntry struct {
	fails int
	until time.Time
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{m: map[string]*limitEntry{}} }

func (l *loginLimiter) blocked(ip string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.m[ip]; e != nil && now.Before(e.until) {
		return e.until.Sub(now)
	}
	return 0
}

func (l *loginLimiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 10000 { // bound memory under a distributed attack
		l.m = map[string]*limitEntry{}
	}
	e := l.m[ip]
	if e == nil {
		e = &limitEntry{}
		l.m[ip] = e
	}
	e.fails++
	if e.fails >= 5 {
		wait := time.Minute << min(e.fails-5, 6) // 1 min .. ~1 hour
		e.until = now.Add(wait)
	}
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	delete(l.m, ip)
	l.mu.Unlock()
}

// ---- setup and server ----

type serverForm struct {
	Interface      string
	Endpoint       string
	ListenPort     int
	Subnet         string
	DNS            string
	MTU            int
	WAN            string
	SNI            string
	Level          string
	DisableCookies bool
}

type levelOption struct {
	Value, Text string
}

func levelOptions() []levelOption {
	var out []levelOption
	for _, l := range gen.Levels {
		out = append(out, levelOption{string(l), l.Describe()})
	}
	return out
}

type serverPageData struct {
	Form         serverForm
	Levels       []levelOption
	Core         string
	Tools        string
	Up           bool
	SetUp        bool
	PubKey       string
	Suggest      string // suggested level for the detected core
	ConfPath     string
	Host         *host.Info // nil when the panel has no access to the host
	Health       panel.Health
	Address      []panel.AddressCheck
	EndpointIsIP bool
	Fallback     panel.Fallback
	Neighbours   []panel.Neighbour
	NeighbourSum []panel.AddressCheck
	Alerts       panel.AlertSettings // the token is never sent to the page
	AlertToken   bool                // a token is saved
	HeaderLoss   string              // "0.35 %" when wide H ranges drop packets (old databases); "" otherwise
	Junk         junkView
	BlockList    panel.BlockList
	DebugOn      bool // the core and the panel log verbosely
	DebugKnown   bool // the core can tell (systemd)
}

// junkView is the junk block of the server page.
type junkView struct {
	Jc, Jmin, Jmax int  // what goes into configs
	Set            bool // the administrator chose them
	IPackets       bool // the level sends QUIC Initials (default Jc is then 0)
	Level10        bool // AWG 1.0: junk is the only thing ahead of the handshake
	MaxJc, MaxSize int
}

func (s *Server) coreData(ctx context.Context, d *serverPageData) {
	info := s.p.Core.Detect(ctx)
	d.Core = info.Kind()
	d.Tools = info.Tools
	d.Up = s.p.Core.IsUp(ctx)
	switch {
	case info.KernelModule:
		d.Suggest = "Модуль ядра: свежие версии поддерживают 3.1. Если интерфейс не принимает конфиг, понизьте уровень."
	case info.Userspace != "":
		d.Suggest = "amneziawg-go поддерживает уровень 3.1."
	default:
		d.Suggest = "Ядро AmneziaWG не найдено. Установите его установщиком панели."
	}
}

func (s *Server) setupPage(w http.ResponseWriter, r *http.Request) {
	if _, err := s.p.Store.Server(r.Context()); err == nil {
		s.redirect(w, r, "server", flash{})
		return
	}
	d := serverPageData{Levels: levelOptions(), Form: serverForm{
		Interface: s.p.InterfaceName(store.Server{Interface: "awg0"}), Endpoint: guessEndpoint(r), ListenPort: 443, Subnet: "10.66.66.0/24",
		DNS: "1.1.1.1, 1.0.0.1", MTU: 1280, Level: string(gen.Level31),
	}}
	s.coreData(r.Context(), &d)
	s.render(w, r, "setup", "Настройка сервера", true, d)
}

// guessEndpoint offers the host the admin used to reach the panel.
func guessEndpoint(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if host == "localhost" || strings.HasPrefix(host, "127.") || host == "::1" {
		return ""
	}
	return host
}

func parseServerForm(r *http.Request) panel.SetupInput {
	atoi := func(k string) int { n, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue(k))); return n }
	return panel.SetupInput{
		Interface:      strings.TrimSpace(r.PostFormValue("interface")),
		Endpoint:       r.PostFormValue("endpoint"),
		ListenPort:     atoi("listen_port"),
		Subnet:         r.PostFormValue("subnet"),
		DNS:            strings.TrimSpace(r.PostFormValue("dns")),
		MTU:            atoi("mtu"),
		WAN:            r.PostFormValue("wan"),
		SNI:            r.PostFormValue("sni"),
		Level:          gen.Level(r.PostFormValue("level")),
		DisableCookies: r.PostFormValue("disable_cookies") == "on",
	}
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	const action = "Первичная настройка сервера"
	if _, err := s.p.Store.Server(r.Context()); err == nil {
		s.recordAdminAction(r, adminID(r), action, 0, false)
		s.redirect(w, r, "server", flash{Err: "Сервер уже настроен."})
		return
	}
	warns, err := s.p.Setup(r.Context(), parseServerForm(r))
	s.recordAdminAction(r, adminID(r), action, 0, err == nil)
	if err != nil {
		// nothing was saved: the form can simply be sent again
		s.redirect(w, r, "setup", flash{Err: err.Error(), Warns: warnStrings(warns)})
		return
	}
	s.redirect(w, r, "", flash{OK: "Сервер настроен и запущен. Добавьте первого клиента.", Warns: warnStrings(warns)})
}

func (s *Server) serverPage(w http.ResponseWriter, r *http.Request) {
	sv, err := s.p.Store.Server(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		s.redirect(w, r, "setup", flash{})
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	d := serverPageData{SetUp: true, Levels: levelOptions(), PubKey: sv.Keys.Public, Form: serverForm{
		Interface: s.p.InterfaceName(sv), Endpoint: sv.Endpoint, ListenPort: sv.ListenPort, Subnet: sv.Subnet,
		DNS: sv.DNS, MTU: sv.MTU, WAN: sv.WAN, SNI: sv.SNI, Level: string(sv.Obf.Level), DisableCookies: sv.DisableCookies,
	}}
	s.coreData(r.Context(), &d)
	if s.p.Host != nil {
		in := s.p.Host.Info(r.Context())
		d.Host = &in
	}
	d.Health = s.p.ServerHealth(r.Context())
	d.Address = s.p.CheckServerAddresses(r.Context())
	_, ipErr := netip.ParseAddr(sv.Endpoint)
	d.EndpointIsIP = ipErr == nil
	// a share this size is what the generator's narrow ranges give at most
	d.BlockList = s.p.BlockList(r.Context())
	d.DebugOn, d.DebugKnown = s.p.DebugLogOn()
	d.Junk = junkView{Jc: sv.Obf.JunkCount(), Jmin: sv.Obf.Jmin, Jmax: sv.Obf.Jmax, Set: sv.Obf.JunkSet,
		IPackets: sv.Obf.Level.HasIPackets(), Level10: sv.Obf.Level == gen.Level10,
		MaxJc: gen.MaxJunkCount, MaxSize: gen.MaxJunkSize}
	if loss := sv.Obf.HeaderLoss(); loss > 0.0001 {
		d.HeaderLoss = strconv.FormatFloat(loss*100, 'f', 2, 64) + " %"
	}
	d.Fallback = s.p.FallbackStatus(r.Context())
	d.Neighbours, d.NeighbourSum = s.p.Neighbours(r.Context())
	if a, err := s.p.AlertSettings(r.Context()); err == nil {
		d.AlertToken = a.TelegramToken != ""
		a.TelegramToken = ""
		d.Alerts = a
	}
	s.render(w, r, "server", "Сервер", true, d)
}

func (s *Server) updateServer(w http.ResponseWriter, r *http.Request) {
	warns, changed, err := s.p.UpdateServer(r.Context(), parseServerForm(r))
	s.recordAdminAction(r, adminID(r), "Изменение настроек сервера", 0, err == nil)
	if err != nil {
		s.redirect(w, r, "server", flash{Err: err.Error(), Warns: warnStrings(warns)})
		return
	}
	msg := "Настройки сохранены."
	if changed {
		msg += " Клиентам нужно заново импортировать конфиги."
	}
	s.redirect(w, r, "server", flash{OK: msg, Warns: warnStrings(warns)})
}

func (s *Server) serverAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var err error
	var ok string
	var action string
	switch r.PathValue("action") {
	case "start":
		action = "Запуск интерфейса"
		err, ok = s.p.Start(ctx), "Интерфейс запущен."
	case "stop":
		action = "Остановка интерфейса"
		err, ok = s.p.Stop(ctx), "Интерфейс остановлен."
	case "restart":
		action = "Перезапуск интерфейса"
		err, ok = s.p.Restart(ctx), "Интерфейс перезапущен."
	case "fallback-on":
		action = "Включение fallback на сайт"
		err, ok = s.p.SetFallback(ctx, true), "Fallback включён: всё, что приходит на порт VPN и не является AWG, уходит на сайт."
	case "fallback-off":
		action = "Выключение fallback на сайт"
		err, ok = s.p.SetFallback(ctx, false), "Fallback выключен: на всё, что не AWG, порт VPN снова молчит."
	case "alerts":
		action = "Изменение уведомлений о тревоге"
		in := panel.AlertSettings{TelegramToken: r.PostFormValue("telegram_token"), TelegramChat: r.PostFormValue("telegram_chat"),
			WebhookURL: r.PostFormValue("webhook_url")}
		err, ok = s.p.SaveAlertSettings(ctx, in, r.PostFormValue("telegram_clear") == "on"), "Уведомления сохранены."
	case "alerts-test":
		action = "Проверка уведомлений"
		err, ok = s.p.TestAlert(ctx), "Проверочное сообщение отправлено."
	case "junk":
		action = "Изменение junk-пакетов"
		reset := r.PostFormValue("reset") != ""
		var jc, jmin, jmax int
		if !reset {
			var errs []error
			for _, f := range []struct {
				name string
				v    *int
			}{{"jc", &jc}, {"jmin", &jmin}, {"jmax", &jmax}} {
				n, e := strconv.Atoi(strings.TrimSpace(r.PostFormValue(f.name)))
				if e != nil {
					errs = append(errs, fmt.Errorf("%s: нужно целое число", strings.ToUpper(f.name[:1])+f.name[1:]))
				}
				*f.v = n
			}
			err = errors.Join(errs...)
		}
		if err == nil {
			err = s.p.SetJunk(ctx, reset, jc, jmin, jmax)
		}
		ok = "Junk сохранён. Клиенты получат его со следующим конфигом; выданные конфиги продолжают работать."
		if reset {
			ok = "Junk возвращён по умолчанию. Клиенты получат его со следующим конфигом."
		}
	case "debug-on", "debug-off":
		on := r.PathValue("action") == "debug-on"
		action = "Режим отладки"
		err = s.p.SetDebugLog(ctx, on)
		ok = "Режим отладки выключен."
		if on {
			ok = "Режим отладки включён: ядро и панель пишут подробный лог. Интерфейс перезапущен. Воспроизведите проблему и скачайте отладочный архив."
		}
	case "blocklist":
		action = "Обновление списка заблокированных сайтов"
		if r.PostFormValue("refresh") != "" {
			err = s.p.RefreshBlockList(ctx)
		} else {
			f := r.PostFormValue
			err = s.p.SetListSettings(ctx, panel.ListSettings{URL: f("url"), GeoSiteURL: f("geosite_url"), GeoIPURL: f("geoip_url"),
				BlockedSites: f("blocked_sites"), BlockedIPs: f("blocked_ips"), DirectSites: f("direct_sites"), DirectIPs: f("direct_ips")})
		}
		b := s.p.BlockList(ctx)
		ok = fmt.Sprintf("Списки обновлены: заблокированное — %d правил и %d сетей, российское — %d правил и %d сетей. Клиенты на форке получат их сами.",
			len(b.Names), len(b.Nets), len(b.Direct), len(b.DirectNets))
	case "regenerate":
		action = "Обновление параметров обфускации"
		err, ok = s.p.RegenerateObfuscation(ctx), "Параметры обфускации обновлены. Все клиенты должны заново импортировать конфиги."
	case "reboot":
		action = "Запрос перезагрузки сервера"
		if s.p.Host == nil {
			s.recordAdminAction(r, adminID(r), action, 0, false)
			http.NotFound(w, r)
			return
		}
		err, ok = s.p.Host.Reboot(ctx), "Сервер перезагружается. Панель снова откроется через одну-две минуты, клиенты переподключатся сами."
	default:
		http.NotFound(w, r)
		return
	}
	s.recordAdminAction(r, adminID(r), action, 0, err == nil)
	if err != nil {
		s.redirect(w, r, "server", flash{Err: err.Error()})
		return
	}
	s.redirect(w, r, "server", flash{OK: ok})
}

// downloadDebug sends the debug archive: logs, states and settings, no
// keys, client addresses masked.
func (s *Server) downloadDebug(w http.ResponseWriter, r *http.Request) {
	var sent bool
	defer func() {
		s.recordAdminAction(r, adminID(r), "Скачивание отладочного архива", 0, sent)
	}()
	b, err := s.p.DebugBundle(r.Context(), s.Version)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="awg-debug-%s.zip"`, s.now().Format("20060102-150405")))
	_, err = w.Write(b)
	sent = err == nil
}

// downloadBackup sends a consistent copy of the database: every key of the
// server and the clients. It is what `install.sh --restore` takes on a new
// server when the old IP is blocked.
func (s *Server) downloadBackup(w http.ResponseWriter, r *http.Request) {
	var sent bool
	defer func() {
		s.recordAdminAction(r, adminID(r), "Скачивание резервной копии", 0, sent)
	}()
	dir, err := os.MkdirTemp("", "awgp-backup-")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "panel.db")
	if err := s.p.Store.Backup(r.Context(), path); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="awg-panel-%s.db"`, s.now().Format("20060102-1504")))
	w.Header().Set("Cache-Control", "no-store")
	_, err = io.Copy(w, f)
	sent = err == nil
}

// ---- clients ----

type clientsPageData struct {
	Health  panel.Health
	Traffic panel.TrafficView
	Top     []panel.TopClient
	Online  int // clients working right now
	Enabled int // clients whose configs go into the archive
	Server  store.Server
	Rows    []panel.ClientRow
	HasDiag bool // the core reports activity separately from handshakes
	Up      bool
	Core    string
	Tools   string
}

func (s *Server) clientsPage(w http.ResponseWriter, r *http.Request) {
	sv, err := s.p.Store.Server(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		s.redirect(w, r, "setup", flash{})
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rows, hasDiag, err := s.p.ClientRows(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sv.Interface = s.p.InterfaceName(sv) // shown on the page
	info := s.p.Core.Detect(r.Context())
	d := clientsPageData{
		Server: sv, Rows: rows, HasDiag: hasDiag, Up: s.p.Core.IsUp(r.Context()), Core: info.Kind(), Tools: info.Tools,
		Health: s.p.ServerHealth(r.Context()),
	}
	for _, row := range rows {
		if row.Client.Enabled {
			d.Enabled++
		}
		if row.Stage.Level == "ok" && row.Client.Enabled {
			d.Online++
		}
	}
	now := s.now()
	if d.Traffic, err = s.p.Traffic(r.Context(), 0, now); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if d.Top, err = s.p.TopClients(r.Context(), now, 5); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.render(w, r, "clients", "Клиенты", true, d)
}

func (s *Server) addClient(w http.ResponseWriter, r *http.Request) {
	id, err := s.p.AddClient(r.Context(), r.PostFormValue("name"))
	s.recordAdminAction(r, adminID(r), "Создание клиента", id, err == nil)
	if err != nil {
		s.redirect(w, r, "", flash{Err: err.Error()})
		return
	}
	s.redirect(w, r, fmt.Sprintf("clients/%d", id), flash{OK: "Клиент создан."})
}

func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

type clientPageData struct {
	Client          store.Client
	Config          string
	QR              bool
	QRError         string
	DefaultRotation string
	SubLink         string // full URL, "" if the client has none
	SubLinkLocal    bool   // SubLink points at loopback (SSH tunnel): useless on a phone
	Diag            panel.ClientDiag
	Probe           panel.ProbeView
	SplitMode       string // panel.SplitAll, SplitDirect, SplitTunnel
	SplitPreset     bool   // the mode's ready list is included
	SplitExtra      string // the admin's own domains
	Traffic         panel.TrafficView
	Stages          []store.StageChange // newest first
	HasIPackets     bool                // the server's level gives clients I-packets
}

// maxQRBytes is what a QR code can carry at the lowest error correction.
const maxQRBytes = 2900

func (s *Server) clientPage(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	c, conf, err := s.clientConf(r, id)
	var shown bool
	defer func() {
		s.recordAdminAction(r, adminID(r), "Просмотр конфига клиента", id, shown)
	}()
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	d := clientPageData{Client: c, Config: conf, QR: len(conf) <= maxQRBytes, DefaultRotation: panel.DefaultPortRotation, HasIPackets: len(c.IPackets) > 0}
	if c.SubToken != "" {
		d.SubLink = s.subURL(r, c.SubToken)
		d.SubLinkLocal = loopbackURL(d.SubLink)
	}
	d.Diag = s.p.DiagnoseClient(r.Context(), c)
	d.Probe = s.p.ClientProbe(r.Context(), c.ID)
	if d.Traffic, err = s.p.Traffic(r.Context(), c.ID, s.now()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if d.Stages, err = s.p.Store.StageChanges(r.Context(), c.ID, 20); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	d.SplitMode, d.SplitPreset, d.SplitExtra = panel.SplitOf(c)
	if !d.QR {
		d.QRError = fmt.Sprintf("Конфиг (%s) больше, чем помещается в QR-код (около %s): его увеличивают I-пакеты маскировки. Используйте файл или ссылку.",
			humanBytes(int64(len(conf))), humanBytes(maxQRBytes))
	}
	shown = s.render(w, r, "client", c.Name, true, d) == nil
}

// safeFilename keeps what client apps accept as a tunnel name.
func safeFilename(name string) string {
	var b strings.Builder
	for _, c := range name {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
			b.WriteRune(c)
		}
		if b.Len() >= 15 { // Linux interface names
			break
		}
	}
	if b.Len() == 0 {
		return "awg"
	}
	return b.String()
}

func (s *Server) clientConfig(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	c, conf, err := s.clientConf(r, id)
	var sent bool
	defer func() {
		s.recordAdminAction(r, adminID(r), "Скачивание конфига клиента", id, sent)
	}()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.conf"`, safeFilename(c.Name)))
	_, err = io.WriteString(w, conf)
	sent = err == nil
}

func (s *Server) clientQR(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, conf, err := s.clientConf(r, id)
	var sent bool
	defer func() { s.recordAdminAction(r, adminID(r), "Выдача QR-кода клиента", id, sent) }()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	png, err := qrcode.Encode(conf, qrcode.Low, 640)
	if err != nil {
		http.Error(w, "config too large for a QR code", http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, err = w.Write(png)
	sent = err == nil
}

func (s *Server) clientAction(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	back := fmt.Sprintf("clients/%d", id)
	var err error
	var msg string
	var action string
	switch r.PathValue("action") {
	case "enable":
		action = "Включение клиента"
		err, msg = s.p.SetClientEnabled(ctx, id, true), "Клиент включён."
	case "disable":
		action = "Отключение клиента"
		err, msg = s.p.SetClientEnabled(ctx, id, false), "Клиент отключён."
	case "delete":
		action = "Удаление клиента"
		err, msg, back = s.p.DeleteClient(ctx, id), "Клиент удалён.", ""
	case "sub-new":
		action = "Создание ссылки подписки"
		err, msg = s.p.NewSubLink(ctx, id), "Ссылка создана. Старая ссылка, если была, больше не работает."
	case "sub-off":
		action = "Отзыв ссылки подписки"
		err, msg = s.p.RemoveSubLink(ctx, id), "Ссылка отключена."
	case "reissue":
		action = "Перевыпуск конфига клиента"
		err, msg = s.p.ReissueClient(ctx, id), "Конфиг перевыпущен: старый больше не работает. Передайте клиенту новый."
	case "compact":
		on := r.PostFormValue("compact") == "on"
		action = "Изменение I-пакетов клиента для модуля ядра"
		err = s.p.SetClientCompactIPackets(ctx, id, on)
		msg = "I-пакеты как у Chrome (две датаграммы). Клиенту нужно заново импортировать конфиг."
		if on {
			msg = "Короткие I-пакеты для роутера или Linux с модулем ядра. Клиенту нужно заново импортировать конфиг."
		}
	case "port-rotation":
		rang := ""
		if r.PostFormValue("fork") == "on" {
			rang = r.PostFormValue("interval")
			if strings.TrimSpace(rang) == "" {
				rang = panel.DefaultPortRotation
			}
		}
		err = s.p.SetClientPortRotation(ctx, id, rang)
		action = "Изменение режима форка клиента"
		msg = "Режим форка выключен: конфиг подходит для любых приложений."
		if rang != "" {
			msg = "Режим форка включён: смена порта и I-пакеты, которые клиент собирает сам. Этот конфиг импортируется только в AmneziaWG lxst (форк)."
		}
		if err == nil && rang != "" {
			s.recordAdminAction(r, adminID(r), action, id, true)
			action = "Изменение раздельного туннелирования клиента"
			mode := r.PostFormValue("split")
			err = s.p.SetClientSplit(ctx, id, mode, r.PostFormValue("split_preset") == "on", r.PostFormValue("split_extra"))
			if err == nil {
				switch mode {
				case panel.SplitDirect:
					msg += " Сайты из списка пойдут мимо туннеля."
				case panel.SplitTunnel:
					msg += " В туннель пойдут только сайты из списка, остальное — напрямую."
				}
			}
		}
	default:
		http.NotFound(w, r)
		return
	}
	s.recordAdminAction(r, adminID(r), action, id, err == nil)
	if err != nil {
		s.redirect(w, r, back, flash{Err: err.Error()})
		return
	}
	if r.PostFormValue("back") == "list" {
		back = ""
	}
	s.redirect(w, r, back, flash{OK: msg})
}

type apiClient struct {
	ID            int64  `json:"id"`
	Online        bool   `json:"online"`
	Rx            string `json:"rx"`
	Tx            string `json:"tx"`
	LastHandshake string `json:"last_handshake"`
	Endpoint      string `json:"endpoint"`
	State         string `json:"state"`       // short label
	StateTitle    string `json:"state_title"` // one-line explanation
	Level         string `json:"level"`       // ok, warn, bad, info
	Activity      string `json:"activity"`
	ActivityLabel string `json:"activity_label"`
}

func (s *Server) apiClients(w http.ResponseWriter, r *http.Request) {
	rows, _, err := s.p.ClientRows(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	now := s.now()
	out := make([]apiClient, 0, len(rows))
	for _, row := range rows {
		c := row.Client
		out = append(out, apiClient{ID: c.ID, Online: panel.Online(c, now), Rx: humanBytes(c.RxTotal),
			Tx: humanBytes(c.TxTotal), LastHandshake: ago(now, c.LastHandshake), Endpoint: c.Endpoint,
			State: row.Stage.Short(), StateTitle: row.Stage.Title, Level: row.Stage.Level,
			Activity: ago(now, row.Activity.At), ActivityLabel: row.Activity.Label()})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// ---- account ----

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	a, err := s.p.Store.AdminByID(r.Context(), adminID(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.render(w, r, "account", "Аккаунт", true, a.Username)
}

// MinPasswordLen is enforced for new passwords.
const MinPasswordLen = 12

// HashPassword hashes a password for storage.
func HashPassword(pw string) (string, error) {
	if len(pw) < MinPasswordLen {
		return "", fmt.Errorf("пароль должен быть не короче %d символов", MinPasswordLen)
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	return string(h), err
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var changed bool
	defer func() { s.recordAdminAction(r, adminID(r), "Смена пароля", 0, changed) }()
	ctx := r.Context()
	a, err := s.p.Store.AdminByID(ctx, adminID(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(a.PasswordHash), []byte(r.PostFormValue("current"))) != nil {
		s.redirect(w, r, "account", flash{Err: "Текущий пароль неверен."})
		return
	}
	newPw := r.PostFormValue("new")
	if newPw != r.PostFormValue("confirm") {
		s.redirect(w, r, "account", flash{Err: "Новые пароли не совпадают."})
		return
	}
	hash, err := HashPassword(newPw)
	if err != nil {
		s.redirect(w, r, "account", flash{Err: err.Error()})
		return
	}
	err = s.p.Store.ChangePassword(ctx, a, hash)
	if errors.Is(err, store.ErrNotFound) {
		s.redirect(w, r, "login", flash{Err: "Пароль изменился. Войдите заново."})
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	changed = true
	s.redirect(w, r, "login", flash{OK: "Пароль изменён. Войдите заново."})
}

// ---- formatting ----

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d Б", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %sБ", float64(n)/float64(div), []string{"К", "М", "Г", "Т", "П"}[exp])
}

func ago(now, t time.Time) string {
	if t.IsZero() {
		return "никогда"
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "только что"
	case d < time.Hour:
		return fmt.Sprintf("%d мин назад", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d ч назад", int(d.Hours()))
	default:
		return fmt.Sprintf("%d дн назад", int(d.Hours()/24))
	}
}

// ---- subscription links ----

// subURL is the link handed to the client: under PublicURL when set, else
// on the host the admin reached the panel by.
func (s *Server) subURL(r *http.Request, token string) string {
	if s.PublicURL != "" {
		return strings.TrimRight(s.PublicURL, "/") + s.sub + "c/" + token
	}
	scheme := "http"
	if s.secure {
		scheme = "https"
	}
	return scheme + "://" + r.Host + s.sub + "c/" + token
}

// loopbackURL reports whether u points at this machine only, as a panel
// reached through an SSH tunnel does.
func loopbackURL(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	h := p.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

type subPageData struct {
	Name    string
	Config  string
	QR      bool
	QRError string
	Base    string // this link, for relative downloads
	Static  string
	Fork    bool
}

// subConfig resolves a link; every failure is a plain 404 so tokens
// cannot be probed.
func (s *Server) subConfig(w http.ResponseWriter, r *http.Request) (store.Client, string, bool) {
	c, conf, err := s.p.SubConfig(r.Context(), r.PathValue("token"))
	if err != nil {
		http.NotFound(w, r)
		return c, "", false
	}
	return c, s.withBlockList(r, c, conf), true
}

// clientConf is the client's config as the panel hands it out: with the
// ready list of blocked sites when the client takes it.
func (s *Server) clientConf(r *http.Request, id int64) (store.Client, string, error) {
	c, conf, err := s.p.ClientConfig(r.Context(), id)
	if err != nil {
		return c, conf, err
	}
	return c, s.withBlockList(r, c, conf), nil
}

// withBlockList names the list behind the client's subscription link in
// its config, when there is a link a phone can reach.
func (s *Server) withBlockList(r *http.Request, c store.Client, conf string) string {
	if c.SubToken == "" {
		return conf
	}
	u := s.subURL(r, c.SubToken)
	if loopbackURL(u) {
		return conf
	}
	return panel.WithBlockList(conf, c, u, s.p.BlockList(r.Context()))
}

// subscriptionList serves the list of blocked sites to a client with a
// valid link; the app fetches it itself and keeps it current.
func (s *Server) subscriptionList(w http.ResponseWriter, r *http.Request) {
	if l := r.PathValue("list"); l != "blocked.lst" && l != "direct.lst" {
		http.NotFound(w, r)
		return
	}
	if _, _, err := s.p.SubConfig(r.Context(), r.PathValue("token")); err != nil {
		http.NotFound(w, r)
		return
	}
	b := s.p.BlockList(r.Context())
	text := panel.ListText(b.Names, nil) // its networks are routes in the config
	if r.PathValue("list") == "direct.lst" {
		text = panel.ListText(b.Direct, b.DirectNets)
	}
	if text == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex")
	io.WriteString(w, text)
}

func (s *Server) subscription(w http.ResponseWriter, r *http.Request) {
	c, conf, ok := s.subConfig(w, r)
	if !ok {
		return
	}
	d := subPageData{Name: c.Name, Config: conf, QR: len(conf) <= maxQRBytes,
		Base: s.sub + "c/" + r.PathValue("token") + "/", Static: s.sub + "s/", Fork: c.PortRotation != ""}
	if !d.QR {
		d.QRError = "Конфиг слишком большой для QR-кода: скачайте файл и импортируйте его в приложение."
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Robots-Tag", "noindex")
	if err := s.subPage.Execute(w, d); err != nil {
		log.Printf("render sub: %v", err)
	}
}

func (s *Server) subscriptionConfig(w http.ResponseWriter, r *http.Request) {
	c, conf, ok := s.subConfig(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.conf"`, safeFilename(c.Name)))
	w.Write([]byte(conf))
}

func (s *Server) subscriptionQR(w http.ResponseWriter, r *http.Request) {
	_, conf, ok := s.subConfig(w, r)
	if !ok {
		return
	}
	png, err := qrcode.Encode(conf, qrcode.Low, 640)
	if err != nil {
		http.Error(w, "config too large for a QR code", http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Write(png)
}

// ---- diagnostics ----

type diagRow struct {
	Client store.Client
	Stage  panel.Stage
}

type diagnosticsPageData struct {
	Available bool
	Core      string
	Rows      []diagRow
	Foreign   []panel.ForeignSource
	Up        bool
	Health    panel.Health
}

func (s *Server) diagnosticsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clients, err := s.p.Store.Clients(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	d, derr := s.p.Core.Diag(ctx)
	if derr != nil {
		d = nil
	}
	now := s.now()
	data := diagnosticsPageData{Available: d != nil, Core: s.p.Core.Detect(ctx).Kind(), Up: s.p.Core.IsUp(ctx)}
	for _, c := range clients {
		samples, _ := s.p.Store.Samples(ctx, c.ID, now.Add(-20*time.Minute))
		data.Rows = append(data.Rows, diagRow{Client: c, Stage: panel.Diagnose(c, d, samples, now)})
	}
	data.Foreign = panel.ForeignSources(clients, d, now)
	data.Health = panel.ServerHealth(clients, d, data.Up, now)
	s.render(w, r, "diagnostics", "Диагностика", true, data)
}

// ---- view helpers ----

// iconHTML renders an icon from the sprite. name is always a constant
// from the templates, never user input.
func iconHTML(static, name string) template.HTML {
	return template.HTML(`<svg class="i" aria-hidden="true" focusable="false"><use href="` +
		template.HTMLEscapeString(static) + `icons.svg#` + template.HTMLEscapeString(name) + `"></use></svg>`)
}

// deviceIcon guesses a device from the client's name.
func deviceIcon(name string) string {
	n := strings.ToLower(name)
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(n, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("tv", "тв", "телевиз", "android-tv", "shield"):
		return "dev-tv"
	case has("router", "роутер", "keenetic", "openwrt", "mikrotik", "gateway"):
		return "dev-router"
	case has("tablet", "ipad", "планшет", "tab"):
		return "dev-tablet"
	case has("laptop", "notebook", "macbook", "ноут", "book"):
		return "dev-laptop"
	case has("pc", "desktop", "компьютер", "комп", "imac", "workstation", "server", "сервер"):
		return "dev-desktop"
	case has("phone", "iphone", "android", "pixel", "samsung", "xiaomi", "телефон", "смартфон", "mobile"):
		return "dev-phone"
	}
	return "dev-desktop"
}

var ruMonths = [...]string{"января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября", "октября", "ноября", "декабря"}

func ruDate(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return fmt.Sprintf("%d %s %d", t.Day(), ruMonths[t.Month()-1], t.Year())
}

// uptime: "3 дн 4 ч", "5 ч 12 мин", "7 мин"
func uptime(d time.Duration) string {
	days, hours, mins := int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60
	switch {
	case days > 0:
		return fmt.Sprintf("%d дн %d ч", days, hours)
	case hours > 0:
		return fmt.Sprintf("%d ч %d мин", hours, mins)
	}
	return fmt.Sprintf("%d мин", mins)
}

func clock(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Format("15:04:05")
}
