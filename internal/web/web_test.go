package web

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/host"
	"github.com/lxstVxnteezy/awg-panel/internal/panel"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

type fakeCore struct {
	conf string
	up   bool
}

func (f *fakeCore) Diag(context.Context) (*awg.Diag, error)        { return nil, awg.ErrNoDiag }
func (f *fakeCore) ReadConfig() (string, error)                    { return f.conf, nil }
func (f *fakeCore) WriteConfig(c string) error                     { f.conf = c; return nil }
func (f *fakeCore) IsUp(context.Context) bool                      { return f.up }
func (f *fakeCore) Up(context.Context) error                       { f.up = true; return nil }
func (f *fakeCore) Down(context.Context) error                     { f.up = false; return nil }
func (f *fakeCore) Restart(context.Context) error                  { return nil }
func (f *fakeCore) Sync(context.Context) error                     { return nil }
func (f *fakeCore) Dump(context.Context) ([]store.PeerStat, error) { return nil, nil }
func (f *fakeCore) Detect(context.Context) awg.CoreInfo {
	return awg.CoreInfo{Userspace: "amneziawg-go 0.0.20250522", Tools: "amneziawg-tools v3.1"}
}

const (
	basePath = "/s3cr3t-path/"
	password = "correct horse battery"
)

type env struct {
	srv  *httptest.Server
	c    *http.Client
	core *fakeCore
	st   *store.Store
	p    *panel.Panel
	ui   *Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	st.UpsertAdmin(context.Background(), "admin", hash)
	core := &fakeCore{}
	p := &panel.Panel{Store: st, Core: core,
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.5")}, nil
		},
		ResolveRU: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.5")}, nil
		},
		LocalAddrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}}
	ui, err := New(p, basePath, false)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(ui.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	return &env{srv: srv, core: core, st: st, p: p, ui: ui, c: &http.Client{Jar: jar}}
}

// post submits a form the way a browser on the panel page does.
func (e *env) post(t *testing.T, path string, form url.Values) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", e.srv.URL+basePath+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.srv.URL)
	res, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (e *env) get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	res, err := e.c.Get(e.srv.URL + basePath + path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(b)
}

func body(res *http.Response) string {
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return string(b)
}

func (e *env) login(t *testing.T) {
	t.Helper()
	res := e.post(t, "login", url.Values{"username": {"admin"}, "password": {password}})
	if b := body(res); !strings.Contains(b, "Настройка сервера") && !strings.Contains(b, "Клиенты") {
		t.Fatalf("login did not land on the panel: %d", res.StatusCode)
	}
}

func TestAuthAndHiddenPath(t *testing.T) {
	e := newEnv(t)
	// outside the secret path nothing exists
	res, err := e.c.Get(e.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 404 {
		t.Fatalf("root returned %d", res.StatusCode)
	}
	// inside it, everything needs a login
	res, b := e.get(t, "")
	if !strings.Contains(b, "Вход") || res.Request.URL.Path != basePath+"login" {
		t.Fatal("unauthenticated request not sent to login")
	}
	if res.Header.Get("Content-Security-Policy") == "" || res.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("security headers missing")
	}
	if res, _ := e.get(t, "api/clients"); res.StatusCode != 401 {
		t.Fatalf("api without session: %d", res.StatusCode)
	}

	// wrong password, then lockout after 5 failures even for the right one
	for i := 0; i < 5; i++ {
		b := body(e.post(t, "login", url.Values{"username": {"admin"}, "password": {"wrong"}}))
		if !strings.Contains(b, "Неверный логин или пароль") {
			t.Fatalf("attempt %d: no error shown", i)
		}
	}
	b = body(e.post(t, "login", url.Values{"username": {"admin"}, "password": {password}}))
	if !strings.Contains(b, "Слишком много попыток") {
		t.Fatal("no lockout after 5 failures")
	}
}

func TestCrossOriginPostRejected(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	req, _ := http.NewRequest("POST", e.srv.URL+basePath+"clients", strings.NewReader("name=evil"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	res, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 403 {
		t.Fatalf("cross-origin POST: %d", res.StatusCode)
	}
	// browsers mark cross-site requests themselves
	req, _ = http.NewRequest("POST", e.srv.URL+basePath+"clients", strings.NewReader("name=evil"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Origin", e.srv.URL) // even with a matching Origin
	if res, _ := e.c.Do(req); res.StatusCode != 403 {
		t.Fatalf("Sec-Fetch-Site cross-site: %d", res.StatusCode)
	}
	// a browser form post on the panel itself: Sec-Fetch-Site same-origin, Origin null
	req, _ = http.NewRequest("POST", e.srv.URL+basePath+"clients", strings.NewReader("name=ok"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "null")
	if res, _ := e.c.Do(req); res.StatusCode == 403 {
		t.Fatal("same-origin browser form post rejected")
	}
	// no Origin and no Referer: rejected as well
	req, _ = http.NewRequest("POST", e.srv.URL+basePath+"clients", strings.NewReader("name=evil"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if res, _ := e.c.Do(req); res.StatusCode != 403 {
		t.Fatalf("POST without origin: %d", res.StatusCode)
	}
}

func TestOversizedLoginRejected(t *testing.T) {
	e := newEnv(t)
	res := e.post(t, "login", url.Values{"password": {strings.Repeat("x", 32<<10)}})
	defer res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized login: %d", res.StatusCode)
	}
}

func TestSetupAndClientFlow(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	_, b := e.get(t, "")
	if !strings.Contains(b, "Настройка сервера") {
		t.Fatal("fresh panel does not start with setup")
	}
	setup := url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"dns": {"1.1.1.1"}, "mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}
	b = body(e.post(t, "setup", setup))
	if !strings.Contains(b, "Сервер настроен") || !e.core.up {
		t.Fatalf("setup failed: %s", firstMsg(b))
	}

	b = body(e.post(t, "clients", url.Values{"name": {"phone"}}))
	if !strings.Contains(b, "Клиент создан") || !strings.Contains(b, "PrivateKey = ") {
		t.Fatalf("add client: %s", firstMsg(b))
	}
	// config with I-packets is too big for a QR code: the page says so
	if !strings.Contains(b, "QR-код недоступен") || !strings.Contains(b, "помещается в QR-код") {
		t.Fatal("no QR size explanation")
	}

	res, conf := e.get(t, "clients/1/config")
	if res.Header.Get("Content-Disposition") != `attachment; filename="phone.conf"` || !strings.Contains(conf, "Endpoint = vpn.example.com:443") {
		t.Fatalf("download: %q", res.Header.Get("Content-Disposition"))
	}
	if res, _ := e.get(t, "clients/1/qr.png"); res.StatusCode != 422 {
		t.Fatalf("oversized QR: %d", res.StatusCode)
	}

	// downgrade to 1.0: no I-packets, the config fits a QR code
	setup.Set("level", "1.0")
	b = body(e.post(t, "server", setup))
	if !strings.Contains(b, "Настройки сохранены") {
		t.Fatalf("update server: %s", firstMsg(b))
	}
	if res, _ := e.get(t, "clients/1/qr.png"); res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("QR for a 1.0 config: %d", res.StatusCode)
	}

	b = body(e.post(t, "clients/1/disable", url.Values{"back": {"list"}}))
	if !strings.Contains(b, "Клиент отключён") || strings.Contains(e.core.conf, "[Peer]") {
		t.Fatal("disable did not remove the peer")
	}
	_, api := e.get(t, "api/clients")
	if !strings.Contains(api, `"id":1`) {
		t.Fatalf("api: %s", api)
	}
	b = body(e.post(t, "clients/1/delete", nil))
	if !strings.Contains(b, "Клиент удалён") {
		t.Fatalf("delete: %s", firstMsg(b))
	}
	if res, _ := e.get(t, "clients/1"); res.StatusCode != 404 {
		t.Fatalf("deleted client page: %d", res.StatusCode)
	}

	// XSS: names are escaped
	body(e.post(t, "clients", url.Values{"name": {"<script>alert(1)</script>"}}))
	_, b = e.get(t, "")
	if strings.Contains(b, "<script>alert(1)") {
		t.Fatal("client name not escaped")
	}
}

func TestChangePassword(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	b := body(e.post(t, "account", url.Values{"current": {password}, "new": {"short"}, "confirm": {"short"}}))
	if !strings.Contains(b, "не короче 12") {
		t.Fatal("short password accepted")
	}
	newPw := "another long password"
	b = body(e.post(t, "account", url.Values{"current": {password}, "new": {newPw}, "confirm": {newPw}}))
	if !strings.Contains(b, "Пароль изменён") {
		t.Fatalf("change password: %s", firstMsg(b))
	}
	// the old session is gone
	if res, _ := e.get(t, "api/clients"); res.StatusCode != 401 {
		t.Fatal("session survived a password change")
	}
	b = body(e.post(t, "login", url.Values{"username": {"admin"}, "password": {newPw}}))
	if strings.Contains(b, "Неверный") {
		t.Fatal("new password rejected")
	}
}

func firstMsg(b string) string {
	for _, cls := range []string{`class="msg err">`, `class="msg ok">`} {
		if i := strings.Index(b, cls); i >= 0 {
			rest := b[i+len(cls):]
			if j := strings.Index(rest, "<"); j >= 0 {
				return rest[:j]
			}
		}
	}
	if len(b) > 200 {
		return b[:200]
	}
	return b
}

func TestReissueAndForkClient(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	body(e.post(t, "setup", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}))
	body(e.post(t, "clients", url.Values{"name": {"phone"}}))
	_, before := e.get(t, "clients/1/config")

	b := body(e.post(t, "clients/1/reissue", nil))
	if !strings.Contains(b, "Конфиг перевыпущен") {
		t.Fatalf("reissue: %s", firstMsg(b))
	}
	if _, after := e.get(t, "clients/1/config"); after == before {
		t.Fatal("config unchanged after reissue")
	}

	b = body(e.post(t, "clients/1/port-rotation", url.Values{"fork": {"on"}, "interval": {""}}))
	if !strings.Contains(b, "Режим форка включён") {
		t.Fatalf("enable rotation: %s", firstMsg(b))
	}
	if _, conf := e.get(t, "clients/1/config"); !strings.Contains(conf, "PortRotation = 120-300") {
		t.Fatal("default interval not in the config")
	}
	// without fixed Initials the config fits a QR code
	if res, _ := e.get(t, "clients/1/qr.png"); res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("no QR for a fork client: %d", res.StatusCode)
	}
	if _, list := e.get(t, ""); !strings.Contains(list, ">форк<") {
		t.Fatal("no fork tag in the client list")
	}
	b = body(e.post(t, "clients/1/port-rotation", url.Values{"fork": {"on"}, "interval": {"3"}}))
	if !strings.Contains(b, "от 10 секунд") {
		t.Fatalf("too short interval: %s", firstMsg(b))
	}
	fork := func(split, preset, extra string) string {
		return body(e.post(t, "clients/1/port-rotation", url.Values{"fork": {"on"}, "interval": {"120-300"},
			"split": {split}, "split_preset": {preset}, "split_extra": {extra}}))
	}
	b = fork("direct", "on", "Example.org")
	if !strings.Contains(b, "мимо туннеля") {
		t.Fatalf("direct sites: %s", firstMsg(b))
	}
	if _, conf := e.get(t, "clients/1/config"); !strings.Contains(conf, "DirectDomains = preset:ru, example.org") || strings.Contains(conf, "TunnelDomains") {
		t.Fatal("direct sites not in the config")
	}
	if _, page := e.get(t, "clients/1"); !strings.Contains(page, `value="direct" checked`) || !strings.Contains(page, `name="split_preset" checked`) || !strings.Contains(page, `value="example.org"`) {
		t.Fatal("client page does not show the direct sites")
	}
	// only the blocked sites into the tunnel: needs DNS on the server, and
	// the other list goes
	if b := fork("tunnel", "on", ""); !strings.Contains(b, "должен быть указан DNS") {
		t.Fatalf("tunnel-only without DNS: %s", firstMsg(b))
	}
	sv, _ := e.st.Server(context.Background())
	sv.DNS = "1.1.1.1"
	e.st.SaveServer(context.Background(), sv)
	b = fork("tunnel", "on", "")
	if !strings.Contains(b, "В туннель пойдут только сайты из списка") {
		t.Fatalf("tunnel-only: %s", firstMsg(b))
	}
	if _, conf := e.get(t, "clients/1/config"); !strings.Contains(conf, "TunnelDomains = preset:blocked") || strings.Contains(conf, "DirectDomains") {
		t.Fatal("tunnel-only not in the config")
	}
	if _, page := e.get(t, "clients/1"); !strings.Contains(page, `value="tunnel" checked`) {
		t.Fatal("client page does not show tunnel-only")
	}
	if b := fork("tunnel", "", ""); !strings.Contains(b, "укажите сайты") {
		t.Fatalf("empty tunnel list accepted: %s", firstMsg(b))
	}
	fork("all", "on", "ignored.example")
	if _, conf := e.get(t, "clients/1/config"); strings.Contains(conf, "Domains =") {
		t.Fatal("\"everything through the tunnel\" left a list")
	}
	body(e.post(t, "clients/1/port-rotation", url.Values{}))
	if _, conf := e.get(t, "clients/1/config"); strings.Contains(conf, "PortRotation") || strings.Contains(conf, "DirectDomains") {
		t.Fatal("fork settings not turned off")
	}
}

type fakeHost struct {
	info     host.Info
	rebooted bool
}

func (f *fakeHost) Info(context.Context) host.Info { return f.info }
func (f *fakeHost) Reboot(context.Context) error   { f.rebooted = true; return nil }

func TestProbeCard(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	body(e.post(t, "setup", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}))
	body(e.post(t, "clients", url.Values{"name": {"phone"}}))
	if _, b := e.get(t, "clients/1"); strings.Contains(b, "Проверка длинной передачи") {
		t.Fatal("probe card while the probe is off")
	}
	e.p.ProbePort = 8088
	e.st.AddProbeRun(context.Background(), store.ProbeRun{ClientID: 1, StartedAt: time.Now(), Duration: 21 * time.Second,
		Requested: 50 << 20, Acked: 16 << 10, Progress: time.Second, Result: store.ProbeStalled})
	e.st.AddProbeRun(context.Background(), store.ProbeRun{ClientID: 1, Direction: store.ProbeUp, StartedAt: time.Now().Add(time.Second),
		Duration: 10 * time.Second, Requested: 20 << 20, Acked: 20 << 20, Progress: 10 * time.Second, Result: store.ProbeComplete})
	_, b := e.get(t, "clients/1")
	for _, want := range []string{"Проверка длинной передачи", "http://10.66.66.1:8088/",
		"Загрузка на устройство: встала на 16.0 КБ", "Отдача с устройства: дошло всё: 20.0 МБ за 10.0 с, 16.8 Мбит/с",
		"--data-binary", "upload?mb=20"} {
		if !strings.Contains(b, want) {
			t.Errorf("client page lacks %q", want)
		}
	}
}

func TestMoveAndHealth(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	body(e.post(t, "setup", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}))
	body(e.post(t, "clients", url.Values{"name": {"phone"}}))
	body(e.post(t, "clients", url.Values{"name": {"laptop"}}))

	_, b := e.get(t, "server")
	for _, want := range []string{"vpn.example.com → 203.0.113.5 — это этот сервер", "Если IP заблокировали", "Направьте A-запись vpn.example.com"} {
		if !strings.Contains(b, want) {
			t.Errorf("server page lacks %q", want)
		}
	}
	if _, b := e.get(t, ""); strings.Contains(b, "пропали одновременно") {
		t.Fatal("alarm with nobody connected")
	}

	// the backup download is a working database with the same server
	res, err := e.c.Get(e.srv.URL + basePath + "server/backup.db")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(string(raw), "SQLite format 3") {
		t.Fatalf("backup: %d, %d bytes", res.StatusCode, len(raw))
	}
	path := filepath.Join(t.TempDir(), "copy.db")
	os.WriteFile(path, raw, 0o600)
	cp, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	orig, _ := e.st.Server(context.Background())
	if got, err := cp.Server(context.Background()); err != nil || got.Keys != orig.Keys {
		t.Fatal("backup lacks the server keys")
	}
	if cs, _ := cp.Clients(context.Background()); len(cs) != 2 {
		t.Fatalf("backup has %d clients", len(cs))
	}

	// both clients were online and went silent together
	e.core.up = true
	ago := time.Now().Add(-20 * time.Minute)
	e.st.UpdateStats(context.Background(), []store.PeerStat{
		{PublicKey: mustClient(t, e, 1).Keys.Public, LastHandshake: ago},
		{PublicKey: mustClient(t, e, 2).Keys.Public, LastHandshake: ago.Add(-2 * time.Minute)},
	})
	for _, page := range []string{"", "diagnostics", "server"} {
		if _, b := e.get(t, page); !strings.Contains(b, "Все клиенты пропали одновременно (2,") {
			t.Errorf("%q page does not raise the alarm", page)
		}
	}

	// an IP endpoint: moving means re-importing configs
	body(e.post(t, "server", url.Values{"endpoint": {"203.0.113.5"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"mtu": {"1280"}, "level": {"3.1"}, "sni": {"vpn.example.com"}}))
	if _, b := e.get(t, "server"); !strings.Contains(b, "Адрес сервера — IP") || !strings.Contains(b, "заново импортировать конфиг (удобнее всего по ссылке)") {
		t.Error("IP endpoint not warned about")
	}
}

func mustClient(t *testing.T, e *env, id int64) store.Client {
	t.Helper()
	c, err := e.st.Client(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSystemCard(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	body(e.post(t, "setup", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}))
	if _, b := e.get(t, "server"); strings.Contains(b, "Ядро Linux") {
		t.Fatal("system card shown without host access")
	}
	if b := body(e.post(t, "server/reboot", nil)); strings.Contains(b, "перезагружается") {
		t.Fatal("reboot accepted without host access")
	}

	h := &fakeHost{info: host.Info{OS: "Ubuntu 24.04.1 LTS", Kernel: "6.8.0-48-generic", Uptime: 50 * time.Hour,
		RebootRequired: true, RebootPackages: []string{"linux-image-6.8.0-49-generic"}, AutoUpdates: host.AutoMissing, CanReboot: true}}
	e.p.Host = h
	_, b := e.get(t, "server")
	for _, want := range []string{"6.8.0-48-generic", "2 дн 2 ч", "Нужна перезагрузка", "linux-image-6.8.0-49-generic", "не установлены", "Перезагрузить сервер"} {
		if !strings.Contains(b, want) {
			t.Errorf("server page lacks %q", want)
		}
	}
	if b := body(e.post(t, "server/reboot", nil)); !strings.Contains(b, "Сервер перезагружается") || !h.rebooted {
		t.Fatalf("reboot: %s", firstMsg(b))
	}
}

func TestSubscriptionLink(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	body(e.post(t, "setup", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}))
	body(e.post(t, "clients", url.Values{"name": {"phone"}}))

	b := body(e.post(t, "clients/1/sub-new", nil))
	link := extractLink(t, b)
	if strings.Contains(link, basePath) {
		t.Fatalf("link %s reveals the admin path", link)
	}

	// a stranger without a session opens it
	anon := &http.Client{}
	get := func(u string) (int, string) {
		res, err := anon.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, body(res)
	}
	code, page := get(link)
	if code != 200 || !strings.Contains(page, "Подключение: phone") || strings.Contains(page, basePath) {
		t.Fatalf("subscription page: %d, admin path leaked: %v", code, strings.Contains(page, basePath))
	}
	code, conf := get(link + "/config")
	if code != 200 || !strings.Contains(conf, "[Interface]") {
		t.Fatalf("config via link: %d", code)
	}
	if code, _ := get(strings.TrimSuffix(link, link[len(link)-3:]) + "xyz"); code != 404 {
		t.Fatalf("wrong token: %d", code)
	}

	// disabled client: the link stops working, and comes back with it
	body(e.post(t, "clients/1/disable", nil))
	if code, _ := get(link); code != 404 {
		t.Fatalf("link of a disabled client: %d", code)
	}
	body(e.post(t, "clients/1/enable", nil))
	if code, _ := get(link); code != 200 {
		t.Fatalf("link after enable: %d", code)
	}

	// reissue replaces the link
	b = body(e.post(t, "clients/1/reissue", nil))
	newLink := extractLink(t, b)
	if newLink == link {
		t.Fatal("reissue kept the link")
	}
	if code, _ := get(link); code != 404 {
		t.Fatal("old link works after reissue")
	}
	if code, _ := get(newLink); code != 200 {
		t.Fatal("new link does not work")
	}

	body(e.post(t, "clients/1/sub-off", nil))
	if code, _ := get(newLink); code != 404 {
		t.Fatal("link works after sub-off")
	}
}

// Behind Caddy (install.sh --domain) the links point at the public site,
// not at the SSH tunnel the admin uses; without it a loopback link says
// it will not open on a phone.
func TestSubscriptionLinkPublicURL(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	body(e.post(t, "setup", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}))
	body(e.post(t, "clients", url.Values{"name": {"phone"}}))
	b := body(e.post(t, "clients/1/sub-new", nil))
	if link := extractLink(t, b); !strings.HasPrefix(link, "http://127.0.0.1:") || !strings.Contains(b, "с телефона она не откроется") {
		t.Fatalf("loopback link %s without the hint", link)
	}

	e.ui.PublicURL = "https://vpn.example.com/"
	_, b = e.get(t, "clients/1")
	sub, _ := e.st.SubPath(context.Background())
	if link := extractLink(t, b); !strings.HasPrefix(link, "https://vpn.example.com"+sub+"c/") || strings.Contains(b, "с телефона она не откроется") {
		t.Fatalf("public link %s", link)
	}
}

func extractLink(t *testing.T, page string) string {
	t.Helper()
	const open = `<textarea class="sublink" readonly hidden>`
	i := strings.Index(page, open)
	if i < 0 {
		t.Fatalf("no subscription link on the page: %s", firstMsg(page))
	}
	rest := page[i+len(open):]
	return strings.TrimSpace(rest[:strings.Index(rest, "<")])
}

// webForkCore is the fork under systemd, with a fallback switch.
type webForkCore struct {
	*fakeCore
	fallback string
}

func (c *webForkCore) Detect(context.Context) awg.CoreInfo {
	return awg.CoreInfo{Userspace: "amneziawg-go 0.0.20250522 (lxstVxnteezy fork)", Fork: true, Systemd: true}
}
func (c *webForkCore) Diag(context.Context) (*awg.Diag, error) {
	return &awg.Diag{Peers: map[string]awg.PeerDiag{}, Fallback: c.fallback}, nil
}
func (c *webForkCore) SavedFallback() string { return c.fallback }
func (c *webForkCore) SetFallback(_ context.Context, target string) error {
	c.fallback = target
	return nil
}

func TestFallbackCard(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	body(e.post(t, "setup", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}))
	if _, b := e.get(t, "server"); !strings.Contains(b, "Ядро без fallback") || strings.Contains(b, "Включить fallback") {
		t.Fatal("official core: no warning, or a switch it cannot use")
	}

	core := &webForkCore{fakeCore: e.core}
	e.p.Core = core
	e.p.Probe = func(_ context.Context, addr string, _ [][]byte) (bool, error) { return addr == "127.0.0.1:443", nil }
	if _, b := e.get(t, "server"); !strings.Contains(b, "Маскировка под QUIC без fallback") || !strings.Contains(b, "Включить fallback") {
		t.Fatal("fork without fallback: no warning or no switch")
	}
	b := body(e.post(t, "server/fallback-on", nil))
	if core.fallback != panel.FallbackH3 || !strings.Contains(b, "Fallback включён") {
		t.Fatalf("fallback-on: core %q", core.fallback)
	}
	if !strings.Contains(b, "отвечает на QUIC как сайт") || !strings.Contains(b, "Выключить fallback") {
		t.Fatal("server page after fallback-on lacks the status or the switch")
	}
	body(e.post(t, "server/fallback-off", nil))
	if core.fallback != "" {
		t.Fatalf("fallback-off: core %q", core.fallback)
	}
	if _, b := e.get(t, "audit"); !strings.Contains(b, "Включение fallback на сайт") {
		t.Fatal("the switch is not in the journal")
	}
}

type listenFakeHost struct {
	fakeHost
	ls []host.Listener
}

func (h *listenFakeHost) Listeners() ([]host.Listener, error) { return h.ls, nil }

func TestNeighboursCard(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	body(e.post(t, "setup", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}))
	if _, b := e.get(t, "server"); strings.Contains(b, "Что ещё слушает") {
		t.Fatal("neighbours card without access to the host")
	}
	e.p.Host = &listenFakeHost{ls: []host.Listener{
		{Proto: "udp", Addr: netip.MustParseAddrPort("0.0.0.0:443"), Process: "amneziawg-go"},
		{Proto: "udp", Addr: netip.MustParseAddrPort("0.0.0.0:51820"), Kernel: true},
		{Proto: "tcp", Addr: netip.MustParseAddrPort("203.0.113.5:8443"), Process: "xray"},
	}}
	_, b := e.get(t, "server")
	for _, want := range []string{"Что ещё слушает на этом IP", "AmneziaWG — этот сервер", "51820/udp", "ядро", "Xray / V2Ray / sing-box", "203.0.113.5", "бан за соседа отключит и AWG"} {
		if !strings.Contains(b, want) {
			t.Errorf("server page lacks %q", want)
		}
	}
}

type webAlerts struct{ sent []panel.Alert }

func (w *webAlerts) Send(_ context.Context, _ panel.AlertSettings, a panel.Alert) error {
	w.sent = append(w.sent, a)
	return nil
}

func TestTrafficJournalAlerts(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	ctx := context.Background()
	body(e.post(t, "setup", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}))
	if _, b := e.get(t, ""); strings.Contains(b, "Трафик сервера") {
		t.Fatal("traffic card without clients")
	}
	body(e.post(t, "clients", url.Values{"name": {"phone"}}))
	if _, b := e.get(t, ""); !strings.Contains(b, "Пока нет данных") {
		t.Fatal("empty traffic not explained")
	}
	c := mustClient(t, e, 1)
	e.st.UpdateStats(ctx, []store.PeerStat{{PublicKey: c.Keys.Public, Rx: 3 << 20, Tx: 50 << 20, LastHandshake: time.Now()}})
	e.st.AddStageChange(ctx, store.StageChange{ClientID: 1, At: time.Now().Add(-time.Hour), Code: "stalled", Level: "bad", Title: "Передача обрывается"})
	e.st.AddStageChange(ctx, store.StageChange{ClientID: 1, At: time.Now(), Code: "ok", Level: "ok", Title: "Соединение работает"})

	_, b := e.get(t, "")
	for _, want := range []string{"Трафик сервера", "53.0 МБ", "Больше всего за 30 дней", "phone", "100 %", `class="b-to"`} {
		if !strings.Contains(b, want) {
			t.Errorf("clients page lacks %q", want)
		}
	}
	_, b = e.get(t, "clients/1")
	for _, want := range []string{"Последние сутки, по часам", "Журнал соединения", "Передача обрывается", "к клиенту 50.0 МБ"} {
		if !strings.Contains(b, want) {
			t.Errorf("client page lacks %q", want)
		}
	}

	rec := &webAlerts{}
	e.p.Alerts = rec
	token := "123456789:AAH" + strings.Repeat("x", 32)
	b = body(e.post(t, "server/alerts", url.Values{"telegram_token": {token}, "telegram_chat": {"-1001"}}))
	if !strings.Contains(b, "Уведомления сохранены") || strings.Contains(b, token) || !strings.Contains(b, "сохранён — оставьте пустым") {
		t.Fatal("alerts not saved, or the token is on the page")
	}
	body(e.post(t, "server/alerts-test", nil))
	if len(rec.sent) != 1 || rec.sent[0].Event != "test" {
		t.Fatalf("test alert: %+v", rec.sent)
	}
	if b := body(e.post(t, "server/alerts", url.Values{"telegram_chat": {"-1001"}, "webhook_url": {"ftp://x"}})); !strings.Contains(b, "адрес вебхука") {
		t.Fatal("bad webhook accepted")
	}
}
