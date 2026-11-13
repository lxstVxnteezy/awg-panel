package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

// flashRoundTrip sets f as a browser would receive it and reads it back.
func flashRoundTrip(t *testing.T, s *Server, f flash) (flash, *http.Cookie) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.setFlash(rec, f)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies: %v", cookies)
	}
	c := cookies[0]
	// what browsers enforce: name plus value at most 4096 bytes, or the
	// cookie is dropped and the message with it
	if n := len(c.Name) + len(c.Value); n > 4096 {
		t.Fatalf("flash cookie is %d bytes: browsers drop it and the message is lost", n)
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(c)
	return s.takeFlash(httptest.NewRecorder(), req), c
}

func TestLongErrorStillReachesThePage(t *testing.T) {
	e := newEnv(t)
	// what a core that rejects the config produces: the panel's sentence
	// plus the whole output of awg-quick, twice when the rollback fails too
	out := strings.Repeat("[#] iptables -I FORWARD -i awg0 -j ACCEPT; iptables -t nat -I POSTROUTING -s 10.66.66.0/24 -o \"$(ip -4 route show default)\" -j MASQUERADE <&>\n", 40)
	long := "ядро не приняло новую конфигурацию, изменения отменены: awg-quick up awg0: exit status 1: " + out +
		". Поднять VPN с прежней конфигурацией тоже не удалось, сейчас он выключен: " + out
	got, _ := flashRoundTrip(t, e.ui, flash{Err: long})
	if got.Err == "" {
		t.Fatal("the error was lost")
	}
	if !utf8.ValidString(got.Err) {
		t.Fatalf("cut in the middle of a character: %q", got.Err[len(got.Err)-8:])
	}
	if !strings.HasSuffix(got.Err, "…") || !strings.HasPrefix(long, strings.TrimSuffix(got.Err, "…")) {
		t.Fatalf("not the beginning of the error with a mark: %q", got.Err)
	}
	if !strings.HasPrefix(got.Err, "ядро не приняло новую конфигурацию, изменения отменены: awg-quick up awg0: exit status 1: [#] iptables") {
		t.Fatalf("too little is left: %q", got.Err)
	}

	// Cyrillic only: two bytes per character
	got, _ = flashRoundTrip(t, e.ui, flash{Err: strings.Repeat("ошибка ядра ", 2000)})
	if !utf8.ValidString(got.Err) || !strings.HasPrefix(got.Err, "ошибка ядра ошибка ядра") || !strings.HasSuffix(got.Err, "…") {
		t.Fatalf("cyrillic error: %q", got.Err)
	}
}

func TestFlashKeepsShortMessagesAndShortensTheLongest(t *testing.T) {
	e := newEnv(t)
	f := flash{OK: "Настройки сохранены.", Err: "ошибка", Warns: []string{"первое", "второе"}}
	got, _ := flashRoundTrip(t, e.ui, f)
	if got.OK != f.OK || got.Err != f.Err || strings.Join(got.Warns, "|") != "первое|второе" {
		t.Fatalf("a short flash changed: %+v", got)
	}

	// one long warning next to a short error: the error survives whole
	orig := []string{"короткое", strings.Repeat("длинное предупреждение ", 1000)}
	f = flash{Err: "важная ошибка", Warns: orig}
	got, _ = flashRoundTrip(t, e.ui, f)
	if got.Err != "важная ошибка" || len(got.Warns) != 2 || got.Warns[0] != "короткое" || !strings.HasSuffix(got.Warns[1], "…") {
		t.Fatalf("%+v", got)
	}
	if f.Warns[1] != orig[1] || len(orig[1]) < 10000 {
		t.Fatal("fitFlash changed the caller's slice")
	}

	// very many small warnings: the cookie still fits
	many := make([]string, 3000)
	for i := range many {
		many[i] = "x"
	}
	got, _ = flashRoundTrip(t, e.ui, flash{Err: "e", Warns: many})
	if got.Err != "e" || len(got.Warns) == 0 {
		t.Fatalf("many warnings: err %q, %d warnings", got.Err, len(got.Warns))
	}
}

// rejectingCore fails every restart with a long tool output.
type rejectingCore struct {
	*fakeCore
	out string
}

func (c *rejectingCore) Restart(ctx context.Context) error { return errors.New(c.out) }

// End to end: the core rejects a change with a long output, and the page
// the browser lands on shows the error.
func TestRejectedChangeShowsItsErrorHoweverLong(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	body(e.post(t, "setup", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"},
		"subnet": {"10.66.66.0/24"}, "dns": {"1.1.1.1"}, "mtu": {"1280"}, "level": {"3.1"}}))
	if !e.core.up {
		t.Fatal("setup did not bring the interface up")
	}
	e.p.Core = &rejectingCore{fakeCore: e.core, out: "awg-quick up awg0: exit status 1: " +
		strings.Repeat("[#] ip link add awg0 type amneziawg; строка не распознана\n", 200)}
	// stop at the redirect, as a browser sees it: Go's cookie jar keeps a
	// cookie of any size, a browser drops one over 4096 bytes
	e.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res := e.post(t, "server/regenerate", url.Values{})
	res.Body.Close()
	e.c.CheckRedirect = nil
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", res.StatusCode)
	}
	found := false
	for _, c := range res.Cookies() {
		if c.Name != flashCookie {
			continue
		}
		found = true
		if n := len(c.Name) + len(c.Value); n > 4096 {
			t.Fatalf("flash cookie is %d bytes: a browser drops it, and the page shows no error", n)
		}
	}
	if !found {
		t.Fatal("no flash cookie on the redirect")
	}
	_, page := e.get(t, "server")
	if !strings.Contains(page, "ядро не приняло новую конфигурацию") || !strings.Contains(page, "awg-quick up awg0: exit status 1") {
		t.Fatal("the page after a rejected change does not show the error")
	}
}

// The pages show the interface the panel drives (panel.json), and setup
// saves it, whatever the form sends.
func TestPagesShowTheConfiguredInterface(t *testing.T) {
	e := newEnv(t)
	e.p.Interface = "awg7"
	e.login(t)
	if _, page := e.get(t, "setup"); !strings.Contains(page, `name="interface" value="awg7"`) {
		t.Fatal("the setup form does not carry the configured interface")
	}
	body(e.post(t, "setup", url.Values{"interface": {"awg0"}, "endpoint": {"vpn.example.com"}, "listen_port": {"443"},
		"subnet": {"10.66.66.0/24"}, "dns": {"1.1.1.1"}, "mtu": {"1280"}, "level": {"3.1"}}))
	sv, err := e.st.Server(context.Background())
	if err != nil || sv.Interface != "awg7" {
		t.Fatalf("saved interface %q, %v", sv.Interface, err)
	}
	// a database that remembers another name
	sv.Interface = "awg0"
	if err := e.st.SaveServer(context.Background(), sv); err != nil {
		t.Fatal(err)
	}
	if _, page := e.get(t, "server"); !strings.Contains(page, "<b>awg7</b>") || strings.Contains(page, "<b>awg0</b>") {
		t.Fatal("the server page shows the wrong interface")
	}
	if _, page := e.get(t, ""); !strings.Contains(page, `<dd class="mono">awg7</dd>`) {
		t.Fatal("the clients page shows the wrong interface")
	}
}
