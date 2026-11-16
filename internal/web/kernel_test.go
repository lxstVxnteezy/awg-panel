package web

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// A client on a router gets one short I-packet that fits the kernel
// module; turning it off brings back the full flight. Fork clients do not
// see the option: they build their own Initial.
func TestCompactIPacketsForKernelModule(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	setup := url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"dns": {"1.1.1.1"}, "mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}
	if b := body(e.post(t, "setup", setup)); !strings.Contains(b, "Сервер настроен") {
		t.Fatalf("setup: %s", firstMsg(b))
	}
	e.post(t, "clients", url.Values{"name": {"router"}}).Body.Close()

	_, page := e.get(t, "clients/1")
	if !strings.Contains(page, "clients/1/compact") {
		t.Fatal("no kernel module option on the client page")
	}
	_, conf := e.get(t, "clients/1/config")
	if !strings.Contains(conf, "\nI2 = ") {
		t.Fatal("the default config should carry the full two-datagram flight")
	}

	if b := body(e.post(t, "clients/1/compact", url.Values{"compact": {"on"}})); !strings.Contains(b, "Короткие I-пакеты") {
		t.Fatalf("compact on: %s", firstMsg(b))
	}
	_, conf = e.get(t, "clients/1/config")
	if !strings.Contains(conf, "\nI1 = ") || strings.Contains(conf, "\nI2 = ") {
		t.Fatalf("compact config should have I1 only:\n%s", conf)
	}

	// a reissue keeps the choice
	e.post(t, "clients/1/reissue", url.Values{}).Body.Close()
	if _, conf = e.get(t, "clients/1/config"); strings.Contains(conf, "\nI2 = ") {
		t.Fatal("reissue brought the full flight back")
	}

	e.post(t, "clients/1/compact", url.Values{}).Body.Close()
	if _, conf = e.get(t, "clients/1/config"); !strings.Contains(conf, "\nI2 = ") {
		t.Fatal("turning the option off should bring the full flight back")
	}

	e.post(t, "clients/1/port-rotation", url.Values{"fork": {"on"}}).Body.Close()
	if _, page = e.get(t, "clients/1"); strings.Contains(page, "clients/1/compact") {
		t.Fatal("fork clients build their own Initial and need no compact option")
	}
}

// A database from an older panel keeps its wide H ranges on 3.1: the
// server page says what they cost and the warning goes away after the
// parameters are regenerated.
func TestWideHeaderRangesWarning(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	setup := url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"dns": {"1.1.1.1"}, "mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}
	e.post(t, "setup", setup).Body.Close()
	if _, page := e.get(t, "server"); strings.Contains(page, "Широкие диапазоны") {
		t.Fatal("new parameters should not trigger the warning")
	}

	ctx := context.Background()
	sv, err := e.st.Server(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sv.Obf.H1, sv.Obf.H2, sv.Obf.H3 = "100000000-110000000", "200000000-210000000", "300000000-310000000"
	if err := e.st.SaveServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	if _, page := e.get(t, "server"); !strings.Contains(page, "Широкие диапазоны") || !strings.Contains(page, "0.70 %") {
		t.Fatal("no warning about wide H ranges")
	}

	e.post(t, "server/regenerate", url.Values{}).Body.Close()
	if _, page := e.get(t, "server"); strings.Contains(page, "Широкие диапазоны") {
		t.Fatal("the warning stays after regeneration")
	}
}

// Junk set on the server page reaches client and server configs, survives
// "Сгенерировать заново" and goes back to the default on reset.
func TestJunkSettings(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	setup := url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"dns": {"1.1.1.1"}, "mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}
	e.post(t, "setup", setup).Body.Close()
	e.post(t, "clients", url.Values{"name": {"phone"}}).Body.Close()

	if _, page := e.get(t, "server"); !strings.Contains(page, "server/junk") {
		t.Fatal("no junk form on the server page")
	}
	if _, conf := e.get(t, "clients/1/config"); !strings.Contains(conf, "Jc = 0\n") {
		t.Fatal("default Jc with QUIC Initials should be 0")
	}

	if b := body(e.post(t, "server/junk", url.Values{"jc": {"4"}, "jmin": {"50"}, "jmax": {"300"}})); !strings.Contains(b, "Junk сохранён") {
		t.Fatalf("set junk: %s", firstMsg(b))
	}
	if _, conf := e.get(t, "clients/1/config"); !strings.Contains(conf, "Jc = 4\nJmin = 50\nJmax = 300\n") {
		t.Fatalf("client config lacks the chosen junk:\n%s", conf)
	}
	if !strings.Contains(e.core.conf, "Jc = 4\n") {
		t.Fatal("server config lacks the chosen junk")
	}

	e.post(t, "server/regenerate", url.Values{}).Body.Close()
	if _, conf := e.get(t, "clients/1/config"); !strings.Contains(conf, "Jc = 4\nJmin = 50\nJmax = 300\n") {
		t.Fatal("regeneration dropped the chosen junk")
	}

	if b := body(e.post(t, "server/junk", url.Values{"jc": {"11"}, "jmin": {"50"}, "jmax": {"300"}})); !strings.Contains(b, "Jc должен быть") {
		t.Fatalf("Jc 11 accepted: %s", firstMsg(b))
	}
	if b := body(e.post(t, "server/junk", url.Values{"jc": {"x"}, "jmin": {"50"}, "jmax": {"300"}})); !strings.Contains(b, "целое число") {
		t.Fatalf("Jc x accepted: %s", firstMsg(b))
	}

	if b := body(e.post(t, "server/junk", url.Values{"reset": {"1"}})); !strings.Contains(b, "по умолчанию") {
		t.Fatalf("reset: %s", firstMsg(b))
	}
	if _, conf := e.get(t, "clients/1/config"); !strings.Contains(conf, "Jc = 0\n") {
		t.Fatal("reset did not bring back Jc = 0")
	}
}

// The panel fetches the list of blocked sites, serves it behind a
// client's subscription link and names it in the config of a fork client
// that takes the ready list.
func TestBlockListForForkClients(t *testing.T) {
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("youtube.com\nrutracker.org\n.ua\n"))
	}))
	defer src.Close()
	e := newEnv(t)
	e.ui.PublicURL = "https://vpn.example.com"
	e.login(t)
	setup := url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"dns": {"1.1.1.1"}, "mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}
	e.post(t, "setup", setup).Body.Close()
	e.post(t, "clients", url.Values{"name": {"phone"}}).Body.Close()

	lists := url.Values{"url": {src.URL + "/list"}, "geosite_url": {"-"}, "geoip_url": {"-"}}
	if b := body(e.post(t, "server/blocklist", lists)); !strings.Contains(b, "заблокированное — 2 правил") {
		t.Fatalf("set list: %s", firstMsg(b))
	}
	// not on the fork, not in tunnel-only mode: nothing
	if _, conf := e.get(t, "clients/1/config"); strings.Contains(conf, "list:") {
		t.Fatal("list in the config of an official app")
	}
	e.post(t, "clients/1/port-rotation", url.Values{"fork": {"on"}, "split": {"tunnel"}, "split_preset": {"on"}}).Body.Close()
	if _, conf := e.get(t, "clients/1/config"); strings.Contains(conf, "list:") {
		t.Fatal("list without a subscription link the phone could fetch it from")
	}
	e.post(t, "clients/1/sub-new", url.Values{}).Body.Close()
	c, err := e.st.Client(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	_, conf := e.get(t, "clients/1/config")
	_, after, ok := strings.Cut(conf, "list:https://vpn.example.com")
	listPath, _, _ := strings.Cut(after, "\n")
	if !ok || !strings.HasSuffix(listPath, "/c/"+c.SubToken+"/blocked.lst") {
		t.Fatalf("config lacks the list behind the subscription link:\n%s", conf)
	}

	// the list behind the link, without a panel login
	anon := &http.Client{}
	res, err := anon.Get(e.srv.URL + listPath)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(got) != "rutracker.org\nyoutube.com\n" {
		t.Fatalf("list: %d %q", res.StatusCode, got)
	}
	// the direct list is empty with geosite/geoip off; other names are not lists
	for _, name := range []string{"direct.lst", "anything.lst"} {
		res, _ = anon.Get(e.srv.URL + strings.Replace(listPath, "blocked.lst", name, 1))
		res.Body.Close()
		if res.StatusCode != 404 {
			t.Fatalf("%s: %d, want 404", name, res.StatusCode)
		}
	}
	res, _ = anon.Get(e.srv.URL + strings.Replace(listPath, c.SubToken, "wrong-token", 1))
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatalf("list with a wrong token: %d", res.StatusCode)
	}
}

// The debug archive holds what a developer needs and no keys.
func TestDebugArchive(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	setup := url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"dns": {"1.1.1.1"}, "mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}
	e.post(t, "setup", setup).Body.Close()
	e.post(t, "clients", url.Values{"name": {"phone"}}).Body.Close()
	c, _ := e.st.Client(context.Background(), 1)
	if _, page := e.get(t, "server"); !strings.Contains(page, "server/debug.zip") {
		t.Fatal("no debug archive on the server page")
	}

	res, raw := e.get(t, "server/debug.zip")
	if res.StatusCode != 200 {
		t.Fatalf("debug.zip: %d", res.StatusCode)
	}
	zr, err := zip.NewReader(bytes.NewReader([]byte(raw)), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	sv, _ := e.st.Server(context.Background())
	files := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		files[f.Name] = string(b)
		for _, secret := range []string{sv.Keys.Private, c.Keys.Private, c.PSK, sv.Obf.HeaderProtectionKey} {
			if secret != "" && strings.Contains(string(b), secret) {
				t.Fatalf("%s leaks a key", f.Name)
			}
		}
	}
	for _, name := range []string{"README.txt", "server.conf", "settings.json", "clients.txt"} {
		if files[name] == "" {
			t.Errorf("%s missing from the archive (have %v)", name, len(files))
		}
	}
	if !strings.Contains(files["clients.txt"], "phone") || !strings.Contains(files["server.conf"], "PrivateKey = <скрыт>") {
		t.Fatalf("clients or masked server config missing:\n%s\n%s", files["clients.txt"], files["server.conf"])
	}
	if _, audit := e.get(t, "audit"); !strings.Contains(audit, "Скачивание отладочного архива") {
		t.Fatal("archive download not in the audit log")
	}
}
