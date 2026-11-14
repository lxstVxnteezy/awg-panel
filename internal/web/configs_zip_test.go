package web

import (
	"archive/zip"
	"bytes"
	"io"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// The client list shows totals and offers every enabled client's config
// in one archive; colliding names stay apart and disabled clients are left
// out.
func TestConfigsZipAndTotals(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	setup := url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"443"}, "subnet": {"10.66.66.0/24"},
		"dns": {"1.1.1.1"}, "mtu": {"1280"}, "level": {"3.1"}, "interface": {"awg0"}}
	if b := body(e.post(t, "setup", setup)); !strings.Contains(b, "Сервер настроен") {
		t.Fatalf("setup: %s", firstMsg(b))
	}
	for _, name := range []string{"myphone", "my phone", "laptop"} {
		e.post(t, "clients", url.Values{"name": {name}}).Body.Close()
	}
	e.post(t, "clients/3/disable", url.Values{}).Body.Close()

	_, page := e.get(t, "")
	if !strings.Contains(page, "Онлайн <b>0</b> из 2") || !strings.Contains(page, "clients/configs.zip") {
		t.Fatal("no totals line or archive link on the client list")
	}

	res, raw := e.get(t, "clients/configs.zip")
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("archive: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	zr, err := zip.NewReader(bytes.NewReader([]byte(raw)), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		conf, _ := io.ReadAll(rc)
		rc.Close()
		if !strings.Contains(string(conf), "PrivateKey = ") {
			t.Fatalf("%s is not a client config", f.Name)
		}
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "myphone-2.conf,myphone.conf" {
		t.Fatalf("archive holds %v, want myphone.conf and myphone-2.conf", names)
	}

	_, audit := e.get(t, "audit")
	if !strings.Contains(audit, "Скачивание всех конфигов архивом") {
		t.Fatal("archive download not in the audit log")
	}
}
