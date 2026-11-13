package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaddyfile(t *testing.T) {
	o := caddyOptions{Domain: "VPN.Example.com.", SiteRoot: "/var/www/awg-site", SubPath: "/Ab3dE9xYz/",
		Panel: "127.0.0.1:24567", H3: fallbackH3, Email: "admin@example.com"}
	out, err := caddyfile(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"https://vpn.example.com {",
		"https://vpn.example.com:8443 {",
		"bind 127.0.0.1",
		"protocols h1 h2", // UDP 443 stays free for AWG
		"servers 127.0.0.1:8443 {\n\t\tprotocols h3",
		"handle /Ab3dE9xYz/* {",
		"reverse_proxy 127.0.0.1:24567\n",
		"root * /var/www/awg-site",
		`header Alt-Svc ` + "`" + `h3=":443"; ma=86400` + "`",
		"email admin@example.com",
		"auto_https disable_redirects", // the automatic one went to :8443
		"http://vpn.example.com {\n\tredir https://{host}{uri} 308",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Caddyfile lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "tls_insecure_skip_verify") {
		t.Error("plain HTTP panel proxied as HTTPS")
	}

	// a public panel with its self-signed certificate, no fork fallback
	o.Panel, o.PanelTLS, o.H3, o.Email = ":31000", true, "", ""
	out, err = caddyfile(o)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "reverse_proxy https://127.0.0.1:31000 {") || !strings.Contains(out, "tls_insecure_skip_verify") ||
		strings.Contains(out, "8443") || strings.Contains(out, "Alt-Svc") || strings.Contains(out, "email") {
		t.Errorf("TLS panel without HTTP/3:\n%s", out)
	}

	for name, bad := range map[string]func(*caddyOptions){
		"IP domain":     func(o *caddyOptions) { o.Domain = "203.0.113.5" },
		"URL domain":    func(o *caddyOptions) { o.Domain = "https://vpn.example.com/" },
		"injected site": func(o *caddyOptions) { o.SiteRoot = "/var/www\n}\n:80 {" },
		"relative site": func(o *caddyOptions) { o.SiteRoot = "www" },
		"bad sub path":  func(o *caddyOptions) { o.SubPath = "/x" },
		"public h3":     func(o *caddyOptions) { o.H3 = "0.0.0.0:8443" },
		"h3 on 443":     func(o *caddyOptions) { o.H3 = "127.0.0.1:443" },
		"bad email":     func(o *caddyOptions) { o.Email = "x y" },
		"no panel port": func(o *caddyOptions) { o.Panel = "127.0.0.1" },
	} {
		o := caddyOptions{Domain: "vpn.example.com", SiteRoot: "/var/www/awg-site", SubPath: "/Ab3dE9xYz/", Panel: "127.0.0.1:24567", H3: fallbackH3}
		bad(&o)
		if _, err := caddyfile(o); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// With caddy installed, the generated config must adapt to the intended
// listeners: TCP 443 for h1/h2 and HTTP/3 on loopback only.
func TestCaddyfileAdapts(t *testing.T) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Skip("caddy not installed")
	}
	out, err := caddyfile(caddyOptions{Domain: "vpn.example.com", SiteRoot: "/var/www/awg-site", SubPath: "/Ab3dE9xYz/",
		Panel: "127.0.0.1:24567", H3: fallbackH3})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "Caddyfile")
	os.WriteFile(path, []byte(out), 0o644)
	cmd := exec.Command(bin, "adapt", "--config", path, "--validate")
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "XDG_CONFIG_HOME="+t.TempDir())
	js, err := cmd.Output()
	if err != nil {
		t.Fatalf("caddy adapt: %v\n%s", err, out)
	}
	for _, want := range []string{`"listen":["127.0.0.1:8443"]`, `"protocols":["h3"]`, `"listen":[":443"]`, `"protocols":["h1","h2"]`} {
		if !strings.Contains(string(js), want) {
			t.Errorf("adapted config lacks %s:\n%s", want, js)
		}
	}
}
