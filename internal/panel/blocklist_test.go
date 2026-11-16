package panel

import (
	"strings"
	"testing"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

func TestParseBlockList(t *testing.T) {
	names, err := parseBlockList(strings.NewReader(`# blocked
.ua
youtube.com
YOUTUBE.com
  .Instagram.COM  # note
0.0.0.0 tracker.example
*.discord.gg
not a domain
bad_name.example
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(names, " "); got != "youtube.com instagram.com tracker.example discord.gg" {
		t.Fatalf("got %q", got)
	}
}

func TestWithBlockList(t *testing.T) {
	conf := "[Interface]\nTunnelDomains = preset:blocked, example.org\nPortRotation = 120-300\n"
	fork := store.Client{PortRotation: "120-300", TunnelDomains: "preset:blocked, example.org"}
	b := BlockList{Names: []string{"youtube.com"}}
	got := WithBlockList(conf, fork, "https://vpn.example.com/c/t/blocked.lst", b)
	if !strings.Contains(got, "TunnelDomains = preset:blocked, example.org, list:https://vpn.example.com/c/t/blocked.lst\n") {
		t.Fatalf("list not added:\n%s", got)
	}
	for name, c := range map[string]struct {
		c   store.Client
		url string
		b   BlockList
	}{
		"official app":  {store.Client{TunnelDomains: "preset:blocked"}, "https://x/l", b},
		"own list only": {store.Client{PortRotation: "1", TunnelDomains: "example.org"}, "https://x/l", b},
		"no link":       {fork, "", b},
		"nothing yet":   {fork, "https://x/l", BlockList{}},
	} {
		if WithBlockList(conf, c.c, c.url, c.b) != conf {
			t.Errorf("%s: config changed", name)
		}
	}
}
