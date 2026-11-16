package panel

import (
	"strings"
	"testing"

	"github.com/lxstVxnteezy/awg-panel/internal/geodat"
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
	b := BlockList{Names: []string{"youtube.com"}, Nets: []string{"1.2.3.0/24", "5.6.7.8/32"}, Direct: []string{"vk.com"}, DirectNets: []string{"5.255.255.0/24"}}
	base := "https://vpn.example.com/c/t"

	tunnel := store.Client{PortRotation: "120-300", TunnelDomains: "preset:blocked, example.org"}
	got := WithBlockList("[Interface]\nTunnelDomains = preset:blocked, example.org\n", tunnel, base, b)
	if !strings.Contains(got, "TunnelDomains = preset:blocked, example.org, list:"+base+"/blocked.lst\nTunnelNetworks = 1.2.3.0/24, 5.6.7.8/32\n") {
		t.Fatalf("tunnel mode:\n%s", got)
	}
	got = WithBlockList("TunnelDomains = preset:blocked\nTunnelNetworks = 9.9.9.0/24\n", tunnel, base, b)
	if !strings.Contains(got, "TunnelNetworks = 9.9.9.0/24, 1.2.3.0/24, 5.6.7.8/32\n") {
		t.Fatalf("own networks + list networks:\n%s", got)
	}

	direct := store.Client{PortRotation: "120-300", DirectDomains: "preset:ru"}
	got = WithBlockList("DirectDomains = preset:ru\n", direct, base, b)
	if got != "DirectDomains = preset:ru, list:"+base+"/direct.lst\n" {
		t.Fatalf("direct mode:\n%s", got)
	}

	conf := "TunnelDomains = preset:blocked\n"
	for name, c := range map[string]struct {
		c    store.Client
		base string
		b    BlockList
	}{
		"official app":  {store.Client{TunnelDomains: "preset:blocked"}, base, b},
		"own list only": {store.Client{PortRotation: "1", TunnelDomains: "example.org"}, base, b},
		"no link":       {tunnel, "", b},
		"nothing yet":   {tunnel, base, BlockList{}},
	} {
		if WithBlockList(conf, c.c, c.base, c.b) != conf {
			t.Errorf("%s: config changed", name)
		}
	}
}

// geosite rules the client would refuse are dropped on the panel.
func TestSiteRule(t *testing.T) {
	for in, want := range map[geodat.Rule]string{
		{Type: geodat.Root, Value: "YouTube.com"}:    "youtube.com",
		{Type: geodat.Root, Value: "ru"}:             "",
		{Type: geodat.Full, Value: "t.co"}:           "full:t.co",
		{Type: geodat.Keyword, Value: "vk"}:          "",
		{Type: geodat.Keyword, Value: "googlevideo"}: "keyword:googlevideo",
		{Type: geodat.Regex, Value: `^a\.b$`}:        `regexp:^a\.b$`,
	} {
		if got := siteRule(in); got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}
