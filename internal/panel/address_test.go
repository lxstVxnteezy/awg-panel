package panel

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestCheckAddresses(t *testing.T) {
	ctx := context.Background()
	dns := map[string][]netip.Addr{
		"vpn.example.com": {netip.MustParseAddr("203.0.113.5")},
		"old.example.com": {netip.MustParseAddr("198.51.100.7")},
		"yandex.ru":       {netip.MustParseAddr("77.88.55.88")},
	}
	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		if a, ok := dns[host]; ok {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
	local := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.5")}

	one := func(endpoint, sni string, ipk bool) []AddressCheck {
		return CheckAddresses(ctx, resolve, local, endpoint, sni, ipk)
	}
	if c := one("vpn.example.com", "vpn.example.com", true); len(c) != 1 || c[0].Level != "ok" || !strings.Contains(c[0].Text, "этот сервер") {
		t.Fatalf("own domain: %+v", c)
	}
	if c := one("203.0.113.5", "yandex.ru", true); len(c) != 2 || c[0].Level != "warn" || !strings.Contains(c[0].Text, "заново импортировать") ||
		c[1].Level != "warn" || !strings.Contains(c[1].Text, "SNI маскировки yandex.ru") {
		t.Fatalf("IP endpoint, foreign SNI: %+v", c)
	}
	if c := one("old.example.com", "", false); c[0].Level != "warn" || !strings.Contains(c[0].Text, "198.51.100.7") || strings.Contains(c[0].Text, "127.0.0.1") {
		t.Fatalf("domain elsewhere: %+v", c)
	}
	if c := one("gone.example.com", "", false); c[0].Level != "warn" || !strings.Contains(c[0].Text, "не разрешается") {
		t.Fatalf("unresolvable: %+v", c)
	}
	// without I-packets the SNI does not matter
	if c := one("vpn.example.com", "yandex.ru", false); len(c) != 1 {
		t.Fatalf("SNI checked without I-packets: %+v", c)
	}
}
