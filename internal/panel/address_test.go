package panel

import (
	"context"
	"errors"
	"net"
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
		return CheckAddresses(ctx, resolve, nil, local, endpoint, sni, ipk)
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
	// IP endpoint and no SNI: the I-packets go without one
	if c := one("203.0.113.5", "", true); len(c) != 2 || c[1].Level != "warn" || !strings.Contains(c[1].Text, "без SNI") || !strings.Contains(c[1].Text, "--domain") {
		t.Fatalf("IP endpoint, no SNI: %+v", c)
	}
	if c := one("203.0.113.5", "yandex.ru", true); !strings.Contains(c[1].Text, "очистите поле SNI") {
		t.Fatalf("borrowed SNI without the way out: %+v", c)
	}
}

// What clients in Russia get from a Russian resolver: the same address,
// a stale one, none, or no answer at all (left out).
func TestCheckAddressesRussianDNS(t *testing.T) {
	ctx := context.Background()
	here := []netip.Addr{netip.MustParseAddr("203.0.113.5")}
	resolve := func(context.Context, string) ([]netip.Addr, error) { return here, nil }
	local := append([]netip.Addr{netip.MustParseAddr("127.0.0.1")}, here...)
	ru := map[string]func() ([]netip.Addr, error){
		"same.example.com":  func() ([]netip.Addr, error) { return here, nil },
		"stale.example.com": func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil },
		"gone.example.com":  func() ([]netip.Addr, error) { return nil, &net.DNSError{Err: "no such host", IsNotFound: true} },
		"down.example.com":  func() ([]netip.Addr, error) { return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true} },
	}
	resolveRU := func(_ context.Context, host string) ([]netip.Addr, error) { return ru[host]() }
	one := func(endpoint string) []AddressCheck {
		return CheckAddresses(ctx, resolve, resolveRU, local, endpoint, endpoint, true)
	}
	if c := one("same.example.com"); len(c) != 2 || c[1].Level != "ok" || !strings.Contains(c[1].Text, "77.88.8.8") {
		t.Fatalf("same answer: %+v", c)
	}
	if c := one("stale.example.com"); len(c) != 2 || c[1].Level != "warn" || !strings.Contains(c[1].Text, "198.51.100.7") || !strings.Contains(c[1].Text, "TTL") {
		t.Fatalf("stale answer: %+v", c)
	}
	if c := one("gone.example.com"); len(c) != 2 || c[1].Level != "warn" || !strings.Contains(c[1].Text, "не знает") {
		t.Fatalf("NXDOMAIN: %+v", c)
	}
	if c := one("down.example.com"); len(c) != 1 {
		t.Fatalf("an unreachable resolver reported: %+v", c)
	}

	// a separate SNI domain is asked about too
	c := CheckAddresses(ctx, resolve, resolveRU, local, "same.example.com", "stale.example.com", true)
	if len(c) != 4 || c[3].Level != "warn" || !strings.Contains(c[3].Text, "stale.example.com") {
		t.Fatalf("SNI domain: %+v", c)
	}
}
