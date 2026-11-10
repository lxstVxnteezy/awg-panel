package panel

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/tlsutil"
)

// AddressCheck says whether clients reach this server through its
// address, and how hard a move to a new IP would be.
type AddressCheck struct {
	Level string // ok, warn
	Text  string
}

// Resolver looks up IPv4 addresses of a host name.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

func defaultResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
}

func localAddrs() []netip.Addr {
	var out []netip.Addr
	for _, ip := range tlsutil.LocalAddresses() {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out
}

func joinAddrs(as []netip.Addr) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

// CheckAddresses checks the endpoint and, when it is a different domain,
// the SNI of the I-packets against the server's own addresses.
func CheckAddresses(ctx context.Context, resolve Resolver, local []netip.Addr, endpoint, sni string, withIPackets bool) []AddressCheck {
	isLocal := func(as []netip.Addr) bool {
		for _, a := range as {
			if slices.Contains(local, a) {
				return true
			}
		}
		return false
	}
	var out []AddressCheck
	if a, err := netip.ParseAddr(endpoint); err == nil {
		out = append(out, AddressCheck{Level: "warn", Text: fmt.Sprintf(
			"Адрес сервера — IP (%s). Если его заблокируют, всем клиентам придётся заново импортировать конфиг. "+
				"С доменом достаточно направить его A-запись на новый IP: клиенты подключатся после переподключения туннеля.", a)})
	} else if addrs, err := resolve(ctx, endpoint); err != nil || len(addrs) == 0 {
		out = append(out, AddressCheck{Level: "warn", Text: fmt.Sprintf(
			"Домен %s сейчас не разрешается в IPv4-адрес: клиенты не смогут подключиться. Проверьте A-запись.", endpoint)})
	} else if isLocal(addrs) {
		out = append(out, AddressCheck{Level: "ok", Text: fmt.Sprintf("%s → %s — это этот сервер.", endpoint, joinAddrs(addrs))})
	} else {
		out = append(out, AddressCheck{Level: "warn", Text: fmt.Sprintf(
			"%s указывает на %s, а адреса этого сервера: %s. Если сервер за NAT (публичный IP не виден на интерфейсе), это нормально. "+
				"Иначе клиенты подключаются не сюда: после переезда обновите A-запись.", endpoint, joinAddrs(addrs), joinAddrs(nonLoopback(local)))})
	}
	if !withIPackets || sni == "" || strings.EqualFold(sni, endpoint) {
		return out
	}
	if addrs, err := resolve(ctx, sni); err == nil && isLocal(addrs) {
		out = append(out, AddressCheck{Level: "ok", Text: fmt.Sprintf("SNI маскировки %s тоже указывает на этот сервер.", sni)})
	} else {
		out = append(out, AddressCheck{Level: "warn", Text: fmt.Sprintf(
			"SNI маскировки %s указывает не на этот сервер: DPI может сравнить домен в QUIC Initial с IP назначения. "+
				"Лучше свой домен с A-записью на сервер.", sni)})
	}
	return out
}

func nonLoopback(as []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range as {
		if !a.IsLoopback() {
			out = append(out, a)
		}
	}
	return out
}

// CheckServerAddresses runs CheckAddresses for the configured server.
func (p *Panel) CheckServerAddresses(ctx context.Context) []AddressCheck {
	sv, err := p.Store.Server(ctx)
	if err != nil {
		return nil
	}
	resolve := p.Resolve
	if resolve == nil {
		resolve = defaultResolver
	}
	local := p.LocalAddrs
	if local == nil {
		local = localAddrs()
	}
	return CheckAddresses(ctx, resolve, local, sv.Endpoint, sv.SNI, sv.Obf.Level.HasIPackets())
}
