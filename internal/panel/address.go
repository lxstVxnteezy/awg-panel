package panel

import (
	"context"
	"errors"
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

// ruDNS is Yandex DNS: what clients in Russia (and their providers'
// resolvers) are likely to get, which can differ from what the server's
// own resolver says: a stale record after a move, or a spoofed answer.
const ruDNS = "77.88.8.8:53"

var ruResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ruDNS)
	},
}

func russianResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := ruResolver.LookupNetIP(ctx, "ip4", host)
	for i, a := range addrs {
		addrs[i] = a.Unmap()
	}
	return addrs, err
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
// the SNI of the I-packets against the server's own addresses. With
// resolveRU it also asks a Russian resolver about every domain.
func CheckAddresses(ctx context.Context, resolve, resolveRU Resolver, local []netip.Addr, endpoint, sni string, withIPackets bool) []AddressCheck {
	isLocal := func(as []netip.Addr) bool {
		for _, a := range as {
			if slices.Contains(local, a) {
				return true
			}
		}
		return false
	}
	var out []AddressCheck
	// checkRU compares what clients in Russia get for host with what the
	// server's resolver said (main). A lookup that fails for another
	// reason than "no such domain" says nothing and is left out.
	checkRU := func(host string, main []netip.Addr) {
		if resolveRU == nil {
			return
		}
		addrs, err := resolveRU(ctx, host)
		var dnsErr *net.DNSError
		switch {
		case err == nil && len(addrs) > 0 && (isLocal(addrs) || sameAddrs(addrs, main)):
			out = append(out, AddressCheck{Level: "ok", Text: fmt.Sprintf(
				"Российский DNS (%s) отвечает так же: %s → %s.", strings.TrimSuffix(ruDNS, ":53"), host, joinAddrs(addrs))})
		case err == nil && len(addrs) > 0:
			out = append(out, AddressCheck{Level: "warn", Text: fmt.Sprintf(
				"Российский DNS (%s) отвечает %s → %s, а не адрес этого сервера. Клиенты в России получат то же. "+
					"Обычно это старая запись в кэше: после смены A-записи подождите, пока истечёт TTL. Если не проходит — проверьте A-запись у DNS-хостинга домена.",
				strings.TrimSuffix(ruDNS, ":53"), host, joinAddrs(addrs))})
		case err == nil || errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			out = append(out, AddressCheck{Level: "warn", Text: fmt.Sprintf(
				"Российский DNS (%s) не знает %s: клиенты в России с DNS провайдера или Яндекса могут не найти сервер.",
				strings.TrimSuffix(ruDNS, ":53"), host)})
		}
	}
	if a, err := netip.ParseAddr(endpoint); err == nil {
		out = append(out, AddressCheck{Level: "warn", Text: fmt.Sprintf(
			"Адрес сервера — IP (%s). Если его заблокируют, всем клиентам придётся заново импортировать конфиг. "+
				"С доменом достаточно направить его A-запись на новый IP: клиенты подключатся после переподключения туннеля.", a)})
	} else if addrs, err := resolve(ctx, endpoint); err != nil || len(addrs) == 0 {
		out = append(out, AddressCheck{Level: "warn", Text: fmt.Sprintf(
			"Домен %s сейчас не разрешается в IPv4-адрес: клиенты не смогут подключиться. Проверьте A-запись.", endpoint)})
	} else if isLocal(addrs) {
		out = append(out, AddressCheck{Level: "ok", Text: fmt.Sprintf("%s → %s — это этот сервер.", endpoint, joinAddrs(addrs))})
		checkRU(endpoint, addrs)
	} else {
		out = append(out, AddressCheck{Level: "warn", Text: fmt.Sprintf(
			"%s указывает на %s, а адреса этого сервера: %s. Если сервер за NAT (публичный IP не виден на интерфейсе), это нормально. "+
				"Иначе клиенты подключаются не сюда: после переезда обновите A-запись.", endpoint, joinAddrs(addrs), joinAddrs(nonLoopback(local)))})
		checkRU(endpoint, addrs)
	}
	if !withIPackets || strings.EqualFold(sni, endpoint) {
		return out
	}
	if sni == "" {
		out = append(out, AddressCheck{Level: "warn", Text: noSNIWarning})
		return out
	}
	if addrs, err := resolve(ctx, sni); err == nil && isLocal(addrs) {
		out = append(out, AddressCheck{Level: "ok", Text: fmt.Sprintf("SNI маскировки %s тоже указывает на этот сервер.", sni)})
		checkRU(sni, addrs)
	} else {
		out = append(out, AddressCheck{Level: "warn", Text: fmt.Sprintf(
			"SNI маскировки %s указывает не на этот сервер: DPI может сравнить домен в QUIC Initial с IP назначения. "+
				"Укажите свой домен с A-записью на сервер или очистите поле SNI: с IP-адресом сервера I-пакеты пойдут без SNI.", sni)})
	}
	return out
}

// noSNIWarning explains why QUIC Initials without SNI are the weak mode.
const noSNIWarning = "I-пакеты маскировки идут без SNI. Это слабое место: браузеры почти никогда не ходят по HTTP/3 " +
	"на голый IP-адрес — HTTP/3 включается для домена, — поэтому QUIC без SNI к адресу хостинга редок и заметен " +
	"для анализа трафика по поведению. Заведите свой домен с A-записью на этот сервер и укажите его как адрес " +
	"сервера (install.sh --domain поднимет на нём и сайт): I-пакеты получат этот SNI."

// sameAddrs reports whether a and b hold the same addresses in any order.
func sameAddrs(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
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
	resolveRU := p.ResolveRU
	if resolveRU == nil {
		resolveRU = russianResolver
	}
	local := p.LocalAddrs
	if local == nil {
		local = localAddrs()
	}
	return CheckAddresses(ctx, resolve, resolveRU, local, sv.Endpoint, sv.SNI, sv.Obf.Level.HasIPackets())
}
