package panel

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/lxstVxnteezy/awg-panel/internal/host"
)

// ListenerSource lists the sockets that listen on the server's outside
// addresses (host.Host does).
type ListenerSource interface {
	Listeners() ([]host.Listener, error)
}

// the real host can list its sockets
var _ ListenerSource = (*host.Host)(nil)

// Neighbour is one service reachable on this server's IP.
type Neighbour struct {
	Proto   string
	Port    int
	Addrs   []string // listening addresses: 0.0.0.0, ::, a specific one
	Process string   // "" for a kernel socket
	Level   string   // ok, info, warn, bad
	What    string   // what it is
	Note    string   // why it matters, for warn and bad
}

// A ban of the server's IP for one protocol takes everything on that IP
// with it, AWG included. These are what DPI in Russia is known to
// recognise or what plainly announces a VPN or proxy.
var knownNeighbours = []struct {
	names []string
	level string
	what  string
	note  string
}{
	{[]string{"xray", "v2ray", "sing-box", "xray-linux-amd6", "xray-linux-arm6"}, "warn", "Xray / V2Ray / sing-box",
		"VLESS по TCP с Reality и чужим SNI ТСПУ распознаёт: домен в ClientHello не указывает на этот IP. Бан IP за него уносит и AWG. " +
			"Если нужен VLESS — на отдельном IP или со своим доменом этого сервера и настоящим сертификатом."},
	{[]string{"openvpn"}, "bad", "OpenVPN", "OpenVPN DPI узнаёт по первым пакетам; бан IP за него уносит и AWG. Уберите его с этого IP."},
	{[]string{"ss-server", "ssserver", "ss-manager", "outline-ss-serv", "shadowsocks"}, "warn", "Shadowsocks",
		"Shadowsocks выдаёт себя случайными по виду первыми пакетами без рукопожатия; бан IP за него уносит и AWG."},
	{[]string{"hysteria", "hysteria2", "tuic-server", "trojan", "trojan-go", "naive", "juicity-server"}, "warn", "прокси-сервер",
		"Отдельный прокси на том же IP: если его распознают, бан IP уносит и AWG. Надёжнее — отдельный IP."},
	{[]string{"mtg", "mtproto-proxy", "telemt"}, "warn", "MTProto-прокси Telegram",
		"Прокси Telegram в России ищут отдельно; бан IP за него уносит и AWG."},
	{[]string{"danted", "sockd", "3proxy", "squid", "tinyproxy", "microsocks"}, "warn", "открытый прокси (SOCKS/HTTP)",
		"Открытый прокси находят сканеры, а ТСПУ — по протоколу; бан IP уносит и AWG."},
	{[]string{"sshd", "dropbear"}, "ok", "SSH", ""},
	{[]string{"systemd-network", "dhclient", "dhcpcd", "chronyd", "ntpd", "systemd-timesyn", "systemd-resolve", "avahi-daemon"}, "info", "служба системы", ""},
}

// Neighbours describes what else listens on this server's IP besides the
// VPN port and the cover site, with a warning for what gets an IP banned.
func (p *Panel) Neighbours(ctx context.Context) ([]Neighbour, []AddressCheck) {
	src, ok := p.Host.(ListenerSource)
	if !ok || p.Host == nil {
		return nil, nil
	}
	ls, err := src.Listeners()
	if err != nil || len(ls) == 0 {
		return nil, nil
	}
	sv, err := p.Store.Server(ctx)
	if err != nil {
		return nil, nil
	}

	// one row per service: v4 and v6 sockets of the same port and owner
	byKey := map[string]*Neighbour{}
	var out []*Neighbour
	for _, l := range ls {
		key := fmt.Sprintf("%s/%d/%s/%v", l.Proto, l.Addr.Port(), l.Process, l.Kernel)
		n := byKey[key]
		if n == nil {
			n = &Neighbour{Proto: l.Proto, Port: int(l.Addr.Port()), Process: l.Process}
			classify(n, l.Kernel, sv.ListenPort)
			byKey[key] = n
			out = append(out, n)
		}
		addr := l.Addr.Addr().String()
		if !slices.Contains(n.Addrs, addr) {
			n.Addrs = append(n.Addrs, addr)
		}
	}

	var res []Neighbour
	var risky []string
	for _, n := range out {
		res = append(res, *n)
		if n.Level == "warn" || n.Level == "bad" {
			risky = append(risky, fmt.Sprintf("%s (%d/%s)", n.What, n.Port, n.Proto))
		}
	}
	slices.SortStableFunc(res, func(a, b Neighbour) int { return rank(b.Level) - rank(a.Level) })
	var checks []AddressCheck
	if len(risky) > 0 {
		checks = append(checks, AddressCheck{Level: "warn", Text: "На этом IP есть то, что ТСПУ может распознать: " + strings.Join(risky, ", ") +
			". Банят адрес целиком, поэтому бан за соседа отключит и AWG."})
	} else {
		checks = append(checks, AddressCheck{Level: "ok", Text: "Других VPN и прокси на этом IP не видно."})
	}
	return res, checks
}

func rank(level string) int {
	switch level {
	case "bad":
		return 3
	case "warn":
		return 2
	case "info":
		return 1
	}
	return 0
}

func classify(n *Neighbour, kernel bool, vpnPort int) {
	name := strings.ToLower(n.Process)
	switch {
	case n.Proto == "udp" && n.Port == vpnPort && (kernel || name == "amneziawg-go"):
		n.Level, n.What = "ok", "AmneziaWG — этот сервер"
		return
	case n.Proto == "udp" && kernel:
		n.Level, n.What = "warn", "сокет ядра: WireGuard или второй интерфейс amneziawg"
		n.Note = "Обычный WireGuard и AWG 1.0–2.0 ТСПУ распознаёт. Если это они — уберите их с этого IP: бан адреса отключит и этот сервер."
		return
	case name == "amneziawg-go":
		n.Level, n.What = "warn", "второй интерфейс AmneziaWG"
		n.Note = "Если у него уровень 1.0–2.0 или нет I-пакетов, его распознают, а бан IP отключит и этот сервер."
		return
	case name == "caddy" && n.Proto == "tcp" && (n.Port == 80 || n.Port == 443):
		n.Level, n.What = "ok", "сайт-заглушка (Caddy)"
		return
	case name == "awg-panel":
		n.Level, n.What = "warn", "эта панель, открытая наружу"
		n.Note = "Открытый порт панели — лишняя находка для сканера. Перевести на 127.0.0.1: install.sh --update --panel-local."
		return
	}
	for _, k := range knownNeighbours {
		if slices.Contains(k.names, name) {
			n.Level, n.What, n.Note = k.level, k.what, k.note
			return
		}
	}
	n.Level = "info"
	n.What = "неизвестный сервис"
	if n.Process == "" {
		n.What = "владелец не виден"
	}
	n.Note = "Каждый открытый порт виден сканерам. Если сервис не нужен снаружи — пусть слушает 127.0.0.1."
}
