package gen

import (
	"fmt"
	"net/netip"
	"strings"
)

// Server describes the server interface.
type Server struct {
	PrivateKey     string
	Address        netip.Prefix // server address with the tunnel prefix length, e.g. 10.66.66.1/24
	ListenPort     int
	MTU            int
	WAN            string // uplink for NAT; "" detects it at PostUp time
	DisableCookies bool   // 3.1+
	// ProbePort is the panel's long transfer test (TCP on the server's
	// tunnel address); 0 = off. Accepted on the tunnel interface even
	// when ufw drops incoming connections.
	ProbePort int
	Obf       Obfuscation
}

// Peer is a client as the server sees it.
type Peer struct {
	Name      string
	PublicKey string
	PSK       string
	Address   netip.Addr
}

// Client is everything a client config needs.
type Client struct {
	PrivateKey      string
	PSK             string
	Address         netip.Addr
	DNS             string
	MTU             int
	IPackets        []string
	ServerPublicKey string
	Endpoint        string // host:port
	DisableCookies  bool
	// PortRotation ("120-300" seconds) is understood only by clients on the
	// lxstVxnteezy fork; official apps reject the whole config with it.
	PortRotation string
	// DirectDomains (fork only) go past the tunnel: the fork answers
	// their DNS directly and connects to them outside the tunnel.
	DirectDomains string
	// TunnelDomains (fork only) are the only sites that go into the
	// tunnel; the rest bypasses the VPN. Needs DNS.
	TunnelDomains string
	Obf           Obfuscation
}

func (o Obfuscation) interfaceLines(w *strings.Builder, ipackets []string, disableCookies bool) {
	fmt.Fprintf(w, "Jc = %d\nJmin = %d\nJmax = %d\n", o.JunkCount(), o.Jmin, o.Jmax)
	fmt.Fprintf(w, "S1 = %d\nS2 = %d\n", o.S1, o.S2)
	if o.Level.HasS3S4() {
		fmt.Fprintf(w, "S3 = %d\nS4 = %d\n", o.S3, o.S4)
	}
	fmt.Fprintf(w, "H1 = %s\nH2 = %s\nH3 = %s\nH4 = %s\n", o.H1, o.H2, o.H3, o.H4)
	if o.Level.HasIPackets() {
		for i, p := range ipackets {
			fmt.Fprintf(w, "I%d = %s\n", i+1, p)
		}
	}
	if o.Level.HasHeaderProtection() && o.HeaderProtectionKey != "" {
		fmt.Fprintf(w, "HeaderProtectionKey = %s\n", o.HeaderProtectionKey)
	}
	if o.Level.HasContentPadding() && o.ContentPaddingAddition != "" {
		fmt.Fprintf(w, "ContentPaddingAddition = %s\n", o.ContentPaddingAddition)
	}
	if o.Level.HasTimings() {
		fmt.Fprintf(w, "RekeyAfterTime = %s\nRekeyTimeout = %s\nRejectAfterTime = %s\n", rekeyAfterTime, rekeyTimeout, rejectAfterTime)
		fmt.Fprintf(w, "KeepaliveTimeout = %s\nMaxHandshakeAttempts = %s\n", keepaliveTimeout, maxHandshakeAttempts)
	}
	if o.Level.HasTrailersAndCookies() {
		w.WriteString("RandomTrailers = on\n")
		if disableCookies {
			w.WriteString("DisableCookies = on\n")
		}
	}
}

// ServerConfig renders the awg-quick config of the server.
func ServerConfig(s Server, peers []Peer) string {
	var w strings.Builder
	w.WriteString("# Managed by awg-panel. Manual changes are overwritten.\n")
	w.WriteString("[Interface]\n")
	fmt.Fprintf(&w, "PrivateKey = %s\n", s.PrivateKey)
	fmt.Fprintf(&w, "Address = %s\n", s.Address)
	fmt.Fprintf(&w, "ListenPort = %d\n", s.ListenPort)
	// Same MTU as the clients: with awg-quick's default (1420) the server
	// would tunnel packets that no longer fit a 1500-byte link once the
	// obfuscation overhead is added.
	fmt.Fprintf(&w, "MTU = %d\n", s.MTU)
	s.Obf.interfaceLines(&w, nil, s.DisableCookies)

	subnet := s.Address.Masked()
	wan := s.WAN
	if wan == "" {
		// awg-quick runs PostUp/PostDown through bash
		wan = "$(ip -4 route show default | awk '{print $5; exit}')"
	}
	// -I, not -A: with ufw/Docker the FORWARD policy is DROP and appended
	// rules may never be reached. %i is the interface name. The VPN port
	// is let in the same way: with ufw active its INPUT policy drops it,
	// and a rule that lives with the interface follows a port change and
	// leaves nothing behind, unlike a "ufw allow".
	nat := func(op string) string {
		rules := fmt.Sprintf("iptables %[1]s INPUT -p udp --dport %[4]d -j ACCEPT; "+
			"iptables %[1]s FORWARD -i %%i -j ACCEPT; "+
			"iptables %[1]s FORWARD -o %%i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; "+
			"iptables -t nat %[1]s POSTROUTING -s %[2]s -o %[3]s -j MASQUERADE",
			op, subnet, wan, s.ListenPort)
		if s.ProbePort > 0 {
			rules += fmt.Sprintf("; iptables %s INPUT -i %%i -p tcp --dport %d -j ACCEPT", op, s.ProbePort)
		}
		if mss := s.Obf.ClientMSS(); mss > 0 {
			rules += "; " + MSSRule(op, mss)
		}
		return rules
	}
	fmt.Fprintf(&w, "PostUp = sysctl -w net.ipv4.ip_forward=1; %s\n", nat("-I"))
	fmt.Fprintf(&w, "PostDown = %s\n", nat("-D"))
	for _, p := range peers {
		fmt.Fprintf(&w, "\n# %s\n[Peer]\n", sanitizeComment(p.Name))
		fmt.Fprintf(&w, "PublicKey = %s\n", p.PublicKey)
		fmt.Fprintf(&w, "PresharedKey = %s\n", p.PSK)
		fmt.Fprintf(&w, "AllowedIPs = %s/32\n", p.Address)
	}
	return w.String()
}

// ClientConfig renders the awg-quick config of a client.
func ClientConfig(c Client) string {
	var w strings.Builder
	w.WriteString("[Interface]\n")
	fmt.Fprintf(&w, "PrivateKey = %s\n", c.PrivateKey)
	fmt.Fprintf(&w, "Address = %s/32\n", c.Address)
	if c.DNS != "" {
		fmt.Fprintf(&w, "DNS = %s\n", c.DNS)
	}
	fmt.Fprintf(&w, "MTU = %d\n", c.MTU)
	c.Obf.interfaceLines(&w, c.IPackets, c.DisableCookies)
	if c.PortRotation != "" {
		fmt.Fprintf(&w, "PortRotation = %s\n", c.PortRotation)
	}
	if c.DirectDomains != "" {
		fmt.Fprintf(&w, "DirectDomains = %s\n", c.DirectDomains)
	}
	if c.TunnelDomains != "" {
		fmt.Fprintf(&w, "TunnelDomains = %s\n", c.TunnelDomains)
	}
	w.WriteString("\n[Peer]\n")
	fmt.Fprintf(&w, "PublicKey = %s\n", c.ServerPublicKey)
	fmt.Fprintf(&w, "PresharedKey = %s\n", c.PSK)
	// ::/0 without IPv6 on the server is deliberate: IPv6 is blackholed
	// instead of leaking past the tunnel.
	w.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	fmt.Fprintf(&w, "Endpoint = %s\n", c.Endpoint)
	if c.Obf.Level.HasTimings() {
		w.WriteString("PersistentKeepalive = 20-30\n")
	} else {
		w.WriteString("PersistentKeepalive = 25\n")
	}
	return w.String()
}

// HostPort joins an endpoint host and port, bracketing IPv6.
func HostPort(host string, port int) string {
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		return fmt.Sprintf("[%s]:%d", a, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func sanitizeComment(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, s)
}
