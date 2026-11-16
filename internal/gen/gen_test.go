package gen

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

// toUAPI converts an awg-quick config into the UAPI text the device takes,
// like `awg setconf` does. endpoint overrides the peer Endpoint.
func toUAPI(t *testing.T, conf, endpoint string) string {
	t.Helper()
	b64hex := func(v string) string {
		raw, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(raw) != 32 {
			t.Fatalf("bad key %q: %v", v, err)
		}
		return hex.EncodeToString(raw)
	}
	dev := map[string]string{
		"Jc": "jc", "Jmin": "jmin", "Jmax": "jmax",
		"S1": "s1", "S2": "s2", "S3": "s3", "S4": "s4",
		"H1": "h1", "H2": "h2", "H3": "h3", "H4": "h4",
		"I1": "i1", "I2": "i2", "I3": "i3", "I4": "i4", "I5": "i5",
		"ContentPaddingAddition": "content_padding_addition",
		"RekeyAfterTime":         "rekey_after_time",
		"RekeyTimeout":           "rekey_timeout",
		"RejectAfterTime":        "reject_after_time",
		"KeepaliveTimeout":       "keepalive_timeout",
		"MaxHandshakeAttempts":   "max_handshake_attempts",
	}
	var out strings.Builder
	out.WriteString("replace_peers=true\n")
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || line == "[Interface]" || line == "[Peer]" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("bad line %q", line)
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch key {
		case "PrivateKey":
			fmt.Fprintf(&out, "private_key=%s\n", b64hex(val))
		case "HeaderProtectionKey":
			fmt.Fprintf(&out, "header_protection_key=%s\n", b64hex(val))
		case "RandomTrailers", "DisableCookies":
			name := map[string]string{"RandomTrailers": "random_trailers", "DisableCookies": "disable_cookies"}[key]
			fmt.Fprintf(&out, "%s=%t\n", name, val == "on")
		case "PublicKey":
			fmt.Fprintf(&out, "public_key=%s\nprotocol_version=1\nreplace_allowed_ips=true\n", b64hex(val))
		case "PresharedKey":
			fmt.Fprintf(&out, "preshared_key=%s\n", b64hex(val))
		case "AllowedIPs":
			for _, ip := range strings.Split(val, ",") {
				fmt.Fprintf(&out, "allowed_ip=%s\n", strings.TrimSpace(ip))
			}
		case "Endpoint":
			fmt.Fprintf(&out, "endpoint=%s\n", endpoint)
		case "PersistentKeepalive":
			fmt.Fprintf(&out, "persistent_keepalive_interval=%s\n", val)
		case "Address", "DNS", "MTU", "PostUp", "PostDown", "ListenPort":
		default:
			uapi, ok := dev[key]
			if !ok {
				t.Fatalf("unknown key %q", key)
			}
			fmt.Fprintf(&out, "%s=%s\n", uapi, val)
		}
	}
	return out.String()
}

func listenPort(t *testing.T, d *device.Device) string {
	t.Helper()
	s, err := d.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			return v
		}
	}
	t.Fatal("no listen_port")
	return ""
}

// transit sends pings until one arrives. Upstream amneziawg-go reads S4
// before its TUN reader blocks, so the very first packet after the
// device is configured goes out with stale padding and is dropped (fixed
// in the lxstVxnteezy fork). Real traffic retransmits; so does this.
func transit(t *testing.T, from, to *tuntest.ChannelTUN, src, dst netip.Addr) {
	t.Helper()
	msg := tuntest.Ping(dst, src)
	deadline := time.After(10 * time.Second)
	for attempt := 0; ; attempt++ {
		from.Outbound <- msg
		select {
		case got := <-to.Inbound:
			if !bytes.Equal(got, msg) {
				t.Fatal("packet corrupted in transit")
			}
			if attempt > 1 {
				t.Errorf("%s -> %s needed %d retries", src, dst, attempt)
			}
			return
		case <-time.After(time.Second):
		case <-deadline:
			t.Fatalf("%s -> %s did not transit", src, dst)
		}
	}
}

// pair renders server and client configs for a level.
func pair(t *testing.T, level Level) (srv, cli string, srvAddr, cliAddr netip.Addr) {
	t.Helper()
	obf, err := NewObfuscation(level)
	if err != nil {
		t.Fatal(err)
	}
	ipk, err := IPackets(level, "vpn.example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	sk, ck, psk := NewKeyPair(), NewKeyPair(), NewPSK()
	srvAddr = netip.MustParseAddr("10.66.66.1")
	cliAddr = netip.MustParseAddr("10.66.66.2")
	srv = ServerConfig(Server{
		PrivateKey: sk.Private, Address: netip.PrefixFrom(srvAddr, 24),
		ListenPort: 443, MTU: 1280, Obf: obf,
	}, []Peer{{Name: "c1", PublicKey: ck.Public, PSK: psk, Address: cliAddr}})
	cli = ClientConfig(Client{
		PrivateKey: ck.Private, PSK: psk, Address: cliAddr, DNS: "1.1.1.1", MTU: 1280,
		IPackets: ipk, ServerPublicKey: sk.Public, Endpoint: "vpn.example.com:443", Obf: obf,
	})
	return
}

// TestLevelsWorkInOfficialCore loads the configs of every level into the
// upstream amneziawg-go and checks traffic flows both ways.
func TestLevelsWorkInOfficialCore(t *testing.T) {
	for _, level := range Levels {
		t.Run(string(level), func(t *testing.T) {
			srvConf, cliConf, srvAddr, cliAddr := pair(t, level)
			binds := bindtest.NewChannelBinds()
			srvTun, cliTun := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
			logger := device.NewLogger(device.LogLevelError, string(level)+": ")
			srv := device.NewDevice(srvTun.TUN(), binds[0], logger)
			cli := device.NewDevice(cliTun.TUN(), binds[1], logger)
			t.Cleanup(srv.Close)
			t.Cleanup(cli.Close)

			if err := srv.IpcSet(toUAPI(t, srvConf, "")); err != nil {
				t.Fatalf("server config rejected: %v\n%s", err, srvConf)
			}
			if err := srv.Up(); err != nil {
				t.Fatal(err)
			}
			if err := cli.IpcSet(toUAPI(t, cliConf, "127.0.0.1:"+listenPort(t, srv))); err != nil {
				t.Fatalf("client config rejected: %v", err)
			}
			if err := cli.Up(); err != nil {
				t.Fatal(err)
			}
			transit(t, cliTun, srvTun, cliAddr, srvAddr)
			transit(t, srvTun, cliTun, srvAddr, cliAddr)
		})
	}
}

func TestLevelsEmitOnlyTheirKeys(t *testing.T) {
	cases := map[Level]struct{ has, hasNot []string }{
		Level10: {[]string{"Jc =", "S2 =", "H4 ="}, []string{"S3 =", "I1 =", "HeaderProtectionKey", "RekeyAfterTime", "RandomTrailers", "PersistentKeepalive = 20-30"}},
		Level15: {[]string{"I1 =", "I2 ="}, []string{"S3 =", "HeaderProtectionKey"}},
		Level20: {[]string{"S3 =", "S4 ="}, []string{"HeaderProtectionKey", "RandomTrailers"}},
		Level30: {[]string{"HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "PersistentKeepalive = 20-30"}, []string{"RandomTrailers"}},
		Level31: {[]string{"RandomTrailers = on"}, nil},
	}
	for level, c := range cases {
		_, cli, _, _ := pair(t, level)
		for _, s := range c.has {
			if !strings.Contains(cli, s) {
				t.Errorf("%s: config lacks %q", level, s)
			}
		}
		for _, s := range c.hasNot {
			if strings.Contains(cli, s) {
				t.Errorf("%s: config contains %q", level, s)
			}
		}
	}
	// 1.0 uses single H values, 2.0+ ranges
	o10, _ := NewObfuscation(Level10)
	o20, _ := NewObfuscation(Level20)
	if strings.Contains(o10.H1, "-") || !strings.Contains(o20.H1, "-") {
		t.Errorf("H1: 1.0 %q, 2.0 %q", o10.H1, o20.H1)
	}
}

// Junk only where nothing else hides the handshake: with I-packets the
// flow begins with a QUIC Initial, and a burst of random datagrams after
// it is a tell. A stored Jc from an older panel is rendered as 0 too.
func TestNoJunkAfterQUICInitials(t *testing.T) {
	for _, level := range Levels {
		srv, cli, _, _ := pair(t, level)
		want := "Jc = 0\n"
		if !level.HasIPackets() {
			if strings.Contains(cli, want) {
				t.Errorf("%s: no I-packets and no junk either", level)
			}
			continue
		}
		if !strings.Contains(cli, want) || !strings.Contains(srv, want) {
			t.Errorf("%s: junk next to QUIC I-packets", level)
		}
	}
	old := Obfuscation{Level: Level31, Jc: 5}
	if old.JunkCount() != 0 {
		t.Error("a stored Jc from an older database is rendered")
	}
}

func TestServerConfigNAT(t *testing.T) {
	srv, _, _, _ := pair(t, Level31)
	for _, want := range []string{"MTU = 1280", "-m conntrack --ctstate RELATED,ESTABLISHED", "ip -4 route show default", "-s 10.66.66.0/24",
		"PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -I INPUT -p udp --dport 443 -j ACCEPT;", "PostDown = iptables -D INPUT -p udp --dport 443 -j ACCEPT;"} {
		if !strings.Contains(srv, want) {
			t.Errorf("server config lacks %q", want)
		}
	}
	if strings.Contains(srv, "\nI1 =") {
		t.Error("server config carries I-packets")
	}
}

func TestServerConfigProbePort(t *testing.T) {
	obf, _ := NewObfuscation(Level31)
	sv := Server{PrivateKey: NewKeyPair().Private, Address: netip.MustParsePrefix("10.66.66.1/24"), ListenPort: 443, MTU: 1280, Obf: obf}
	if conf := ServerConfig(sv, nil); strings.Contains(conf, "--dport 8088") || strings.Contains(conf, "INPUT -i %i -p tcp") {
		t.Error("probe rule without a probe port")
	}
	sv.ProbePort = 8088
	conf := ServerConfig(sv, nil)
	for _, want := range []string{"iptables -I INPUT -i %i -p tcp --dport 8088 -j ACCEPT", "iptables -D INPUT -i %i -p tcp --dport 8088 -j ACCEPT"} {
		if !strings.Contains(conf, want) {
			t.Errorf("server config lacks %q", want)
		}
	}
}

func TestDefaultSNI(t *testing.T) {
	if sni := DefaultSNI("VPN.Example.com"); sni != "vpn.example.com" {
		t.Errorf("domain endpoint: %q", sni)
	}
	// an IP endpoint: no SNI, never a borrowed popular domain
	if sni := DefaultSNI("203.0.113.5"); sni != "" {
		t.Errorf("IP endpoint: %q", sni)
	}
}

func TestQUICTag(t *testing.T) {
	if got := QUICTag("vpn.example.com"); got != "<quic sni=vpn.example.com>" {
		t.Error(got)
	}
	if got := QUICTag(""); got != "<quic>" {
		t.Error(got)
	}
}

func TestValidWAN(t *testing.T) {
	for _, ok := range []string{"eth0", "ens3", "enp1s0", "wlan0.100"} {
		if !ValidWAN(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "eth0; rm -rf /", "$(id)", "a b", "averyveryverylongname"} {
		if ValidWAN(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLegacyLevels(t *testing.T) {
	for _, l := range Levels {
		want := l == Level10 || l == Level15 || l == Level20
		if l.Legacy() != want {
			t.Errorf("%s: Legacy() = %v", l, l.Legacy())
		}
		if want && !strings.Contains(l.Describe(), "Уязвим") {
			t.Errorf("%s: description does not warn: %q", l, l.Describe())
		}
	}
}

// H values stay within signed 32 bits (old Android clients, wg-easy), never
// overlap, avoid WireGuard's 1-4, and are narrow where the type field is
// encrypted: with RandomTrailers every byte of width costs packets.
func TestHeaderRanges(t *testing.T) {
	for _, level := range Levels {
		for range 200 {
			o, err := NewObfuscation(level)
			if err != nil {
				t.Fatal(err)
			}
			type rng struct{ lo, hi uint64 }
			var rs []rng
			for _, h := range []string{o.H1, o.H2, o.H3, o.H4} {
				lo, hi, ok := parseHeaderRange(h)
				if !ok {
					t.Fatalf("%s: H %q does not parse", level, h)
				}
				if lo <= 4 || hi > MaxHeader {
					t.Fatalf("%s: H %q outside 5..%d", level, h, MaxHeader)
				}
				if level.HasHeaderProtection() && hi-lo > narrowHeaderWidth {
					t.Fatalf("%s: H %q wider than %d", level, h, narrowHeaderWidth)
				}
				for _, r := range rs {
					if lo <= r.hi && r.lo <= hi {
						t.Fatalf("%s: H ranges overlap: %v", level, o)
					}
				}
				rs = append(rs, rng{lo, hi})
			}
			if loss := o.HeaderLoss(); loss > 0.00004 {
				t.Fatalf("%s: new parameters lose %.5f %% of packets", level, loss*100)
			}
		}
	}
}

// HeaderLoss flags the wide ranges older panels generated on 3.1 and
// ignores levels without RandomTrailers.
func TestHeaderLoss(t *testing.T) {
	old := Obfuscation{Level: Level31, H1: "100000000-110000000", H2: "200000000-210000000", H3: "300000000-310000000", H4: "400000000-410000000"}
	if loss := old.HeaderLoss(); loss < 0.0069 || loss > 0.0070 {
		t.Errorf("3 x 10M wide ranges: loss %.4f, want about 0.0070", loss)
	}
	old.Level = Level30
	if old.HeaderLoss() != 0 {
		t.Error("3.0 has no RandomTrailers and loses nothing")
	}
	if (Obfuscation{Level: Level31, H1: "x"}).HeaderLoss() != 0 {
		t.Error("unparsable H must not raise a warning")
	}
}

// The full Chrome-like flight does not fit the kernel module; the compact
// one does, with the longest SNI a domain can have.
func TestCompactIPacketsFitKernelModule(t *testing.T) {
	sni := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + ".example"
	full, err := IPackets(Level31, sni, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := ChainNetlinkBytes(full); n <= KernelChainBudget {
		t.Errorf("full flight takes %d bytes: the compact option is not needed any more?", n)
	}
	compact, err := IPackets(Level31, sni, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(compact) != 1 {
		t.Fatalf("%d compact I-packets, want 1", len(compact))
	}
	if n := ChainNetlinkBytes(compact); n > KernelChainBudget {
		t.Errorf("compact I-packets take %d netlink bytes, the module takes %d", n, KernelChainBudget)
	}
}

// The administrator's junk goes into configs as chosen, Jc = 0 included
// on a level without I-packets, and survives regeneration.
func TestJunkChoice(t *testing.T) {
	o, err := NewObfuscation(Level31)
	if err != nil {
		t.Fatal(err)
	}
	if o.JunkCount() != 0 {
		t.Fatal("default Jc with I-packets should be 0")
	}
	if err := o.SetJunk(4, 50, 300); err != nil {
		t.Fatal(err)
	}
	if o.JunkCount() != 4 || o.Jmin != 50 || o.Jmax != 300 {
		t.Fatalf("set 4/50/300, got %d/%d/%d", o.JunkCount(), o.Jmin, o.Jmax)
	}
	n, _ := NewObfuscation(Level31)
	n.KeepJunk(o)
	if n.JunkCount() != 4 || n.Jmin != 50 || n.Jmax != 300 || !n.JunkSet {
		t.Fatal("regeneration lost the administrator's junk")
	}
	n.ResetJunk()
	if n.JunkCount() != 0 {
		t.Fatal("reset should bring back the default")
	}

	o10, _ := NewObfuscation(Level10)
	if o10.JunkCount() < 3 {
		t.Fatal("1.0 has no I-packets: junk is on by default")
	}
	if err := o10.SetJunk(0, 40, 100); err != nil || o10.JunkCount() != 0 {
		t.Fatal("Jc = 0 is a valid choice")
	}

	for _, bad := range [][3]int{{-1, 40, 100}, {MaxJunkCount + 1, 40, 100}, {3, 0, 100}, {3, 200, 100}, {3, 40, MaxJunkSize + 1}} {
		if err := o.SetJunk(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("SetJunk%v accepted", bad)
		}
	}
	if o.JunkCount() != 4 {
		t.Fatal("a rejected value changed the settings")
	}
}

// With a QUIC disguise the server lowers the clients' TCP MSS so a full
// segment fits Chrome's 1250-byte datagram; without one nothing changes.
func TestClientMSS(t *testing.T) {
	for _, level := range Levels {
		o, err := NewObfuscation(level)
		if err != nil {
			t.Fatal(err)
		}
		conf := ServerConfig(Server{Address: netip.MustParsePrefix("10.66.66.1/24"), ListenPort: 443, MTU: 1280, Obf: o}, nil)
		mss := o.ClientMSS()
		if !level.HasIPackets() {
			if mss != 0 || strings.Contains(conf, "TCPMSS") {
				t.Fatalf("%s: MSS clamp without a QUIC disguise", level)
			}
			continue
		}
		if full := mss + 40 + 32 + o.S4; full != quicDatagram {
			t.Fatalf("%s: a full segment makes a %d-byte datagram, want %d", level, full, quicDatagram)
		}
		for _, op := range []string{"-I", "-D"} {
			if !strings.Contains(conf, MSSRule(op, mss)) {
				t.Fatalf("%s: server config lacks the MSS rule %s", level, op)
			}
		}
	}
}
