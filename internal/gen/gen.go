// Package gen generates AmneziaWG keys, obfuscation parameters and
// awg-quick configs for a chosen protocol level.
package gen

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"
)

func randInt(lo, hi int) int { // inclusive
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo+1)))
	if err != nil {
		panic(err)
	}
	return lo + int(n.Int64())
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// KeyPair is a Curve25519 key pair in base64, as awg-quick expects.
type KeyPair struct {
	Private string `json:"private"`
	Public  string `json:"public"`
}

func NewKeyPair() KeyPair {
	priv := randBytes(32)
	// clamp like `wg genkey`
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	return KeyPair{
		Private: base64.StdEncoding.EncodeToString(priv),
		Public:  base64.StdEncoding.EncodeToString(pub),
	}
}

// NewPSK returns a random preshared key.
func NewPSK() string { return base64.StdEncoding.EncodeToString(randBytes(32)) }

// Obfuscation holds the interface parameters both sides must share.
// Fields a level does not support stay zero and are not rendered.
type Obfuscation struct {
	Level Level `json:"level"`

	Jc   int `json:"jc"`
	Jmin int `json:"jmin"`
	Jmax int `json:"jmax"`
	// JunkSet: the administrator chose Jc, Jmin and Jmax; they go into
	// configs as they are and survive regeneration (see JunkCount).
	JunkSet bool `json:"junk_set,omitempty"`
	S1      int  `json:"s1"`
	S2      int  `json:"s2"`
	S3      int  `json:"s3,omitempty"`
	S4      int  `json:"s4,omitempty"`

	H1 string `json:"h1"`
	H2 string `json:"h2"`
	H3 string `json:"h3"`
	H4 string `json:"h4"`

	HeaderProtectionKey    string `json:"header_protection_key,omitempty"`
	ContentPaddingAddition string `json:"content_padding_addition,omitempty"`
}

// Timer ranges match the defaults AmneziaVPN ships for AWG 3.x.
const (
	rekeyAfterTime       = "100-120"
	rekeyTimeout         = "3-7"
	rejectAfterTime      = "150-180"
	keepaliveTimeout     = "5-15"
	maxHandshakeAttempts = "15-20"
)

// MaxHeader is the largest H value the generator writes. Some clients
// read H1-H4 as signed 32-bit numbers: AmneziaWG for Android before 2.0.2,
// wg-easy.
const MaxHeader = 1<<31 - 1

// Widths of H ranges. With header protection (3.0+) the type field is
// encrypted on the wire, so the width of a range hides nothing there; and
// with RandomTrailers (3.1) the receiver no longer checks the exact size
// of handshakes, so it tries every transport packet against H1-H3 and
// silently drops the ones whose random bytes land inside: a share of
// about (W1+W2+W3)/2^32 of all traffic. narrowHeaderWidth keeps that
// below 0.004 %.
const (
	narrowHeaderWidth = 50_000
	wideHeaderMin     = 100_000
	wideHeaderMax     = 10_000_000
)

// HeaderLoss is the share of transport packets a receiver with
// RandomTrailers drops because their bytes fall into the H1-H3 ranges.
// Zero for levels without RandomTrailers and for unparsable values.
func (o Obfuscation) HeaderLoss() float64 {
	if !o.Level.HasTrailersAndCookies() {
		return 0
	}
	var width float64
	for _, h := range []string{o.H1, o.H2, o.H3} {
		lo, hi, ok := parseHeaderRange(h)
		if !ok {
			return 0
		}
		width += float64(hi-lo) + 1
	}
	return width / (1 << 32)
}

func parseHeaderRange(h string) (lo, hi uint64, ok bool) {
	a, b, isRange := strings.Cut(strings.TrimSpace(h), "-")
	lo, err := strconv.ParseUint(strings.TrimSpace(a), 10, 32)
	if err != nil {
		return 0, 0, false
	}
	if !isRange {
		return lo, lo, true
	}
	hi, err = strconv.ParseUint(strings.TrimSpace(b), 10, 32)
	if err != nil || hi < lo {
		return 0, 0, false
	}
	return lo, hi, true
}

// headerValues returns four distinct H values that avoid the vanilla
// WireGuard message types 1-4 and stay at or below MaxHeader: ranges for
// 2.0+ (narrow ones when the type field is encrypted), single numbers
// before.
func headerValues(ranges, protected bool) [4]string {
	type rng struct{ lo, hi uint64 }
	var picked []rng
	for len(picked) < 4 {
		var r rng
		if ranges {
			width := uint64(randInt(wideHeaderMin, wideHeaderMax))
			if protected {
				width = uint64(randInt(narrowHeaderWidth/10, narrowHeaderWidth))
			}
			lo := uint64(randInt(1<<20, MaxHeader-int(width)))
			r = rng{lo, lo + width}
		} else {
			v := uint64(randInt(5, MaxHeader))
			r = rng{v, v}
		}
		ok := true
		for _, p := range picked {
			if r.lo <= p.hi && p.lo <= r.hi {
				ok = false
				break
			}
		}
		if ok {
			picked = append(picked, r)
		}
	}
	var out [4]string
	for i, r := range picked {
		if ranges {
			out[i] = fmt.Sprintf("%d-%d", r.lo, r.hi)
		} else {
			out[i] = fmt.Sprintf("%d", r.lo)
		}
	}
	return out
}

// NewObfuscation generates random parameters for the level.
func NewObfuscation(level Level) (Obfuscation, error) {
	if !level.Valid() {
		return Obfuscation{}, fmt.Errorf("unknown level %q", level)
	}
	o := Obfuscation{Level: level}

	o.Jc = randInt(3, 6)
	if level.HasIPackets() {
		o.Jc = 0 // see JunkCount
	}
	o.Jmin = randInt(40, 100)
	o.Jmax = o.Jmin + randInt(100, 500)

	// With header protection all S values must hold its 12-byte nonce.
	minS := 15
	o.S1 = randInt(minS, 150)
	for {
		// init (148+S1) and response (92+S2) must not have the same size
		o.S2 = randInt(minS, 150)
		if 148+o.S1 != 92+o.S2 {
			break
		}
	}
	if level.HasS3S4() {
		o.S3 = randInt(12, 64)
		o.S4 = randInt(12, 32) // paid on every data packet, keep it small
	}

	h := headerValues(level.HasHeaderRanges(), level.HasHeaderProtection())
	o.H1, o.H2, o.H3, o.H4 = h[0], h[1], h[2], h[3]

	if level.HasHeaderProtection() {
		o.HeaderProtectionKey = base64.StdEncoding.EncodeToString(randBytes(32))
	}
	if level.HasContentPadding() {
		o.ContentPaddingAddition = fmt.Sprintf("%d-%d", randInt(4, 12), randInt(40, 64))
	}
	return o, nil
}

// JunkCount is the Jc that goes into configs: the administrator's value
// when they set one, else 0 with I-packets and the generated count
// without. The default of 0: with I-packets the flow begins with a QUIC
// Initial, after which a browser waits for the server, so a burst of
// random datagrams right after the Initial is a tell of its own, and the
// Initial already hides the handshake that junk was meant to hide (AWG
// 1.0). Whether a DPI looks that far is not measured, hence the choice.
// Older databases keep their stored Jc, so this is decided here and not
// only by NewObfuscation.
func (o Obfuscation) JunkCount() int {
	if o.JunkSet || !o.Level.HasIPackets() {
		return o.Jc
	}
	return 0
}

// Limits of the junk settings an administrator may choose.
const (
	// MaxJunkCount: official AmneziaVPN and AmneziaWG apps take Jc up to 10.
	MaxJunkCount = 10
	// MaxJunkSize: a junk datagram larger than the path MTU is fragmented,
	// which is a tell of its own; a real QUIC packet is at most ~1250 bytes.
	MaxJunkSize = 1280
)

// SetJunk sets Jc, Jmin and Jmax to the administrator's choice.
func (o *Obfuscation) SetJunk(jc, jmin, jmax int) error {
	if jc < 0 || jc > MaxJunkCount {
		return fmt.Errorf("Jc должен быть от 0 до %d: официальные приложения больше не принимают", MaxJunkCount)
	}
	if jmin < 1 || jmax > MaxJunkSize || jmin > jmax {
		return fmt.Errorf("нужно 1 ≤ Jmin ≤ Jmax ≤ %d байт (больше — фрагментация на пути)", MaxJunkSize)
	}
	o.Jc, o.Jmin, o.Jmax, o.JunkSet = jc, jmin, jmax, true
	return nil
}

// ResetJunk goes back to the default (JunkCount); the sizes stay.
func (o *Obfuscation) ResetJunk() { o.JunkSet = false }

// KeepJunk carries an administrator's junk choice from old parameters into
// newly generated ones.
func (o *Obfuscation) KeepJunk(old Obfuscation) {
	if old.JunkSet {
		o.Jc, o.Jmin, o.Jmax, o.JunkSet = old.Jc, old.Jmin, old.Jmax, true
	}
}

// quicDatagram is the size of a Chrome QUIC datagram from the client: its
// bulk packets are all exactly this size.
const quicDatagram = 1250

// ClientMSS is the TCP MSS the server announces to its clients when the
// disguise is QUIC (levels with I-packets), 0 otherwise. A full TCP segment
// from a client then becomes a datagram of at most quicDatagram bytes
// (inner IPv4 and TCP headers, 32 bytes of transport header and tag, S4),
// like Chrome's, instead of MTU + 32 + S4 (1334 at MTU 1280): the bench
// measured every bulk datagram of the tunnel at 1334 against Chrome's 1250.
// The client's MTU stays as it is (below 1280 would turn IPv6 off on the
// interface); UDP inside the tunnel is not covered.
func (o Obfuscation) ClientMSS() int {
	if !o.Level.HasIPackets() {
		return 0
	}
	return quicDatagram - 32 - o.S4 - 40
}

// MSSRule is the iptables rules (op -I or -D) that lower the MSS in SYNs
// sent to the clients (%i, the interface awg-quick substitutes) to mss:
// FORWARD for sites on the internet, OUTPUT for the server's own services
// (the long transfer test). They never raise one: a server announcing
// less keeps its value.
func MSSRule(op string, mss int) string {
	rule := "iptables -t mangle %s %s -o %%i -p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss %d:65535 -j TCPMSS --set-mss %d"
	return fmt.Sprintf(rule, op, "FORWARD", mss+1, mss) + "; " + fmt.Sprintf(rule, op, "OUTPUT", mss+1, mss)
}

// KernelChainBudget is how many netlink bytes I1-I5 may take together in
// a config for the Linux kernel module (awg-quick with the module, Keenetic,
// OpenWRT and other routers). The module gets the whole device in one
// netlink message of a page; when I1-I5 do not fit, awg-quick still brings
// the interface up, `awg show` prints "Message too long" and the tunnel
// carries nothing. About 3.4 KB are left for I1-I5; this keeps a margin.
const KernelChainBudget = 3200

// ChainNetlinkBytes is what I-packets cost in that netlink message: an
// attribute header, the string with its NUL, padding to 4 bytes.
func ChainNetlinkBytes(ipackets []string) int {
	n := 0
	for _, p := range ipackets {
		if p != "" {
			n += 4 + (len(p)+1+3)/4*4
		}
	}
	return n
}

// IPackets returns a client's own I1..In: QUIC Initial datagrams with a
// ClientHello for sni (none when empty). Nil for levels without I-packets.
// A compact set is one datagram with a classic ClientHello (no post-quantum
// key share); it fits KernelChainBudget, the full Chrome-like flight of two
// datagrams does not.
func IPackets(level Level, sni string, compact bool) ([]string, error) {
	if !level.HasIPackets() {
		return nil, nil
	}
	initials, err := quicInitials(sni, compact)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(initials))
	for i, p := range initials {
		out[i] = "<b 0x" + hex.EncodeToString(p) + ">"
	}
	return out, nil
}

// QUICTag is the I-packet of clients on the lxstVxnteezy fork: the client
// builds a fresh QUIC Initial flight for sni before every handshake, with
// no SNI when sni is empty. Official clients reject it.
func QUICTag(sni string) string {
	if sni == "" {
		return "<quic>"
	}
	return "<quic sni=" + sni + ">"
}

// DefaultSNI picks the SNI for an endpoint: the endpoint itself when it is
// a domain (it then resolves to the server), else none. A ClientHello
// without SNI is what a browser sends to an IP address; a popular site
// that does not resolve to the server is what a DPI comparing SNI with the
// destination IP flags.
func DefaultSNI(endpoint string) string {
	if host, err := NormalizeSNI(endpoint); err == nil {
		return host
	}
	return ""
}

// NormalizeSNI accepts a bare domain or a URL ("http://yandex.ru/") and
// returns the host name to put into the ClientHello.
func NormalizeSNI(s string) (string, error) {
	host := strings.TrimSpace(s)
	if i := strings.Index(host, "://"); i >= 0 {
		u, err := url.Parse(host)
		if err != nil {
			return "", fmt.Errorf("bad SNI %q: %w", s, err)
		}
		host = u.Hostname()
	} else {
		host, _, _ = strings.Cut(host, "/")
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")

	if _, err := netip.ParseAddr(host); err == nil {
		return "", fmt.Errorf("SNI %q must be a domain name, not an IP address", s)
	}
	if len(host) == 0 || len(host) > 253 || !strings.Contains(host, ".") {
		return "", fmt.Errorf("SNI %q is not a valid domain name", s)
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("SNI %q is not a valid domain name", s)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("SNI %q contains %q; use the punycode (xn--) form for non-ASCII names", s, c)
			}
		}
	}
	return host, nil
}

// ValidWAN reports whether name is safe to put into a shell command.
func ValidWAN(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '@') {
			return false
		}
	}
	return true
}
