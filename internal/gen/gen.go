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
	S1   int `json:"s1"`
	S2   int `json:"s2"`
	S3   int `json:"s3,omitempty"`
	S4   int `json:"s4,omitempty"`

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

// headerValues returns four distinct H values that avoid the vanilla
// WireGuard message types 1-4: ranges for 2.0+, single numbers before.
func headerValues(ranges bool) [4]string {
	type rng struct{ lo, hi uint64 }
	var picked []rng
	for len(picked) < 4 {
		var r rng
		if ranges {
			width := uint64(randInt(100_000, 10_000_000))
			lo := uint64(randInt(1<<20, (1<<32)-1-10_000_000))
			r = rng{lo, lo + width}
		} else {
			v := uint64(randInt(5, (1<<31)-1))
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

	h := headerValues(level.HasHeaderRanges())
	o.H1, o.H2, o.H3, o.H4 = h[0], h[1], h[2], h[3]

	if level.HasHeaderProtection() {
		o.HeaderProtectionKey = base64.StdEncoding.EncodeToString(randBytes(32))
	}
	if level.HasContentPadding() {
		o.ContentPaddingAddition = fmt.Sprintf("%d-%d", randInt(4, 12), randInt(40, 64))
	}
	return o, nil
}

// JunkCount is the Jc that goes into configs. With I-packets the flow
// begins with a QUIC Initial, after which a browser waits for the server;
// a burst of random datagrams right after the Initial is a tell of its
// own, and the Initial already hides the handshake that junk was meant
// to hide (AWG 1.0). Older databases keep their stored Jc, so this is
// decided here and not only by NewObfuscation.
func (o Obfuscation) JunkCount() int {
	if o.Level.HasIPackets() {
		return 0
	}
	return o.Jc
}

// IPackets returns a client's own I1..In: QUIC Initial datagrams with a
// ClientHello for sni (none when empty). Nil for levels without I-packets.
func IPackets(level Level, sni string) ([]string, error) {
	if !level.HasIPackets() {
		return nil, nil
	}
	initials, err := quicInitials(sni)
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
