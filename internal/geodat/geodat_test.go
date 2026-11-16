package geodat

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

// protobuf encoding helpers for the test files
func varint(v uint64) []byte {
	var b []byte
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}
func bytesField(num int, v []byte) []byte {
	return append(append(varint(uint64(num<<3|2)), varint(uint64(len(v)))...), v...)
}
func intField(num int, v uint64) []byte { return append(varint(uint64(num<<3)), varint(v)...) }

func site(code string, rules ...Rule) []byte {
	m := bytesField(1, []byte(code))
	for _, r := range rules {
		d := append(intField(1, uint64(r.Type)), bytesField(2, []byte(r.Value))...)
		d = append(d, bytesField(3, bytesField(1, []byte("ads")))...) // an attribute, ignored
		m = append(m, bytesField(2, d)...)
	}
	return bytesField(1, m)
}

func ip(code string, prefixes ...string) []byte {
	m := bytesField(1, []byte(code))
	for _, s := range prefixes {
		p := netip.MustParsePrefix(s)
		c := append(bytesField(1, p.Addr().AsSlice()), intField(2, uint64(p.Bits()))...)
		m = append(m, bytesField(2, c)...)
	}
	return bytesField(1, append(m, intField(3, 0)...))
}

func TestSites(t *testing.T) {
	var f []byte
	f = append(f, site("CATEGORY-ADS", Rule{Root, "ads.example"})...)
	f = append(f, site("RU-BLOCKED", Rule{Root, "youtube.com"}, Rule{Full, "t.co"}, Rule{Keyword, "googlevideo"}, Rule{Regex, `^r\d+\.example$`})...)
	got, err := Sites(bytes.NewReader(f), []string{"ru-blocked"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got["ru-blocked"]) != 4 {
		t.Fatalf("got %v", got)
	}
	var texts []string
	for _, r := range got["ru-blocked"] {
		texts = append(texts, r.String())
	}
	if want := `youtube.com full:t.co keyword:googlevideo regexp:^r\d+\.example$`; join(texts) != want {
		t.Fatalf("rules %q, want %q", join(texts), want)
	}
	_, err = Sites(bytes.NewReader(f), []string{"ru-blocked", "nope"})
	var miss *MissingError
	if !errors.As(err, &miss) || len(miss.Codes) != 1 || miss.Codes[0] != "nope" {
		t.Fatalf("missing category: %v", err)
	}
	if _, err := Sites(bytes.NewReader([]byte{0x0a, 0xff, 0xff, 0xff, 0xff, 0x7f}), []string{"x"}); err == nil {
		t.Fatal("a corrupt length accepted")
	}
}

func TestIPs(t *testing.T) {
	f := append(ip("PRIVATE", "10.0.0.0/8"), ip("RU", "5.255.255.0/24", "77.88.8.8/32", "2a02:6b8::/32")...)
	got, err := IPs(bytes.NewReader(f), []string{"RU"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got["ru"]) != 3 || got["ru"][0].String() != "5.255.255.0/24" || got["ru"][2].String() != "2a02:6b8::/32" {
		t.Fatalf("got %v", got)
	}
}

func join(xs []string) string {
	out := ""
	for i, x := range xs {
		if i > 0 {
			out += " "
		}
		out += x
	}
	return out
}
