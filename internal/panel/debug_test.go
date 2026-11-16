package panel

import (
	"strings"
	"testing"
)

func TestMaskText(t *testing.T) {
	in := "PrivateKey = abc\nPresharedKey = def\n  HeaderProtectionKey = ghi\npeer from 203.0.113.77:51820, tunnel 10.66.66.2, local 127.0.0.1\n"
	got := maskText(in)
	for _, leak := range []string{"abc", "def", "ghi", "203.0.113.77"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q survived masking:\n%s", leak, got)
		}
	}
	for _, keep := range []string{"203.0.x.x:51820", "10.66.66.2", "127.0.0.1"} {
		if !strings.Contains(got, keep) {
			t.Errorf("%q lost:\n%s", keep, got)
		}
	}
}
