package panel

import (
	"errors"
	"strings"
	"testing"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
)

func TestFallbackCheck(t *testing.T) {
	cases := []struct {
		name  string
		d     *awg.Diag
		err   error
		level string // "" = no check
		text  string
	}{
		{"fork with fallback", &awg.Diag{Fallback: "127.0.0.1:8443"}, nil, "ok", "127.0.0.1:8443"},
		{"fork without fallback", &awg.Diag{}, nil, "warn", "install.sh --domain"},
		{"official core", nil, awg.ErrNoDiag, "warn", "не форк"},
		{"core unreachable", nil, errors.New("timeout"), "", ""},
	}
	for _, c := range cases {
		got := fallbackCheck(c.d, c.err)
		if c.level == "" {
			if got != nil {
				t.Errorf("%s: %+v, want nothing", c.name, got)
			}
			continue
		}
		if got == nil || got.Level != c.level || !strings.Contains(got.Text, c.text) {
			t.Errorf("%s: %+v, want %s with %q", c.name, got, c.level, c.text)
		}
	}
}
