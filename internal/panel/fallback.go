package panel

import (
	"context"
	"errors"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
)

// CheckFallback reports whether the VPN port answers like an HTTP/3 server.
// The I-packets the panel generates are QUIC Initials. A real HTTP/3 server
// answers an Initial; a port that stays silent after one is a tell. Only the
// fork's fallback (install.sh --domain: the cover site over HTTP/3 behind
// AWG_FALLBACK) makes the port answer. Nil when there is nothing to say: no
// I-packets, or the core cannot be asked.
func (p *Panel) CheckFallback(ctx context.Context) *AddressCheck {
	sv, err := p.Store.Server(ctx)
	if err != nil || !sv.Obf.Level.HasIPackets() || !p.Core.IsUp(ctx) {
		return nil
	}
	d, err := p.Core.Diag(ctx)
	return fallbackCheck(d, err)
}

func fallbackCheck(d *awg.Diag, err error) *AddressCheck {
	switch {
	case errors.Is(err, awg.ErrNoDiag):
		return &AddressCheck{Level: "warn", Text: "Маскировка QUIC без fallback: ядро не форк, и на QUIC Initial клиента порт молчит, а настоящий HTTP/3-сервер отвечает. Fallback есть только в ядре-форке (install.sh --core go-fork --domain …)."}
	case err != nil:
		return nil
	case d.Fallback == "":
		return &AddressCheck{Level: "warn", Text: "Маскировка QUIC без fallback: на QUIC Initial клиента порт молчит, а настоящий HTTP/3-сервер отвечает. Включается установщиком со своим доменом: install.sh --domain <домен>."}
	default:
		return &AddressCheck{Level: "ok", Text: "Fallback включён: на чужие пакеты VPN-порт отвечает сайт по HTTP/3 (" + d.Fallback + ")."}
	}
}
