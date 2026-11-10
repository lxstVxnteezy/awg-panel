package gen

import "fmt"

// Level is the AmneziaWG protocol version the configs are generated for.
// Older cores and clients reject keys they do not know, so the generator
// only emits what the chosen level supports.
type Level string

const (
	Level10 Level = "1.0" // Jc, Jmin, Jmax, S1, S2, H1-H4 (single values)
	Level15 Level = "1.5" // + I1-I5
	Level20 Level = "2.0" // + S3, S4, H1-H4 as ranges
	Level30 Level = "3.0" // + header protection, content padding, timings
	Level31 Level = "3.1" // + RandomTrailers, DisableCookies
)

// Levels lists the supported levels, oldest first.
var Levels = []Level{Level10, Level15, Level20, Level30, Level31}

func (l Level) rank() int {
	for i, x := range Levels {
		if x == l {
			return i
		}
	}
	return -1
}

func (l Level) Valid() bool { return l.rank() >= 0 }

func (l Level) atLeast(min Level) bool { return l.rank() >= min.rank() }

// Feature checks.
func (l Level) HasIPackets() bool           { return l.atLeast(Level15) }
func (l Level) HasS3S4() bool               { return l.atLeast(Level20) }
func (l Level) HasHeaderRanges() bool       { return l.atLeast(Level20) }
func (l Level) HasHeaderProtection() bool   { return l.atLeast(Level30) }
func (l Level) HasContentPadding() bool     { return l.atLeast(Level30) }
func (l Level) HasTimings() bool            { return l.atLeast(Level30) }
func (l Level) HasTrailersAndCookies() bool { return l.atLeast(Level31) }

// Legacy reports a level Amnezia no longer recommends: 1.5 and 2.0 are
// blocked in practice, 1.0 even more so. Kept for old clients and cores.
func (l Level) Legacy() bool { return l.Valid() && !l.atLeast(Level30) }

func ParseLevel(s string) (Level, error) {
	l := Level(s)
	if !l.Valid() {
		return "", fmt.Errorf("unknown AmneziaWG level %q (want one of %v)", s, Levels)
	}
	return l, nil
}

// Describe returns a short human description for the UI.
func (l Level) Describe() string {
	switch l {
	case Level10:
		return "AWG 1.0 — мусорные пакеты, S1/S2, H1–H4. Уязвим к блокировкам, только для старых клиентов"
	case Level15:
		return "AWG 1.5 — + I-пакеты под QUIC. Уязвим к блокировкам, только для старых клиентов"
	case Level20:
		return "AWG 2.0 — + S3/S4, диапазоны H1–H4. Уязвим к блокировкам, только для старых клиентов"
	case Level30:
		return "AWG 3.0 — + защита заголовков, паддинг, тайминги"
	case Level31:
		return "AWG 3.1 — + случайные хвосты пакетов. Рекомендуется, нужны свежие клиенты"
	}
	return string(l)
}
