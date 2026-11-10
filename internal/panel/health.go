package panel

import (
	"context"
	"fmt"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// Health is the state of the server as a whole, as opposed to one client:
// when every client drops at once, the cause is the server's address or
// port (an IP ban wave, a blocked port, the provider's network), not the
// clients' networks.
type Health struct {
	Code     string // ok, idle, all-lost, down
	Level    string // ok, info, bad
	Title    string
	Detail   string
	Evidence []string
}

const (
	healthLookback = 2 * time.Hour    // clients active within this count as "were working"
	healthActive   = 3 * time.Minute  // handshakes come every ~2 min while a client is connected
	healthTogether = 15 * time.Minute // drops within this window count as one event
	healthMinPeers = 2                // one client going away proves nothing
)

// lastWorking is the latest sign that a client's tunnel worked: data from
// the fork's counters, or the handshake time polled from awg.
func lastWorking(c store.Client, d *awg.Diag) time.Time {
	t := c.LastHandshake
	if d != nil {
		if pd, ok := d.Peers[c.Keys.Public]; ok {
			if pd.LastTransport.After(t) {
				t = pd.LastTransport
			}
			if pd.LastHandshake.After(t) {
				t = pd.LastHandshake
			}
		}
	}
	return t
}

// ServerHealth decides whether the clients disappeared together. d is nil
// without the fork's counters; the verdict is then less specific.
func ServerHealth(clients []store.Client, d *awg.Diag, up bool, now time.Time) Health {
	if !up {
		return Health{Code: "down", Level: "info", Title: "Интерфейс остановлен"}
	}
	var recent []time.Time
	active := 0
	for _, c := range clients {
		if !c.Enabled {
			continue
		}
		t := lastWorking(c, d)
		if t.IsZero() || now.Sub(t) > healthLookback {
			continue
		}
		recent = append(recent, t)
		if now.Sub(t) < healthActive {
			active++
		}
	}
	if active > 0 {
		return Health{Code: "ok", Level: "ok", Title: fmt.Sprintf("Клиентов на связи: %d", active)}
	}
	if len(recent) < healthMinPeers {
		return Health{Code: "idle", Level: "info", Title: "Сейчас никто не подключён"}
	}
	first, last := recent[0], recent[0]
	for _, t := range recent {
		if t.Before(first) {
			first = t
		}
		if t.After(last) {
			last = t
		}
	}
	if last.Sub(first) > healthTogether {
		// clients left one by one: evening, phones asleep
		return Health{Code: "idle", Level: "info", Title: "Сейчас никто не подключён"}
	}

	h := Health{Code: "all-lost", Level: "bad",
		Title: fmt.Sprintf("Все клиенты пропали одновременно (%d, около %s)", len(recent), last.Format("15:04")),
		Evidence: []string{
			fmt.Sprintf("клиентов, работавших за последние 2 часа: %d, сейчас на связи: 0", len(recent)),
			fmt.Sprintf("связь пропала у всех в пределах %s: с %s до %s", roundMin(last.Sub(first)), first.Format("15:04"), last.Format("15:04")),
		}}
	if d == nil {
		h.Detail = "Когда связь теряют все клиенты разом, причина обычно на стороне сервера: блокировка IP-адреса или порта, " +
			"сбой сети хостинга или сам сервер. Проверьте подключение из другой сети (другой оператор, Wi-Fi). " +
			"Если IP заблокирован, переезд описан ниже на странице «Сервер». Точнее определить стадию можно с ядром из форка."
		return h
	}
	// what still arrives at the port
	var inits, other int
	for _, c := range clients {
		if pd, ok := d.Peers[c.Keys.Public]; ok && !pd.LastInit.IsZero() && now.Sub(pd.LastInit) < 5*time.Minute {
			inits++
		}
	}
	for _, s := range d.Sources {
		if now.Sub(s.Last) < 5*time.Minute {
			other++
		}
	}
	switch {
	case inits > 0:
		h.Evidence = append(h.Evidence, fmt.Sprintf("хендшейки от клиентов за 5 минут приходят (%d), но данных нет", inits))
		h.Detail = "Хендшейки клиентов доходят до сервера, а сессии не начинаются: перекрыт путь от сервера к клиентам " +
			"(ответы сервера не доходят) или отсекаются потоки к адресу сервера после начала. Так выглядит и блокировка IP, " +
			"при которой режется одно направление. Проверьте из другой сети; если IP заблокирован — переезд на странице «Сервер»."
	case other > 0:
		h.Evidence = append(h.Evidence, fmt.Sprintf("на порт приходят только нераспознанные пакеты (источников за 5 минут: %d)", other))
		h.Detail = "От клиентов не приходит ни одного рабочего пакета, хотя порт не молчит. Если «Обновить маскировку» или смену " +
			"уровня не делали, проверьте подключение из другой сети: возможна блокировка адреса сервера в сетях клиентов."
	default:
		h.Evidence = append(h.Evidence, "на порт сервера за 5 минут не пришло ни одного пакета — ни от клиентов, ни от кого-либо ещё")
		h.Detail = "До сервера не доходит вообще ничего. Это похоже на блокировку IP-адреса или порта сервера (волны таких банов " +
			"проходили 4 августа, 21 сентября и в ноябре 2026) или на сбой сети хостинга. Проверьте подключение из другой сети; " +
			"если IP заблокирован, переезд описан на странице «Сервер»."
	}
	return h
}

func roundMin(d time.Duration) string {
	if d < time.Minute {
		return "минуты"
	}
	return fmt.Sprintf("%d мин", int(d.Minutes()+0.5))
}

// ServerHealth reads the clients and the core's counters.
func (p *Panel) ServerHealth(ctx context.Context) Health {
	clients, err := p.Store.Clients(ctx)
	if err != nil {
		return Health{Code: "idle", Level: "info"}
	}
	d, err := p.Core.Diag(ctx)
	if err != nil {
		d = nil
	}
	return ServerHealth(clients, d, p.Core.IsUp(ctx), time.Now())
}
