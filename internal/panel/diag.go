package panel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// Stage is where a client's connection stands, as seen from the server.
type Stage struct {
	Code     string   // ok, disabled, never, silent, foreign-params, wrong-keys, stale-session, no-confirm, stalled, basic
	Level    string   // ok, warn, bad, info
	Title    string   // one line
	Detail   string   // what it means and what to check
	Evidence []string // the numbers behind it
}

const (
	activeWindow = 2 * time.Minute  // keepalives come every 20-30 s
	tryingWindow = 3 * time.Minute  // handshake retries come every ~5 s
	recentWork   = 15 * time.Minute // a session this recent counts as "was working"
	retryGap     = 15 * time.Second // a handshake this long after the last data is a retry
)

func ago2(now, t time.Time) string {
	if t.IsZero() {
		return "никогда"
	}
	d := now.Sub(t).Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%d с назад", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%d мин назад", int(d.Minutes()))
	}
	return fmt.Sprintf("%.1f ч назад", d.Hours())
}

func kb(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d Б", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f КБ", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1f МБ", float64(n)/1024/1024)
	}
}

func endpointIP(ep string) netip.Addr {
	ap, err := netip.ParseAddrPort(ep)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// sessionBytes estimates what the latest session that carried data moved
// before it stopped, from the stored samples (raw core counters).
func sessionBytes(samples []store.Sample) (rx, tx int64, start time.Time, ok bool) {
	for i := len(samples) - 1; i >= 0; i-- {
		if !samples[i].SessionStart.IsZero() {
			start = samples[i].SessionStart
			break
		}
	}
	if start.IsZero() || len(samples) == 0 {
		return 0, 0, start, false
	}
	base := samples[0]
	for _, x := range samples {
		if !x.At.After(start) {
			base = x
		}
	}
	last := samples[len(samples)-1]
	return last.Rx - base.Rx, last.Tx - base.Tx, start, true
}

// initsSince counts handshake initiations in the window from the samples.
func initsSince(samples []store.Sample, pd awg.PeerDiag, now time.Time, window time.Duration) uint64 {
	cut := now.Add(-window)
	for _, x := range samples {
		if !x.At.Before(cut) {
			if d := int64(pd.Inits) - x.Inits; d >= 0 {
				return uint64(d)
			}
			return pd.Inits
		}
	}
	if !pd.LastInit.IsZero() && pd.LastInit.After(cut) {
		return 1
	}
	return 0
}

// Diagnose decides the stage of one client. d is nil when the core has no
// diagnostic counters (kernel module, official amneziawg-go).
func Diagnose(c store.Client, d *awg.Diag, samples []store.Sample, now time.Time) Stage {
	if !c.Enabled {
		return Stage{Code: "disabled", Level: "info", Title: "Клиент отключён в панели",
			Detail: "Сервер не принимает его хендшейки, пока клиента не включат."}
	}
	if d == nil {
		return basicStage(c, now)
	}
	pd, known := d.Peers[c.Keys.Public]
	var ev []string
	if known {
		ev = append(ev,
			"последние данные от клиента: "+ago2(now, pd.LastTransport),
			"последний хендшейк от клиента: "+ago2(now, pd.LastInit),
			fmt.Sprintf("хендшейков принято / ответов отправлено (с запуска интерфейса): %d / %d", pd.Inits, pd.Responses))
	}

	active := known && !pd.LastTransport.IsZero() && now.Sub(pd.LastTransport) < activeWindow
	trying := known && !pd.LastInit.IsZero() && now.Sub(pd.LastInit) < tryingWindow
	retrying := trying && (pd.LastTransport.IsZero() || pd.LastInit.After(pd.LastTransport.Add(retryGap)))

	if active && !retrying {
		st := Stage{Code: "ok", Level: "ok", Title: "Соединение работает",
			Detail: "Хендшейки проходят, данные и keepalive от клиента приходят."}
		if rx, tx, start, ok := sessionBytes(samples); ok {
			ev = append(ev, fmt.Sprintf("текущая сессия с %s: получено %s, отправлено %s", start.Format("15:04:05"), kb(rx), kb(tx)))
		}
		st.Evidence = ev
		return st
	}

	if retrying {
		n := initsSince(samples, pd, now, tryingWindow)
		ev = append(ev, fmt.Sprintf("хендшейков за 3 мин: %d", n))
		if !pd.LastTransport.IsZero() && now.Sub(pd.LastTransport) < recentWork {
			st := Stage{Code: "stalled", Level: "bad", Title: "Передача обрывается: данные шли, потом остановились",
				Detail: "Сессия работала, затем от клиента перестали приходить данные, и он начал переподключаться. " +
					"Похоже на ограничение по объёму или времени потока на пути (замедление, «заморозка» после N КБ). " +
					"Проверьте тестом длинной передачи, повторяется ли обрыв на том же объёме; сравните с другой сетью клиента (Wi-Fi / мобильная)."}
			if rx, tx, start, ok := sessionBytes(samples); ok {
				ev = append(ev, fmt.Sprintf("сессия с %s до обрыва: получено %s, отправлено %s", start.Format("15:04:05"), kb(rx), kb(tx)))
			}
			st.Evidence = ev
			return st
		}
		return Stage{Code: "no-confirm", Level: "bad", Title: "Ответ сервера не доходит до клиента",
			Detail: "Хендшейки от клиента приходят, сервер на них отвечает, но клиент так и не начинает передачу. " +
				"Значит, путь клиент → сервер открыт, а сервер → клиент нет: режется обратное направление, ответ " +
				"отбрасывает NAT или фаервол на стороне клиента, или ответ не помещается (MTU).",
			Evidence: ev}
	}

	// no valid handshake recently: what else arrives from the client's address
	ip := endpointIP(c.Endpoint)
	if known && pd.Endpoint != "" {
		ip = endpointIP(pd.Endpoint)
	}
	if ip.IsValid() {
		ev = append(ev, "последний адрес клиента: "+ip.String())
		for _, src := range d.Sources {
			if src.IP != ip || now.Sub(src.Last) > tryingWindow {
				continue
			}
			ev = append(ev, fmt.Sprintf("с этого адреса: нераспознанных пакетов %d, неверных хендшейков %d, данных по неизвестной сессии %d, последний %s",
				src.Unknown, src.Invalid, src.Stale, ago2(now, src.Last)))
			if src.Invalid > 0 {
				return Stage{Code: "wrong-keys", Level: "bad", Title: "Клиент шлёт хендшейки, но с чужими ключами",
					Detail: "Пакеты по форме правильные, но ключ не подходит: у клиента старый конфиг (после «Перевыпустить конфиг») " +
						"или конфиг от другого сервера. Выдайте клиенту актуальный конфиг или ссылку.", Evidence: ev}
			}
			if src.Stale > 0 {
				return Stage{Code: "stale-session", Level: "warn", Title: "Клиент шлёт данные по сессии, которую сервер уже не знает",
					Detail: "Так бывает сразу после перезапуска интерфейса или перевыпуска конфига: клиент ещё держит старую сессию. " +
						"Обычный клиент через 1–3 минуты сам начнёт новый хендшейк. Если у клиента старый конфиг (после перевыпуска), " +
						"следом здесь появится «чужие ключи» — выдайте ему новый конфиг.", Evidence: ev}
			}
			return Stage{Code: "foreign-params", Level: "bad", Title: "Пакеты от клиента приходят, но не распознаются",
				Detail: "С адреса клиента идут пакеты, но ни один не похож на AWG с параметрами этого сервера. Скорее всего, у клиента " +
					"старый конфиг (после «Обновить маскировку» или смены уровня протокола) — выдайте новый. Реже: пакеты меняются по дороге.",
				Evidence: ev}
		}
	}
	if !known || (pd.LastInit.IsZero() && pd.LastTransport.IsZero()) {
		st := Stage{Code: "never", Level: "info", Title: "Клиент не подключался с запуска интерфейса",
			Detail: "Сервер не видел от него ни хендшейков, ни данных. Если клиент сейчас пытается подключиться, " +
				"смотрите раздел «Неопознанные источники» на странице диагностики: его пакеты могут приходить с чужими параметрами."}
		if !c.LastHandshake.IsZero() {
			ev = append(ev, "последний хендшейк по статистике панели: "+ago2(now, c.LastHandshake))
		}
		// the client's address is unknown, but someone is knocking with a
		// key the server does not know: possibly this client, outdated
		for _, src := range d.Sources {
			if now.Sub(src.Last) >= tryingWindow {
				continue
			}
			if src.Invalid > 0 {
				ev = append(ev, fmt.Sprintf("в это же время с адреса %s приходят хендшейки с неизвестным ключом (%d) — если это этот клиент, у него старый конфиг",
					src.IP, src.Invalid))
			} else if src.Stale > 0 {
				ev = append(ev, fmt.Sprintf("в это же время с адреса %s приходят данные по неизвестной серверу сессии (%d) — если это этот клиент, после перевыпуска у него старый конфиг",
					src.IP, src.Stale))
			}
		}
		st.Evidence = ev
		return st
	}
	last := pd.LastTransport
	if pd.LastInit.After(last) {
		last = pd.LastInit
	}
	return Stage{Code: "silent", Level: "warn", Title: "От клиента ничего не приходит " + strings.TrimSuffix(ago2(now, last), " назад"),
		Detail: "С последнего адреса клиента сервер не получает ничего. Либо клиент выключен, либо путь клиент → сервер перекрыт целиком " +
			"(адрес или порт сервера недоступен из сети клиента). Проверьте с другой сети клиента; если там работает — режется путь в этой сети.",
		Evidence: ev}
}

func basicStage(c store.Client, now time.Time) Stage {
	ev := []string{"последний хендшейк: " + ago2(now, c.LastHandshake)}
	if Online(c, now) {
		return Stage{Code: "basic", Level: "ok", Title: "Хендшейк недавно был",
			Detail: "Подробная диагностика по стадиям доступна только с ядром amneziawg-go из форка.", Evidence: ev}
	}
	return Stage{Code: "basic", Level: "warn", Title: "Хендшейка давно не было",
		Detail: "Ядро не отдаёт счётчики стадий (модуль ядра или официальный amneziawg-go): нельзя отличить «ничего не доходит» " +
			"от «ответ не доходит» или «старый конфиг». Для этого нужен amneziawg-go из форка (install.sh --core go-fork).",
		Evidence: ev}
}

// ForeignSource is traffic from an address that matches no working client.
type ForeignSource struct {
	awg.SourceStat
	Kind string // human description
}

// ForeignSources lists recent sources that are not clients with a working
// session: outdated configs, scanners, probes.
func ForeignSources(clients []store.Client, d *awg.Diag, now time.Time) []ForeignSource {
	if d == nil {
		return nil
	}
	healthy := map[netip.Addr]bool{}
	for _, c := range clients {
		pd, ok := d.Peers[c.Keys.Public]
		if ok && !pd.LastTransport.IsZero() && now.Sub(pd.LastTransport) < activeWindow {
			healthy[endpointIP(pd.Endpoint)] = true
		}
	}
	var out []ForeignSource
	for _, s := range d.Sources {
		if now.Sub(s.Last) > recentWork {
			continue
		}
		// junk and I-packets from a working client's address are normal;
		// handshakes with an unknown key are not, even from that address
		// (another device behind the same NAT)
		if healthy[s.IP] && s.Invalid == 0 && s.Stale == 0 {
			continue
		}
		kind := "пакеты с чужими параметрами AWG или посторонний трафик (сканеры, зонды)"
		if s.Stale > 0 {
			kind = "данные по сессии, которую сервер не знает: перезапуск интерфейса или перевыпуск — клиент переподключится сам, иначе у него старый конфиг"
		}
		if s.Invalid > 0 {
			kind = "хендшейки с неизвестным ключом — клиент со старым конфигом?"
			if healthy[s.IP] {
				kind += " С этого же адреса работает другой клиент: похоже на второе устройство за тем же NAT."
			}
		}
		out = append(out, ForeignSource{SourceStat: s, Kind: kind})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out
}

// MaskIP hides the host part of an address for reports.
func MaskIP(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.x.x", b[0], b[1])
	}
	p, _ := a.Prefix(32)
	return p.String()
}

// Report is an incident card without keys and with masked addresses, to
// paste into a chat or an issue.
func Report(c store.Client, st Stage, core string, sv store.Server, runs []store.ProbeRun, now time.Time) string {
	var w strings.Builder
	fmt.Fprintf(&w, "Время: %s\n", now.Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(&w, "Ядро: %s; уровень AWG %s; порт %d/udp; MTU %d\n", core, sv.Obf.Level, sv.ListenPort, sv.MTU)
	if c.PortRotation != "" {
		fmt.Fprintf(&w, "Смена порта у клиента: %s с\n", c.PortRotation)
	}
	fmt.Fprintf(&w, "Стадия: %s\n", st.Title)
	for _, e := range st.Evidence {
		// addresses in evidence lines are masked
		for _, f := range strings.Fields(e) {
			if a, err := netip.ParseAddr(strings.TrimRight(f, ",")); err == nil {
				e = strings.ReplaceAll(e, a.String(), MaskIP(a))
			}
		}
		fmt.Fprintf(&w, "- %s\n", e)
	}
	if len(runs) > 0 {
		w.WriteString("Проверка длинной передачи:\n")
		for _, r := range runs {
			_, text := DescribeProbe(r)
			fmt.Fprintf(&w, "- %s: %s\n", r.StartedAt.Format("2006-01-02 15:04"), text)
		}
	}
	w.WriteString("Заполните сами: регион, оператор (ASN), тип доступа (мобильный/домашний), версия клиента, что меняли перед сбоем, работает ли из другой сети.\n")
	return w.String()
}

// Short is a compact label for lists and badges. "Disabled by the admin"
// and "no recent connection" are kept apart on purpose.
func (st Stage) Short() string {
	switch st.Code {
	case "ok":
		return "Работает"
	case "disabled":
		return "Отключён администратором"
	case "never":
		return "Не подключался"
	case "silent":
		return "Нет недавнего соединения"
	case "foreign-params":
		return "Старые параметры"
	case "wrong-keys":
		return "Чужие ключи"
	case "stale-session":
		return "Старая сессия"
	case "no-confirm":
		return "Ответ не доходит"
	case "stalled":
		return "Обрыв передачи"
	case "basic":
		if st.Level == "ok" {
			return "На связи"
		}
		return "Нет недавнего соединения"
	}
	return st.Title
}

// Activity is the latest sign of life of a client. With the fork core it is
// the last data or keepalive from the client; otherwise only the last
// handshake is known, and the label says so.
type Activity struct {
	At     time.Time
	IsData bool // true: last data from the client; false: last handshake
}

// Label names what At means.
func (a Activity) Label() string {
	if a.IsData {
		return "Последняя активность"
	}
	return "Последний хендшейк"
}

// ActivityOf picks the right timestamp for a client.
func ActivityOf(c store.Client, d *awg.Diag) Activity {
	if d != nil {
		if pd, ok := d.Peers[c.Keys.Public]; ok {
			return Activity{At: pd.LastTransport, IsData: true}
		}
	}
	return Activity{At: c.LastHandshake}
}

// ClientDiag is everything the UI shows for one client.
type ClientDiag struct {
	Stage     Stage
	Report    string
	Available bool          // the core reports diagnostic counters
	Peer      *awg.PeerDiag // the core's counters for this client, nil without them
	Activity  Activity
}

// LastHandshake prefers the core's live value over the polled one.
func (cd ClientDiag) LastHandshake(c store.Client) time.Time {
	if cd.Peer != nil && !cd.Peer.LastHandshake.IsZero() {
		return cd.Peer.LastHandshake
	}
	return c.LastHandshake
}

// DiagnoseClient gathers the counters and history and decides the stage.
func (p *Panel) DiagnoseClient(ctx context.Context, c store.Client) ClientDiag {
	d, err := p.Core.Diag(ctx)
	if err != nil {
		d = nil
	}
	samples, _ := p.Store.Samples(ctx, c.ID, time.Now().Add(-recentWork-tryingWindow))
	now := time.Now()
	st := Diagnose(c, d, samples, now)
	sv, _ := p.Store.Server(ctx)
	runs, _ := p.Store.ProbeRuns(ctx, c.ID, 3)
	cd := ClientDiag{Stage: st, Report: Report(c, st, p.Core.Detect(ctx).Kind(), sv, runs, now), Available: d != nil,
		Activity: ActivityOf(c, d)}
	if d != nil {
		if pd, ok := d.Peers[c.Keys.Public]; ok {
			cd.Peer = &pd
		}
	}
	return cd
}

// ClientRow is one line of the clients list.
type ClientRow struct {
	Client   store.Client
	Stage    Stage
	Activity Activity
}

// ClientRows decides the state of every client with one read of the
// core's counters.
func (p *Panel) ClientRows(ctx context.Context) ([]ClientRow, bool, error) {
	clients, err := p.Store.Clients(ctx)
	if err != nil {
		return nil, false, err
	}
	d, derr := p.Core.Diag(ctx)
	if derr != nil {
		d = nil
	}
	now := time.Now()
	rows := make([]ClientRow, 0, len(clients))
	for _, c := range clients {
		samples, _ := p.Store.Samples(ctx, c.ID, now.Add(-recentWork-tryingWindow))
		rows = append(rows, ClientRow{Client: c, Stage: Diagnose(c, d, samples, now), Activity: ActivityOf(c, d)})
	}
	return rows, d != nil, nil
}

// collectDiag stores a sample per client from the core's counters.
func (p *Panel) collectDiag(ctx context.Context) error {
	clients, err := p.Store.Clients(ctx)
	if err != nil {
		return err
	}
	d, err := p.Core.Diag(ctx)
	if errors.Is(err, awg.ErrNoDiag) {
		// the stages from the handshake time alone
		return p.recordStages(ctx, clients, nil, time.Now())
	}
	if err != nil {
		return err
	}
	var samples []store.Sample
	for _, c := range clients {
		pd, ok := d.Peers[c.Keys.Public]
		if !ok {
			continue
		}
		samples = append(samples, store.Sample{ClientID: c.ID, At: d.At, Rx: pd.Rx, Tx: pd.Tx, Inits: int64(pd.Inits),
			LastTransport: pd.LastTransport, SessionStart: pd.SessionStart})
	}
	if err := p.Store.AddSamples(ctx, samples, 24*time.Hour); err != nil {
		return err
	}
	return p.recordStages(ctx, clients, d, d.At)
}
