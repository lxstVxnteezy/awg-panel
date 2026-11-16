// Package panel is the application logic: it keeps the store, the
// generated configs and the running interface in agreement.
package panel

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/gen"
	"github.com/lxstVxnteezy/awg-panel/internal/host"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// Core is what the panel needs from the interface manager.
type Core interface {
	ReadConfig() (string, error)
	WriteConfig(content string) error
	IsUp(ctx context.Context) bool
	Up(ctx context.Context) error
	Down(ctx context.Context) error
	Restart(ctx context.Context) error
	Sync(ctx context.Context) error
	Dump(ctx context.Context) ([]store.PeerStat, error)
	Detect(ctx context.Context) awg.CoreInfo
	// Diag returns awg.ErrNoDiag when the core has no stage counters
	Diag(ctx context.Context) (*awg.Diag, error)
}

// Host is the server operating system (nil: not shown).
type Host interface {
	Info(ctx context.Context) host.Info
	Reboot(ctx context.Context) error
}

type Panel struct {
	Store *store.Store
	Core  Core
	Host  Host
	// ProbePort is where the long transfer test listens on the server's
	// tunnel address; 0 = off.
	ProbePort int
	// Resolve and LocalAddrs check the server's address; nil = the
	// system resolver and the interfaces' addresses. ResolveRU asks a
	// Russian resolver what clients in Russia get; nil = 77.88.8.8.
	Resolve    Resolver
	ResolveRU  Resolver
	LocalAddrs []netip.Addr
	// Interface is the interface the Core manages (panel.json). It is what
	// the pages show and what a new server is saved with; "" = whatever
	// the database says.
	Interface string
	// Probe checks that something answers QUIC; nil = a real UDP probe.
	Probe Prober
	// Alerts sends the alarm out of the panel; nil = the real sender.
	Alerts AlertSender
	// HTTP fetches the list of blocked sites; nil = http.DefaultClient.
	HTTP   *http.Client
	lists  atomic.Pointer[BlockList] // the ready lists, cached (blocklist.go)
	mu     sync.Mutex                // serializes config changes
	stages stageLog
	alarm  alarmState
}

// InterfaceName is the name of the interface the panel really drives: the
// one the Core was created for, not what an older database remembers.
func (p *Panel) InterfaceName(sv store.Server) string {
	if p.Interface != "" {
		return p.Interface
	}
	return sv.Interface
}

// applyTimeout bounds one change of the running interface: awg-quick and
// systemctl normally take a few seconds.
const applyTimeout = 3 * time.Minute

// detached returns a context for work on the interface that must not stop
// halfway. A request context ends when the browser goes away (a closed
// tab, a second click on the button), and exec would then kill awg-quick
// or systemctl in the middle of a restart, and the rollback after it as
// well: the interface would stay down or run a config the database does
// not know. Values of ctx are kept, its cancellation is not.
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
}

// ApplyError means the core rejected the new configuration. The change was
// rolled back in the database and the previous config restored. Restore is
// set when the interface ran before the change and could not be brought
// back up with the previous config: the VPN is down.
type ApplyError struct{ Err, Restore error }

func (e *ApplyError) Error() string {
	msg := "ядро не приняло новую конфигурацию, изменения отменены: " + e.Err.Error()
	if e.Restore != nil {
		msg += ". Поднять VPN с прежней конфигурацией тоже не удалось, сейчас он выключен: " + e.Restore.Error()
	}
	return msg
}
func (e *ApplyError) Unwrap() error { return e.Err }

// how a change reaches the running interface
type applyKind int

const (
	applyNone    applyKind = iota // only client configs change
	applySync                     // peers changed: awg syncconf, nobody is dropped
	applyRestart                  // interface settings changed: restart if running
	applyUp                       // setup: bring the interface up (restart if running)
)

func (p *Panel) applyCore(ctx context.Context, kind applyKind) error {
	switch kind {
	case applySync:
		return p.Core.Sync(ctx)
	case applyRestart:
		if p.Core.IsUp(ctx) {
			return p.Core.Restart(ctx)
		}
	case applyUp:
		if p.Core.IsUp(ctx) {
			return p.Core.Restart(ctx)
		}
		return p.Core.Up(ctx)
	}
	return nil
}

// restoreCore applies the previous config after a failed change: the
// interface ends up as it was before, running or not.
func (p *Panel) restoreCore(ctx context.Context, kind applyKind, wasUp bool) error {
	switch {
	case !wasUp:
		if kind == applySync || !p.Core.IsUp(ctx) {
			return nil
		}
		// a failed first start left something half up
		return p.Core.Down(ctx)
	case !p.Core.IsUp(ctx):
		return p.Core.Up(ctx)
	case kind == applySync:
		return p.Core.Sync(ctx)
	default:
		return p.Core.Restart(ctx)
	}
}

// change runs fn in a transaction, renders the server config from the
// result and applies it. If the core rejects it, the transaction is rolled
// back and the previous config file is put back and applied again, so the
// database, the file and the interface never disagree.
func (p *Panel) change(ctx context.Context, kind applyKind, fn func(s *store.Store) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	ctx, cancel := detached(ctx)
	defer cancel()
	return p.Store.InTx(ctx, func(s *store.Store) error {
		if err := fn(s); err != nil {
			return err
		}
		if kind == applyNone {
			return nil
		}
		conf, err := renderServer(ctx, s, p.ProbePort)
		if err != nil {
			return err
		}
		prev, prevErr := p.Core.ReadConfig()
		// a failed restart leaves the interface down: remember whether it
		// ran, so the rollback brings it back instead of leaving it off
		wasUp := p.Core.IsUp(ctx)
		if err := p.Core.WriteConfig(conf); err != nil {
			return err
		}
		if err := p.applyCore(ctx, kind); err != nil {
			applyErr := &ApplyError{Err: err}
			if prevErr == nil && prev != "" {
				if werr := p.Core.WriteConfig(prev); werr != nil {
					applyErr.Restore = werr
				} else {
					applyErr.Restore = p.restoreCore(ctx, kind, wasUp)
				}
				if applyErr.Restore != nil {
					log.Printf("restoring the previous config failed too: %v", applyErr.Restore)
				}
			}
			return applyErr
		}
		return nil
	})
}

var ErrNotSetUp = errors.New("сервер ещё не настроен")

// SetupInput is the server settings form.
type SetupInput struct {
	Interface      string
	Endpoint       string
	ListenPort     int
	Subnet         string
	DNS            string
	MTU            int
	WAN            string
	SNI            string
	Level          gen.Level
	DisableCookies bool
}

// Warning is shown to the user but does not block the action.
type Warning string

func (in *SetupInput) validate() ([]Warning, error) {
	var warns []Warning
	in.Endpoint = strings.TrimSpace(in.Endpoint)
	if in.Endpoint == "" {
		return nil, errors.New("укажите адрес сервера: публичный IP или домен")
	}
	if strings.ContainsAny(in.Endpoint, " \t\n\r/") {
		return nil, fmt.Errorf("неверный адрес сервера %q", in.Endpoint)
	}
	if in.Interface == "" {
		in.Interface = "awg0"
	}
	if !gen.ValidWAN(in.Interface) {
		return nil, fmt.Errorf("неверное имя интерфейса %q", in.Interface)
	}
	if in.ListenPort < 1 || in.ListenPort > 65535 {
		return nil, fmt.Errorf("неверный порт %d", in.ListenPort)
	}
	pfx, err := netip.ParsePrefix(strings.TrimSpace(in.Subnet))
	if err != nil || !pfx.Addr().Is4() || pfx.Bits() > 30 || pfx.Bits() < 8 {
		return nil, fmt.Errorf("подсеть %q должна быть IPv4-сетью от /8 до /30", in.Subnet)
	}
	in.Subnet = pfx.Masked().String()
	if in.MTU < 1280 || in.MTU > 1420 {
		return nil, fmt.Errorf("MTU %d вне диапазона 1280–1420", in.MTU)
	}
	in.WAN = strings.TrimSpace(in.WAN)
	if in.WAN != "" && !gen.ValidWAN(in.WAN) {
		return nil, fmt.Errorf("неверное имя внешнего интерфейса %q", in.WAN)
	}
	if !in.Level.Valid() {
		return nil, fmt.Errorf("неизвестный уровень протокола %q", in.Level)
	}
	if strings.ContainsAny(in.DNS, "\n\r") {
		return nil, errors.New("неверный DNS")
	}
	if in.Level.HasIPackets() {
		if strings.TrimSpace(in.SNI) == "" {
			if in.SNI = gen.DefaultSNI(in.Endpoint); in.SNI == "" {
				warns = append(warns, Warning("Адрес сервера — IP. "+noSNIWarning))
			}
		} else if in.SNI, err = gen.NormalizeSNI(in.SNI); err != nil {
			return nil, fmt.Errorf("SNI: %w", err)
		}
	}
	if in.Level.Legacy() {
		warns = append(warns, Warning(fmt.Sprintf("Уровень %s уязвим к блокировкам: Amnezia сообщает, что 1.5 и 2.0 уже блокируются, и рекомендует 3.1. Оставляйте его, только если старые клиенты или ядро не понимают 3.x.", in.Level)))
	}
	if !in.Level.HasTrailersAndCookies() {
		// the key exists only from 3.1 on: older cores and clients would
		// reject it, and it is not rendered for them anyway
		in.DisableCookies = false
	}
	if in.DisableCookies {
		warns = append(warns, "Cookies отключены: у сервера нет защиты от флуда хендшейками.")
	}
	return warns, nil
}

// Setup creates the server and brings the interface up.
func (p *Panel) Setup(ctx context.Context, in SetupInput) ([]Warning, error) {
	if p.Interface != "" {
		// the interface is chosen in panel.json, not in the form
		in.Interface = p.Interface
	}
	warns, err := in.validate()
	if err != nil {
		return nil, err
	}
	obf, err := gen.NewObfuscation(in.Level)
	if err != nil {
		return nil, err
	}
	err = p.change(ctx, applyUp, func(s *store.Store) error {
		if _, err := s.Server(ctx); err == nil {
			return errors.New("сервер уже настроен")
		}
		return s.SaveServer(ctx, store.Server{
			Interface: in.Interface, Endpoint: in.Endpoint, ListenPort: in.ListenPort, Subnet: in.Subnet,
			DNS: in.DNS, MTU: in.MTU, WAN: in.WAN, SNI: in.SNI, DisableCookies: in.DisableCookies,
			Keys: gen.NewKeyPair(), Obf: obf,
		})
	})
	return warns, err
}

// UpdateServer changes server settings. Changing the level or SNI gives
// every client new I-packets; obfuscation parameters are regenerated only
// when the level changes. Clients need their configs again in both cases.
func (p *Panel) UpdateServer(ctx context.Context, in SetupInput) (warns []Warning, clientsChanged bool, err error) {
	err = p.change(ctx, applyRestart, func(s *store.Store) error {
		sv, err := s.Server(ctx)
		if err != nil {
			return err
		}
		// renaming the interface is not supported; a database that
		// remembers another name than the one in use is corrected
		sv.Interface = p.InterfaceName(sv)
		in.Interface = sv.Interface
		if warns, err = in.validate(); err != nil {
			return err
		}
		if in.Subnet != sv.Subnet {
			return errors.New("подсеть нельзя сменить после настройки")
		}
		levelChanged := in.Level != sv.Obf.Level
		sniChanged := in.SNI != sv.SNI
		clientsChanged = levelChanged || sniChanged || in.Endpoint != sv.Endpoint ||
			in.ListenPort != sv.ListenPort || in.MTU != sv.MTU || in.DNS != sv.DNS || in.DisableCookies != sv.DisableCookies
		if levelChanged {
			old := sv.Obf
			if sv.Obf, err = gen.NewObfuscation(in.Level); err != nil {
				return err
			}
			sv.Obf.KeepJunk(old)
		}
		sv.Endpoint, sv.ListenPort, sv.DNS, sv.MTU, sv.WAN, sv.SNI, sv.DisableCookies =
			in.Endpoint, in.ListenPort, in.DNS, in.MTU, in.WAN, in.SNI, in.DisableCookies
		if err := s.SaveServer(ctx, sv); err != nil {
			return err
		}
		if levelChanged || sniChanged {
			return regenIPackets(ctx, s, sv)
		}
		return nil
	})
	return warns, clientsChanged, err
}

// RegenerateObfuscation replaces H, S, junk, header protection key and all
// I-packets. Every client has to import its config again.
func (p *Panel) RegenerateObfuscation(ctx context.Context) error {
	return p.change(ctx, applyRestart, func(s *store.Store) error {
		sv, err := s.Server(ctx)
		if err != nil {
			return err
		}
		old := sv.Obf
		if sv.Obf, err = gen.NewObfuscation(sv.Obf.Level); err != nil {
			return err
		}
		sv.Obf.KeepJunk(old) // the administrator's choice, not a parameter to hide
		if err := s.SaveServer(ctx, sv); err != nil {
			return err
		}
		return regenIPackets(ctx, s, sv)
	})
}

// SetJunk sets Jc, Jmin and Jmax for everyone (reset: back to the
// default). Junk is only sent, never checked: the two sides need not
// agree, so configs already handed out keep working; clients get the new
// values with their next config. The server config carries them too, so
// the interface is restarted.
func (p *Panel) SetJunk(ctx context.Context, reset bool, jc, jmin, jmax int) error {
	return p.change(ctx, applyRestart, func(s *store.Store) error {
		sv, err := s.Server(ctx)
		if err != nil {
			return err
		}
		if reset {
			sv.Obf.ResetJunk()
		} else if err := sv.Obf.SetJunk(jc, jmin, jmax); err != nil {
			return err
		}
		return s.SaveServer(ctx, sv)
	})
}

func regenIPackets(ctx context.Context, s *store.Store, sv store.Server) error {
	clients, err := s.Clients(ctx)
	if err != nil {
		return err
	}
	for _, c := range clients {
		ipk, err := gen.IPackets(sv.Obf.Level, sv.SNI, c.CompactIPackets)
		if err != nil {
			return err
		}
		if err := s.SetClientIPackets(ctx, c.ID, ipk); err != nil {
			return err
		}
	}
	return nil
}

func validName(name string) error {
	if name == "" || utf8.RuneCountInString(name) > 64 {
		return errors.New("имя клиента должно быть от 1 до 64 символов")
	}
	if strings.ContainsAny(name, "\n\r\t/\\") {
		return errors.New("имя клиента не должно содержать переводы строк, табуляцию и слэши")
	}
	return nil
}

// AddClient creates a client and adds it to the running interface.
func (p *Panel) AddClient(ctx context.Context, name string) (int64, error) {
	name = strings.TrimSpace(name)
	if err := validName(name); err != nil {
		return 0, err
	}
	var id int64
	err := p.change(ctx, applySync, func(s *store.Store) error {
		sv, err := s.Server(ctx)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return ErrNotSetUp
			}
			return err
		}
		subnet, err := sv.Prefix()
		if err != nil {
			return err
		}
		addr, err := s.NextAddress(ctx, subnet)
		if err != nil {
			return fmt.Errorf("в подсети %s не осталось свободных адресов", subnet)
		}
		ipk, err := gen.IPackets(sv.Obf.Level, sv.SNI, false)
		if err != nil {
			return err
		}
		id, err = s.AddClient(ctx, store.Client{
			Name: name, Keys: gen.NewKeyPair(), PSK: gen.NewPSK(), Address: addr, IPackets: ipk, Enabled: true,
		})
		if err != nil && strings.Contains(err.Error(), "UNIQUE") {
			return fmt.Errorf("клиент с именем %q уже есть", name)
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

func (p *Panel) SetClientEnabled(ctx context.Context, id int64, enabled bool) error {
	return p.change(ctx, applySync, func(s *store.Store) error {
		return s.SetClientEnabled(ctx, id, enabled)
	})
}

func (p *Panel) DeleteClient(ctx context.Context, id int64) error {
	return p.change(ctx, applySync, func(s *store.Store) error {
		return s.DeleteClient(ctx, id)
	})
}

// ReissueClient gives a client new keys, PSK and I-packets: the old config
// stops working (lost device, leaked file); name and address stay.
func (p *Panel) ReissueClient(ctx context.Context, id int64) error {
	return p.change(ctx, applySync, func(s *store.Store) error {
		sv, err := s.Server(ctx)
		if err != nil {
			return err
		}
		c, err := s.Client(ctx, id)
		if err != nil {
			return err
		}
		ipk, err := gen.IPackets(sv.Obf.Level, sv.SNI, c.CompactIPackets)
		if err != nil {
			return err
		}
		if err := s.SetClientKeys(ctx, id, gen.NewKeyPair(), gen.NewPSK(), ipk); err != nil {
			return err
		}
		// a leaked config may come with a leaked link: replace it too
		if c.SubToken != "" {
			return s.SetClientSubToken(ctx, id, store.RandomToken(16))
		}
		return nil
	})
}

// NewSubLink gives a client a subscription link (replacing an old one).
func (p *Panel) NewSubLink(ctx context.Context, id int64) error {
	return p.change(ctx, applyNone, func(s *store.Store) error {
		return s.SetClientSubToken(ctx, id, store.RandomToken(16))
	})
}

// RemoveSubLink makes the client's subscription link stop working.
func (p *Panel) RemoveSubLink(ctx context.Context, id int64) error {
	return p.change(ctx, applyNone, func(s *store.Store) error {
		return s.SetClientSubToken(ctx, id, "")
	})
}

// SubConfig returns the config for a subscription link. Disabled clients
// and unknown tokens look the same: not found.
func (p *Panel) SubConfig(ctx context.Context, token string) (store.Client, string, error) {
	c, err := p.Store.ClientBySubToken(ctx, token)
	if err != nil {
		return c, "", err
	}
	if !c.Enabled {
		return c, "", store.ErrNotFound
	}
	// Use the client snapshot authorized by this token. Re-reading by ID
	// could disclose freshly rotated keys to a request using the old link.
	return p.renderClientConfig(ctx, c)
}

// DefaultPortRotation is offered for clients on the fork.
const DefaultPortRotation = "120-300"

// NormalizePortRotation checks a rotation interval: "" or "0" (off),
// "N" or "LO-HI" seconds, at least 10 (as amneziawg-go enforces).
func NormalizePortRotation(v string) (string, error) {
	v = strings.ReplaceAll(strings.TrimSpace(v), " ", "")
	if v == "" || v == "0" {
		return "", nil
	}
	loS, hiS, isRange := strings.Cut(v, "-")
	lo, err1 := strconv.Atoi(loS)
	hi := lo
	var err2 error
	if isRange {
		hi, err2 = strconv.Atoi(hiS)
	}
	if err1 != nil || err2 != nil || hi < lo {
		return "", fmt.Errorf("интервал смены порта %q: нужно число секунд или диапазон, например 120-300", v)
	}
	if lo < 10 || hi > 86400 {
		return "", errors.New("интервал смены порта: от 10 секунд до суток")
	}
	if lo == hi {
		return strconv.Itoa(lo), nil
	}
	return fmt.Sprintf("%d-%d", lo, hi), nil
}

// PresetRU is the fork's list of Russian zones and services.
const PresetRU = "preset:ru"

// PresetBlocked is the fork's list of services blocked or unavailable
// from Russia (tunnel-only mode).
const PresetBlocked = "preset:blocked"

// Split tunneling modes of a fork client.
const (
	SplitAll    = "all"    // everything through the tunnel
	SplitDirect = "direct" // DirectDomains bypass the tunnel
	SplitTunnel = "tunnel" // only TunnelDomains go into the tunnel
)

// NormalizeDirectDomains checks a domain list for the fork's split
// tunneling: "preset:ru" and domain names, comma separated.
func NormalizeDirectDomains(v string) (string, error) {
	var out []string
	seen := map[string]bool{}
	for _, d := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		d = strings.TrimPrefix(strings.Trim(strings.ToLower(d), "."), "*.")
		if d == "" || seen[d] {
			continue
		}
		if d != PresetRU && d != PresetBlocked {
			if strings.ContainsAny(d, "=<>\"'`$;") || utf8.RuneCountInString(d) > 253 || !strings.Contains(d, ".") && utf8.RuneCountInString(d) < 2 {
				return "", fmt.Errorf("«%s» не похоже на домен", d)
			}
		}
		seen[d] = true
		out = append(out, d)
	}
	if len(out) > 200 {
		return "", errors.New("не больше 200 доменов")
	}
	return strings.Join(out, ", "), nil
}

// SetClientDirectDomains sets the sites that bypass the tunnel on a fork
// client. The server config does not change.
func (p *Panel) SetClientDirectDomains(ctx context.Context, id int64, domains string) error {
	domains, err := NormalizeDirectDomains(domains)
	if err != nil {
		return err
	}
	return p.change(ctx, applyNone, func(s *store.Store) error {
		return s.SetClientDirectDomains(ctx, id, domains)
	})
}

// SetClientSplit sets a fork client's split tunneling: a mode, whether
// the mode's ready list (Russian sites, blocked services) is included, and
// the admin's own domains. The server config does not change.
func (p *Panel) SetClientSplit(ctx context.Context, id int64, mode string, preset bool, extra string) error {
	list := extra
	switch mode {
	case SplitDirect:
		if preset {
			list = PresetRU + ", " + extra
		}
	case SplitTunnel:
		if preset {
			list = PresetBlocked + ", " + extra
		}
	case SplitAll, "":
		list = ""
	default:
		return fmt.Errorf("неизвестный режим %q", mode)
	}
	list, err := NormalizeDirectDomains(list)
	if err != nil {
		return err
	}
	if mode == SplitTunnel {
		if list == "" {
			return errors.New("укажите сайты, которые пойдут в туннель, или включите готовый список")
		}
		sv, err := p.Store.Server(ctx)
		if err != nil {
			return err
		}
		if strings.TrimSpace(sv.DNS) == "" {
			return errors.New("для режима «в туннель только заблокированное» у сервера должен быть указан DNS: через него приложение узнаёт, какие запросы вести в туннель")
		}
	}
	direct, tunnel := "", ""
	switch mode {
	case SplitDirect:
		direct = list
	case SplitTunnel:
		tunnel = list
	}
	return p.change(ctx, applyNone, func(s *store.Store) error {
		return s.SetClientSplit(ctx, id, direct, tunnel)
	})
}

// SplitOf describes a client's split tunneling for the form.
func SplitOf(c store.Client) (mode string, preset bool, extra string) {
	list, mode, presetName := c.DirectDomains, SplitDirect, PresetRU
	if c.TunnelDomains != "" {
		list, mode, presetName = c.TunnelDomains, SplitTunnel, PresetBlocked
	}
	if list == "" {
		return SplitAll, true, ""
	}
	var rest []string
	for _, x := range strings.Split(list, ",") {
		x = strings.TrimSpace(x)
		switch {
		case x == presetName:
			preset = true
		case x != "":
			rest = append(rest, x)
		}
	}
	return mode, preset, strings.Join(rest, ", ")
}

// SetClientPortRotation turns local port rotation on ("120-300") or off
// ("") in a client's config. Only clients on the lxstVxnteezy fork
// understand it; the server config does not change.
func (p *Panel) SetClientPortRotation(ctx context.Context, id int64, rang string) error {
	rang, err := NormalizePortRotation(rang)
	if err != nil {
		return err
	}
	return p.change(ctx, applyNone, func(s *store.Store) error {
		return s.SetClientPortRotation(ctx, id, rang)
	})
}

// SetClientCompactIPackets switches a client to I-packets that fit the
// Linux kernel module (on) or back to the full Chrome-like flight (off).
// The keys stay; the client imports its config again. Only the client's
// config changes.
func (p *Panel) SetClientCompactIPackets(ctx context.Context, id int64, compact bool) error {
	return p.change(ctx, applyNone, func(s *store.Store) error {
		sv, err := s.Server(ctx)
		if err != nil {
			return err
		}
		ipk, err := gen.IPackets(sv.Obf.Level, sv.SNI, compact)
		if err != nil {
			return err
		}
		return s.SetClientCompactIPackets(ctx, id, compact, ipk)
	})
}

// ClientConfig renders a client's awg-quick config.
func (p *Panel) ClientConfig(ctx context.Context, id int64) (store.Client, string, error) {
	c, err := p.Store.Client(ctx, id)
	if err != nil {
		return store.Client{}, "", err
	}
	return p.renderClientConfig(ctx, c)
}

func (p *Panel) renderClientConfig(ctx context.Context, c store.Client) (store.Client, string, error) {
	sv, err := p.Store.Server(ctx)
	if err != nil {
		return c, "", err
	}
	ipk := c.IPackets
	if c.PortRotation != "" && sv.Obf.Level.HasIPackets() {
		// the fork builds a new QUIC Initial before every handshake instead
		// of resending the same bytes (and the config fits a QR code);
		// without an SNI it is "<quic>", a ClientHello without server_name
		ipk = []string{gen.QUICTag(sv.SNI)}
	}
	return c, gen.ClientConfig(gen.Client{
		PrivateKey: c.Keys.Private, PSK: c.PSK, Address: c.Address, DNS: sv.DNS, MTU: sv.MTU,
		IPackets: ipk, ServerPublicKey: sv.Keys.Public, Endpoint: gen.HostPort(sv.Endpoint, sv.ListenPort),
		DisableCookies: sv.DisableCookies, PortRotation: c.PortRotation, DirectDomains: forkOnly(c, c.DirectDomains), TunnelDomains: forkOnly(c, c.TunnelDomains), Obf: sv.Obf,
	}), nil
}

// forkOnly keeps a fork-only setting out of configs for official apps,
// which reject unknown keys. A client is on the fork when it rotates ports.
func forkOnly(c store.Client, v string) string {
	if c.PortRotation == "" {
		return ""
	}
	return v
}

// renderServer renders the server config with the enabled clients.
func renderServer(ctx context.Context, s *store.Store, probePort int) (string, error) {
	sv, err := s.Server(ctx)
	if err != nil {
		return "", err
	}
	addr, err := sv.Address()
	if err != nil {
		return "", err
	}
	clients, err := s.Clients(ctx)
	if err != nil {
		return "", err
	}
	var peers []gen.Peer
	for _, c := range clients {
		if c.Enabled {
			peers = append(peers, gen.Peer{Name: c.Name, PublicKey: c.Keys.Public, PSK: c.PSK, Address: c.Address})
		}
	}
	return gen.ServerConfig(gen.Server{
		PrivateKey: sv.Keys.Private, Address: addr, ListenPort: sv.ListenPort, MTU: sv.MTU,
		WAN: sv.WAN, DisableCookies: sv.DisableCookies, ProbePort: probePort, Obf: sv.Obf,
	}, peers), nil
}

// ProbeURL is the long transfer test page as a client inside the tunnel
// opens it; "" when the test is off or the server is not set up.
func (p *Panel) ProbeURL(ctx context.Context) string {
	addr, ok := p.ServerTunnelAddr(ctx)
	if !ok || p.ProbePort <= 0 {
		return ""
	}
	return fmt.Sprintf("http://%s:%d/", addr, p.ProbePort)
}

// ServerTunnelAddr is the server's own address inside the tunnel.
func (p *Panel) ServerTunnelAddr(ctx context.Context) (netip.Addr, bool) {
	sv, err := p.Store.Server(ctx)
	if err != nil {
		return netip.Addr{}, false
	}
	a, err := sv.Address()
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Addr(), true
}

// Bootstrap brings the interface up when the server is set up but has no
// config file yet: the panel was restored from a backup on a new machine.
// An existing config is left alone, so a panel restart never drops clients.
func (p *Panel) Bootstrap(ctx context.Context) error {
	if _, err := p.Store.Server(ctx); err != nil {
		return nil // not set up yet
	}
	if conf, err := p.Core.ReadConfig(); err != nil || conf != "" {
		return err
	}
	log.Printf("no interface config: writing it from the database and bringing the interface up")
	return p.Start(ctx)
}

// Interface control.
func (p *Panel) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	ctx, cancel := detached(ctx)
	defer cancel()
	conf, err := renderServer(ctx, p.Store, p.ProbePort)
	if err != nil {
		return err
	}
	if err := p.Core.WriteConfig(conf); err != nil {
		return err
	}
	return p.Core.Up(ctx)
}

func (p *Panel) Stop(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	ctx, cancel := detached(ctx)
	defer cancel()
	return p.Core.Down(ctx)
}

func (p *Panel) Restart(ctx context.Context) error {
	return p.change(ctx, applyRestart, func(*store.Store) error { return nil })
}

// CollectStats polls the interface every interval until ctx ends.
func (p *Panel) CollectStats(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := p.collectOnce(ctx); err != nil && ctx.Err() == nil {
			log.Printf("stats: %v", err)
		}
		if ctx.Err() == nil {
			p.checkAlarm(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (p *Panel) collectOnce(ctx context.Context) error {
	if !p.Core.IsUp(ctx) {
		return nil
	}
	stats, err := p.Core.Dump(ctx)
	if err != nil {
		return err
	}
	if err := p.Store.UpdateStats(ctx, stats); err != nil {
		return err
	}
	return p.collectDiag(ctx)
}

// Online reports whether a handshake happened recently: WireGuard
// handshakes every 2 minutes while traffic flows.
func Online(c store.Client, now time.Time) bool {
	return !c.LastHandshake.IsZero() && now.Sub(c.LastHandshake) < 3*time.Minute
}
