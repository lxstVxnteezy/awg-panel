// Package panel is the application logic: it keeps the store, the
// generated configs and the running interface in agreement.
package panel

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/gen"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// Core is what the panel needs from the interface manager.
type Core interface {
	WriteConfig(content string) error
	IsUp(ctx context.Context) bool
	Up(ctx context.Context) error
	Down(ctx context.Context) error
	Restart(ctx context.Context) error
	Sync(ctx context.Context) error
	Dump(ctx context.Context) ([]store.PeerStat, error)
	Detect(ctx context.Context) awg.CoreInfo
}

type Panel struct {
	Store *store.Store
	Core  Core
	mu    sync.Mutex // serializes config changes
}

var ErrNotSetUp = errors.New("server is not set up yet")

// SetupInput is the first-run form.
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
		return nil, errors.New("endpoint is required: the public IP or domain of this server")
	}
	if in.Interface == "" {
		in.Interface = "awg0"
	}
	if !gen.ValidWAN(in.Interface) {
		return nil, fmt.Errorf("bad interface name %q", in.Interface)
	}
	if in.ListenPort < 1 || in.ListenPort > 65535 {
		return nil, fmt.Errorf("bad port %d", in.ListenPort)
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(in.Subnet))
	if err != nil || !p.Addr().Is4() || p.Bits() > 30 || p.Bits() < 8 {
		return nil, fmt.Errorf("subnet %q must be an IPv4 network between /8 and /30", in.Subnet)
	}
	in.Subnet = p.Masked().String()
	if in.MTU < 1280 || in.MTU > 1420 {
		return nil, fmt.Errorf("MTU %d is out of range 1280-1420", in.MTU)
	}
	in.WAN = strings.TrimSpace(in.WAN)
	if in.WAN != "" && !gen.ValidWAN(in.WAN) {
		return nil, fmt.Errorf("bad WAN interface name %q", in.WAN)
	}
	if !in.Level.Valid() {
		return nil, fmt.Errorf("unknown AmneziaWG level %q", in.Level)
	}
	if strings.ContainsAny(in.DNS, "\n\r") {
		return nil, errors.New("bad DNS")
	}
	if in.Level.HasIPackets() {
		if strings.TrimSpace(in.SNI) == "" {
			sni, mismatch := gen.DefaultSNI(in.Endpoint)
			in.SNI = sni
			if mismatch {
				warns = append(warns, Warning(fmt.Sprintf("The endpoint is an IP address, so the QUIC disguise uses %s, which does not resolve to this server. A DPI comparing SNI with the destination IP can flag it: point a domain of yours at the server and use it as the endpoint or SNI.", sni)))
			}
		} else if in.SNI, err = gen.NormalizeSNI(in.SNI); err != nil {
			return nil, err
		}
	}
	if in.DisableCookies {
		warns = append(warns, "Cookies are disabled: the server has no protection against handshake floods.")
	}
	return warns, nil
}

// Setup creates the server and brings the interface up.
func (p *Panel) Setup(ctx context.Context, in SetupInput) ([]Warning, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	warns, err := in.validate()
	if err != nil {
		return nil, err
	}
	obf, err := gen.NewObfuscation(in.Level)
	if err != nil {
		return nil, err
	}
	sv := store.Server{
		Interface: in.Interface, Endpoint: in.Endpoint, ListenPort: in.ListenPort, Subnet: in.Subnet,
		DNS: in.DNS, MTU: in.MTU, WAN: in.WAN, SNI: in.SNI, DisableCookies: in.DisableCookies,
		Keys: gen.NewKeyPair(), Obf: obf,
	}
	if err := p.Store.SaveServer(ctx, sv); err != nil {
		return nil, err
	}
	if err := p.writeLocked(ctx); err != nil {
		return warns, err
	}
	if p.Core.IsUp(ctx) {
		return warns, p.Core.Restart(ctx)
	}
	return warns, p.Core.Up(ctx)
}

// UpdateServer changes server settings. Changing the level or SNI gives
// every client new I-packets; obfuscation parameters are regenerated only
// when the level changes. Clients need their configs again in both cases.
func (p *Panel) UpdateServer(ctx context.Context, in SetupInput) (warns []Warning, clientsChanged bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	sv, err := p.Store.Server(ctx)
	if err != nil {
		return nil, false, err
	}
	in.Interface = sv.Interface // renaming the interface is not supported
	if warns, err = in.validate(); err != nil {
		return nil, false, err
	}
	if in.Subnet != sv.Subnet {
		return nil, false, errors.New("the subnet cannot be changed once clients exist; set up a new server instead")
	}
	levelChanged := in.Level != sv.Obf.Level
	sniChanged := in.SNI != sv.SNI
	clientsChanged = levelChanged || sniChanged || in.Endpoint != sv.Endpoint ||
		in.ListenPort != sv.ListenPort || in.MTU != sv.MTU || in.DNS != sv.DNS || in.DisableCookies != sv.DisableCookies
	if levelChanged {
		if sv.Obf, err = gen.NewObfuscation(in.Level); err != nil {
			return nil, false, err
		}
	}
	sv.Endpoint, sv.ListenPort, sv.DNS, sv.MTU, sv.WAN, sv.SNI, sv.DisableCookies =
		in.Endpoint, in.ListenPort, in.DNS, in.MTU, in.WAN, in.SNI, in.DisableCookies
	if err := p.Store.SaveServer(ctx, sv); err != nil {
		return nil, false, err
	}
	if levelChanged || sniChanged {
		if err := p.regenIPacketsLocked(ctx, sv); err != nil {
			return nil, false, err
		}
	}
	if err := p.writeLocked(ctx); err != nil {
		return warns, clientsChanged, err
	}
	if p.Core.IsUp(ctx) {
		// MTU, Address and PostUp only change on a restart
		return warns, clientsChanged, p.Core.Restart(ctx)
	}
	return warns, clientsChanged, nil
}

// RegenerateObfuscation replaces H, S, junk, header protection key and all
// I-packets. Every client has to import its config again.
func (p *Panel) RegenerateObfuscation(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	sv, err := p.Store.Server(ctx)
	if err != nil {
		return err
	}
	if sv.Obf, err = gen.NewObfuscation(sv.Obf.Level); err != nil {
		return err
	}
	if err := p.Store.SaveServer(ctx, sv); err != nil {
		return err
	}
	if err := p.regenIPacketsLocked(ctx, sv); err != nil {
		return err
	}
	if err := p.writeLocked(ctx); err != nil {
		return err
	}
	if p.Core.IsUp(ctx) {
		return p.Core.Restart(ctx)
	}
	return nil
}

func (p *Panel) regenIPacketsLocked(ctx context.Context, sv store.Server) error {
	clients, err := p.Store.Clients(ctx)
	if err != nil {
		return err
	}
	for _, c := range clients {
		ipk, err := gen.IPackets(sv.Obf.Level, sv.SNI)
		if err != nil {
			return err
		}
		if err := p.Store.SetClientIPackets(ctx, c.ID, ipk); err != nil {
			return err
		}
	}
	return nil
}

func validName(name string) error {
	if name == "" || utf8.RuneCountInString(name) > 64 {
		return errors.New("client name must be 1-64 characters")
	}
	if strings.ContainsAny(name, "\n\r\t/\\") {
		return errors.New("client name must not contain line breaks, tabs or slashes")
	}
	return nil
}

// AddClient creates a client and adds it to the running interface.
func (p *Panel) AddClient(ctx context.Context, name string) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	name = strings.TrimSpace(name)
	if err := validName(name); err != nil {
		return 0, err
	}
	sv, err := p.Store.Server(ctx)
	if err != nil {
		return 0, err
	}
	subnet, err := sv.Prefix()
	if err != nil {
		return 0, err
	}
	addr, err := p.Store.NextAddress(ctx, subnet)
	if err != nil {
		return 0, err
	}
	ipk, err := gen.IPackets(sv.Obf.Level, sv.SNI)
	if err != nil {
		return 0, err
	}
	id, err := p.Store.AddClient(ctx, store.Client{
		Name: name, Keys: gen.NewKeyPair(), PSK: gen.NewPSK(), Address: addr, IPackets: ipk, Enabled: true,
	})
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return 0, fmt.Errorf("a client named %q already exists", name)
		}
		return 0, err
	}
	return id, p.applyLocked(ctx)
}

func (p *Panel) SetClientEnabled(ctx context.Context, id int64, enabled bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.Store.SetClientEnabled(ctx, id, enabled); err != nil {
		return err
	}
	return p.applyLocked(ctx)
}

func (p *Panel) DeleteClient(ctx context.Context, id int64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.Store.DeleteClient(ctx, id); err != nil {
		return err
	}
	return p.applyLocked(ctx)
}

// ClientConfig renders a client's awg-quick config.
func (p *Panel) ClientConfig(ctx context.Context, id int64) (store.Client, string, error) {
	sv, err := p.Store.Server(ctx)
	if err != nil {
		return store.Client{}, "", err
	}
	c, err := p.Store.Client(ctx, id)
	if err != nil {
		return c, "", err
	}
	return c, gen.ClientConfig(gen.Client{
		PrivateKey: c.Keys.Private, PSK: c.PSK, Address: c.Address, DNS: sv.DNS, MTU: sv.MTU,
		IPackets: c.IPackets, ServerPublicKey: sv.Keys.Public, Endpoint: gen.HostPort(sv.Endpoint, sv.ListenPort),
		DisableCookies: sv.DisableCookies, Obf: sv.Obf,
	}), nil
}

// writeLocked renders the server config with the enabled clients.
func (p *Panel) writeLocked(ctx context.Context) error {
	sv, err := p.Store.Server(ctx)
	if err != nil {
		return err
	}
	addr, err := sv.Address()
	if err != nil {
		return err
	}
	clients, err := p.Store.Clients(ctx)
	if err != nil {
		return err
	}
	var peers []gen.Peer
	for _, c := range clients {
		if c.Enabled {
			peers = append(peers, gen.Peer{Name: c.Name, PublicKey: c.Keys.Public, PSK: c.PSK, Address: c.Address})
		}
	}
	return p.Core.WriteConfig(gen.ServerConfig(gen.Server{
		PrivateKey: sv.Keys.Private, Address: addr, ListenPort: sv.ListenPort, MTU: sv.MTU,
		WAN: sv.WAN, DisableCookies: sv.DisableCookies, Obf: sv.Obf,
	}, peers))
}

// applyLocked writes the config and syncs a running interface.
func (p *Panel) applyLocked(ctx context.Context) error {
	if err := p.writeLocked(ctx); err != nil {
		return err
	}
	return p.Core.Sync(ctx)
}

// Interface control.
func (p *Panel) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.writeLocked(ctx); err != nil {
		return err
	}
	return p.Core.Up(ctx)
}

func (p *Panel) Stop(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.Core.Down(ctx)
}

func (p *Panel) Restart(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.writeLocked(ctx); err != nil {
		return err
	}
	return p.Core.Restart(ctx)
}

// CollectStats polls the interface every interval until ctx ends.
func (p *Panel) CollectStats(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := p.collectOnce(ctx); err != nil && ctx.Err() == nil {
			log.Printf("stats: %v", err)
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
	return p.Store.UpdateStats(ctx, stats)
}

// Online reports whether a handshake happened recently: WireGuard
// handshakes every 2 minutes while traffic flows.
func Online(c store.Client, now time.Time) bool {
	return !c.LastHandshake.IsZero() && now.Sub(c.LastHandshake) < 3*time.Minute
}
