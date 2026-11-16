package panel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/geodat"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// Ready lists for split tunneling on fork clients, kept current by the
// panel. Two lists:
//
//   - blocked: for "only blocked sites into the tunnel" (preset:blocked):
//     a plain community list plus geosite categories; geoip networks of
//     it go into the client's config as TunnelNetworks, because in that
//     mode only the config's networks are routed into the VPN;
//   - direct: for "Russian sites directly" (preset:ru): geosite
//     categories and geoip networks, both in the list (in that mode all
//     traffic enters the tunnel device and the core decides).
//
// The panel downloads geosite.dat/geoip.dat (v2ray format, 90 MB and
// 18 MB) once a day, keeps only the chosen categories, and serves each
// list behind the client's subscription link; the config names it
// ("list:https://.../c/<token>/blocked.lst") and the app fetches it itself.

const (
	// DefaultBlockListURL is the community list of sites blocked or slowed
	// down in Russia (itdoginfo/allow-domains, "Russia inside").
	DefaultBlockListURL = "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst"
	// DefaultGeoSiteURL and DefaultGeoIPURL are runetfreedom's rule files
	// for Russia (ru-blocked, ru-available-only-inside, geoip ru, ...).
	DefaultGeoSiteURL = "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/geosite.dat"
	DefaultGeoIPURL   = "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/geoip.dat"

	DefaultBlockedSites = "ru-blocked"
	DefaultBlockedIPs   = "ru-blocked-community"
	DefaultDirectSites  = "category-ru, ru-available-only-inside"
	DefaultDirectIPs    = "ru"

	// Off is a source or category setting that turns that part off.
	Off = "-"
)

const (
	blockListKey      = "block_list"
	blockListRefresh  = 24 * time.Hour
	blockListMaxBytes = 2 << 20
	blockListMaxNames = 50000
	geoMaxBytes       = 256 << 20
	// maxTunnelNets bounds the networks put into a config as routes: a
	// phone handles a few thousand routes, not 90 000.
	maxTunnelNets = 3000
)

// BlockList is the lists' settings, their content and how the last fetch
// went. Empty settings mean the defaults; Off turns a part off.
type BlockList struct {
	URL          string `json:"url"` // the plain list of blocked sites
	GeoSiteURL   string `json:"geosite_url"`
	GeoIPURL     string `json:"geoip_url"`
	BlockedSites string `json:"blocked_sites"` // geosite categories, comma separated
	BlockedIPs   string `json:"blocked_ips"`
	DirectSites  string `json:"direct_sites"`
	DirectIPs    string `json:"direct_ips"`

	Names      []string `json:"names"`       // blocked: domain rules
	Nets       []string `json:"nets"`        // blocked: networks (routes in the config)
	Direct     []string `json:"direct"`      // direct: domain rules
	DirectNets []string `json:"direct_nets"` // direct: networks

	Fetched time.Time `json:"fetched"` // last fetch with nothing failing
	Tried   time.Time `json:"tried"`
	Err     string    `json:"err,omitempty"` // of the last attempt
}

func or(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return strings.TrimSpace(v)
}

// Source is the URL the plain list comes from (Off: none).
func (b BlockList) Source() string          { return or(b.URL, DefaultBlockListURL) }
func (b BlockList) GeoSite() string         { return or(b.GeoSiteURL, DefaultGeoSiteURL) }
func (b BlockList) GeoIP() string           { return or(b.GeoIPURL, DefaultGeoIPURL) }
func (b BlockList) BlockedSiteCats() string { return or(b.BlockedSites, DefaultBlockedSites) }
func (b BlockList) BlockedIPCats() string   { return or(b.BlockedIPs, DefaultBlockedIPs) }
func (b BlockList) DirectSiteCats() string  { return or(b.DirectSites, DefaultDirectSites) }
func (b BlockList) DirectIPCats() string    { return or(b.DirectIPs, DefaultDirectIPs) }

func cats(s string) []string {
	if s == Off {
		return nil
	}
	var out []string
	for _, c := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if c != Off {
			out = append(out, strings.ToLower(c))
		}
	}
	return out
}

// BlockList returns the stored lists (empty before the first fetch).
func (p *Panel) BlockList(ctx context.Context) BlockList {
	if b := p.lists.Load(); b != nil {
		return *b
	}
	var b BlockList
	if err := p.Store.Setting(ctx, blockListKey, &b); err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Printf("lists: %v", err)
	}
	p.lists.Store(&b)
	return b
}

func (p *Panel) saveLists(ctx context.Context, b BlockList) error {
	if err := p.Store.SetSetting(ctx, blockListKey, b); err != nil {
		return err
	}
	p.lists.Store(&b)
	return nil
}

// ListSettings are the sources and categories the administrator sets.
type ListSettings struct {
	URL, GeoSiteURL, GeoIPURL                        string
	BlockedSites, BlockedIPs, DirectSites, DirectIPs string
}

func checkSource(u string) error {
	if u == "" || u == Off || strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
		return nil
	}
	return fmt.Errorf("адрес %q должен начинаться с https:// (или «-», чтобы выключить)", u)
}

// SetListSettings changes the sources and categories and fetches them.
func (p *Panel) SetListSettings(ctx context.Context, in ListSettings) error {
	for _, u := range []string{in.URL, in.GeoSiteURL, in.GeoIPURL} {
		if err := checkSource(strings.TrimSpace(u)); err != nil {
			return err
		}
	}
	b := p.BlockList(ctx)
	def := func(v, d string) string {
		v = strings.TrimSpace(v)
		if v == d {
			return ""
		}
		return v
	}
	b.URL, b.GeoSiteURL, b.GeoIPURL = def(in.URL, DefaultBlockListURL), def(in.GeoSiteURL, DefaultGeoSiteURL), def(in.GeoIPURL, DefaultGeoIPURL)
	b.BlockedSites, b.BlockedIPs = def(in.BlockedSites, DefaultBlockedSites), def(in.BlockedIPs, DefaultBlockedIPs)
	b.DirectSites, b.DirectIPs = def(in.DirectSites, DefaultDirectSites), def(in.DirectIPs, DefaultDirectIPs)
	if err := p.saveLists(ctx, b); err != nil {
		return err
	}
	return p.RefreshBlockList(ctx)
}

// SetBlockListURL changes the plain list's source and fetches the lists.
func (p *Panel) SetBlockListURL(ctx context.Context, u string) error {
	b := p.BlockList(ctx)
	return p.SetListSettings(ctx, ListSettings{URL: u, GeoSiteURL: b.GeoSite(), GeoIPURL: b.GeoIP(),
		BlockedSites: b.BlockedSiteCats(), BlockedIPs: b.BlockedIPCats(), DirectSites: b.DirectSiteCats(), DirectIPs: b.DirectIPCats()})
}

var listDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// parseBlockList reads a plain list: one domain a line, "#" comments,
// hosts lines; names need two labels (a bare "com" would take half the
// internet into the tunnel), anything else is skipped. The client applies
// the same rules.
func parseBlockList(r io.Reader) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(io.LimitReader(r, blockListMaxBytes+1))
	read := 0
	for sc.Scan() {
		read += len(sc.Bytes()) + 1
		if read > blockListMaxBytes {
			return nil, fmt.Errorf("список больше %d байт", blockListMaxBytes)
		}
		line, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		name := f[0]
		if len(f) > 1 && (name == "0.0.0.0" || name == "127.0.0.1") {
			name = f[1]
		}
		name = strings.TrimPrefix(strings.Trim(strings.ToLower(name), "."), "*.")
		if !listDomain.MatchString(name) || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
		if len(out) > blockListMaxNames {
			return nil, fmt.Errorf("в списке больше %d доменов", blockListMaxNames)
		}
	}
	return out, sc.Err()
}

// siteRule turns a geosite rule into list form, or "" when the client
// would not take it (a domain without a dot, a keyword shorter than 3).
func siteRule(r geodat.Rule) string {
	v := strings.ToLower(strings.TrimSpace(r.Value))
	switch r.Type {
	case geodat.Root, geodat.Full:
		if !listDomain.MatchString(v) {
			return ""
		}
	case geodat.Keyword:
		if len(v) < 3 || strings.ContainsAny(v, " \t") {
			return ""
		}
	case geodat.Regex:
		v = r.Value
		if len(v) > 1000 || strings.ContainsAny(v, "\n\r") {
			return ""
		}
	}
	return geodat.Rule{Type: r.Type, Value: v}.String()
}

func (p *Panel) open(ctx context.Context, u string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	client := p.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	return resp.Body, nil
}

func uniqueSorted(xs []string) []string {
	sort.Strings(xs)
	out := xs[:0]
	for i, x := range xs {
		if i == 0 || x != xs[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// RefreshBlockList fetches every source now. A part that fails keeps its
// previous content, and the error is recorded.
func (p *Panel) RefreshBlockList(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	b := p.BlockList(ctx)
	b.Tried = time.Now()
	var errs []string
	fail := func(what string, err error) { errs = append(errs, what+": "+err.Error()) }

	// plain list of blocked sites
	var plain []string
	plainOK := b.Source() == Off
	if !plainOK {
		if body, err := p.open(ctx, b.Source()); err != nil {
			fail("список", err)
		} else {
			plain, err = parseBlockList(body)
			body.Close()
			if err != nil {
				fail("список", err)
			} else {
				plainOK = true
			}
		}
	}

	// geosite: both modes' categories in one pass
	bs, ds := cats(b.BlockedSiteCats()), cats(b.DirectSiteCats())
	var sites map[string][]geodat.Rule
	sitesOK := len(bs)+len(ds) == 0 || b.GeoSite() == Off
	if !sitesOK {
		if body, err := p.open(ctx, b.GeoSite()); err != nil {
			fail("geosite", err)
		} else {
			sites, err = geodat.Sites(io.LimitReader(body, geoMaxBytes), append(bs, ds...))
			body.Close()
			var miss *geodat.MissingError
			if errors.As(err, &miss) {
				fail("geosite", err)
				err = nil
			}
			if err != nil {
				fail("geosite", err)
			} else {
				sitesOK = true
			}
		}
	}

	// geoip
	bi, di := cats(b.BlockedIPCats()), cats(b.DirectIPCats())
	var ips map[string][]netip.Prefix
	ipsOK := len(bi)+len(di) == 0 || b.GeoIP() == Off
	if !ipsOK {
		if body, err := p.open(ctx, b.GeoIP()); err != nil {
			fail("geoip", err)
		} else {
			ips, err = geodat.IPs(io.LimitReader(body, geoMaxBytes), append(bi, di...))
			body.Close()
			var miss *geodat.MissingError
			if errors.As(err, &miss) {
				fail("geoip", err)
				err = nil
			}
			if err != nil {
				fail("geoip", err)
			} else {
				ipsOK = true
			}
		}
	}

	collect := func(cs []string) []string {
		var out []string
		for _, c := range cs {
			for _, r := range sites[c] {
				if s := siteRule(r); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	}
	nets := func(cs []string, limit int) []string {
		var out []string
		for _, c := range cs {
			for _, n := range ips[c] {
				if n.Addr().Is4() && n.Bits() >= 8 {
					out = append(out, n.String())
				}
			}
		}
		out = uniqueSorted(out)
		if limit > 0 && len(out) > limit {
			errs = append(errs, fmt.Sprintf("geoip: в категориях для туннеля %d сетей, в конфиг идут первые %d — выберите категорию поменьше", len(out), limit))
			out = out[:limit]
		}
		return out
	}
	if plainOK && sitesOK {
		b.Names = uniqueSorted(append(plain, collect(bs)...))
		b.Direct = uniqueSorted(collect(ds))
	}
	if ipsOK {
		b.Nets = nets(bi, maxTunnelNets)
		b.DirectNets = nets(di, 0)
	}
	b.Err = strings.Join(errs, "; ")
	if b.Err == "" {
		b.Fetched = b.Tried
	}
	if err := p.saveLists(ctx, b); err != nil {
		return err
	}
	if b.Err != "" {
		return errors.New(b.Err)
	}
	return nil
}

// KeepBlockList refreshes the lists once a day until ctx ends (an hour
// after a failure).
func (p *Panel) KeepBlockList(ctx context.Context) {
	for {
		b := p.BlockList(ctx)
		wait := blockListRefresh - time.Since(b.Fetched)
		if b.Err != "" {
			wait = min(wait, time.Hour-time.Since(b.Tried))
		}
		if wait <= 0 {
			if err := p.RefreshBlockList(ctx); err != nil && ctx.Err() == nil {
				log.Printf("lists: %v", err)
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// ListText is a list as served to clients: one rule or network a line.
func ListText(names, nets []string) string {
	var w strings.Builder
	for _, n := range names {
		w.WriteString(n)
		w.WriteByte('\n')
	}
	for _, n := range nets {
		w.WriteString(n)
		w.WriteByte('\n')
	}
	return w.String()
}

// WithBlockList adds the ready lists to a fork client's config: the
// blocked list (and its networks as routes) when it takes preset:blocked,
// the direct list when it takes preset:ru. base is the client's
// subscription link the app fetches lists from ("" when it cannot: no
// link, or a panel reachable only through an SSH tunnel).
func WithBlockList(conf string, c store.Client, base string, b BlockList) string {
	if base == "" || c.PortRotation == "" {
		return conf
	}
	lines := strings.Split(conf, "\n")
	tunnelNets := false
	for i, l := range lines {
		switch {
		case strings.HasPrefix(l, "TunnelDomains = ") && strings.Contains(strings.ToLower(c.TunnelDomains), PresetBlocked) && len(b.Names) > 0:
			lines[i] = l + ", list:" + base + "/blocked.lst"
		case strings.HasPrefix(l, "DirectDomains = ") && strings.Contains(strings.ToLower(c.DirectDomains), PresetRU) && len(b.Direct)+len(b.DirectNets) > 0:
			lines[i] = l + ", list:" + base + "/direct.lst"
		case strings.HasPrefix(l, "TunnelNetworks = ") && strings.Contains(strings.ToLower(c.TunnelDomains), PresetBlocked) && len(b.Nets) > 0:
			lines[i] = l + ", " + strings.Join(b.Nets, ", ")
			tunnelNets = true
		}
	}
	if !tunnelNets && strings.Contains(strings.ToLower(c.TunnelDomains), PresetBlocked) && len(b.Nets) > 0 {
		for i, l := range lines {
			if strings.HasPrefix(l, "TunnelDomains = ") {
				lines = append(lines[:i+1], append([]string{"TunnelNetworks = " + strings.Join(b.Nets, ", ")}, lines[i+1:]...)...)
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}
