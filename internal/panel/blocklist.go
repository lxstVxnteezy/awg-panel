package panel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// The list of blocked sites for clients in the "only blocked sites into
// the tunnel" mode. The fork's built-in preset:blocked is short and only
// changes with a new app; the panel fetches a community list once a day
// and serves it behind each client's subscription link, and the client's
// config names it ("list:https://.../c/<token>/blocked.lst"): the app
// fetches it directly and refreshes it itself.

// DefaultBlockListURL is the community list of sites blocked or slowed
// down in Russia (itdoginfo/allow-domains, "Russia inside"), one domain a
// line.
const DefaultBlockListURL = "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst"

const (
	blockListKey      = "block_list"
	blockListRefresh  = 24 * time.Hour
	blockListMaxBytes = 2 << 20
	blockListMaxNames = 50000
)

// BlockList is the stored list and how its last fetch went.
type BlockList struct {
	URL     string    `json:"url"` // "" = DefaultBlockListURL
	Names   []string  `json:"names"`
	Fetched time.Time `json:"fetched"` // last successful fetch
	Tried   time.Time `json:"tried"`
	Err     string    `json:"err,omitempty"` // of the last attempt
}

// Source is the URL the list comes from.
func (b BlockList) Source() string {
	if b.URL == "" {
		return DefaultBlockListURL
	}
	return b.URL
}

// BlockList returns the stored list (empty before the first fetch).
func (p *Panel) BlockList(ctx context.Context) BlockList {
	var b BlockList
	if err := p.Store.Setting(ctx, blockListKey, &b); err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Printf("block list: %v", err)
	}
	return b
}

// SetBlockListURL changes the source ("" for the default) and fetches it.
func (p *Panel) SetBlockListURL(ctx context.Context, u string) error {
	u = strings.TrimSpace(u)
	if u == DefaultBlockListURL {
		u = ""
	}
	if u != "" && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		return errors.New("адрес списка должен начинаться с https://")
	}
	b := p.BlockList(ctx)
	b.URL = u
	if err := p.Store.SetSetting(ctx, blockListKey, b); err != nil {
		return err
	}
	return p.RefreshBlockList(ctx)
}

var listDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// parseBlockList reads a list: one domain a line, "#" comments, hosts
// lines; names need two labels (a bare "com" would take half the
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

// RefreshBlockList fetches the list now. A failed fetch keeps the old
// names and records the error.
func (p *Panel) RefreshBlockList(ctx context.Context) error {
	b := p.BlockList(ctx)
	b.Tried = time.Now()
	names, err := p.fetchBlockList(ctx, b.Source())
	if err == nil && len(names) == 0 {
		err = errors.New("в списке нет ни одного домена")
	}
	if err != nil {
		b.Err = err.Error()
	} else {
		b.Names, b.Fetched, b.Err = names, b.Tried, ""
	}
	if serr := p.Store.SetSetting(ctx, blockListKey, b); serr != nil {
		return serr
	}
	return err
}

func (p *Panel) fetchBlockList(ctx context.Context, u string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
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
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	return parseBlockList(resp.Body)
}

// KeepBlockList refreshes the list once a day until ctx ends (an hour
// after a failure).
func (p *Panel) KeepBlockList(ctx context.Context) {
	for {
		b := p.BlockList(ctx)
		wait := blockListRefresh - time.Now().Sub(b.Fetched)
		if b.Err != "" {
			wait = min(wait, time.Hour-time.Now().Sub(b.Tried))
		}
		if wait <= 0 {
			if err := p.RefreshBlockList(ctx); err != nil && ctx.Err() == nil {
				log.Printf("block list: %v", err)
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

// WithBlockList adds the list to a config's TunnelDomains when the
// client takes the ready list (preset:blocked) and the panel has one:
// listURL is where the client fetches it ("" when it cannot: no
// subscription link, or a panel only reachable through an SSH tunnel).
func WithBlockList(conf string, c store.Client, listURL string, b BlockList) string {
	if listURL == "" || len(b.Names) == 0 || c.PortRotation == "" ||
		!strings.Contains(strings.ToLower(c.TunnelDomains), PresetBlocked) {
		return conf
	}
	lines := strings.Split(conf, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "TunnelDomains = ") {
			lines[i] = l + ", list:" + listURL
			return strings.Join(lines, "\n")
		}
	}
	return conf
}
