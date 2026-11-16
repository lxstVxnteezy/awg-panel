package panel

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// TrafficBar is one bar of a chart: To is what went to the client(s)
// (download), From what came from them (upload), in percent of the
// tallest bar.
type TrafficBar struct {
	Label      string // under the bar, often empty
	Title      string // tooltip
	ToPct      float64
	FromPct    float64
	To, From   int64
	HasTraffic bool
	// geometry in a viewBox of len(bars)*10 x 100: the upload sits at the
	// bottom, the download on top of it
	X, W         float64
	FromY, FromH float64
	ToY, ToH     float64
}

// TrafficView is the traffic of one client or of the whole server.
type TrafficView struct {
	Day, Week, Month store.TrafficPoint // sums over the last 24 h, 7 and 30 days
	Hours            []TrafficBar       // the last 24 hours
	Days             []TrafficBar       // the last 30 days
	Empty            bool
}

// TopClient is a client with its traffic over the last 30 days.
type TopClient struct {
	Client store.Client
	Total  int64
	Share  float64 // of the server's total, percent
}

// Traffic builds the charts for a client (id > 0) or the server (0).
func (p *Panel) Traffic(ctx context.Context, clientID int64, now time.Time) (TrafficView, error) {
	pts, err := p.Store.Traffic(ctx, clientID, now.Add(-30*24*time.Hour))
	if err != nil {
		return TrafficView{}, err
	}
	var v TrafficView
	v.Empty = len(pts) == 0
	hour := now.Truncate(time.Hour)
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	hours := make([]store.TrafficPoint, 24)
	days := make([]store.TrafficPoint, 30)
	for i := range hours {
		hours[i].At = hour.Add(time.Duration(i-23) * time.Hour)
	}
	for i := range days {
		days[i].At = day.AddDate(0, 0, i-29)
	}
	for _, x := range pts {
		age := now.Sub(x.At)
		add := func(t *store.TrafficPoint) { t.Rx += x.Rx; t.Tx += x.Tx }
		if age < 24*time.Hour {
			add(&v.Day)
		}
		if age < 7*24*time.Hour {
			add(&v.Week)
		}
		add(&v.Month)
		if h := int(x.At.Sub(hours[0].At) / time.Hour); h >= 0 && h < 24 {
			add(&hours[h])
		}
		local := x.At.In(now.Location())
		d := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, now.Location())
		if i := int(d.Sub(days[0].At).Hours()/24 + 0.5); i >= 0 && i < 30 {
			add(&days[i])
		}
	}
	v.Hours = bars(hours, func(i int, t time.Time) string {
		if i%6 == 0 {
			return t.In(now.Location()).Format("15:00")
		}
		return ""
	}, "15:00")
	v.Days = bars(days, func(i int, t time.Time) string {
		if i%7 == 2 {
			return t.In(now.Location()).Format("02.01")
		}
		return ""
	}, "02.01.2006")
	return v, nil
}

func bars(pts []store.TrafficPoint, label func(int, time.Time) string, titleFmt string) []TrafficBar {
	var top int64
	for _, x := range pts {
		top = max(top, x.Rx+x.Tx)
	}
	out := make([]TrafficBar, len(pts))
	for i, x := range pts {
		b := TrafficBar{Label: label(i, x.At), To: x.Tx, From: x.Rx, HasTraffic: x.Rx+x.Tx > 0}
		if top > 0 {
			b.ToPct = 100 * float64(x.Tx) / float64(top)
			b.FromPct = 100 * float64(x.Rx) / float64(top)
		}
		b.X, b.W = float64(i*10)+1.5, 7
		b.FromH = b.FromPct * 0.98
		b.ToH = b.ToPct * 0.98
		if b.HasTraffic && b.FromH+b.ToH < 1.5 {
			b.ToH = 1.5 // a hint that there was something
		}
		b.FromY = 100 - b.FromH
		b.ToY = b.FromY - b.ToH
		b.Title = fmt.Sprintf("%s: к клиенту %s, от клиента %s", x.At.Format(titleFmt), HumanBytes(x.Tx), HumanBytes(x.Rx))
		out[i] = b
	}
	return out
}

// TopClients lists the clients that moved the most over 30 days: the
// volume a server carries is what bans are reported to follow.
func (p *Panel) TopClients(ctx context.Context, now time.Time, n int) ([]TopClient, error) {
	by, err := p.Store.TrafficByClient(ctx, now.Add(-30*24*time.Hour))
	if err != nil {
		return nil, err
	}
	clients, err := p.Store.Clients(ctx)
	if err != nil {
		return nil, err
	}
	var all int64
	var out []TopClient
	for _, c := range clients {
		t := by[c.ID].Rx + by[c.ID].Tx
		all += t
		if t > 0 {
			out = append(out, TopClient{Client: c, Total: t})
		}
	}
	slices.SortFunc(out, func(a, b TopClient) int { return cmp.Compare(b.Total, a.Total) })
	if len(out) > n {
		out = out[:n]
	}
	for i := range out {
		out[i].Share = 100 * float64(out[i].Total) / float64(max(all, 1))
	}
	return out, nil
}

// HumanBytes is 1.5 МБ.
func HumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d Б", n)
	}
	f, i := float64(n), 0
	units := []string{"КБ", "МБ", "ГБ", "ТБ"}
	for f /= unit; f >= unit && i < len(units)-1; f /= unit {
		i++
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}
