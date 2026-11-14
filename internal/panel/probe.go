package panel

import (
	"context"
	"fmt"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// ProbeLine is one long transfer test as the UI shows it.
type ProbeLine struct {
	At    time.Time
	Level string // ok, bad, info
	Text  string
}

// ProbeView is the long transfer test card of a client.
type ProbeView struct {
	URL  string // "" when the test is off
	Runs []ProbeLine
}

func mbps(bytes int64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(bytes) * 8 / 1e6 / d.Seconds()
}

func secs(d time.Duration) string { return fmt.Sprintf("%.1f с", d.Seconds()) }

// DescribeProbe says what a run means in one line, starting with the
// direction: the throttles seen in practice treat the two differently.
func DescribeProbe(r store.ProbeRun) (level, text string) {
	level, text = describeRun(r)
	if r.Direction == store.ProbeUp {
		return level, "Отдача с устройства: " + text
	}
	return level, "Загрузка на устройство: " + text
}

func describeRun(r store.ProbeRun) (level, text string) {
	switch r.Result {
	case store.ProbeComplete:
		return "ok", fmt.Sprintf("дошло всё: %s за %s, %.1f Мбит/с", kb(r.Requested), secs(r.Progress), mbps(r.Acked, r.Progress))
	case store.ProbeStalled:
		if r.Acked == 0 {
			return "bad", fmt.Sprintf("не дошло ничего: данных нет %s", secs(r.Duration-r.Progress))
		}
		return "bad", fmt.Sprintf("встала на %s из %s через %s после начала и не продолжилась %s",
			kb(r.Acked), kb(r.Requested), secs(r.Progress), secs(r.Duration-r.Progress))
	default:
		return "info", fmt.Sprintf("прервана на устройстве после %s из %s (%.1f Мбит/с до этого)", kb(r.Acked), kb(r.Requested), mbps(r.Acked, r.Progress))
	}
}

const probeRunsShown = 5

// ClientProbe gathers the test card of a client.
func (p *Panel) ClientProbe(ctx context.Context, id int64) ProbeView {
	v := ProbeView{URL: p.ProbeURL(ctx)}
	runs, _ := p.Store.ProbeRuns(ctx, id, probeRunsShown)
	for _, r := range runs {
		level, text := DescribeProbe(r)
		v.Runs = append(v.Runs, ProbeLine{At: r.StartedAt, Level: level, Text: text})
	}
	return v
}
