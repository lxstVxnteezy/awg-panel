package panel

import (
	"context"
	"sync"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// stageLog remembers the last recorded stage of each client, so a poll
// writes only the changes. The journal is what "the transfer stalls after
// the same volume again and again" or "it breaks every evening" is read
// from, which a single snapshot of the counters cannot show.
type stageLog struct {
	mu     sync.Mutex
	loaded bool
	last   map[int64]string
}

// recordStages diagnoses every client from the counters just read (d is
// nil without the fork's counters) and journals the stages that changed.
func (p *Panel) recordStages(ctx context.Context, clients []store.Client, d *awg.Diag, now time.Time) error {
	l := &p.stages
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.loaded {
		last, err := p.Store.LastStages(ctx)
		if err != nil {
			return err
		}
		l.last, l.loaded = last, true
	}
	for _, c := range clients {
		st := Diagnose(c, d, nil, now)
		key := st.Code + "/" + st.Level
		if l.last[c.ID] == key {
			continue
		}
		if err := p.Store.AddStageChange(ctx, store.StageChange{ClientID: c.ID, At: now, Code: st.Code, Level: st.Level, Title: st.Title}); err != nil {
			return err
		}
		l.last[c.ID] = key
	}
	return nil
}
