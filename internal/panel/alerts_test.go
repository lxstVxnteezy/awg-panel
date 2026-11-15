package panel

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

type recAlerts struct {
	sent []Alert
	fail bool
}

func (r *recAlerts) Send(_ context.Context, _ AlertSettings, a Alert) error {
	if r.fail {
		return context.DeadlineExceeded
	}
	r.sent = append(r.sent, a)
	return nil
}

func TestAlarmGoesOutOnceAndClears(t *testing.T) {
	ctx := context.Background()
	p, core := newPanel(t)
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	core.up = true
	rec := &recAlerts{}
	p.Alerts = rec
	var ids []int64
	for _, n := range []string{"a", "b", "c"} {
		c, err := p.AddClient(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c)
	}
	lose := func(ago time.Duration) {
		var st []store.PeerStat
		for _, id := range ids {
			c, _ := p.Store.Client(ctx, id)
			st = append(st, store.PeerStat{PublicKey: c.Keys.Public, LastHandshake: time.Now().Add(-ago)})
		}
		p.Store.UpdateStats(ctx, st)
	}

	lose(20 * time.Minute)
	p.checkAlarm(ctx) // not configured: nothing goes out
	if len(rec.sent) != 0 {
		t.Fatal("alert without settings")
	}
	if err := p.SaveAlertSettings(ctx, AlertSettings{WebhookURL: "https://hooks.example/x"}, false); err != nil {
		t.Fatal(err)
	}
	p.alarm.active = false // the event started before alerts were set up
	rec.fail = true
	p.checkAlarm(ctx)
	rec.fail = false
	p.checkAlarm(ctx) // retried after a failed send
	p.checkAlarm(ctx) // and not repeated
	if len(rec.sent) != 1 || rec.sent[0].Event != "alarm" || !strings.Contains(rec.sent[0].Title, "Все клиенты пропали") || rec.sent[0].Server != "vpn.example.com" {
		t.Fatalf("alarm: %+v", rec.sent)
	}
	lose(30 * time.Second)
	p.checkAlarm(ctx)
	if len(rec.sent) != 2 || rec.sent[1].Event != "recovered" {
		t.Fatalf("recovery: %+v", rec.sent)
	}
}

func TestAlertSettings(t *testing.T) {
	ctx := context.Background()
	p, _ := newPanel(t)
	token := "123456789:AAH" + strings.Repeat("x", 32)
	for _, bad := range []AlertSettings{
		{TelegramToken: "nonsense", TelegramChat: "1"},
		{TelegramToken: token},
		{TelegramToken: token, TelegramChat: "chat; rm"},
		{WebhookURL: "file:///etc/passwd"},
	} {
		if err := p.SaveAlertSettings(ctx, bad, false); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if err := p.SaveAlertSettings(ctx, AlertSettings{TelegramToken: token, TelegramChat: "-1001234567890"}, false); err != nil {
		t.Fatal(err)
	}
	// the page never shows the token: an empty field keeps it
	if err := p.SaveAlertSettings(ctx, AlertSettings{TelegramChat: "-100999"}, false); err != nil {
		t.Fatal(err)
	}
	if s, _ := p.AlertSettings(ctx); s.TelegramToken != token || s.TelegramChat != "-100999" {
		t.Fatalf("token lost: %+v", s)
	}
	p.SaveAlertSettings(ctx, AlertSettings{}, true)
	if s, _ := p.AlertSettings(ctx); s.Enabled() {
		t.Fatalf("not cleared: %+v", s)
	}
}

// The real sender: a webhook gets JSON; an error never carries the URL
// (Telegram's holds the bot token).
func TestWebhookSender(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		if strings.Contains(got, "fail") {
			http.Error(w, "no", 500)
		}
	}))
	defer srv.Close()
	h := httpAlerts{c: srv.Client()}
	if err := h.Send(context.Background(), AlertSettings{WebhookURL: srv.URL}, Alert{Event: "alarm", Title: "t"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, `"event":"alarm"`) {
		t.Fatalf("webhook body %s", got)
	}
	if err := h.Send(context.Background(), AlertSettings{WebhookURL: srv.URL}, Alert{Title: "fail"}); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("failure: %v", err)
	}
	err := h.Send(context.Background(), AlertSettings{TelegramToken: "1:SECRET", TelegramChat: "1", WebhookURL: "http://127.0.0.1:1/"}, Alert{Title: "x"})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error leaks the token or nothing failed: %v", err)
	}
}

// Each poll journals only the stages that changed.
func TestStageJournal(t *testing.T) {
	ctx := context.Background()
	p, core := newPanel(t)
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	core.up = true
	c, err := p.AddClient(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	cl, _ := p.Store.Client(ctx, c)
	for i := 0; i < 3; i++ {
		if err := p.collectOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	p.Store.UpdateStats(ctx, []store.PeerStat{{PublicKey: cl.Keys.Public, LastHandshake: time.Now()}})
	p.collectOnce(ctx)
	p.collectOnce(ctx)
	h, err := p.Store.StageChanges(ctx, c, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 2 || h[0].Level != "ok" || h[1].Level != "warn" {
		t.Fatalf("journal: %+v", h)
	}
	// a restarted panel picks up where the journal ends
	p2 := &Panel{Store: p.Store, Core: core}
	p2.collectOnce(ctx)
	if h, _ := p.Store.StageChanges(ctx, c, 10); len(h) != 2 {
		t.Fatalf("restart duplicated the stage: %+v", h)
	}
}
