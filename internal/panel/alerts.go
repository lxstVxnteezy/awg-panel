package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// AlertSettings say where the alarm goes besides the panel's own pages:
// a Telegram bot, a webhook, or both. The server is abroad, so Telegram's
// API is reachable from it even where Telegram is restricted.
type AlertSettings struct {
	TelegramToken string `json:"telegram_token,omitempty"`
	TelegramChat  string `json:"telegram_chat,omitempty"`
	WebhookURL    string `json:"webhook_url,omitempty"`
}

func (a AlertSettings) Enabled() bool { return a.TelegramToken != "" || a.WebhookURL != "" }

const alertSettingsKey = "alerts"

// Alert is one message.
type Alert struct {
	Event  string    `json:"event"` // alarm, recovered, test
	Server string    `json:"server"`
	Title  string    `json:"title"`
	Detail string    `json:"detail,omitempty"`
	At     time.Time `json:"at"`
}

// AlertSender delivers an alert; replaced in tests.
type AlertSender interface {
	Send(ctx context.Context, s AlertSettings, a Alert) error
}

type httpAlerts struct{ c *http.Client }

var defaultAlerts AlertSender = httpAlerts{c: &http.Client{Timeout: 15 * time.Second}}

func (h httpAlerts) Send(ctx context.Context, s AlertSettings, a Alert) error {
	var errs []error
	if s.TelegramToken != "" {
		text := a.Title + " — " + a.Server
		if a.Detail != "" {
			text += "\n\n" + a.Detail
		}
		form := url.Values{"chat_id": {s.TelegramChat}, "text": {text}, "disable_web_page_preview": {"true"}}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
			"https://api.telegram.org/bot"+s.TelegramToken+"/sendMessage", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		errs = append(errs, h.do(req, "Telegram"))
	}
	if s.WebhookURL != "" {
		body, _ := json.Marshal(a)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.WebhookURL, bytes.NewReader(body))
		if err != nil {
			errs = append(errs, fmt.Errorf("вебхук: %w", err))
		} else {
			req.Header.Set("Content-Type", "application/json")
			errs = append(errs, h.do(req, "вебхук"))
		}
	}
	return errors.Join(errs...)
}

func (h httpAlerts) do(req *http.Request, who string) error {
	res, err := h.c.Do(req)
	if err != nil {
		// the error text holds the URL, and Telegram's URL holds the token
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("%s: %w", who, err)
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 300))
		return fmt.Errorf("%s ответил %d: %s", who, res.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

var telegramToken = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{30,64}$`)

// AlertSettings reads the settings (empty when none were saved).
func (p *Panel) AlertSettings(ctx context.Context) (AlertSettings, error) {
	var s AlertSettings
	err := p.Store.Setting(ctx, alertSettingsKey, &s)
	if errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	return s, err
}

// SaveAlertSettings checks and stores the settings. An empty token keeps
// the saved one unless clearToken is set: the page never shows the token.
func (p *Panel) SaveAlertSettings(ctx context.Context, in AlertSettings, clearToken bool) error {
	old, err := p.AlertSettings(ctx)
	if err != nil {
		return err
	}
	in.TelegramToken = strings.TrimSpace(in.TelegramToken)
	in.TelegramChat = strings.TrimSpace(in.TelegramChat)
	in.WebhookURL = strings.TrimSpace(in.WebhookURL)
	if in.TelegramToken == "" && !clearToken {
		in.TelegramToken = old.TelegramToken
	}
	if clearToken {
		in.TelegramToken = ""
	}
	if in.TelegramToken != "" {
		if !telegramToken.MatchString(in.TelegramToken) {
			return errors.New("токен бота не похож на токен от @BotFather (123456789:AA…)")
		}
		if in.TelegramChat == "" {
			return errors.New("укажите chat_id: куда бот будет писать")
		}
		if !regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{5,32})$`).MatchString(in.TelegramChat) {
			return errors.New("chat_id — число (например, -1001234567890) или @имя_канала")
		}
	}
	if in.WebhookURL != "" {
		u, err := url.Parse(in.WebhookURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("адрес вебхука — ссылка http:// или https://")
		}
	}
	return p.Store.SetSetting(ctx, alertSettingsKey, in)
}

func (p *Panel) alertSender() AlertSender {
	if p.Alerts != nil {
		return p.Alerts
	}
	return defaultAlerts
}

func (p *Panel) serverName(ctx context.Context) string {
	if sv, err := p.Store.Server(ctx); err == nil && sv.Endpoint != "" {
		return sv.Endpoint
	}
	return "awg-panel"
}

// TestAlert sends a test message with the saved settings.
func (p *Panel) TestAlert(ctx context.Context) error {
	s, err := p.AlertSettings(ctx)
	if err != nil {
		return err
	}
	if !s.Enabled() {
		return errors.New("уведомления не настроены")
	}
	return p.alertSender().Send(ctx, s, Alert{Event: "test", Server: p.serverName(ctx), At: time.Now(),
		Title: "Проверка уведомлений awg-panel", Detail: "Если вы это читаете, тревога о массовой потере связи дойдёт сюда же."})
}

// alarmState remembers whether the "all clients lost" alarm was sent, so
// it goes out once when it starts and once when it ends.
type alarmState struct {
	mu     sync.Mutex
	active bool
}

// checkAlarm runs after every poll.
func (p *Panel) checkAlarm(ctx context.Context) {
	h := p.ServerHealth(ctx)
	a := &p.alarm
	a.mu.Lock()
	defer a.mu.Unlock()
	var alert *Alert
	switch {
	case h.Code == "all-lost" && !a.active:
		alert = &Alert{Event: "alarm", Title: h.Title, Detail: strings.TrimSpace(h.Detail + "\n\n" + strings.Join(h.Evidence, "\n"))}
	case h.Code == "ok" && a.active:
		alert = &Alert{Event: "recovered", Title: "Связь вернулась. " + h.Title}
	default:
		return
	}
	s, err := p.AlertSettings(ctx)
	if err != nil || !s.Enabled() {
		a.active = h.Code == "all-lost" // nothing to send, but do not alarm later for the same event
		return
	}
	alert.Server, alert.At = p.serverName(ctx), time.Now()
	if err := p.alertSender().Send(ctx, s, *alert); err != nil {
		log.Printf("alert: %v", err)
		return // try again at the next poll
	}
	a.active = alert.Event == "alarm"
}
