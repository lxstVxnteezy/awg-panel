package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

func TestAuditPageAccessAndPrivacy(t *testing.T) {
	e := newEnv(t)
	if res, _ := e.get(t, "audit"); res.Request.URL.Path != basePath+"login" {
		t.Fatal("anonymous visitor reached the journal")
	}
	const secret = "private-form-value-85ad"
	body(e.post(t, "login", url.Values{"username": {secret}, "password": {secret}}))
	e.login(t)
	body(e.post(t, "account", url.Values{"current": {secret}, "new": {secret}}))
	if res, _ := e.get(t, "clients/91/config"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("unexpected response for missing config: %d", res.StatusCode)
	}
	res, journal := e.get(t, "audit")
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected journal response: %d", res.StatusCode)
	}
	for _, want := range []string{"Вход в панель", "Смена пароля", "Скачивание конфига клиента", "№ 91", "Ошибка", "Успешно", "admin"} {
		if !strings.Contains(journal, want) {
			t.Errorf("journal missing %q", want)
		}
	}
	events, err := e.st.AuditEvents(context.Background(), 0, 10)
	if err != nil || len(events) != 3 || events[0].Success || events[1].Success || !events[2].Success {
		t.Fatalf("expected two rejected operations after successful login: %+v, %v", events, err)
	}
	if strings.Contains(journal, secret) || strings.Contains(journal, password) {
		t.Fatal("submitted credentials reached the journal")
	}
}

func TestAuditPagePagination(t *testing.T) {
	e := newEnv(t)
	e.login(t)
	for i := 0; i < 50; i++ {
		event := store.AuditEvent{Actor: "<tester>", Action: fmt.Sprintf("operation-%02d", i), Success: true}
		if err := e.st.RecordAudit(context.Background(), event); err != nil {
			t.Fatal(err)
		}
	}
	_, journal := e.get(t, "audit")
	if strings.Contains(journal, "Вход в панель") || !strings.Contains(journal, "operation-00") || !strings.Contains(journal, "&lt;tester&gt;") {
		t.Fatal("wrong first page or unescaped actor")
	}
	rows, err := e.st.AuditEvents(context.Background(), 0, 50)
	if err != nil || len(rows) != 50 {
		t.Fatalf("first page size %d, %v", len(rows), err)
	}
	next := "audit?before=" + strconv.FormatInt(rows[49].ID, 10)
	if !strings.Contains(journal, basePath+next) {
		t.Fatal("missing older entries link")
	}
	_, older := e.get(t, next)
	if !strings.Contains(older, "Вход в панель") || strings.Contains(older, "operation-00") || strings.Contains(older, "Более ранние записи") {
		t.Fatal("older page has overlapping events or a spurious next link")
	}
	if res, _ := e.get(t, "audit?before=-1"); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid cursor: %d", res.StatusCode)
	}
}
