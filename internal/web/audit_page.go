package web

import (
	"log"
	"net/http"
	"strconv"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	const pageSize = 50
	var before int64
	if raw := r.URL.Query().Get("before"); raw != "" {
		var err error
		before, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || before < 1 {
			http.Error(w, "Некорректный номер записи.", http.StatusBadRequest)
			return
		}
	}
	events, err := s.p.Store.AuditEvents(r.Context(), before, pageSize+1)
	if err != nil {
		log.Printf("read audit journal: %v", err)
		http.Error(w, "Не удалось загрузить журнал.", http.StatusInternalServerError)
		return
	}
	data := struct {
		Events     []store.AuditEvent
		OlderThan  int64
		LatestLink bool
	}{Events: events, LatestLink: before != 0}
	if len(events) > pageSize {
		data.Events = events[:pageSize]
		data.OlderThan = data.Events[pageSize-1].ID
	}
	s.render(w, r, "audit", "Журнал действий администратора", true, data)
}
