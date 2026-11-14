package web

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// Only authenticated handlers provide the actor ID. A cancelled request may
// have changed the VPN already, so its audit write uses a separate deadline.
func (s *Server) recordAdminAction(r *http.Request, actorID int64, action string, clientID int64, success bool) {
	if r.Method == http.MethodHead {
		return // GET routes also serve HEAD, which does not send the private data.
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	admin, err := s.p.Store.AdminByID(ctx, actorID)
	actor := admin.Username
	if err != nil {
		actor = fmt.Sprintf("Администратор #%d", actorID)
	}
	e := store.AuditEvent{At: s.now(), Actor: actor, Action: action, ClientID: clientID, Success: success}
	if err := s.p.Store.RecordAudit(ctx, e); err != nil {
		log.Printf("record admin action %q (admin %d): %v", action, actorID, err)
	}
}
