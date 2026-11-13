package store

import (
	"context"
	"time"
)

// AuditEvent records an administrator operation. A zero ClientID identifies
// an operation that did not target a particular client.
type AuditEvent struct {
	ID       int64
	At       time.Time
	Actor    string
	Action   string
	ClientID int64
	Success  bool
}

func (s *Store) RecordAudit(ctx context.Context, e AuditEvent) error {
	if e.At.IsZero() {
		e.At = time.Now()
	}
	_, err := s.q.ExecContext(ctx, `INSERT INTO audit_events(at, actor, action, client_id, success)
		VALUES(?, ?, ?, ?, ?)`, e.At.Unix(), e.Actor, e.Action, e.ClientID, e.Success)
	return err
}

// AuditEvents returns newest entries first. Pass the last ID of a page as
// before to continue, or zero to read from the newest entry.
func (s *Store) AuditEvents(ctx context.Context, before int64, limit int) ([]AuditEvent, error) {
	query := `SELECT id, at, actor, action, client_id, success FROM audit_events`
	var args []any
	if before != 0 {
		query += ` WHERE id < ?`
		args = append(args, before)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	rows, err := s.q.QueryContext(ctx, query, append(args, max(0, limit))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []AuditEvent
	for rows.Next() {
		var e AuditEvent
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.ClientID, &e.Success); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0)
		events = append(events, e)
	}
	return events, rows.Err()
}
