package web

import (
	"archive/zip"
	"fmt"
	"net/http"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/panel"
)

// totals is the summary line of the client list.
type totals struct {
	Online, Enabled int
	Rx, Tx          int64
}

func clientTotals(rows []panel.ClientRow, now time.Time) totals {
	var t totals
	for _, r := range rows {
		c := r.Client
		if c.Enabled {
			t.Enabled++
			if panel.Online(c, now) {
				t.Online++
			}
		}
		t.Rx += c.RxTotal
		t.Tx += c.TxTotal
	}
	return t
}

// configsZip sends the configs of all enabled clients as one archive,
// <name>.conf each (name-<id>.conf when two names collide). The archive
// holds every client's private key: it is recorded in the audit log like a
// single config download.
func (s *Server) configsZip(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var sent bool
	defer func() {
		s.recordAdminAction(r, adminID(r), "Скачивание всех конфигов архивом", 0, sent)
	}()

	clients, err := s.p.Store.Clients(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	type file struct {
		name, conf string
	}
	var files []file
	used := map[string]bool{}
	for _, c := range clients {
		if !c.Enabled {
			continue
		}
		_, conf, err := s.p.ClientConfig(ctx, c.ID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		base := safeFilename(c.Name)
		name := base
		for n := 0; used[name]; n++ {
			// IDs are unique, but a client may be named like another's
			// fallback name; add the attempt number in that rare case
			name = fmt.Sprintf("%s-%d", base, c.ID)
			if n > 0 {
				name = fmt.Sprintf("%s-%d-%d", base, c.ID, n)
			}
		}
		used[name] = true
		files = append(files, file{name + ".conf", conf})
	}

	// everything is rendered before the first byte: an error above can
	// still be a proper HTTP error
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="awg-configs.zip"`)
	zw := zip.NewWriter(w)
	now := time.Now()
	for _, f := range files {
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: now})
		if err != nil {
			return
		}
		if _, err := fw.Write([]byte(f.conf)); err != nil {
			return
		}
	}
	sent = zw.Close() == nil
}
