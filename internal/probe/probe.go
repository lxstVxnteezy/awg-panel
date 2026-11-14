// Package probe is the long transfer test. A short ping or a handshake
// proves nothing against throttling that kicks in after some volume
// (Cloudflare saw connections freeze after ~16 KB in June 2025), so a
// client opens http://<server tunnel address>:<port>/ from inside the
// tunnel and downloads tens of megabytes; the server records how much the
// client's TCP acknowledged and when the acknowledgements stopped.
//
// The listener is bound to the server's tunnel address only, and every
// request must come from a known, enabled client's tunnel address.
package probe

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// DefaultPort is used when panel.json does not set probe_port.
const DefaultPort = 8088

const (
	defaultMB   = 50
	defaultUpMB = 20 // uplinks are slower: a mobile one takes ~10 s at 16 Mbit/s
	maxMB       = 200
	maxActive   = 4 // runs at once, for all clients together
)

// Store is what the probe needs from the database.
type Store interface {
	ClientByAddress(ctx context.Context, addr netip.Addr) (store.Client, error)
	AddProbeRun(ctx context.Context, r store.ProbeRun) error
}

type Server struct {
	Store Store
	Port  int
	// StallTimeout without new acknowledged bytes ends a run as stalled.
	StallTimeout time.Duration
	// Tick is how often the acknowledged byte count is read.
	Tick time.Duration

	once    sync.Once
	buf     []byte
	mu      sync.Mutex
	running map[int64]bool
}

func New(st Store, port int) *Server {
	return &Server{Store: st, Port: port, StallTimeout: 20 * time.Second, Tick: 250 * time.Millisecond}
}

func (s *Server) init() {
	s.once.Do(func() {
		// random, so nothing on the way can compress it
		s.buf = make([]byte, 256<<10)
		rand.Read(s.buf)
		s.running = map[int64]bool{}
	})
}

type connKey struct{}

// Handler serves the test page and the download.
func (s *Server) Handler() http.Handler {
	s.init()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page)
	mux.HandleFunc("GET /probe.js", s.script)
	mux.HandleFunc("GET /test", s.test)
	mux.HandleFunc("POST /upload", s.upload)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

// ConnContext keeps the connection in the request context: the test reads
// its TCP_INFO.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, c)
}

func (s *Server) client(r *http.Request) (store.Client, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return store.Client{}, false
	}
	c, err := s.Store.ClientByAddress(r.Context(), ap.Addr().Unmap())
	if err != nil || !c.Enabled {
		return c, false
	}
	return c, true
}

//go:embed page.html
var pageHTML string

//go:embed probe.js
var probeJS []byte

var pageTmpl = template.Must(template.New("page").Parse(pageHTML))

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	c, ok := s.client(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if !ok {
		w.WriteHeader(http.StatusForbidden)
	}
	pageTmpl.Execute(w, map[string]any{"Known": ok, "Name": c.Name, "Address": c.Address, "MB": defaultMB,
		"UpMB": defaultUpMB, "Host": r.Host})
}

func (s *Server) script(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write(probeJS)
}

func (s *Server) reserve(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[id] || len(s.running) >= maxActive {
		return false
	}
	s.running[id] = true
	return true
}

func (s *Server) release(id int64) {
	s.mu.Lock()
	delete(s.running, id)
	s.mu.Unlock()
}

// start checks a test request: a known client, a valid size, no other
// test of this client running. It reserves the client; the caller
// releases it.
func (s *Server) start(w http.ResponseWriter, r *http.Request, def int) (store.Client, int, bool) {
	c, ok := s.client(r)
	if !ok {
		http.Error(w, "этот адрес не принадлежит клиенту VPN", http.StatusForbidden)
		return c, 0, false
	}
	mb := def
	if v := r.URL.Query().Get("mb"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxMB {
			http.Error(w, fmt.Sprintf("mb: от 1 до %d", maxMB), http.StatusBadRequest)
			return c, 0, false
		}
		mb = n
	}
	if !s.reserve(c.ID) {
		http.Error(w, "проверка уже идёт, дождитесь её окончания", http.StatusConflict)
		return c, 0, false
	}
	return c, mb, true
}

func (s *Server) test(w http.ResponseWriter, r *http.Request) {
	c, mb, ok := s.start(w, r, defaultMB)
	if !ok {
		return
	}
	defer s.release(c.ID)

	conn, _ := r.Context().Value(connKey{}).(net.Conn)
	run := s.transfer(w, conn, int64(mb)<<20)
	run.ClientID = c.ID
	run.Direction = store.ProbeDown
	// the request context may be cancelled already
	if err := s.Store.AddProbeRun(context.Background(), run); err != nil {
		log.Printf("probe: saving the result of %s: %v", c.Name, err)
	}
}

// transfer sends size bytes and watches the acknowledgements.
func (s *Server) transfer(w http.ResponseWriter, conn net.Conn, size int64) store.ProbeRun {
	var written atomic.Int64
	acked := ackedCounter(conn)
	if acked == nil { // no TCP_INFO: count what was written
		acked = func() (int64, bool) { return written.Load(), true }
	}
	base, _ := acked() // earlier responses on a kept-alive connection

	start := time.Now()
	run := store.ProbeRun{StartedAt: start, Requested: size}
	var (
		mu       sync.Mutex
		progress int64
		lastProg = start
		stalled  bool
	)
	// sample reads the acknowledged count; it reports whether everything
	// arrived and whether the transfer is stuck
	sample := func() (full, stuck bool) {
		a, ok := acked()
		mu.Lock()
		defer mu.Unlock()
		if ok && a-base > progress {
			progress, lastProg = a-base, time.Now()
		}
		if time.Since(lastProg) > s.StallTimeout {
			stalled = true
		}
		return progress >= size, stalled
	}
	done := make(chan struct{})
	finished := make(chan struct{}) // everything acknowledged
	watcher := make(chan struct{})
	go func() {
		defer close(watcher)
		t := time.NewTicker(s.Tick)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
			}
			full, stuck := sample()
			if full {
				close(finished)
				return
			}
			if stuck {
				if conn != nil {
					conn.Close() // unblocks the writer
				}
				return
			}
		}
	}()

	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="awg-test-%dmb.bin"`, size>>20))
	rc := http.NewResponseController(w)
	var werr error
	for written.Load() < size {
		n := min(int64(len(s.buf)), size-written.Load())
		rc.SetWriteDeadline(time.Now().Add(s.StallTimeout + 10*time.Second))
		if _, werr = w.Write(s.buf[:n]); werr != nil {
			break
		}
		written.Add(n)
		sample() // after a reset the socket no longer reports anything
	}
	if werr == nil {
		werr = rc.Flush()
	}
	if werr == nil {
		// the last bytes are in flight: wait for their acknowledgement
		select {
		case <-finished:
		case <-watcher:
		}
	}
	sample() // the last bytes before an error or the end
	close(done)
	<-watcher

	mu.Lock()
	defer mu.Unlock()
	end := time.Now()
	run.Duration = end.Sub(start)
	run.Acked = min(progress, size)
	run.Progress = lastProg.Sub(start)
	switch {
	case run.Acked >= size:
		run.Result = store.ProbeComplete
	case stalled || end.Sub(lastProg) > 5*time.Second:
		// a client that gave up on a frozen download stalled too
		run.Result = store.ProbeStalled
	default:
		run.Result = store.ProbeAborted
	}
	return run
}

// upload receives mb MB from the device: the other direction of the path,
// which a throttle may treat differently. The server counts what it read,
// so no TCP_INFO is needed.
func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	c, mb, ok := s.start(w, r, defaultUpMB)
	if !ok {
		r.Body.Close()
		return
	}
	defer s.release(c.ID)
	size := int64(mb) << 20
	if r.ContentLength > size {
		http.Error(w, fmt.Sprintf("тело запроса больше %d МБ", mb), http.StatusRequestEntityTooLarge)
		return
	}
	conn, _ := r.Context().Value(connKey{}).(net.Conn)
	run := s.receive(w, r, conn, size)
	run.ClientID = c.ID
	run.Direction = store.ProbeUp
	if err := s.Store.AddProbeRun(context.Background(), run); err != nil {
		log.Printf("probe: saving the result of %s: %v", c.Name, err)
	}
	if run.Result == store.ProbeComplete {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "получено %d байт за %s\n", run.Acked, run.Progress.Round(time.Millisecond))
	}
}

// receive reads size bytes of the request body and watches the progress.
func (s *Server) receive(w http.ResponseWriter, r *http.Request, conn net.Conn, size int64) store.ProbeRun {
	start := time.Now()
	run := store.ProbeRun{StartedAt: start, Requested: size}
	var (
		mu       sync.Mutex
		progress int64
		lastProg = start
		stalled  bool
	)
	done := make(chan struct{})
	watcher := make(chan struct{})
	go func() {
		defer close(watcher)
		t := time.NewTicker(s.Tick)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
			}
			mu.Lock()
			stuck := time.Since(lastProg) > s.StallTimeout
			if stuck {
				stalled = true
			}
			mu.Unlock()
			if stuck {
				if conn != nil {
					conn.Close() // unblocks the reader
				}
				return
			}
		}
	}()

	body := http.MaxBytesReader(w, r.Body, size)
	rc := http.NewResponseController(w)
	buf := make([]byte, 64<<10)
	for {
		rc.SetReadDeadline(time.Now().Add(s.StallTimeout + 10*time.Second))
		n, err := body.Read(buf)
		if n > 0 {
			mu.Lock()
			progress += int64(n)
			lastProg = time.Now()
			mu.Unlock()
		}
		if err != nil {
			break
		}
		mu.Lock()
		full := progress >= size
		mu.Unlock()
		if full {
			break
		}
	}
	close(done)
	<-watcher

	mu.Lock()
	defer mu.Unlock()
	end := time.Now()
	run.Duration = end.Sub(start)
	run.Acked = min(progress, size)
	run.Progress = lastProg.Sub(start)
	switch {
	case run.Acked >= size:
		run.Result = store.ProbeComplete
	case stalled || end.Sub(lastProg) > 5*time.Second:
		run.Result = store.ProbeStalled
	default:
		run.Result = store.ProbeAborted
	}
	return run
}

// Run keeps the listener on the server's tunnel address (addr may change
// or appear later: the server is set up after the panel starts) until ctx
// ends.
func (s *Server) Run(ctx context.Context, addr func(context.Context) (netip.Addr, bool)) {
	handler := s.Handler()
	var (
		cur netip.Addr
		srv *http.Server
	)
	check := func() {
		a, ok := addr(ctx)
		if !ok || a == cur {
			return
		}
		if srv != nil {
			srv.Close()
			srv, cur = nil, netip.Addr{}
		}
		ln, err := listen(ctx, netip.AddrPortFrom(a, uint16(s.Port)).String())
		if err != nil {
			log.Printf("probe: %v", err)
			return
		}
		cur = a
		srv = &http.Server{Handler: handler, ConnContext: ConnContext,
			ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
		go func(srv *http.Server) {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("probe: %v", err)
			}
		}(srv)
		log.Printf("long transfer test on http://%s/", ln.Addr())
	}
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		check()
		select {
		case <-ctx.Done():
			if srv != nil {
				srv.Close()
			}
			return
		case <-t.C:
		}
	}
}
