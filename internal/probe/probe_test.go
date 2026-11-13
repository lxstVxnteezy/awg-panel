package probe

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

type fakeStore struct {
	mu      sync.Mutex
	clients map[netip.Addr]store.Client
	runs    []store.ProbeRun
}

func (f *fakeStore) ClientByAddress(_ context.Context, a netip.Addr) (store.Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.clients[a]
	if !ok {
		return c, store.ErrNotFound
	}
	return c, nil
}

func (f *fakeStore) AddProbeRun(_ context.Context, r store.ProbeRun) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs = append(f.runs, r)
	return nil
}

func (f *fakeStore) waitRun(t *testing.T) store.ProbeRun {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		if len(f.runs) > 0 {
			r := f.runs[0]
			f.runs = f.runs[1:]
			f.mu.Unlock()
			return r
		}
		f.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no run recorded")
	return store.ProbeRun{}
}

// serve runs the probe on loopback; 127.0.0.1 is client 1.
func serve(t *testing.T, enabled bool) (*fakeStore, *Server, string) {
	t.Helper()
	fs := &fakeStore{clients: map[netip.Addr]store.Client{
		netip.MustParseAddr("127.0.0.1"): {ID: 1, Name: "phone", Address: netip.MustParseAddr("10.66.66.2"), Enabled: enabled},
	}}
	s := New(fs, 0)
	s.StallTimeout = 400 * time.Millisecond
	s.Tick = 20 * time.Millisecond
	ln, err := listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s.Handler(), ConnContext: ConnContext}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return fs, s, "http://" + ln.Addr().String()
}

// client with a small receive buffer, so a reader that stops reading
// stops the acknowledgements quickly
func client() *http.Client {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if err := c.(*net.TCPConn).SetReadBuffer(16 << 10); err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}
	return &http.Client{Transport: &http.Transport{DialContext: dial, DisableCompression: true}}
}

func TestComplete(t *testing.T) {
	fs, _, url := serve(t, true)
	c := client()
	// a page first: the test then runs on a kept-alive connection
	res, err := c.Get(url + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(page), "phone") || !strings.Contains(string(page), "10.66.66.2") {
		t.Fatalf("page: %d %s", res.StatusCode, page)
	}
	res, err = c.Get(url + "/test?mb=3")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if n != 3<<20 {
		t.Fatalf("got %d bytes", n)
	}
	r := fs.waitRun(t)
	if r.Result != store.ProbeComplete || r.Acked != 3<<20 || r.Requested != 3<<20 || r.ClientID != 1 {
		t.Fatalf("run: %+v", r)
	}
}

func TestStalled(t *testing.T) {
	fs, _, url := serve(t, true)
	res, err := client().Get(url + "/test?mb=64")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	// read a little and freeze, like a path that stops delivering
	io.ReadFull(res.Body, make([]byte, 32<<10))
	r := fs.waitRun(t)
	if r.Result != store.ProbeStalled || r.Acked <= 0 || r.Acked >= 64<<20 {
		t.Fatalf("run: %+v", r)
	}
	if r.Duration < r.Progress+400*time.Millisecond {
		t.Fatalf("stall declared too early: %+v", r)
	}
}

func TestAborted(t *testing.T) {
	fs, _, url := serve(t, true)
	res, err := client().Get(url + "/test?mb=64")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadFull(res.Body, make([]byte, 1<<20))
	res.Body.Close() // the client gives up while data flows
	r := fs.waitRun(t)
	if r.Result != store.ProbeAborted || r.Acked <= 0 { // a lower bound: a reset socket reports nothing
		t.Fatalf("run: %+v", r)
	}
}

func TestRefused(t *testing.T) {
	_, s, url := serve(t, false)
	c := client()
	for _, path := range []string{"/test", "/"} {
		res, err := c.Get(url + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("disabled client %s: %d", path, res.StatusCode)
		}
	}
	// one run per client at a time
	if !s.reserve(1) || s.reserve(1) {
		t.Fatal("second run for the same client allowed")
	}
	s.release(1)
	_, _, url2 := serve(t, true)
	for _, q := range []string{"0", "201", "x"} {
		res, err := c.Get(url2 + "/test?mb=" + q)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("mb=%s: %d", q, res.StatusCode)
		}
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestRunListensOnTunnelAddress(t *testing.T) {
	fs := &fakeStore{clients: map[netip.Addr]store.Client{
		netip.MustParseAddr("127.0.0.1"): {ID: 1, Name: "phone", Enabled: true},
	}}
	port := freePort(t)
	s := New(fs, port)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		s.Run(ctx, func(context.Context) (netip.Addr, bool) { return netip.MustParseAddr("127.0.0.1"), true })
		close(stopped)
	}()
	url := "http://127.0.0.1:" + strconv.Itoa(port) + "/"
	var res *http.Response
	var err error
	for i := 0; i < 100; i++ {
		if res, err = http.Get(url); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("page: %d", res.StatusCode)
	}
	cancel()
	<-stopped
	if _, err := http.Get(url); err == nil {
		t.Fatal("still listening after the context ended")
	}
}

// The tunnel address does not exist until the interface is up.
func TestListenBeforeTheAddressExists(t *testing.T) {
	ln, err := listen(context.Background(), "10.255.254.1:0")
	if err != nil {
		t.Skipf("no IP_FREEBIND here: %v", err)
	}
	ln.Close()
}
