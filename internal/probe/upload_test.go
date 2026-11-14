package probe

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

func post(t *testing.T, c *http.Client, url string, body io.Reader) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest("POST", url, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	return c.Do(req)
}

func TestUploadComplete(t *testing.T) {
	fs, _, url := serve(t, true)
	res, err := post(t, client(), url+"/upload?mb=3", bytes.NewReader(make([]byte, 3<<20)))
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(msg), "получено 3145728 байт") {
		t.Fatalf("answer %d %q", res.StatusCode, msg)
	}
	r := fs.waitRun(t)
	if r.Result != store.ProbeComplete || r.Direction != store.ProbeUp || r.Acked != 3<<20 || r.Requested != 3<<20 || r.ClientID != 1 {
		t.Fatalf("run: %+v", r)
	}

	// the default size, chunked like a browser that streams
	pr, pw := io.Pipe()
	go func() {
		chunk := make([]byte, 1<<20)
		for i := 0; i < defaultUpMB; i++ {
			pw.Write(chunk)
		}
		pw.Close()
	}()
	res, err = post(t, client(), url+"/upload", pr)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if r := fs.waitRun(t); r.Result != store.ProbeComplete || r.Acked != defaultUpMB<<20 {
		t.Fatalf("default size: %+v", r)
	}
}

// The uplink freezes after some data: the server declares the stall and
// closes the connection, as for a download. A raw connection shows what
// the device sees: the server hangs up instead of waiting forever.
func TestUploadStalled(t *testing.T) {
	fs, _, url := serve(t, true)
	c, err := net.Dial("tcp", strings.TrimPrefix(url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST /upload?mb=20 HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", 20<<20)
	if _, err := c.Write(make([]byte, 256<<10)); err != nil {
		t.Fatal(err)
	}
	// then nothing more
	r := fs.waitRun(t)
	if r.Result != store.ProbeStalled || r.Direction != store.ProbeUp || r.Acked != 256<<10 {
		t.Fatalf("run: %+v", r)
	}
	if r.Duration < r.Progress+400*time.Millisecond {
		t.Fatalf("stall declared too early: %+v", r)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("the server did not hang up on a stalled upload: %v", err)
	}
}

// The device gives up while data flows.
func TestUploadAborted(t *testing.T) {
	fs, _, url := serve(t, true)
	pr, pw := io.Pipe()
	go func() {
		pw.Write(make([]byte, 1<<20))
		pw.CloseWithError(errors.New("user pressed stop"))
	}()
	if res, err := post(t, client(), url+"/upload?mb=20", pr); err == nil {
		res.Body.Close()
	}
	r := fs.waitRun(t)
	if r.Result != store.ProbeAborted || r.Acked != 1<<20 {
		t.Fatalf("run: %+v", r)
	}
}

func TestUploadRefused(t *testing.T) {
	_, _, url := serve(t, false)
	res, err := post(t, client(), url+"/upload?mb=1", bytes.NewReader(make([]byte, 1<<20)))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("disabled client: %d", res.StatusCode)
	}

	fs, s, url := serve(t, true)
	for _, q := range []string{"0", "201", "x"} {
		res, err := post(t, client(), url+"/upload?mb="+q, strings.NewReader("x"))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("mb=%s: %d", q, res.StatusCode)
		}
	}
	// more than announced: refused before reading
	res, err = post(t, client(), url+"/upload?mb=1", bytes.NewReader(make([]byte, 2<<20)))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: %d", res.StatusCode)
	}
	// a download of the same client is running: one test at a time
	if !s.reserve(1) {
		t.Fatal("reserve")
	}
	res, err = post(t, client(), url+"/upload?mb=1", bytes.NewReader(make([]byte, 1<<20)))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	s.release(1)
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("second test at once: %d", res.StatusCode)
	}
	fs.mu.Lock()
	n := len(fs.runs)
	fs.mu.Unlock()
	if n != 0 {
		t.Fatalf("refused requests recorded %d runs", n)
	}
}

// Downloads are recorded as downloads.
func TestDownloadDirection(t *testing.T) {
	fs, _, url := serve(t, true)
	res, err := client().Get(url + "/test?mb=1")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if r := fs.waitRun(t); r.Direction != store.ProbeDown {
		t.Fatalf("download recorded as %q", r.Direction)
	}
}
