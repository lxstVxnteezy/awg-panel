package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestSelfSignedServesTLS(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	fp, err := SelfSigned(certPath, keyPath, []net.IP{net.IPv4(127, 0, 0, 1)}, []string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fp) != 95 { // 32 bytes as XX:XX:...
		t.Fatalf("fingerprint %q", fp)
	}
	if st, err := os.Stat(keyPath); err == nil && st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("key is readable by others: %v", st.Mode())
	}

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = ServerConfig()
	srv.TLS.Certificates = []tls.Certificate{cert}
	srv.StartTLS()
	defer srv.Close()

	// a client that trusts exactly this certificate (what the admin does
	// after comparing the fingerprint) connects without errors
	pool := x509.NewCertPool()
	pem, _ := os.ReadFile(certPath)
	pool.AppendCertsFromPEM(pem)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	res, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if Fingerprint(res.TLS.PeerCertificates[0].Raw) != fp {
		t.Fatal("served certificate does not match the fingerprint")
	}

	// TLS 1.1 is refused
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS11}}}
	if _, err := old.Get(srv.URL); err == nil {
		t.Fatal("TLS 1.1 accepted")
	}
}
