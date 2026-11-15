package awg

import (
	"bufio"
	"errors"
	"strings"
	"testing"
)

// Output of the fork's "get=1" (abridged): device keys, diag_version,
// sources, then peers with the usual and the diag_* keys.
const forkGet = "private_key=aa\nlisten_port=443\njc=4\n" +
	"fallback=127.0.0.1:8443\n" +
	"diag_version=1\n" +
	"diag_source=127.0.0.1,2,0,2500,1762650000,1762650000\n" +
	"diag_source=198.51.100.7,12,0,2400,1762650000,1762650100\n" +
	"diag_source=203.0.113.9,3,5,900,1762650050,1762650090,8\n" +
	"public_key=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\n" +
	"endpoint=198.51.100.7:51234\n" +
	"last_handshake_time_sec=1762650080\nlast_handshake_time_nsec=0\n" +
	"tx_bytes=5000\nrx_bytes=4000\n" +
	"diag_handshake_inits=7\ndiag_last_init_sec=1762650080\ndiag_handshake_responses=7\n" +
	"diag_last_transport_sec=1762650099\ndiag_session_start_sec=1762650081\n" +
	"persistent_keepalive_interval=25\nallowed_ip=10.66.66.2/32\n" +
	"errno=0\n\n"

func TestParseForkUAPI(t *testing.T) {
	d, err := ParseUAPI(bufio.NewReader(strings.NewReader(forkGet)))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Sources) != 2 || d.Sources[1].IP.String() != "203.0.113.9" || d.Sources[1].Invalid != 5 || d.Sources[0].Unknown != 12 || d.Sources[1].Stale != 8 || d.Sources[0].Stale != 0 {
		t.Fatalf("sources %+v", d.Sources)
	}
	if d.Fallback != "127.0.0.1:8443" {
		t.Fatalf("fallback %q", d.Fallback)
	}
	p, ok := d.Peers["AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="]
	if !ok {
		t.Fatalf("peer not found by base64 key: %v", d.Peers)
	}
	if p.Inits != 7 || p.Responses != 7 || p.LastTransport.Unix() != 1762650099 || p.SessionStart.Unix() != 1762650081 ||
		p.Rx != 4000 || p.Tx != 5000 || p.Endpoint != "198.51.100.7:51234" || p.LastHandshake.Unix() != 1762650080 {
		t.Fatalf("peer %+v", p)
	}
}

func TestParseOfficialUAPIHasNoDiag(t *testing.T) {
	official := "private_key=aa\nlisten_port=443\npublic_key=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\nrx_bytes=1\nerrno=0\n\n"
	if _, err := ParseUAPI(bufio.NewReader(strings.NewReader(official))); !errors.Is(err, ErrNoDiag) {
		t.Fatalf("official core: %v", err)
	}
}
