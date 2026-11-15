package awg

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ErrNoDiag means the core has no diagnostic counters: the kernel module
// and the official amneziawg-go do not report them, only the fork does.
var ErrNoDiag = errors.New("ядро не отдаёт диагностику (нужен amneziawg-go из форка)")

// SourceStat counts datagrams from one IP that were not valid AWG for this
// server.
type SourceStat struct {
	IP      netip.Addr
	Unknown uint64 // not AWG with our parameters: junk, I-packets, foreign, other parameters
	Invalid uint64 // handshakes that do not verify: unknown key
	Stale   uint64 // data for a session the server does not know (restart, reissue)
	Bytes   uint64
	First   time.Time
	Last    time.Time
}

// PeerDiag is what the fork reports per peer.
type PeerDiag struct {
	Inits         uint64    // handshake initiations received
	LastInit      time.Time // latest one
	Responses     uint64    // handshake responses sent
	LastTransport time.Time // latest authenticated data or keepalive from the client
	SessionStart  time.Time // first transport packet after the latest handshake
	Rx, Tx        int64
	LastHandshake time.Time
	Endpoint      string
}

// Diag is a snapshot of the core's counters.
type Diag struct {
	At      time.Time
	Sources []SourceStat
	Peers   map[string]PeerDiag // by base64 public key
	// Fallback is where the core relays datagrams that are not AWG
	// ("127.0.0.1:8443"), "" when the fallback is off.
	Fallback string
}

// SocketDir is where userspace cores create their UAPI sockets.
var SocketDir = "/var/run/amneziawg"

// Diag reads the counters straight from the userspace core's UAPI socket
// (awg show does not print them).
func (m *Manager) Diag(ctx context.Context) (*Diag, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", filepath.Join(SocketDir, m.Interface+".sock"))
	if err != nil {
		return nil, ErrNoDiag // kernel module, or interface down
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	} else {
		c.SetDeadline(time.Now().Add(5 * time.Second))
	}
	if _, err := c.Write([]byte("get=1\n\n")); err != nil {
		return nil, err
	}
	return ParseUAPI(bufio.NewReader(c))
}

func unix(s string) time.Time {
	n, _ := strconv.ParseInt(s, 10, 64)
	if n <= 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

// ParseUAPI parses the response to "get=1". It returns ErrNoDiag when the
// core printed no diag_* keys.
func ParseUAPI(r *bufio.Reader) (*Diag, error) {
	d := &Diag{At: time.Now(), Peers: map[string]PeerDiag{}}
	var cur string // current peer key, base64
	var p PeerDiag
	sawDiag := false
	flush := func() {
		if cur != "" {
			d.Peers[cur] = p
		}
	}
	var hsSec, hsNsec int64
	for {
		line, err := r.ReadString('\n')
		line = strings.TrimRight(line, "\n")
		if line == "" {
			if err != nil || line == "" {
				break
			}
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("bad UAPI line %q", line)
		}
		switch key {
		case "errno":
			if val != "0" {
				return nil, fmt.Errorf("core error %s", val)
			}
		case "public_key":
			flush()
			raw, err := hex.DecodeString(val)
			if err != nil {
				return nil, fmt.Errorf("bad public key: %w", err)
			}
			cur, p = base64.StdEncoding.EncodeToString(raw), PeerDiag{}
			hsSec, hsNsec = 0, 0
		case "fallback":
			if cur == "" {
				d.Fallback = val
			}
		case "diag_version":
			sawDiag = true
		case "diag_source":
			sawDiag = true
			f := strings.Split(val, ",")
			if len(f) < 6 {
				return nil, fmt.Errorf("bad diag_source %q", val)
			}
			ip, err := netip.ParseAddr(f[0])
			if err != nil {
				return nil, err
			}
			if ip.IsLoopback() {
				// the panel's own check of the fallback, not a client or a probe
				continue
			}
			u, _ := strconv.ParseUint(f[1], 10, 64)
			inv, _ := strconv.ParseUint(f[2], 10, 64)
			b, _ := strconv.ParseUint(f[3], 10, 64)
			st := SourceStat{IP: ip, Unknown: u, Invalid: inv, Bytes: b, First: unix(f[4]), Last: unix(f[5])}
			if len(f) > 6 {
				st.Stale, _ = strconv.ParseUint(f[6], 10, 64)
			}
			d.Sources = append(d.Sources, st)
		}
		if cur == "" {
			continue
		}
		switch key {
		case "endpoint":
			p.Endpoint = val
		case "rx_bytes":
			p.Rx, _ = strconv.ParseInt(val, 10, 64)
		case "tx_bytes":
			p.Tx, _ = strconv.ParseInt(val, 10, 64)
		case "last_handshake_time_sec":
			hsSec, _ = strconv.ParseInt(val, 10, 64)
			if hsSec > 0 {
				p.LastHandshake = time.Unix(hsSec, hsNsec)
			}
		case "last_handshake_time_nsec":
			hsNsec, _ = strconv.ParseInt(val, 10, 64)
			if hsSec > 0 {
				p.LastHandshake = time.Unix(hsSec, hsNsec)
			}
		case "diag_handshake_inits":
			sawDiag = true
			p.Inits, _ = strconv.ParseUint(val, 10, 64)
		case "diag_last_init_sec":
			p.LastInit = unix(val)
		case "diag_handshake_responses":
			p.Responses, _ = strconv.ParseUint(val, 10, 64)
		case "diag_last_transport_sec":
			p.LastTransport = unix(val)
		case "diag_session_start_sec":
			p.SessionStart = unix(val)
		}
	}
	flush()
	if !sawDiag {
		return nil, ErrNoDiag
	}
	return d, nil
}
