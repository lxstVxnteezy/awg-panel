package host

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Listener is a socket that accepts traffic from outside: a TCP socket in
// LISTEN or a bound UDP socket, on an address other than loopback.
type Listener struct {
	Proto   string // tcp, udp
	Addr    netip.AddrPort
	Process string // comm of the owner; "" for a socket of the kernel (WireGuard, amneziawg module) or one the panel cannot see
	PID     int
	Kernel  bool // no owning process: the inode is 0
}

// Listeners lists what listens on this server's outside addresses. The
// kernel tables in /proc/net give the sockets; the owners come from the
// processes' file descriptors, which only root can read for every process.
func (h *Host) Listeners() ([]Listener, error) {
	var out []Listener
	inodes := map[uint64][]int{} // inode -> index in out
	for _, t := range []struct{ file, proto string }{
		{"proc/net/tcp", "tcp"}, {"proc/net/tcp6", "tcp"},
		{"proc/net/udp", "udp"}, {"proc/net/udp6", "udp"},
	} {
		f, err := os.Open(h.path(t.file))
		if err != nil {
			continue // no IPv6, or not Linux
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			l, inode, ok := parseSocketLine(sc.Text(), t.proto)
			if !ok {
				continue
			}
			l.Kernel = inode == 0
			inodes[inode] = append(inodes[inode], len(out))
			out = append(out, l)
		}
		f.Close()
	}
	if len(out) == 0 {
		return nil, nil
	}
	h.owners(func(inode uint64, pid int, comm string) {
		for _, i := range inodes[inode] {
			if out[i].Process == "" {
				out[i].Process, out[i].PID = comm, pid
			}
		}
	}, inodes)
	slices.SortFunc(out, func(a, b Listener) int {
		if a.Proto != b.Proto {
			return strings.Compare(a.Proto, b.Proto)
		}
		return int(a.Addr.Port()) - int(b.Addr.Port())
	})
	return out, nil
}

// parseSocketLine reads one line of /proc/net/{tcp,udp}[6]: only sockets
// that take connections from outside.
func parseSocketLine(line, proto string) (Listener, uint64, bool) {
	f := strings.Fields(line)
	if len(f) < 10 {
		return Listener{}, 0, false
	}
	state := f[3]
	switch proto {
	case "tcp":
		if state != "0A" { // LISTEN
			return Listener{}, 0, false
		}
	case "udp":
		if state != "07" { // unconnected: a bound server socket
			return Listener{}, 0, false
		}
	}
	addr, ok := parseProcAddr(f[1])
	if !ok || addr.Addr().IsLoopback() {
		return Listener{}, 0, false
	}
	inode, err := strconv.ParseUint(f[9], 10, 64)
	if err != nil {
		return Listener{}, 0, false
	}
	return Listener{Proto: proto, Addr: addr}, inode, true
}

// parseProcAddr reads "0100007F:1F90": the address as 32-bit words in
// host (little endian) order, the port in hex.
func parseProcAddr(s string) (netip.AddrPort, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(a)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		binary.BigEndian.PutUint32(raw[i:], binary.LittleEndian.Uint32(raw[i:]))
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true
}

// owners walks /proc/<pid>/fd and reports the processes that hold one of
// the wanted socket inodes.
func (h *Host) owners(found func(inode uint64, pid int, comm string), want map[uint64][]int) {
	procs, err := os.ReadDir(h.path("proc"))
	if err != nil {
		return
	}
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		dir := h.path(filepath.Join("proc", p.Name(), "fd"))
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		comm := ""
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(dir, fd.Name()))
			if err != nil {
				continue
			}
			v, ok := strings.CutPrefix(target, "socket:[")
			if !ok {
				continue
			}
			inode, err := strconv.ParseUint(strings.TrimSuffix(v, "]"), 10, 64)
			if err != nil || inode == 0 {
				continue
			}
			if _, ok := want[inode]; !ok {
				continue
			}
			if comm == "" {
				comm = h.read(filepath.Join("proc", p.Name(), "comm"))
			}
			found(inode, pid, comm)
		}
	}
}
