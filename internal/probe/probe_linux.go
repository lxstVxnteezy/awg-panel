package probe

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// listen binds even while the tunnel address does not exist yet (the
// interface is down): IP_FREEBIND. Connections arrive once it is up.
func listen(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_FREEBIND, 1)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	return lc.Listen(ctx, "tcp4", addr)
}

// ackedCounter reads how many bytes the peer has acknowledged
// (tcpi_bytes_acked): unlike what was written, it does not count what
// still sits in the socket buffer.
func ackedCounter(conn net.Conn) func() (int64, bool) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return nil
	}
	return func() (int64, bool) {
		var info *unix.TCPInfo
		var ierr error
		if err := raw.Control(func(fd uintptr) {
			info, ierr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		}); err != nil || ierr != nil {
			return 0, false
		}
		return int64(info.Bytes_acked), true
	}
}
