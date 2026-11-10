//go:build !linux

package probe

import (
	"context"
	"net"
)

func listen(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, "tcp4", addr)
}

func ackedCounter(net.Conn) func() (int64, bool) { return nil }
