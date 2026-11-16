package panel

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/lxstVxnteezy/awg-panel/internal/host"
)

type listenHost struct {
	ls []host.Listener
}

func (h *listenHost) Info(context.Context) host.Info      { return host.Info{} }
func (h *listenHost) Reboot(context.Context) error        { return nil }
func (h *listenHost) Listeners() ([]host.Listener, error) { return h.ls, nil }

func lst(proto, addr, comm string) host.Listener {
	return host.Listener{Proto: proto, Addr: netip.MustParseAddrPort(addr), Process: comm, Kernel: comm == ""}
}

func TestNeighbours(t *testing.T) {
	ctx := context.Background()
	p, _ := newPanel(t)
	if _, err := p.Setup(ctx, setupInput()); err != nil {
		t.Fatal(err)
	}
	if n, c := p.Neighbours(ctx); n != nil || c != nil {
		t.Fatal("neighbours without access to the host")
	}

	h := &listenHost{ls: []host.Listener{
		lst("udp", "0.0.0.0:443", "amneziawg-go"),
		lst("udp", "[::]:443", "amneziawg-go"),
		lst("tcp", "0.0.0.0:22", "sshd"),
		lst("tcp", "0.0.0.0:443", "caddy"),
		lst("tcp", "0.0.0.0:80", "caddy"),
	}}
	p.Host = h
	n, c := p.Neighbours(ctx)
	if len(n) != 4 || len(c) != 1 || c[0].Level != "ok" {
		t.Fatalf("clean server: %+v %+v", n, c)
	}
	for _, x := range n {
		if x.Port == 443 && x.Proto == "udp" && (len(x.Addrs) != 2 || x.Level != "ok") {
			t.Fatalf("AWG port: %+v", x)
		}
	}

	h.ls = append(h.ls,
		lst("udp", "0.0.0.0:51820", ""),    // kernel WireGuard
		lst("tcp", "0.0.0.0:8443", "xray"), // VLESS
		lst("udp", "0.0.0.0:1194", "openvpn"),
		lst("tcp", "0.0.0.0:9000", "node"),
	)
	n, c = p.Neighbours(ctx)
	if c[0].Level != "warn" {
		t.Fatalf("risky neighbours not warned about: %+v", c)
	}
	for _, want := range []string{"Xray", "OpenVPN", "WireGuard"} {
		if !strings.Contains(c[0].Text, want) {
			t.Errorf("summary lacks %q: %s", want, c[0].Text)
		}
	}
	if n[0].Level != "bad" || n[0].What != "OpenVPN" {
		t.Errorf("the worst neighbour is not first: %+v", n[0])
	}
	for _, x := range n {
		if x.Process == "node" && x.Level != "info" {
			t.Errorf("unknown service: %+v", x)
		}
	}
}
