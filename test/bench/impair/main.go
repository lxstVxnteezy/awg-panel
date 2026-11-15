// Command impair degrades one direction of the bench's path where the
// kernel has no netem: packets sent to an NFQUEUE are dropped, held back,
// reordered or duplicated with netem's semantics.
//
//		iptables -I FORWARD -s 10.99.1.0/24 -d 10.99.2.0/24 -j NFQUEUE --queue-num 1 --queue-bypass
//		impair -queue 1 -delay 100ms -jitter 20ms -loss 0.05 -dup 0.05 -reorder 0.25
//
//	  - loss: the packet is dropped;
//	  - delay, jitter: held for delay plus normally distributed jitter;
//	  - reorder (needs delay): this share goes out at once, the rest is
//	    delayed, so they overtake each other, as netem's "reorder";
//	  - dup: a copy is sent as well, through a raw socket.
//
// It runs in the router's network namespace and needs CAP_NET_ADMIN and
// CAP_NET_RAW. It is a test tool: no rate limiting, no queue modelling.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
)

func main() {
	queue := flag.Uint("queue", 1, "NFQUEUE number")
	delay := flag.Duration("delay", 0, "added delay")
	jitter := flag.Duration("jitter", 0, "standard deviation of the delay")
	loss := flag.Float64("loss", 0, "share of packets dropped (0-1)")
	dup := flag.Float64("dup", 0, "share of packets duplicated (0-1)")
	reorder := flag.Float64("reorder", 0, "share of packets sent without the delay (0-1)")
	flag.Parse()

	raw, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		log.Fatalf("raw socket: %v", err)
	}
	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      uint16(*queue),
		MaxPacketLen: 0xFFFF,
		MaxQueueLen:  16384,
		Copymode:     nfqueue.NfQnlCopyPacket,
		Flags:        nfqueue.NfQaCfgFlagFailOpen,
		WriteTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		log.Fatalf("nfqueue %d: %v", *queue, err)
	}
	defer nf.Close()
	nf.SetOption(netlink.NoENOBUFS, true)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	q := newFIFO(func(id uint32) { nf.SetVerdict(id, nfqueue.NfAccept) })
	go q.run(ctx)
	hold := func() time.Duration {
		d := *delay + time.Duration(rand.NormFloat64()*float64(*jitter))
		return max(d, 0)
	}
	fn := func(a nfqueue.Attribute) int {
		id := *a.PacketID
		if *loss > 0 && rand.Float64() < *loss {
			nf.SetVerdict(id, nfqueue.NfDrop)
			return 0
		}
		if *dup > 0 && rand.Float64() < *dup && a.Payload != nil {
			sendRaw(raw, *a.Payload)
		}
		d := hold()
		if d == 0 || (*reorder > 0 && rand.Float64() < *reorder) {
			nf.SetVerdict(id, nfqueue.NfAccept)
			return 0
		}
		q.push(id, time.Now().Add(d))
		return 0
	}
	if err := nf.RegisterWithErrorFunc(ctx, fn, func(e error) int {
		if ctx.Err() == nil {
			log.Printf("nfqueue: %v", e)
		}
		return 0
	}); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "impair: queue %d ready\n", *queue)
	<-ctx.Done()
}

// fifo releases held packets in the order they came: a packet is never
// sent before one that arrived earlier, even with jitter (a per-packet
// timer would reorder packets with equal delays, and QUIC takes
// reordering for loss). Reordering is what -reorder asks for, nothing else.
type fifo struct {
	mu      sync.Mutex
	items   []held
	last    time.Time
	wake    chan struct{}
	release func(uint32)
}

type held struct {
	id  uint32
	due time.Time
}

func newFIFO(release func(uint32)) *fifo {
	return &fifo{wake: make(chan struct{}, 1), release: release}
}

func (f *fifo) push(id uint32, due time.Time) {
	f.mu.Lock()
	if due.Before(f.last) {
		due = f.last
	}
	f.last = due
	f.items = append(f.items, held{id, due})
	f.mu.Unlock()
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

func (f *fifo) run(ctx context.Context) {
	for {
		f.mu.Lock()
		var wait time.Duration = time.Hour
		now := time.Now()
		for len(f.items) > 0 && !f.items[0].due.After(now) {
			id := f.items[0].id
			f.items = f.items[1:]
			f.mu.Unlock()
			f.release(id)
			f.mu.Lock()
		}
		if len(f.items) > 0 {
			wait = time.Until(f.items[0].due)
		}
		f.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-f.wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// sendRaw sends a copy of an IPv4 packet as it is.
func sendRaw(fd int, pkt []byte) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return
	}
	var to syscall.SockaddrInet4
	copy(to.Addr[:], pkt[16:20])
	b := append([]byte(nil), pkt...)
	syscall.Sendto(fd, b, 0, &to)
}
