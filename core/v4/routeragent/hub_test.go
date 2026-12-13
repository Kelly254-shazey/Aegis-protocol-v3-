package routeragent

import (
	"encoding/binary"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"aegis-core/v4/observability"
)

type memTUN struct {
	rx, tx chan []byte
	closed chan struct{}
	once   sync.Once
}

func newMemTUN() *memTUN {
	return &memTUN{rx: make(chan []byte, 32), tx: make(chan []byte, 32), closed: make(chan struct{})}
}
func (m *memTUN) Read(p []byte) (int, error) {
	select {
	case b := <-m.rx:
		return copy(p, b), nil
	case <-m.closed:
		return 0, io.EOF
	}
}
func (m *memTUN) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case m.tx <- cp:
		return len(cp), nil
	case <-m.closed:
		return 0, io.EOF
	}
}
func (m *memTUN) Close() error { m.once.Do(func() { close(m.closed) }); return nil }

type memTransport struct {
	in, out chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newMemTransport() *memTransport {
	return &memTransport{in: make(chan []byte, 16), out: make(chan []byte, 16), closed: make(chan struct{})}
}
func (t *memTransport) ReadPacket() ([]byte, error) {
	select {
	case b := <-t.in:
		return b, nil
	case <-t.closed:
		return nil, io.EOF
	}
}
func (t *memTransport) WritePacket(p []byte) error {
	cp := append([]byte(nil), p...)
	select {
	case t.out <- cp:
		return nil
	case <-t.closed:
		return io.EOF
	}
}
func (t *memTransport) Close() error { t.once.Do(func() { close(t.closed) }); return nil }

func pkt4(src, dst string) []byte {
	b := make([]byte, 20)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], 20)
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	return b
}

func TestHubMultiSessionIsolationAndRevocation(t *testing.T) {
	tun := newMemTUN()
	metrics := observability.NewMetrics()
	hub, err := NewHub(tun, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, metrics)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()

	c1 := newMemTransport()
	c2 := newMemTransport()
	if err := hub.AddSession("c1", c1, []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}); err != nil {
		t.Fatal(err)
	}
	// Overlapping allocation must be rejected.
	if err := hub.AddSession("c-overlap", newMemTransport(), []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}); err == nil {
		t.Fatal("accepted overlapping source prefix")
	}
	if err := hub.AddSession("c2", c2, []netip.Prefix{netip.MustParsePrefix("10.77.0.3/32")}); err != nil {
		t.Fatal(err)
	}
	if hub.ActiveCount() != 2 {
		t.Fatalf("active count = %d", hub.ActiveCount())
	}

	// c1 cannot spoof c2's IP.
	c1.in <- pkt4("10.77.0.3", "8.8.8.8")
	c1.in <- pkt4("10.77.0.2", "8.8.8.8")
	c2.in <- pkt4("10.77.0.3", "1.1.1.1")

	got1 := <-tun.tx
	got2 := <-tun.tx
	seen := map[string]bool{string(got1): true, string(got2): true}
	if !seen[string(pkt4("10.77.0.2", "8.8.8.8"))] || !seen[string(pkt4("10.77.0.3", "1.1.1.1"))] {
		t.Fatalf("unexpected tun packets: %x %x", got1, got2)
	}

	// Return packets route strictly to owning session.
	tun.rx <- pkt4("1.1.1.1", "10.77.0.3")
	select {
	case ret := <-c2.out:
		if string(ret) != string(pkt4("1.1.1.1", "10.77.0.3")) {
			t.Fatal("wrong return packet for c2")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("return packet timeout for c2")
	}
	select {
	case <-c1.out:
		t.Fatal("c1 received c2 return traffic")
	default:
	}

	// Revocation terminates c1 immediately.
	if !hub.RevokeSession("c1") {
		t.Fatal("expected RevokeSession to return true")
	}
	if hub.ActiveCount() != 1 || metrics.ActiveSessions.Load() != 1 {
		t.Fatalf("unexpected active count after revocation: %d", hub.ActiveCount())
	}
}
