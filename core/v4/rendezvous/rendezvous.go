// Package rendezvous joins exactly one home and one client opaque byte stream.
// It does not provide end-to-end encryption; peers must run authenticated TLS
// inside the paired stream. One server instance represents one pairing secret.
package rendezvous

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const Home byte = 1
const Client byte = 2
const requestLen = 74
const window = 30 * time.Second

var ErrRejected = errors.New("rendezvous: rejected or unavailable")

func request(secret []byte, role byte, now time.Time) ([]byte, error) {
	if len(secret) < 32 || (role != Home && role != Client) {
		return nil, ErrRejected
	}
	b := make([]byte, requestLen)
	b[0] = 1
	b[1] = role
	binary.BigEndian.PutUint64(b[2:10], uint64(now.Unix()))
	if _, err := rand.Read(b[10:42]); err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(b[:42])
	copy(b[42:], mac.Sum(nil))
	return b, nil
}

// Join authenticates to the rendezvous and waits for its opposite peer. conn
// must already be a verified, encrypted TLS connection to the relay.
func Join(conn net.Conn, secret []byte, role byte, timeout time.Duration) error {
	if timeout <= 0 {
		return ErrRejected
	}
	b, err := request(secret, role, time.Now())
	if err != nil {
		return err
	}
	if err = conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if err = writeAll(conn, b); err != nil {
		return err
	}
	var status [1]byte
	if _, err = io.ReadFull(conn, status[:]); err != nil {
		return err
	}
	if status[0] != 1 {
		return ErrRejected
	}
	return conn.SetDeadline(time.Time{})
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if e != nil {
			return e
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

type waiter struct {
	role byte
	peer chan net.Conn
}

// Broker limits waiting peers and remembers seen nonces to reject replay. The
// relay operator holds the pairing secret; inner end-to-end TLS is mandatory.
type Broker struct {
	mu      sync.Mutex
	secret  []byte
	pending *waiter
	seen    map[[32]byte]time.Time
	wait    time.Duration
}

func NewBroker(secret []byte, wait time.Duration) (*Broker, error) {
	if len(secret) < 32 || wait <= 0 || wait > 2*time.Minute {
		return nil, ErrRejected
	}
	return &Broker{secret: append([]byte(nil), secret...), seen: make(map[[32]byte]time.Time), wait: wait}, nil
}
func (b *Broker) authenticate(raw []byte, now time.Time) (byte, error) {
	if len(raw) != requestLen || raw[0] != 1 || (raw[1] != Home && raw[1] != Client) {
		return 0, ErrRejected
	}
	ts := int64(binary.BigEndian.Uint64(raw[2:10]))
	if ts < now.Add(-window).Unix() || ts > now.Add(window).Unix() {
		return 0, ErrRejected
	}
	mac := hmac.New(sha256.New, b.secret)
	mac.Write(raw[:42])
	if subtle.ConstantTimeCompare(mac.Sum(nil), raw[42:]) != 1 {
		return 0, ErrRejected
	}
	var nonce [32]byte
	copy(nonce[:], raw[10:42])
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, until := range b.seen {
		if now.After(until) {
			delete(b.seen, k)
		}
	}
	if _, ok := b.seen[nonce]; ok {
		return 0, ErrRejected
	}
	if len(b.seen) >= 4096 {
		return 0, ErrRejected
	}
	b.seen[nonce] = now.Add(2*window + time.Second)
	return raw[1], nil
}

// ServeConn takes ownership of conn. Connections must have completed mutual
// TLS authentication before calling this method. It blocks while forwarding.
func (b *Broker) ServeConn(conn net.Conn) {
	owned := true
	defer func() {
		if owned {
			conn.Close()
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	raw := make([]byte, requestLen)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return
	}
	role, err := b.authenticate(raw, time.Now())
	if err != nil {
		return
	}
	b.mu.Lock()
	if b.pending != nil {
		w := b.pending
		if w.role == role {
			b.mu.Unlock()
			return
		}
		b.pending = nil
		// Buffered delivery transfers ownership without blocking while holding lock.
		w.peer <- conn
		owned = false
		b.mu.Unlock()
		return
	}
	w := &waiter{role: role, peer: make(chan net.Conn, 1)}
	b.pending = w
	b.mu.Unlock()
	timer := time.NewTimer(b.wait)
	defer timer.Stop()
	var peer net.Conn
	select {
	case peer = <-w.peer:
	case <-timer.C:
		b.mu.Lock()
		if b.pending == w {
			b.pending = nil
			b.mu.Unlock()
			return
		}
		b.mu.Unlock()
		// Matched concurrently with timer: the other handler has transferred ownership.
		peer = <-w.peer
	}
	defer peer.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
	if writeAll(conn, []byte{1}) != nil || writeAll(peer, []byte{1}) != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	_ = peer.SetDeadline(time.Time{})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(conn, peer); done <- struct{}{} }()
	go func() { _, _ = io.Copy(peer, conn); done <- struct{}{} }()
	<-done
	// Deferred closes terminate the opposite direction; both payloads remain opaque.
}
func CheckSecret(secret []byte) error {
	if len(secret) != 32 {
		return fmt.Errorf("rendezvous: secret must be exactly 32 raw random bytes")
	}
	return nil
}
