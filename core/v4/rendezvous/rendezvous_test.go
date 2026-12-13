package rendezvous

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestAuthenticatedPairAndForward(t *testing.T) {
	secret := bytes.Repeat([]byte{42}, 32)
	b, err := NewBroker(secret, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	home, serverHome := net.Pipe()
	client, serverClient := net.Pipe()
	defer home.Close()
	defer client.Close()
	go b.ServeConn(serverHome)
	go b.ServeConn(serverClient)
	done := make(chan error, 2)
	go func() { done <- Join(home, secret, Home, 2*time.Second) }()
	go func() { done <- Join(client, secret, Client, 2*time.Second) }()
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	go func() { _, _ = home.Write([]byte("opaque bytes")) }()
	got := make([]byte, len("opaque bytes"))
	if _, err = io.ReadFull(client, got); err != nil || string(got) != "opaque bytes" {
		t.Fatalf("got %q, %v", got, err)
	}
	go func() { _, _ = client.Write([]byte("reply")) }()
	got = make([]byte, 5)
	if _, err = io.ReadFull(home, got); err != nil || string(got) != "reply" {
		t.Fatalf("got %q, %v", got, err)
	}
}
func TestReplayAndAuthentication(t *testing.T) {
	secret := bytes.Repeat([]byte{3}, 32)
	b, _ := NewBroker(secret, time.Second)
	now := time.Now()
	req, err := request(secret, Home, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = b.authenticate(req, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.authenticate(req, now); err == nil {
		t.Fatal("replay accepted")
	}
	bad, _ := request(bytes.Repeat([]byte{4}, 32), Home, now)
	if _, _, err = b.authenticate(bad, now); err == nil {
		t.Fatal("invalid secret accepted")
	}
	old, _ := request(secret, Home, now.Add(-2*time.Minute))
	if _, _, err = b.authenticate(old, now); err == nil {
		t.Fatal("expired request accepted")
	}
}
func TestWrongRoleCannotPair(t *testing.T) {
	secret := bytes.Repeat([]byte{5}, 32)
	b, _ := NewBroker(secret, 150*time.Millisecond)
	a, x := net.Pipe()
	c, y := net.Pipe()
	defer a.Close()
	defer c.Close()
	go b.ServeConn(x)
	go b.ServeConn(y)
	done := make(chan error, 2)
	go func() { done <- Join(a, secret, Home, time.Second) }()
	go func() { done <- Join(c, secret, Home, time.Second) }()
	for i := 0; i < 2; i++ {
		if err := <-done; err == nil {
			t.Fatal("same-role pairing accepted")
		}
	}
}
func TestNoPeerTimesOut(t *testing.T) {
	secret := bytes.Repeat([]byte{9}, 32)
	b, _ := NewBroker(secret, 50*time.Millisecond)
	a, x := net.Pipe()
	defer a.Close()
	go b.ServeConn(x)
	if err := Join(a, secret, Home, time.Second); err == nil {
		t.Fatal("paired without peer")
	}
}

func TestMultiSessionIsolation(t *testing.T) {
	secret := bytes.Repeat([]byte{11}, 32)
	b, err := NewBroker(secret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sid1 := [16]byte{1}
	sid2 := [16]byte{2}
	h1, sh1 := net.Pipe()
	c1, sc1 := net.Pipe()
	h2, sh2 := net.Pipe()
	c2, sc2 := net.Pipe()
	defer h1.Close()
	defer c1.Close()
	defer h2.Close()
	defer c2.Close()
	go b.ServeConn(sh1)
	go b.ServeConn(sc1)
	go b.ServeConn(sh2)
	go b.ServeConn(sc2)
	done := make(chan error, 4)
	go func() { done <- JoinSession(h1, secret, Home, sid1, 2*time.Second) }()
	go func() { done <- JoinSession(h2, secret, Home, sid2, 2*time.Second) }()
	go func() { done <- JoinSession(c2, secret, Client, sid2, 2*time.Second) }()
	go func() { done <- JoinSession(c1, secret, Client, sid1, 2*time.Second) }()
	for i := 0; i < 4; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	go func() { _, _ = h1.Write([]byte("session-1")) }()
	go func() { _, _ = h2.Write([]byte("session-2")) }()
	got1 := make([]byte, 9)
	got2 := make([]byte, 9)
	if _, err := io.ReadFull(c1, got1); err != nil || string(got1) != "session-1" {
		t.Fatalf("session 1 mismatch: %q, %v", got1, err)
	}
	if _, err := io.ReadFull(c2, got2); err != nil || string(got2) != "session-2" {
		t.Fatalf("session 2 mismatch: %q, %v", got2, err)
	}
}
