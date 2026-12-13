package bridge

import (
	"aegis-core/homepolicy"
	"aegis-core/v4/rendezvous"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fakeDevice struct {
	input, output chan []byte
	closed        chan struct{}
	once          sync.Once
}

func newDevice() *fakeDevice {
	return &fakeDevice{make(chan []byte, 8), make(chan []byte, 8), make(chan struct{}), sync.Once{}}
}
func (d *fakeDevice) Read(p []byte) (int, error) {
	select {
	case b := <-d.input:
		return copy(p, b), nil
	case <-d.closed:
		return 0, net.ErrClosed
	}
}
func (d *fakeDevice) Write(p []byte) (int, error) {
	b := append([]byte(nil), p...)
	select {
	case d.output <- b:
		return len(b), nil
	case <-d.closed:
		return 0, net.ErrClosed
	}
}
func (d *fakeDevice) Close() error { d.once.Do(func() { close(d.closed) }); return nil }

type immediateEOFTransport struct {
	closed chan struct{}
	once   sync.Once
}

func (t *immediateEOFTransport) ReadPacket() ([]byte, error) { return nil, io.EOF }
func (t *immediateEOFTransport) WritePacket([]byte) error    { return nil }
func (t *immediateEOFTransport) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

func TestRunTransportOwnsPacketTransportAndDevice(t *testing.T) {
	transport := &immediateEOFTransport{closed: make(chan struct{})}
	device := newDevice()
	policy := homepolicy.Policy{AllowedSources: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}}
	if err := RunTransport(transport, device, policy, Client); err == nil {
		t.Fatal("expected read error")
	}
	select {
	case <-transport.closed:
	default:
		t.Fatal("transport was not closed")
	}
	select {
	case <-device.closed:
	default:
		t.Fatal("device was not closed")
	}
}

func packet(src, dst string) []byte {
	b := make([]byte, 20)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], 20)
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	return b
}
func cert(t *testing.T, tmpl, parent *x509.Certificate, signer ed25519.PrivateKey) (tls.Certificate, *x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	if parent == nil {
		parent = tmpl
		signer = key
	}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if e != nil {
		t.Fatal(e)
	}
	c, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, c, key
}
func receive(t *testing.T, c <-chan []byte) []byte {
	t.Helper()
	select {
	case b := <-c:
		return b
	case <-time.After(3 * time.Second):
		t.Fatal("timeout")
		return nil
	}
}
func TestMutualTLSPacketPath(t *testing.T) {
	now := time.Now()
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	_, ca, caKey := cert(t, caT, nil, nil)
	serverT := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"home.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	serverCert, _, _ := cert(t, serverT, ca, caKey)
	clientT := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	clientCert, _, _ := cert(t, clientT, ca, caKey)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	fail := make(chan error, 1)
	go func() {
		raw, e := l.Accept()
		if e != nil {
			fail <- e
			return
		}
		s := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, NextProtos: []string{"test-v4"}})
		if e = s.Handshake(); e != nil {
			fail <- e
			return
		}
		accepted <- s
	}()
	c, e := tls.Dial("tcp", l.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientCert}, RootCAs: pool, ServerName: "home.test", NextProtos: []string{"test-v4"}})
	if e != nil {
		t.Fatal(e)
	}
	var s net.Conn
	select {
	case s = <-accepted:
	case e = <-fail:
		t.Fatal(e)
	case <-time.After(3 * time.Second):
		t.Fatal("handshake timeout")
	}
	p := homepolicy.Policy{AllowedSources: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}, DeniedDestinations: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}
	client, home := newDevice(), newDevice()
	done := make(chan error, 2)
	go func() { done <- Run(c, client, p, Client) }()
	go func() { done <- Run(s, home, p, Home) }()
	// An unauthorized source and a private destination are discarded before a valid packet.
	client.input <- packet("10.78.0.2", "8.8.8.8")
	client.input <- packet("10.77.0.2", "192.168.1.1")
	client.input <- packet("10.77.0.2", "8.8.8.8")
	got := receive(t, home.output)
	if string(got) != string(packet("10.77.0.2", "8.8.8.8")) {
		t.Fatal("unexpected forwarded packet")
	}
	home.input <- packet("8.8.8.8", "10.77.0.2")
	got = receive(t, client.output)
	if string(got) != string(packet("8.8.8.8", "10.77.0.2")) {
		t.Fatal("unexpected return packet")
	}
	c.Close()
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("bridge failed to stop")
		}
	}
}

// The broker receives only the inner TLS byte stream. Pipes model outer
// authenticated carrier connections, not a real deployed relay.
func TestInnerTLSOverRendezvous(t *testing.T) {
	now := time.Now()
	rootT := &x509.Certificate{SerialNumber: big.NewInt(20), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	_, root, key := cert(t, rootT, nil, nil)
	st := &x509.Certificate{SerialNumber: big.NewInt(21), DNSNames: []string{"home.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	sc, _, _ := cert(t, st, root, key)
	ct := &x509.Certificate{SerialNumber: big.NewInt(22), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	cc, _, _ := cert(t, ct, root, key)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	broker, err := rendezvous.NewBroker(secret, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	hc, hr := net.Pipe()
	rc, rr := net.Pipe()
	defer hc.Close()
	defer rc.Close()
	go broker.ServeConn(hr)
	go broker.ServeConn(rr)
	paired := make(chan error, 2)
	go func() { paired <- rendezvous.Join(hc, secret, rendezvous.Home, 2*time.Second) }()
	go func() { paired <- rendezvous.Join(rc, secret, rendezvous.Client, 2*time.Second) }()
	for i := 0; i < 2; i++ {
		if err := <-paired; err != nil {
			t.Fatal(err)
		}
	}
	server := tls.Server(hc, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{sc}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool})
	client := tls.Client(rc, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cc}, RootCAs: pool, ServerName: "home.test"})
	hs := make(chan error, 2)
	go func() { hs <- server.Handshake() }()
	go func() { hs <- client.Handshake() }()
	for i := 0; i < 2; i++ {
		if err := <-hs; err != nil {
			t.Fatal(err)
		}
	}
	policy := homepolicy.Policy{AllowedSources: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}, DeniedDestinations: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}
	hd, cd := newDevice(), newDevice()
	done := make(chan error, 2)
	go func() { done <- Run(server, hd, policy, Home) }()
	go func() { done <- Run(client, cd, policy, Client) }()
	cd.input <- packet("10.77.0.2", "8.8.8.8")
	if got := receive(t, hd.output); string(got) != string(packet("10.77.0.2", "8.8.8.8")) {
		t.Fatal("wrong packet")
	}
	hd.input <- packet("8.8.8.8", "10.77.0.2")
	if got := receive(t, cd.output); string(got) != string(packet("8.8.8.8", "10.77.0.2")) {
		t.Fatal("wrong response")
	}
	hc.Close()
	rc.Close()
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("did not stop")
		}
	}
}
