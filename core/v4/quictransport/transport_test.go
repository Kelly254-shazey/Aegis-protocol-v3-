package quictransport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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

	"aegis-core/homepolicy"
	"aegis-core/v4/bridge"

	"github.com/quic-go/quic-go"
)

type memDevice struct {
	input  chan []byte
	output chan []byte
	closed chan struct{}
	once   sync.Once
}

func newMemDevice() *memDevice {
	return &memDevice{
		input:  make(chan []byte, 64),
		output: make(chan []byte, 64),
		closed: make(chan struct{}),
	}
}

func (d *memDevice) Read(p []byte) (int, error) {
	select {
	case b := <-d.input:
		return copy(p, b), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *memDevice) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case d.output <- cp:
		return len(cp), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *memDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

func testCert(t *testing.T, tmpl, parent *x509.Certificate, signer ed25519.PrivateKey) (tls.Certificate, *x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent = tmpl
		signer = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, cert, key
}

func makeIPv4Packet(src, dst string, id uint16) []byte {
	b := make([]byte, 24)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], 24)
	binary.BigEndian.PutUint16(b[4:6], id)
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	binary.BigEndian.PutUint32(b[20:24], uint32(id))
	return b
}

func makeIPv6Packet(src, dst string, tag uint32) []byte {
	b := make([]byte, 44)
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], 4)
	b[6] = 17
	b[7] = 64
	s := netip.MustParseAddr(src).As16()
	d := netip.MustParseAddr(dst).As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
	binary.BigEndian.PutUint32(b[40:44], tag)
	return b
}

func setupTestPKI(t *testing.T) (serverTLS, clientTLS *tls.Config, badClientTLS *tls.Config) {
	t.Helper()
	now := time.Now()
	_, caCert, caKey := testCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "aegis-quic-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil, nil)
	serverCert, _, _ := testCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"home.aegis.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, caCert, caKey)
	clientCert, parsedClient, _ := testCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, caCert, caKey)
	otherClientCert, _, _ := testCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(4),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, caCert, caKey)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	pin := sha256.Sum256(parsedClient.RawSubjectPublicKeyInfo)

	var err error
	serverTLS, err = ServerTLSConfig(serverCert, pool, pin[:])
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err = ClientTLSConfig(clientCert, pool, "home.aegis.test")
	if err != nil {
		t.Fatal(err)
	}
	badClientTLS, err = ClientTLSConfig(otherClientCert, pool, "home.aegis.test")
	if err != nil {
		t.Fatal(err)
	}
	return serverTLS, clientTLS, badClientTLS
}

func TestQUICBridgeIPv4IPv6AndPinning(t *testing.T) {
	serverTLS, clientTLS, badClientTLS := setupTestPKI(t)

	srvUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvUDP.Close()
	srvQTR := &quic.Transport{Conn: srvUDP}
	defer srvQTR.Close()

	ln, err := srvQTR.Listen(serverTLS, DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan *Transport, 1)
	acceptErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				acceptErr <- err
				return
			}
			tr, err := New(conn)
			if err != nil {
				acceptErr <- err
				return
			}
			accepted <- tr
			return
		}
	}()

	// Unpinned client must be rejected (either at Dial or immediately by server TLS alert).
	badUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer badUDP.Close()
	ctxBad, cancelBad := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelBad()
	if badTR, badQTR, err := Dial(ctxBad, badUDP, ln.Addr().String(), badClientTLS, DefaultQUICConfig()); err == nil {
		defer badQTR.Close()
		defer badTR.Close()
		if _, rerr := badTR.ReadPacket(); rerr == nil {
			t.Fatal("expected unpinned client to be closed by server")
		}
	}

	cliUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cliTR, cliQTR, err := Dial(ctx, cliUDP, ln.Addr().String(), clientTLS, DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer cliQTR.Close()

	var srvTR *Transport
	select {
	case srvTR = <-accepted:
	case err := <-acceptErr:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("accept timeout")
	}

	policy := homepolicy.Policy{
		AllowedSources: []netip.Prefix{
			netip.MustParsePrefix("10.77.0.0/24"),
			netip.MustParsePrefix("2001:db8:77::/64"),
		},
		DeniedDestinations: []netip.Prefix{
			netip.MustParsePrefix("192.168.1.0/24"),
			netip.MustParsePrefix("fc00::/7"),
		},
	}

	cliDev, srvDev := newMemDevice(), newMemDevice()
	done := make(chan error, 2)
	go func() { done <- bridge.RunTransport(cliTR, cliDev, policy, bridge.Client) }()
	go func() { done <- bridge.RunTransport(srvTR, srvDev, policy, bridge.Home) }()

	// Denied packet is dropped, valid IPv4 & IPv6 packets traverse cleanly.
	cliDev.input <- makeIPv4Packet("10.77.0.2", "192.168.1.1", 1)
	v4Out := makeIPv4Packet("10.77.0.2", "8.8.8.8", 2)
	cliDev.input <- v4Out
	v6Out := makeIPv6Packet("2001:db8:77::2", "2606:4700:4700::1111", 99)
	cliDev.input <- v6Out

	got1 := <-srvDev.output
	got2 := <-srvDev.output
	if string(got1) != string(v4Out) || string(got2) != string(v6Out) {
		t.Fatalf("unexpected forwarded packets: got %x, %x", got1, got2)
	}

	// Return path.
	v4In := makeIPv4Packet("8.8.8.8", "10.77.0.2", 3)
	srvDev.input <- v4In
	select {
	case got := <-cliDev.output:
		if string(got) != string(v4In) {
			t.Fatalf("unexpected return IPv4 packet")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("return packet timeout")
	}

	cliTR.Close()
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("bridge did not shut down")
		}
	}
}

func TestQUICConnectionMigrationOnNATRebind(t *testing.T) {
	serverTLS, clientTLS, _ := setupTestPKI(t)

	srvUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvUDP.Close()
	srvQTR := &quic.Transport{Conn: srvUDP}
	defer srvQTR.Close()

	ln, err := srvQTR.Listen(serverTLS, DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvConnCh := make(chan *Transport, 1)
	go func() {
		c, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		tr, _ := New(c)
		srvConnCh <- tr
	}()

	// Initial client UDP socket.
	cliUDP1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP1.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cliTR, cliQTR1, err := Dial(ctx, cliUDP1, ln.Addr().String(), clientTLS, DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer cliQTR1.Close()
	defer cliTR.Close()

	srvTR := <-srvConnCh
	defer srvTR.Close()

	p1 := makeIPv4Packet("10.77.0.2", "8.8.8.8", 10)
	if err := cliTR.WritePacket(p1); err != nil {
		t.Fatal(err)
	}
	got, err := srvTR.ReadPacket()
	if err != nil || string(got) != string(p1) {
		t.Fatalf("pre-migration read failed: %v", err)
	}

	// Simulate NAT rebinding / Wi-Fi->cellular interface switch using AddPath+Switch.
	cliUDP2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP2.Close()
	cliQTR2 := &quic.Transport{Conn: cliUDP2}
	defer cliQTR2.Close()

	path, err := cliTR.Conn().AddPath(cliQTR2)
	if err != nil {
		t.Fatal(err)
	}
	if err := path.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	if err := path.Switch(); err != nil {
		t.Fatal(err)
	}

	p2 := makeIPv4Packet("10.77.0.2", "1.1.1.1", 11)
	if err := cliTR.WritePacket(p2); err != nil {
		t.Fatal(err)
	}
	got2, err := srvTR.ReadPacket()
	if err != nil || string(got2) != string(p2) {
		t.Fatalf("post-migration read failed: %v", err)
	}
	if srvTR.Conn().RemoteAddr().String() != cliUDP2.LocalAddr().String() {
		t.Fatalf("server did not observe migrated remote addr: got %s want %s", srvTR.Conn().RemoteAddr(), cliUDP2.LocalAddr())
	}
}
