package masque

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"aegis-core/homepolicy"
	"aegis-core/v4/bridge"
	"aegis-core/v4/packetstream"
	"aegis-core/v4/quictransport"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type memDev struct {
	input, output chan []byte
	closed        chan struct{}
	once          sync.Once
}

func newMemDev() *memDev {
	return &memDev{make(chan []byte, 64), make(chan []byte, 64), make(chan struct{}), sync.Once{}}
}
func (d *memDev) Read(p []byte) (int, error) {
	select {
	case b := <-d.input:
		return copy(p, b), nil
	case <-d.closed:
		return 0, io.EOF
	}
}
func (d *memDev) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case d.output <- cp:
		return len(cp), nil
	case <-d.closed:
		return 0, io.EOF
	}
}
func (d *memDev) Close() error { d.once.Do(func() { close(d.closed) }); return nil }

func makeCert(t testing.TB, tmpl, parent *x509.Certificate, signer ed25519.PrivateKey) (tls.Certificate, *x509.Certificate, ed25519.PrivateKey) {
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

func testPKI(t testing.TB) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	now := time.Now()
	_, caCert, caKey := makeCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "aegis-masque-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil, nil)
	serverCert, _, _ := makeCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"home.aegis.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, caCert, caKey)
	clientCert, _, _ := makeCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, caCert, caKey)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	serverTLS = http3.ConfigureTLSConfig(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	})
	clientTLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      pool,
		ServerName:   "home.aegis.test",
		NextProtos:   []string{http3.NextProtoH3},
	}
	return serverTLS, clientTLS
}

func ipv4Pkt(src, dst string, seq uint32) []byte {
	b := make([]byte, 24)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], 24)
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	binary.BigEndian.PutUint32(b[20:24], seq)
	return b
}

func TestMASQUEConnectIPCapsulesAndBridge(t *testing.T) {
	serverTLS, clientTLS := testPKI(t)

	srvUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvUDP.Close()

	srvConnCh := make(chan *PacketConn, 1)
	h3Server := &http3.Server{
		TLSConfig:       serverTLS,
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
		Handler: NewHTTP3Handler(func(r *http.Request, conn *PacketConn) {
			if err := conn.SendAddressAssign([]AssignedAddress{{
				RequestID: 1,
				Prefix:    netip.MustParsePrefix("10.77.0.2/32"),
			}}); err != nil {
				t.Errorf("send ADDRESS_ASSIGN: %v", err)
				return
			}
			if err := conn.SendRouteAdvertisement([]RouteRange{{
				Start: netip.MustParseAddr("0.0.0.0"),
				End:   netip.MustParseAddr("255.255.255.255"),
			}}); err != nil {
				t.Errorf("send ROUTE_ADVERTISEMENT: %v", err)
				return
			}
			srvConnCh <- conn
		}),
	}
	defer h3Server.Close()

	ln, err := quic.Listen(srvUDP, serverTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = h3Server.ServeListener(ln) }()

	cliUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h3Client, qtr, err := DialHTTP3(ctx, cliUDP, ln.Addr().String(), clientTLS, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer qtr.Close()

	cliConn, resp, err := DialConnectIP(ctx, h3Client, "home.aegis.test", WellKnownPath)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get(http3.CapsuleProtocolHeader) != "?1" {
		t.Fatalf("missing Capsule-Protocol response header: %v", resp.Header)
	}

	assigned, err := cliConn.ReadNextAddressAssign()
	if err != nil {
		t.Fatal(err)
	}
	if len(assigned) != 1 || assigned[0].Prefix.String() != "10.77.0.2/32" {
		t.Fatalf("unexpected assigned addresses: %#v", assigned)
	}

	srvConn := <-srvConnCh

	policy := homepolicy.Policy{
		AllowedSources:     []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
		DeniedDestinations: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	cliDev, srvDev := newMemDev(), newMemDev()
	done := make(chan error, 2)
	go func() { done <- bridge.RunTransport(cliConn, cliDev, policy, bridge.Client) }()
	go func() { done <- bridge.RunTransport(srvConn, srvDev, policy, bridge.Home) }()

	// Denied private LAN packet dropped; allowed WAN packet forwarded.
	cliDev.input <- ipv4Pkt("10.77.0.2", "192.168.1.1", 1)
	wantOut := ipv4Pkt("10.77.0.2", "8.8.8.8", 2)
	cliDev.input <- wantOut
	select {
	case got := <-srvDev.output:
		if string(got) != string(wantOut) {
			t.Fatalf("forwarded mismatch: got %x want %x", got, wantOut)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for forwarded CONNECT-IP packet")
	}

	wantIn := ipv4Pkt("8.8.8.8", "10.77.0.2", 3)
	srvDev.input <- wantIn
	select {
	case got := <-cliDev.output:
		if string(got) != string(wantIn) {
			t.Fatalf("return mismatch: got %x want %x", got, wantIn)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for return CONNECT-IP packet")
	}

	cliConn.Close()
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("MASQUE bridge did not shut down")
		}
	}
}

func BenchmarkTransportSpikeComparison(b *testing.B) {
	pkt := make([]byte, 1200)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 1200)
	s := netip.MustParseAddr("10.77.0.2").As4()
	d := netip.MustParseAddr("8.8.8.8").As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])

	b.Run("packetstream_tls_tcp", func(b *testing.B) {
		serverTLS, clientTLS := testPKI(b)
		serverTLS.NextProtos = []string{"aegis-ip-stream-v4"}
		clientTLS.NextProtos = []string{"aegis-ip-stream-v4"}

		ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
		if err != nil {
			b.Fatal(err)
		}
		defer ln.Close()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			st := packetstream.New(c)
			defer st.Close()
			for {
				if _, err := st.ReadPacket(); err != nil {
					return
				}
			}
		}()
		c, err := tls.Dial("tcp", ln.Addr().String(), clientTLS)
		if err != nil {
			b.Fatal(err)
		}
		st := packetstream.New(c)
		b.SetBytes(int64(len(pkt)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := st.WritePacket(pkt); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		st.Close()
		<-srvDone
	})

	b.Run("quic_datagram_rfc9221", func(b *testing.B) {
		serverTLS, clientTLS := testPKI(b)
		serverTLS.NextProtos = []string{quictransport.ALPN}
		clientTLS.NextProtos = []string{quictransport.ALPN}

		srvUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		defer srvUDP.Close()
		srvQTR := &quic.Transport{Conn: srvUDP}
		defer srvQTR.Close()
		ln, err := srvQTR.Listen(serverTLS, quictransport.DefaultQUICConfig())
		if err != nil {
			b.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			tr, _ := quictransport.New(c)
			defer tr.Close()
			for {
				if _, err := tr.ReadPacket(); err != nil {
					return
				}
			}
		}()

		cliUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		defer cliUDP.Close()
		tr, qtr, err := quictransport.Dial(context.Background(), cliUDP, ln.Addr().String(), clientTLS, quictransport.DefaultQUICConfig())
		if err != nil {
			b.Fatal(err)
		}
		defer qtr.Close()
		b.SetBytes(int64(len(pkt)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := tr.WritePacket(pkt); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		tr.Close()
	})

	b.Run("masque_connect_ip_h3", func(b *testing.B) {
		serverTLS, clientTLS := testPKI(b)
		srvUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		defer srvUDP.Close()
		h3Server := &http3.Server{
			TLSConfig:       serverTLS,
			EnableDatagrams: true,
			QUICConfig:      &quic.Config{EnableDatagrams: true},
			Handler: NewHTTP3Handler(func(r *http.Request, conn *PacketConn) {
				defer conn.Close()
				for {
					if _, err := conn.ReadPacket(); err != nil {
						return
					}
				}
			}),
		}
		defer h3Server.Close()
		ln, err := quic.Listen(srvUDP, serverTLS, &quic.Config{EnableDatagrams: true})
		if err != nil {
			b.Fatal(err)
		}
		defer ln.Close()
		go func() { _ = h3Server.ServeListener(ln) }()

		cliUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		defer cliUDP.Close()
		h3Client, qtr, err := DialHTTP3(context.Background(), cliUDP, ln.Addr().String(), clientTLS, nil)
		if err != nil {
			b.Fatal(err)
		}
		defer qtr.Close()
		pc, _, err := DialConnectIP(context.Background(), h3Client, "home.aegis.test", WellKnownPath)
		if err != nil {
			b.Fatal(err)
		}
		b.SetBytes(int64(len(pkt)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := pc.WritePacket(pkt); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		pc.Close()
	})
}
