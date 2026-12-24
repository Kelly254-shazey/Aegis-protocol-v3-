// Package quictransport implements bridge.PacketTransport over QUIC RFC 9221
// unreliable datagrams with TLS 1.3 mutual authentication.
//
// This package is part of the ADR 0001 transport evaluation spike. It supports
// packet-boundary preservation, concurrent reader/writer, and QUIC connection
// migration, without replacing OS routing, firewall, or NAT traversal layers.
package quictransport

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"aegis-core/v4/bridge"
	"aegis-core/v4/packetstream"

	"github.com/quic-go/quic-go"
)

const (
	// ALPN identifies the experimental Aegis v4 QUIC datagram packet transport.
	ALPN = "aegis-quic-v4"
	// DefaultInitialMTU matches the conservative IPv6-safe minimum tunnel MTU.
	DefaultInitialMTU = 1280
)

var (
	ErrInvalidPacket = errors.New("quictransport: invalid or oversized packet")
	ErrClosed        = errors.New("quictransport: transport closed")
)

// Transport adapts a datagram-enabled *quic.Conn to bridge.PacketTransport.
type Transport struct {
	conn      *quic.Conn
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	maxPacket int
}

var _ bridge.PacketTransport = (*Transport)(nil)

// New wraps an established datagram-capable QUIC connection.
func New(conn *quic.Conn) (*Transport, error) {
	if conn == nil {
		return nil, errors.New("quictransport: nil connection")
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Transport{
		conn:      conn,
		ctx:       ctx,
		cancel:    cancel,
		maxPacket: packetstream.MaxPacket,
	}, nil
}

// ReadPacket reads the next complete IP packet from a QUIC datagram.
func (t *Transport) ReadPacket() ([]byte, error) {
	for {
		pkt, err := t.conn.ReceiveDatagram(t.ctx)
		if err != nil {
			return nil, err
		}
		if len(pkt) == 0 || len(pkt) > t.maxPacket {
			continue
		}
		return pkt, nil
	}
}

// WritePacket transmits one complete IP packet as an unreliable QUIC datagram.
func (t *Transport) WritePacket(pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > t.maxPacket {
		return ErrInvalidPacket
	}
	select {
	case <-t.ctx.Done():
		return ErrClosed
	default:
	}
	return t.conn.SendDatagram(pkt)
}

// Close terminates the QUIC connection and unblocks pending readers.
func (t *Transport) Close() error {
	var err error
	t.closeOnce.Do(func() {
		t.cancel()
		err = t.conn.CloseWithError(0, "transport closed")
	})
	return err
}

// Conn exposes the underlying *quic.Conn for connection migration or stats.
func (t *Transport) Conn() *quic.Conn {
	return t.conn
}

// DefaultQUICConfig returns a bounded, datagram-enabled QUIC configuration.
func DefaultQUICConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:    true,
		MaxIdleTimeout:     30 * time.Second,
		KeepAlivePeriod:    10 * time.Second,
		InitialPacketSize:  DefaultInitialMTU,
		MaxIncomingStreams: 4,
	}
}

// ClientTLSConfig builds a strict TLS 1.3 mTLS client configuration.
func ClientTLSConfig(clientCert tls.Certificate, rootCA *x509.CertPool, serverName string) (*tls.Config, error) {
	if rootCA == nil || serverName == "" || len(clientCert.Certificate) == 0 {
		return nil, errors.New("quictransport: client cert, root CA, and server name are required")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      rootCA,
		ServerName:   serverName,
		NextProtos:   []string{ALPN},
	}, nil
}

// ServerTLSConfig builds a strict TLS 1.3 mTLS server configuration with optional SPKI pinning.
func ServerTLSConfig(serverCert tls.Certificate, clientCA *x509.CertPool, pinnedClientSPKISHA256 []byte) (*tls.Config, error) {
	if clientCA == nil || len(serverCert.Certificate) == 0 {
		return nil, errors.New("quictransport: server cert and client CA are required")
	}
	if len(pinnedClientSPKISHA256) != 0 && len(pinnedClientSPKISHA256) != sha256.Size {
		return nil, errors.New("quictransport: client SPKI SHA-256 must be 32 bytes")
	}
	var pin []byte
	if len(pinnedClientSPKISHA256) == sha256.Size {
		pin = append([]byte(nil), pinnedClientSPKISHA256...)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCA,
		NextProtos:   []string{ALPN},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
				return errors.New("quictransport: unverified peer")
			}
			if pin != nil {
				sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
				if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
					return errors.New("quictransport: client public key pin mismatch")
				}
			}
			return nil
		},
	}, nil
}

// Dial connects to a remote QUIC endpoint using the provided PacketConn so callers
// can bind specific interfaces or migrate sockets.
func Dial(ctx context.Context, pc net.PacketConn, remoteAddr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*Transport, *quic.Transport, error) {
	if pc == nil || tlsCfg == nil {
		return nil, nil, errors.New("quictransport: packet conn and TLS config are required")
	}
	addr, err := net.ResolveUDPAddr("udp", remoteAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("quictransport: resolve remote: %w", err)
	}
	if quicCfg == nil {
		quicCfg = DefaultQUICConfig()
	}
	qtr := &quic.Transport{Conn: pc}
	conn, err := qtr.Dial(ctx, addr, tlsCfg, quicCfg)
	if err != nil {
		_ = qtr.Close()
		return nil, nil, fmt.Errorf("quictransport: dial: %w", err)
	}
	if conn.ConnectionState().TLS.NegotiatedProtocol != ALPN {
		_ = conn.CloseWithError(1, "ALPN mismatch")
		_ = qtr.Close()
		return nil, nil, errors.New("quictransport: ALPN mismatch")
	}
	if !conn.ConnectionState().SupportsDatagrams.Remote {
		_ = conn.CloseWithError(1, "datagrams not negotiated")
		_ = qtr.Close()
		return nil, nil, errors.New("quictransport: peer does not support QUIC datagrams")
	}
	tr, err := New(conn)
	if err != nil {
		_ = conn.CloseWithError(1, "init failed")
		_ = qtr.Close()
		return nil, nil, err
	}
	return tr, qtr, nil
}
