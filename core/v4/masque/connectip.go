// Package masque implements an experimental RFC 9484 CONNECT-IP transport over
// HTTP/3 and RFC 9297 HTTP Datagrams/Capsules, adapting it to bridge.PacketTransport.
//
// This package is part of the ADR 0001 standards-based protocol evaluation spike.
// It supports IP packet carriage with Context ID 0 and ADDRESS_ASSIGN /
// ROUTE_ADVERTISEMENT capsules over HTTP/3 mTLS.
package masque

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"

	"aegis-core/v4/bridge"
	"aegis-core/v4/packetstream"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

const (
	// ConnectIPProtocol is the RFC 9484 Extended CONNECT :protocol token.
	ConnectIPProtocol = "connect-ip"
	// WellKnownPath is the default RFC 9484 URI path for wildcard IP proxying.
	WellKnownPath = "/.well-known/masque/ip/*/*/"

	CapsuleAddressAssign      http3.CapsuleType = 0x01
	CapsuleAddressRequest     http3.CapsuleType = 0x02
	CapsuleRouteAdvertisement http3.CapsuleType = 0x03
)

var (
	ErrUnsupportedProtocol = errors.New("masque: expected CONNECT with protocol connect-ip")
	ErrDatagramsDisabled   = errors.New("masque: HTTP/3 datagrams must be enabled")
	ErrInvalidCapsule      = errors.New("masque: malformed RFC 9484 capsule")
)

// AssignedAddress mirrors an RFC 9484 ADDRESS_ASSIGN capsule entry.
type AssignedAddress struct {
	RequestID uint64
	Prefix    netip.Prefix
}

// RouteRange mirrors an RFC 9484 ROUTE_ADVERTISEMENT capsule entry.
type RouteRange struct {
	Start    netip.Addr
	End      netip.Addr
	Protocol uint8
}

// EncodeAddressAssign serializes an RFC 9484 ADDRESS_ASSIGN capsule value.
func EncodeAddressAssign(entries []AssignedAddress) ([]byte, error) {
	var buf bytes.Buffer
	for _, e := range entries {
		if !e.Prefix.IsValid() {
			return nil, ErrInvalidCapsule
		}
		buf.Write(quicvarint.Append(nil, e.RequestID))
		addr := e.Prefix.Addr().Unmap()
		if addr.Is4() {
			buf.WriteByte(4)
			a := addr.As4()
			buf.Write(a[:])
		} else {
			buf.WriteByte(6)
			a := addr.As16()
			buf.Write(a[:])
		}
		buf.WriteByte(byte(e.Prefix.Bits()))
	}
	return buf.Bytes(), nil
}

// DecodeAddressAssign parses an RFC 9484 ADDRESS_ASSIGN capsule value.
func DecodeAddressAssign(data []byte) ([]AssignedAddress, error) {
	r := bytes.NewReader(data)
	var out []AssignedAddress
	for r.Len() > 0 {
		reqID, err := quicvarint.Read(r)
		if err != nil {
			return nil, ErrInvalidCapsule
		}
		ver, err := r.ReadByte()
		if err != nil {
			return nil, ErrInvalidCapsule
		}
		var addr netip.Addr
		switch ver {
		case 4:
			var raw [4]byte
			if _, err := io.ReadFull(r, raw[:]); err != nil {
				return nil, ErrInvalidCapsule
			}
			addr = netip.AddrFrom4(raw)
		case 6:
			var raw [16]byte
			if _, err := io.ReadFull(r, raw[:]); err != nil {
				return nil, ErrInvalidCapsule
			}
			addr = netip.AddrFrom16(raw)
		default:
			return nil, ErrInvalidCapsule
		}
		bits, err := r.ReadByte()
		if err != nil {
			return nil, ErrInvalidCapsule
		}
		prefix := netip.PrefixFrom(addr, int(bits))
		if !prefix.IsValid() {
			return nil, ErrInvalidCapsule
		}
		out = append(out, AssignedAddress{RequestID: reqID, Prefix: prefix})
	}
	return out, nil
}

// EncodeRouteAdvertisement serializes an RFC 9484 ROUTE_ADVERTISEMENT capsule value.
func EncodeRouteAdvertisement(routes []RouteRange) ([]byte, error) {
	var buf bytes.Buffer
	for _, rt := range routes {
		if !rt.Start.IsValid() || !rt.End.IsValid() || rt.Start.Is4() != rt.End.Is4() {
			return nil, ErrInvalidCapsule
		}
		s := rt.Start.Unmap()
		e := rt.End.Unmap()
		if s.Is4() {
			buf.WriteByte(4)
			sa, ea := s.As4(), e.As4()
			buf.Write(sa[:])
			buf.Write(ea[:])
		} else {
			buf.WriteByte(6)
			sa, ea := s.As16(), e.As16()
			buf.Write(sa[:])
			buf.Write(ea[:])
		}
		buf.WriteByte(rt.Protocol)
	}
	return buf.Bytes(), nil
}

type datagramStream interface {
	io.ReadWriteCloser
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
	CancelRead(quic.StreamErrorCode)
	CancelWrite(quic.StreamErrorCode)
}

// PacketConn adapts an HTTP/3 CONNECT-IP request stream (client *http3.RequestStream
// or server *http3.Stream) to bridge.PacketTransport using Context ID 0 HTTP Datagrams.
type PacketConn struct {
	stream       datagramStream
	ctx          context.Context
	cancel       context.CancelFunc
	closeOnce    sync.Once
	monitorOnce  sync.Once
	writeMu      sync.Mutex
}

var _ bridge.PacketTransport = (*PacketConn)(nil)

func newPacketConn(stream datagramStream) (*PacketConn, error) {
	if stream == nil {
		return nil, errors.New("masque: nil HTTP/3 stream")
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &PacketConn{stream: stream, ctx: ctx, cancel: cancel}, nil
}

func (p *PacketConn) startStreamMonitor() {
	p.monitorOnce.Do(func() {
		go func() {
			var buf [256]byte
			for {
				if _, err := p.stream.Read(buf[:]); err != nil {
					_ = p.Close()
					return
				}
			}
		}()
	})
}

// ReadPacket reads the next IP packet carried with Context ID 0 in an HTTP/3 datagram.
func (p *PacketConn) ReadPacket() ([]byte, error) {
	p.startStreamMonitor()
	for {
		dgram, err := p.stream.ReceiveDatagram(p.ctx)
		if err != nil {
			return nil, err
		}
		if len(dgram) < 2 {
			continue
		}
		// RFC 9484 Context ID 0 is encoded as single-byte QUIC varint 0x00.
		ctxID, n, err := quicvarint.Parse(dgram)
		if err != nil || ctxID != 0 || n >= len(dgram) {
			continue
		}
		pkt := dgram[n:]
		if len(pkt) == 0 || len(pkt) > packetstream.MaxPacket {
			continue
		}
		return pkt, nil
	}
}

// WritePacket transmits one raw IP packet prefixed with RFC 9484 Context ID 0.
func (p *PacketConn) WritePacket(pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > packetstream.MaxPacket {
		return errors.New("masque: invalid packet size")
	}
	select {
	case <-p.ctx.Done():
		return net.ErrClosed
	default:
	}
	frame := make([]byte, 1+len(pkt))
	frame[0] = 0x00 // Context ID 0
	copy(frame[1:], pkt)
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return p.stream.SendDatagram(frame)
}

// SendAddressAssign writes an RFC 9484 ADDRESS_ASSIGN capsule on the HTTP/3 control stream.
func (p *PacketConn) SendAddressAssign(entries []AssignedAddress) error {
	payload, err := EncodeAddressAssign(entries)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := http3.WriteCapsule(&buf, CapsuleAddressAssign, payload); err != nil {
		return err
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_, err = p.stream.Write(buf.Bytes())
	return err
}

// SendRouteAdvertisement writes an RFC 9484 ROUTE_ADVERTISEMENT capsule on the HTTP/3 stream.
func (p *PacketConn) SendRouteAdvertisement(routes []RouteRange) error {
	payload, err := EncodeRouteAdvertisement(routes)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := http3.WriteCapsule(&buf, CapsuleRouteAdvertisement, payload); err != nil {
		return err
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_, err = p.stream.Write(buf.Bytes())
	return err
}

// ReadNextAddressAssign reads capsules until an ADDRESS_ASSIGN capsule is decoded.
func (p *PacketConn) ReadNextAddressAssign() ([]AssignedAddress, error) {
	parser := http3.NewCapsuleParser(p.stream)
	for {
		ct, reader, err := parser.Next()
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(reader, 16<<10))
		if err != nil {
			return nil, err
		}
		if ct == CapsuleAddressAssign {
			return DecodeAddressAssign(body)
		}
	}
}

// Close closes the CONNECT-IP stream and unblocks pending datagram readers.
func (p *PacketConn) Close() error {
	var err error
	p.closeOnce.Do(func() {
		p.cancel()
		p.stream.CancelRead(0)
		p.stream.CancelWrite(0)
		err = p.stream.Close()
	})
	return err
}

// SessionHandler handles an authenticated HTTP/3 CONNECT-IP tunnel.
type SessionHandler func(req *http.Request, conn *PacketConn)

// NewHTTP3Handler wraps an HTTP/3 CONNECT-IP handler that validates the Extended
// CONNECT request and hands over the hijacked stream as a *PacketConn.
func NewHTTP3Handler(onSession SessionHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Proto != ConnectIPProtocol {
			http.Error(w, ErrUnsupportedProtocol.Error(), http.StatusMethodNotAllowed)
			return
		}
		streamer, ok := w.(http3.HTTPStreamer)
		if !ok {
			http.Error(w, "HTTP/3 stream takeover unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set(http3.CapsuleProtocolHeader, "?1")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		str := streamer.HTTPStream()
		pc, err := newPacketConn(str)
		if err != nil {
			_ = str.Close()
			return
		}
		onSession(r, pc)
	})
}

// DialConnectIP opens an RFC 9484 CONNECT-IP session over an existing HTTP/3 client connection.
func DialConnectIP(ctx context.Context, clientConn *http3.ClientConn, authority, path string) (*PacketConn, *http.Response, error) {
	if clientConn == nil || authority == "" {
		return nil, nil, errors.New("masque: clientConn and authority are required")
	}
	if path == "" {
		path = WellKnownPath
	}
	str, err := clientConn.OpenRequestStream(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("masque: open request stream: %w", err)
	}
	req := &http.Request{
		Method: http.MethodConnect,
		Proto:  ConnectIPProtocol,
		Host:   authority,
		URL:    &url.URL{Scheme: "https", Host: authority, Path: path},
		Header: http.Header{
			http3.CapsuleProtocolHeader: []string{"?1"},
		},
	}
	if err := str.SendRequestHeader(req); err != nil {
		_ = str.Close()
		return nil, nil, fmt.Errorf("masque: send CONNECT-IP request: %w", err)
	}
	resp, err := str.ReadResponse()
	if err != nil {
		_ = str.Close()
		return nil, nil, fmt.Errorf("masque: read CONNECT-IP response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = str.Close()
		return nil, resp, fmt.Errorf("masque: CONNECT-IP rejected with HTTP %d", resp.StatusCode)
	}
	pc, err := newPacketConn(str)
	if err != nil {
		_ = str.Close()
		return nil, resp, err
	}
	return pc, resp, nil
}

// DialHTTP3 connects an HTTP/3 datagram-enabled client connection using the given PacketConn.
func DialHTTP3(ctx context.Context, pc net.PacketConn, remoteAddr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*http3.ClientConn, *quic.Transport, error) {
	if pc == nil || tlsCfg == nil {
		return nil, nil, errors.New("masque: packet conn and TLS config required")
	}
	udpAddr, err := net.ResolveUDPAddr("udp", remoteAddr)
	if err != nil {
		return nil, nil, err
	}
	cfg := tlsCfg.Clone()
	cfg.NextProtos = []string{http3.NextProtoH3}
	if quicCfg == nil {
		quicCfg = &quic.Config{EnableDatagrams: true}
	} else {
		cp := quicCfg.Clone()
		cp.EnableDatagrams = true
		quicCfg = cp
	}
	qtr := &quic.Transport{Conn: pc}
	qconn, err := qtr.Dial(ctx, udpAddr, cfg, quicCfg)
	if err != nil {
		_ = qtr.Close()
		return nil, nil, err
	}
	h3tr := &http3.Transport{EnableDatagrams: true}
	return h3tr.NewClientConn(qconn), qtr, nil
}
