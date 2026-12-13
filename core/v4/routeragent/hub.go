// Package routeragent implements a multi-session home-router packet hub that
// routes IPv4/IPv6 packets between multiple authenticated remote owner sessions
// and a single home TUN device while enforcing non-overlapping source prefixes
// and protected destination denial.
package routeragent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"

	"aegis-core/homepolicy"
	"aegis-core/v4/bridge"
	"aegis-core/v4/observability"
	"aegis-core/v4/packetstream"
)

type session struct {
	clientID  string
	transport bridge.PacketTransport
	policy    homepolicy.Policy
	closeOnce sync.Once
}

func (s *session) close() {
	s.closeOnce.Do(func() {
		_ = s.transport.Close()
	})
}

// Hub multiplexes multiple authenticated client sessions onto one home TUN device.
type Hub struct {
	device             io.ReadWriteCloser
	deniedDestinations []netip.Prefix
	metrics            *observability.Metrics

	mu       sync.RWMutex
	sessions map[string]*session
	closed   bool
	tunMu    sync.Mutex
	closeCh  chan struct{}
	once     sync.Once
}

// NewHub creates a multi-session router agent hub and starts the TUN return loop.
func NewHub(device io.ReadWriteCloser, denied []netip.Prefix, metrics *observability.Metrics) (*Hub, error) {
	if device == nil || len(denied) == 0 {
		return nil, errors.New("routeragent: TUN device and denied destination prefixes are required")
	}
	h := &Hub{
		device:             device,
		deniedDestinations: append([]netip.Prefix(nil), denied...),
		metrics:            metrics,
		sessions:           make(map[string]*session),
		closeCh:            make(chan struct{}),
	}
	go h.returnLoop()
	return h, nil
}

// AddSession registers an authenticated client transport with strictly
// non-overlapping source allocations and begins forwarding packets for it.
func (h *Hub) AddSession(clientID string, transport bridge.PacketTransport, allowedSources []netip.Prefix) error {
	if clientID == "" || transport == nil || len(allowedSources) == 0 {
		return errors.New("routeragent: clientID, transport, and allowedSources are required")
	}
	for _, p := range allowedSources {
		if !p.IsValid() || p != p.Masked() {
			return fmt.Errorf("routeragent: invalid source prefix %v", p)
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errors.New("routeragent: hub is closed")
	}
	if _, exists := h.sessions[clientID]; exists {
		return fmt.Errorf("routeragent: session already active for %s", clientID)
	}
	for _, existing := range h.sessions {
		for _, ep := range existing.policy.AllowedSources {
			for _, np := range allowedSources {
				if ep.Overlaps(np) {
					return fmt.Errorf("routeragent: source prefix %s overlaps existing session %s (%s)", np, existing.clientID, ep)
				}
			}
		}
	}

	sess := &session{
		clientID:  clientID,
		transport: transport,
		policy: homepolicy.Policy{
			AllowedSources:     append([]netip.Prefix(nil), allowedSources...),
			DeniedDestinations: h.deniedDestinations,
		},
	}
	h.sessions[clientID] = sess
	if h.metrics != nil {
		h.metrics.ActiveSessions.Add(1)
	}
	go h.inboundLoop(sess)
	return nil
}

// RevokeSession immediately terminates and unregisters a client session.
func (h *Hub) RevokeSession(clientID string) bool {
	h.mu.Lock()
	sess, ok := h.sessions[clientID]
	if ok {
		delete(h.sessions, clientID)
	}
	h.mu.Unlock()
	if !ok {
		return false
	}
	sess.close()
	if h.metrics != nil {
		h.metrics.ActiveSessions.Add(-1)
	}
	return true
}

func (h *Hub) ActiveCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.sessions)
}

func (h *Hub) inboundLoop(sess *session) {
	defer func() {
		h.RevokeSession(sess.clientID)
	}()
	for {
		pkt, err := sess.transport.ReadPacket()
		if err != nil {
			return
		}
		if err := sess.policy.Admit(pkt); err != nil {
			if h.metrics != nil {
				h.metrics.PacketsDeniedTotal.Add(1)
			}
			continue
		}
		h.tunMu.Lock()
		n, err := h.device.Write(pkt)
		h.tunMu.Unlock()
		if err != nil || n != len(pkt) {
			return
		}
		if h.metrics != nil {
			h.metrics.PacketsForwardedTotal.Add(1)
			h.metrics.BytesForwardedTotal.Add(uint64(len(pkt)))
		}
	}
}

func (h *Hub) returnLoop() {
	defer h.Close()
	buf := make([]byte, packetstream.MaxPacket)
	for {
		n, err := h.device.Read(buf)
		if err != nil || n == 0 {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		dst, ok := extractDstAddr(pkt)
		if !ok {
			if h.metrics != nil {
				h.metrics.PacketsDeniedTotal.Add(1)
			}
			continue
		}
		target := h.findOwner(dst)
		if target == nil {
			if h.metrics != nil {
				h.metrics.PacketsDeniedTotal.Add(1)
			}
			continue
		}
		if err := target.policy.AdmitReturn(pkt); err != nil {
			if h.metrics != nil {
				h.metrics.PacketsDeniedTotal.Add(1)
			}
			continue
		}
		if err := target.transport.WritePacket(pkt); err != nil {
			h.RevokeSession(target.clientID)
			continue
		}
		if h.metrics != nil {
			h.metrics.PacketsForwardedTotal.Add(1)
			h.metrics.BytesForwardedTotal.Add(uint64(len(pkt)))
		}
	}
}

func (h *Hub) findOwner(dst netip.Addr) *session {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, s := range h.sessions {
		for _, p := range s.policy.AllowedSources {
			if p.Contains(dst) {
				return s
			}
		}
	}
	return nil
}

func extractDstAddr(pkt []byte) (netip.Addr, bool) {
	if len(pkt) == 0 {
		return netip.Addr{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 || int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
			return netip.Addr{}, false
		}
		var b [4]byte
		copy(b[:], pkt[16:20])
		return netip.AddrFrom4(b), true
	case 6:
		if len(pkt) < 40 || int(binary.BigEndian.Uint16(pkt[4:6]))+40 != len(pkt) {
			return netip.Addr{}, false
		}
		var b [16]byte
		copy(b[:], pkt[24:40])
		return netip.AddrFrom16(b), true
	default:
		return netip.Addr{}, false
	}
}

func (h *Hub) Close() error {
	var err error
	h.once.Do(func() {
		close(h.closeCh)
		h.mu.Lock()
		h.closed = true
		list := make([]*session, 0, len(h.sessions))
		for k, s := range h.sessions {
			list = append(list, s)
			delete(h.sessions, k)
		}
		h.mu.Unlock()
		for _, s := range list {
			s.close()
			if h.metrics != nil {
				h.metrics.ActiveSessions.Add(-1)
			}
		}
		err = h.device.Close()
	})
	return err
}
