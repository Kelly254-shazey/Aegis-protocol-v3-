// Package gateway coordinates Portable Gateway hotspot state, downstream DHCP
// client tracking, client blocking/isolation, fail-closed upstream enforcement,
// and home-egress verification.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"aegis-core/v4/observability"
)

type UpstreamState string

const (
	UpstreamDisconnected   UpstreamState = "disconnected"
	UpstreamConnecting     UpstreamState = "connecting"
	UpstreamConnected      UpstreamState = "connected"
	UpstreamEgressVerified UpstreamState = "egress-verified"
)

type DownstreamClient struct {
	MAC       string     `json:"mac"`
	IP        netip.Addr `json:"ip"`
	Hostname  string     `json:"hostname,omitempty"`
	Blocked   bool       `json:"blocked"`
	BytesUp   uint64     `json:"bytes_up"`
	BytesDown uint64     `json:"bytes_down"`
	LastSeen  time.Time  `json:"last_seen"`
}

type Coordinator struct {
	mu               sync.RWMutex
	upstreamState    UpstreamState
	upstreamAdapter  string
	hotspotActive    bool
	isolateClients   bool
	dnsServer        netip.Addr
	verifiedHomeIP   netip.Addr
	lastEgressCheck  time.Time
	clients          map[string]*DownstreamClient
	metrics          *observability.Metrics
}

// NewCoordinator constructs a fail-closed Portable Gateway coordinator.
func NewCoordinator(dnsServer netip.Addr, metrics *observability.Metrics) (*Coordinator, error) {
	if !dnsServer.Is4() || dnsServer.IsLoopback() || dnsServer.IsUnspecified() || dnsServer.IsMulticast() {
		return nil, errors.New("gateway: valid non-loopback IPv4 DNS server required")
	}
	return &Coordinator{
		upstreamState:  UpstreamDisconnected,
		isolateClients: true,
		dnsServer:      dnsServer,
		clients:        make(map[string]*DownstreamClient),
		metrics:        metrics,
	}, nil
}

// SetUpstreamState updates the home-tunnel upstream state. Disconnecting the
// upstream immediately puts forwarding into fail-closed mode.
func (c *Coordinator) SetUpstreamState(state UpstreamState, adapter string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.upstreamState = state
	c.upstreamAdapter = adapter
	if state != UpstreamEgressVerified {
		c.verifiedHomeIP = netip.Addr{}
	}
}

func (c *Coordinator) StartHotspot() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.upstreamState != UpstreamConnected && c.upstreamState != UpstreamEgressVerified {
		return errors.New("gateway: refusing to start hotspot while home upstream is disconnected")
	}
	c.hotspotActive = true
	return nil
}

func (c *Coordinator) StopHotspot() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hotspotActive = false
}

// ForwardingAllowed returns true strictly when the hotspot is active, the home
// upstream is connected/verified, and the source IP belongs to an unblocked client.
func (c *Coordinator) ForwardingAllowed(clientIP netip.Addr) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.hotspotActive {
		return false
	}
	if c.upstreamState != UpstreamConnected && c.upstreamState != UpstreamEgressVerified {
		return false
	}
	for _, cl := range c.clients {
		if cl.IP == clientIP {
			return !cl.Blocked
		}
	}
	return false
}

func (c *Coordinator) RegisterClient(mac string, ip netip.Addr, hostname string) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if len(mac) < 11 || !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() {
		return errors.New("gateway: valid client MAC and IPv4 address required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.clients) >= 64 {
		if _, exists := c.clients[mac]; !exists {
			return errors.New("gateway: maximum downstream client capacity reached")
		}
	}
	now := time.Now().UTC()
	if existing, ok := c.clients[mac]; ok {
		existing.IP = ip
		if hostname != "" {
			existing.Hostname = hostname
		}
		existing.LastSeen = now
		return nil
	}
	c.clients[mac] = &DownstreamClient{
		MAC:      mac,
		IP:       ip,
		Hostname: hostname,
		LastSeen: now,
	}
	if c.metrics != nil {
		c.metrics.HotspotClientsActive.Store(int64(len(c.clients)))
	}
	return nil
}

func (c *Coordinator) SetClientBlocked(mac string, blocked bool) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, ok := c.clients[mac]
	if !ok {
		return errors.New("gateway: downstream client not found")
	}
	cl.Blocked = blocked
	return nil
}

func (c *Coordinator) RecordClientUsage(mac string, upBytes, downBytes uint64) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, ok := c.clients[mac]
	if !ok {
		return errors.New("gateway: downstream client not found")
	}
	if cl.Blocked {
		return errors.New("gateway: client is blocked")
	}
	cl.BytesUp += upBytes
	cl.BytesDown += downBytes
	cl.LastSeen = time.Now().UTC()
	return nil
}

func (c *Coordinator) ListClients() []DownstreamClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]DownstreamClient, 0, len(c.clients))
	for _, cl := range c.clients {
		out = append(out, *cl)
	}
	return out
}

// VerifyHomeEgress queries an authenticated HTTPS observer endpoint (e.g.
// /v4/egress) using the caller-provided HTTP client (which should be bound to
// the home tunnel interface/network) and asserts the observed public IP matches
// the expected home ISP IP.
func (c *Coordinator) VerifyHomeEgress(ctx context.Context, client *http.Client, egressURL string, expectedHomeIP netip.Addr) (netip.Addr, error) {
	if client == nil || !expectedHomeIP.IsValid() || !strings.HasPrefix(egressURL, "https://") {
		return netip.Addr{}, errors.New("gateway: HTTPS egress URL, HTTP client, and expected home IP required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, egressURL, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	res, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("egress check request failed: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("egress observer returned HTTP %d", res.StatusCode)
	}
	var payload struct {
		ObservedIP string `json:"observed_ip"`
	}
	dec := json.NewDecoder(io.LimitReader(res.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return netip.Addr{}, err
	}
	got, err := netip.ParseAddr(payload.ObservedIP)
	if err != nil {
		return netip.Addr{}, err
	}
	got = got.Unmap()
	want := expectedHomeIP.Unmap()
	if got != want {
		return got, fmt.Errorf("egress mismatch: observed %s, expected home %s", got, want)
	}
	c.mu.Lock()
	c.verifiedHomeIP = got
	c.lastEgressCheck = time.Now().UTC()
	if c.upstreamState == UpstreamConnected {
		c.upstreamState = UpstreamEgressVerified
	}
	c.mu.Unlock()
	return got, nil
}
