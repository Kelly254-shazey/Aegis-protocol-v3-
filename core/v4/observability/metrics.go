// Package observability provides bounded, thread-safe metrics, Prometheus
// exposition, and secret-redacting structured event recording for Aegis v4.
package observability

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

var secretPattern = regexp.MustCompile(`(?is)(bearer\s+[A-Za-z0-9._~+/-]+=*|-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----|"token"\s*:\s*"[^"]+")`)

// Redact removes bearer tokens, PEM blocks, and raw token JSON fields from logs.
func Redact(s string) string {
	return secretPattern.ReplaceAllString(s, "[REDACTED]")
}

// Metrics tracks control-plane, data-plane, and portable-gateway telemetry.
type Metrics struct {
	ActiveSessions          atomic.Int64
	DirectConnections       atomic.Int64
	RelayedConnections      atomic.Int64
	HotspotClientsActive    atomic.Int64
	ConnectionAttemptsTotal atomic.Uint64
	ConnectionSuccessTotal  atomic.Uint64
	ConnectionFailuresTotal atomic.Uint64
	PacketsForwardedTotal   atomic.Uint64
	PacketsDeniedTotal      atomic.Uint64
	BytesForwardedTotal     atomic.Uint64
	StatusCheckFailures     atomic.Uint64
	APIRequestsTotal        atomic.Uint64
	APIRateLimitedTotal     atomic.Uint64
	AgentRestartsTotal      atomic.Uint64

	mu     sync.RWMutex
	events []LogEvent
}

// LogEvent is a bounded structured observability event.
type LogEvent struct {
	Timestamp time.Time `json:"timestamp"`
	TraceID   string    `json:"trace_id,omitempty"`
	Component string    `json:"component"`
	Event     string    `json:"event"`
	Message   string    `json:"message"`
}

type Snapshot struct {
	Timestamp               time.Time  `json:"timestamp"`
	ActiveSessions          int64      `json:"active_sessions"`
	DirectConnections       int64      `json:"direct_connections"`
	RelayedConnections      int64      `json:"relayed_connections"`
	HotspotClientsActive    int64      `json:"hotspot_clients_active"`
	ConnectionAttemptsTotal uint64     `json:"connection_attempts_total"`
	ConnectionSuccessTotal  uint64     `json:"connection_success_total"`
	ConnectionFailuresTotal uint64     `json:"connection_failures_total"`
	PacketsForwardedTotal   uint64     `json:"packets_forwarded_total"`
	PacketsDeniedTotal      uint64     `json:"packets_denied_total"`
	BytesForwardedTotal     uint64     `json:"bytes_forwarded_total"`
	StatusCheckFailures     uint64     `json:"status_check_failures_total"`
	APIRequestsTotal        uint64     `json:"api_requests_total"`
	APIRateLimitedTotal     uint64     `json:"api_rate_limited_total"`
	AgentRestartsTotal      uint64     `json:"agent_restarts_total"`
	RecentEvents            []LogEvent `json:"recent_events,omitempty"`
}

func NewMetrics() *Metrics {
	return &Metrics{}
}

func (m *Metrics) RecordEvent(traceID, component, event, message string) {
	ev := LogEvent{
		Timestamp: time.Now().UTC(),
		TraceID:   Redact(traceID),
		Component: Redact(component),
		Event:     Redact(event),
		Message:   Redact(message),
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, ev)
	if len(m.events) > 256 {
		m.events = append([]LogEvent(nil), m.events[len(m.events)-256:]...)
	}
}

func (m *Metrics) Snapshot() Snapshot {
	m.mu.RLock()
	events := append([]LogEvent(nil), m.events...)
	m.mu.RUnlock()
	return Snapshot{
		Timestamp:               time.Now().UTC(),
		ActiveSessions:          m.ActiveSessions.Load(),
		DirectConnections:       m.DirectConnections.Load(),
		RelayedConnections:      m.RelayedConnections.Load(),
		HotspotClientsActive:    m.HotspotClientsActive.Load(),
		ConnectionAttemptsTotal: m.ConnectionAttemptsTotal.Load(),
		ConnectionSuccessTotal:  m.ConnectionSuccessTotal.Load(),
		ConnectionFailuresTotal: m.ConnectionFailuresTotal.Load(),
		PacketsForwardedTotal:   m.PacketsForwardedTotal.Load(),
		PacketsDeniedTotal:      m.PacketsDeniedTotal.Load(),
		BytesForwardedTotal:     m.BytesForwardedTotal.Load(),
		StatusCheckFailures:     m.StatusCheckFailures.Load(),
		APIRequestsTotal:        m.APIRequestsTotal.Load(),
		APIRateLimitedTotal:     m.APIRateLimitedTotal.Load(),
		AgentRestartsTotal:      m.AgentRestartsTotal.Load(),
		RecentEvents:            events,
	}
}

// PrometheusHandler writes OpenTelemetry/Prometheus-compatible text metrics.
func (m *Metrics) PrometheusHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s := m.Snapshot()
		lines := []string{
			fmt.Sprintf("aegis_v4_active_sessions %d", s.ActiveSessions),
			fmt.Sprintf("aegis_v4_direct_connections %d", s.DirectConnections),
			fmt.Sprintf("aegis_v4_relayed_connections %d", s.RelayedConnections),
			fmt.Sprintf("aegis_v4_hotspot_clients_active %d", s.HotspotClientsActive),
			fmt.Sprintf("aegis_v4_connection_attempts_total %d", s.ConnectionAttemptsTotal),
			fmt.Sprintf("aegis_v4_connection_success_total %d", s.ConnectionSuccessTotal),
			fmt.Sprintf("aegis_v4_connection_failures_total %d", s.ConnectionFailuresTotal),
			fmt.Sprintf("aegis_v4_packets_forwarded_total %d", s.PacketsForwardedTotal),
			fmt.Sprintf("aegis_v4_packets_denied_total %d", s.PacketsDeniedTotal),
			fmt.Sprintf("aegis_v4_bytes_forwarded_total %d", s.BytesForwardedTotal),
			fmt.Sprintf("aegis_v4_status_check_failures_total %d", s.StatusCheckFailures),
			fmt.Sprintf("aegis_v4_api_requests_total %d", s.APIRequestsTotal),
			fmt.Sprintf("aegis_v4_api_rate_limited_total %d", s.APIRateLimitedTotal),
			fmt.Sprintf("aegis_v4_agent_restarts_total %d", s.AgentRestartsTotal),
		}
		sort.Strings(lines)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		for _, line := range lines {
			_, _ = fmt.Fprintln(w, line)
		}
	})
}

// JSONHandler returns the current metrics snapshot and redacted event log as JSON.
func (m *Metrics) JSONHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(m.Snapshot())
	})
}
