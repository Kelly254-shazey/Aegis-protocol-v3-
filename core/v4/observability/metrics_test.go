package observability

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedactAndMetricsHandlers(t *testing.T) {
	raw := "Authorization: Bearer abcdef123456_token and -----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"
	redacted := Redact(raw)
	if strings.Contains(redacted, "abcdef123456_token") || strings.Contains(redacted, "SECRET") {
		t.Fatalf("secret leaked after redaction: %s", redacted)
	}

	m := NewMetrics()
	m.ActiveSessions.Store(2)
	m.DirectConnections.Store(1)
	m.RelayedConnections.Store(1)
	m.PacketsForwardedTotal.Add(42)
	m.RecordEvent("trace-1", "control", "auth", "Bearer leaked_secret_token")

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	m.PrometheusHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "aegis_v4_packets_forwarded_total 42") {
		t.Fatalf("unexpected metrics response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	snap := m.Snapshot()
	if len(snap.RecentEvents) != 1 || strings.Contains(snap.RecentEvents[0].Message, "leaked_secret_token") {
		t.Fatalf("event redaction failed: %+v", snap.RecentEvents)
	}
}
