package auditlog

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordRedactsSecretsAndPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.json")
	l, err := Open(path, 100)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ev, err := l.Record(Event{
		OperationID:     "op-001",
		DeviceID:        "router-123",
		Actor:           "owner-1",
		Component:       "discovery",
		Action:          "ssh_probe",
		Outcome:         "success",
		SoftwareVersion: "v4.0.0-dev",
		Details: map[string]any{
			"router_ip":   "192.168.1.1",
			"password":    "super-secret-pass",
			"admin_token": "tok_abc123",
			"ssh_key":     "ssh-ed25519 AAAA...",
			"nested": map[string]any{
				"private_key_pem": "-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----",
				"note":            "Authorization: Bearer abcdef123456",
			},
			"raw_cert": "-----BEGIN OPENSSH PRIVATE KEY-----\nXYZ",
		},
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if ev.EventID == "" || ev.Timestamp.IsZero() {
		t.Fatalf("expected generated EventID and Timestamp, got %+v", ev)
	}
	if ev.Details["router_ip"] != "192.168.1.1" {
		t.Fatalf("expected non-secret field preserved, got %v", ev.Details["router_ip"])
	}
	for _, k := range []string{"password", "admin_token", "ssh_key", "raw_cert"} {
		if ev.Details[k] != Redacted {
			t.Fatalf("expected %s redacted, got %v", k, ev.Details[k])
		}
	}
	nested := ev.Details["nested"].(map[string]any)
	if nested["private_key_pem"] != Redacted {
		t.Fatalf("expected nested private key redacted, got %v", nested["private_key_pem"])
	}
	if strings.Contains(nested["note"].(string), "abcdef123456") {
		t.Fatalf("expected bearer token redacted in string value, got %q", nested["note"])
	}

	reloaded, err := Open(path, 100)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	got := reloaded.Query(Filter{DeviceID: "router-123"})
	if len(got) != 1 || got[0].OperationID != "op-001" {
		t.Fatalf("expected 1 persisted record, got %+v", got)
	}
}

func TestRetentionAndFilters(t *testing.T) {
	l, err := Open("", 2)
	if err != nil {
		t.Fatalf("Open memory: %v", err)
	}
	for _, id := range []string{"r1", "r2", "r3"} {
		if _, err := l.Record(Event{DeviceID: id, Actor: "owner", Component: "compat", Action: "evaluate", Outcome: "ok"}); err != nil {
			t.Fatalf("Record %s: %v", id, err)
		}
	}
	all := l.Query(Filter{})
	if len(all) != 2 || all[0].DeviceID != "r2" || all[1].DeviceID != "r3" {
		t.Fatalf("expected bounded retention of last 2 events, got %+v", all)
	}
	if filtered := l.Query(Filter{DeviceID: "r3"}); len(filtered) != 1 {
		t.Fatalf("expected 1 filtered event, got %d", len(filtered))
	}
}
