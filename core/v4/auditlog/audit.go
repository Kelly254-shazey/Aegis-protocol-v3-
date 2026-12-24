// Package auditlog provides structured, persistent, secret-redacting audit
// records for router discovery, compatibility, authorization, and recovery.
package auditlog

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Redacted replaces sensitive credential values before persistence or display.
const Redacted = "[REDACTED]"

var bearerPattern = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`)

// Event represents one traceable security or lifecycle operation.
type Event struct {
	EventID         string         `json:"event_id"`
	Timestamp       time.Time      `json:"timestamp"`
	OperationID     string         `json:"operation_id,omitempty"`
	DeviceID        string         `json:"device_id,omitempty"`
	Actor           string         `json:"actor"`
	Component       string         `json:"component"`
	Action          string         `json:"action"`
	Outcome         string         `json:"outcome"`
	SoftwareVersion string         `json:"software_version,omitempty"`
	Details         map[string]any `json:"details,omitempty"`
}

// Filter selects matching audit events in chronological order.
type Filter struct {
	DeviceID    string
	OperationID string
	Component   string
	Action      string
	Limit       int
}

// Logger stores bounded structured audit events with optional atomic persistence.
type Logger struct {
	mu      sync.Mutex
	path    string
	maxKeep int
	events  []Event
}

// Open loads or initializes an audit logger. An empty path runs in-memory only.
func Open(path string, maxKeep int) (*Logger, error) {
	if maxKeep <= 0 {
		maxKeep = 1000
	}
	l := &Logger{path: path, maxKeep: maxKeep}
	if path == "" {
		return l, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return l, nil
		}
		return nil, err
	}
	if len(raw) == 0 {
		return l, nil
	}
	var env struct {
		Version int     `json:"version"`
		Events  []Event `json:"events"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.Version != 1 {
		return nil, errors.New("unsupported audit log version")
	}
	l.events = env.Events
	return l, nil
}

// Record sanitizes, timestamps, appends, and persists an audit event.
func (l *Logger) Record(ev Event) (Event, error) {
	if strings.TrimSpace(ev.Component) == "" || strings.TrimSpace(ev.Action) == "" || strings.TrimSpace(ev.Outcome) == "" {
		return Event{}, errors.New("component, action, and outcome are required")
	}
	if strings.TrimSpace(ev.Actor) == "" {
		ev.Actor = "system"
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	if ev.EventID == "" {
		var buf [12]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return Event{}, err
		}
		ev.EventID = hex.EncodeToString(buf[:])
	}
	if ev.Details != nil {
		ev.Details = redactMap(ev.Details)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	next := append([]Event(nil), l.events...)
	next = append(next, ev)
	if len(next) > l.maxKeep {
		next = append([]Event(nil), next[len(next)-l.maxKeep:]...)
	}
	if l.path != "" {
		if err := persist(l.path, next); err != nil {
			return Event{}, err
		}
	}
	l.events = next
	return cloneEvent(ev), nil
}

// Query returns matching events without allowing caller mutation of internal state.
func (l *Logger) Query(f Filter) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Event, 0, len(l.events))
	for _, ev := range l.events {
		if f.DeviceID != "" && ev.DeviceID != f.DeviceID {
			continue
		}
		if f.OperationID != "" && ev.OperationID != f.OperationID {
			continue
		}
		if f.Component != "" && ev.Component != f.Component {
			continue
		}
		if f.Action != "" && ev.Action != f.Action {
			continue
		}
		out = append(out, cloneEvent(ev))
	}
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[len(out)-f.Limit:]
	}
	return out
}

func persist(path string, events []Event) error {
	payload, err := json.MarshalIndent(struct {
		Version int     `json:"version"`
		Events  []Event `json:"events"`
	}{Version: 1, Events: events}, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".aegis-audit-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return syncDir(dir)
}

func isSensitiveKey(k string) bool {
	low := strings.ToLower(strings.TrimSpace(k))
	for _, tok := range []string{
		"password", "passwd", "secret", "token", "private_key", "privatekey",
		"ssh_key", "sshkey", "credential", "authorization", "auth_header", "bearer",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func redactValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return redactMap(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = redactValue(x[i])
		}
		return out
	case string:
		if strings.Contains(x, "-----BEGIN") && strings.Contains(x, "PRIVATE KEY") {
			return Redacted
		}
		return bearerPattern.ReplaceAllString(x, "Bearer "+Redacted)
	default:
		return v
	}
}

func redactMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitiveKey(k) {
			out[k] = Redacted
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

func cloneEvent(ev Event) Event {
	if ev.Details == nil {
		return ev
	}
	raw, err := json.Marshal(ev.Details)
	if err != nil {
		ev.Details = redactMap(ev.Details)
		return ev
	}
	var copied map[string]any
	if err := json.Unmarshal(raw, &copied); err != nil {
		ev.Details = redactMap(ev.Details)
		return ev
	}
	ev.Details = copied
	return ev
}
