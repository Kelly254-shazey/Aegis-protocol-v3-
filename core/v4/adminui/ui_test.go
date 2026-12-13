package adminui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminUIHeadersAndAccessibilityLandmarks(t *testing.T) {
	h := NewHandler()
	req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %v", rec.Header())
	}
	body := rec.Body.String()
	for _, want := range []string{
		`lang="en"`,
		`class="skip-link"`,
		`<main id="main-content"`,
		`aria-live="polite"`,
		`scope="col"`,
		`prefers-reduced-motion`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing accessibility or landmark token %q", want)
		}
	}

	postReq := httptest.NewRequest(http.MethodPost, "/ui/", nil)
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST, got %d", postRec.Code)
	}
}
