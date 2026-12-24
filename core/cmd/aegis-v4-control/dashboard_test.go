package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardCSPAndRouterSafetyControls(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := withDashboard(inner)

	reqHTML := httptest.NewRequest(http.MethodGet, "/dashboard/", nil)
	rrHTML := httptest.NewRecorder()
	h.ServeHTTP(rrHTML, reqHTML)
	if rrHTML.Code != http.StatusOK {
		t.Fatalf("GET /dashboard/ returned %d", rrHTML.Code)
	}
	if csp := rrHTML.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("missing strict CSP: %q", csp)
	}
	body := rrHTML.Body.String()
	for _, want := range []string{"id=\"routers\"", "id=\"router-ip\"", "id=\"discover\"", "id=\"audit-log\"", "id=\"compat-registry\""} {
		if !strings.Contains(body, want) {
			t.Fatalf("dashboard HTML missing %s", want)
		}
	}

	reqJS := httptest.NewRequest(http.MethodGet, "/dashboard/app.js", nil)
	rrJS := httptest.NewRecorder()
	h.ServeHTTP(rrJS, reqJS)
	if rrJS.Code != http.StatusOK {
		t.Fatalf("GET /dashboard/app.js returned %d", rrJS.Code)
	}
	js := rrJS.Body.String()
	if strings.Contains(js, "innerHTML") {
		t.Fatal("dashboard JS must not use innerHTML")
	}
	if !strings.Contains(js, "auto_install_allowed") || !strings.Contains(js, "/v4/routers/discover") {
		t.Fatal("dashboard JS must inspect backend auto_install_allowed and wire router discovery")
	}
}
