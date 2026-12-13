// Package adminui serves a WCAG 2.2 AA accessible administrative, onboarding,
// and observability web interface for Aegis v4 control-plane deployments.
package adminui

import (
	"embed"
	"net/http"
)

//go:embed index.html
var assets embed.FS

// NewHandler returns an HTTP handler serving the Aegis v4 operations dashboard
// with strict Content-Security-Policy and clickjacking headers.
func NewHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		data, err := assets.ReadFile("index.html")
		if err != nil {
			http.Error(w, "ui asset missing", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		_, _ = w.Write(data)
	})
}
