// aegis-v4-control runs the v4 enrollment, status, pairing, and observability API.
package main

import (
	"aegis-core/v4/adminui"
	"aegis-core/v4/compat"
	"aegis-core/v4/identity"
	"aegis-core/v4/observability"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func loadRegistry(path string) (*compat.Registry, error) {
	if path == "" {
		return &compat.Registry{Version: 1}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var reg compat.Registry
	if err := json.Unmarshal(raw, &reg); err != nil {
		return nil, err
	}
	if err := reg.Validate(); err != nil {
		return nil, err
	}
	return &reg, nil
}
func run() error {
	listen := flag.String("listen", "", "HTTPS bind host:port")
	tlsCert := flag.String("tls-cert", "", "HTTPS PEM cert")
	tlsKey := flag.String("tls-key", "", "HTTPS PEM key")
	caCert := flag.String("device-ca", "", "device CA PEM cert")
	caKey := flag.String("device-ca-key", "", "device CA PKCS8 PEM key")
	admin := flag.String("admin-token-file", "", "private base64url random token file")
	state := flag.String("state", "", "identity state file")
	registryPath := flag.String("registry", "", "optional compatibility registry JSON path")
	enableUI := flag.Bool("enable-ui", false, "serve operator web console at /ui/")
	ack := flag.Bool("ack-incomplete", false, "acknowledge this is not production identity infrastructure")
	flag.Parse()
	if !*ack || *listen == "" || *tlsCert == "" || *tlsKey == "" || *caCert == "" || *caKey == "" || *admin == "" || *state == "" {
		return errors.New("requires -ack-incomplete and all certificate, state and listen flags")
	}
	reg, e := loadRegistry(*registryPath)
	if e != nil {
		return e
	}
	raw, e := os.ReadFile(*caCert)
	if e != nil {
		return e
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return errors.New("invalid CA certificate")
	}
	ca, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return e
	}
	raw, e = readPrivateFile(*caKey)
	if e != nil {
		return e
	}
	block, _ = pem.Decode(raw)
	if block == nil {
		return errors.New("invalid CA key")
	}
	key, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return e
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return errors.New("CA key does not implement signer")
	}
	adminRaw, e := readPrivateFile(*admin)
	if e != nil {
		return e
	}
	token := strings.TrimSpace(string(adminRaw))
	unlock, e := lockStateFile(*state)
	if e != nil {
		return e
	}
	defer unlock()
	store, e := identity.Open(*state, ca, signer)
	if e != nil {
		return e
	}
	metrics := observability.NewMetrics()
	apiHandler, e := identity.NewAPIWithOptions(store, token, identity.APIOptions{
		Metrics:     metrics,
		Registry:    reg,
		RateLimiter: identity.NewRateLimiter(50, 100),
	})
	if e != nil {
		return e
	}
	var root http.Handler = apiHandler
	if *enableUI {
		mux := http.NewServeMux()
		uiHandler := adminui.NewHandler()
		mux.Handle("/ui/", uiHandler)
		mux.Handle("/ui", http.RedirectHandler("/ui/", http.StatusMovedPermanently))
		mux.Handle("/", apiHandler)
		root = mux
	}
	server := &http.Server{Addr: *listen, Handler: root, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	fmt.Fprintln(os.Stderr, "WARNING: revocation requires status-enabled endpoints; service is not production ready")
	return server.ListenAndServeTLS(*tlsCert, *tlsKey)
}
