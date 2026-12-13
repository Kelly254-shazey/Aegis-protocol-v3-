// aegis-v4-enroll creates a local Ed25519 key and enrolls using a one-time token.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func createPrivate(path string, data []byte) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(data); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	return f.Close()
}
func run() error {
	server := flag.String("server", "", "HTTPS control-plane origin")
	serverCA := flag.String("server-ca", "", "CA for HTTPS")
	deviceCA := flag.String("device-ca", "", "device CA to verify issued certificate")
	tokenFile := flag.String("token-file", "", "one-time enrollment token file")
	dir := flag.String("output-dir", "", "existing private output directory")
	ack := flag.Bool("ack-incomplete", false, "acknowledge enrollment is not production ready")
	flag.Parse()
	if !*ack || *server == "" || *serverCA == "" || *deviceCA == "" || *tokenFile == "" || *dir == "" {
		return errors.New("requires -ack-incomplete and all enrollment flags")
	}
	u, e := url.Parse(*server)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("server must be a plain HTTPS origin")
	}
	u.Path = "/v4/enroll"
	info, e := os.Stat(*dir)
	if e != nil || !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return errors.New("output directory must exist and be private")
	}
	raw, e := os.ReadFile(*tokenFile)
	if e != nil {
		return e
	}
	if len(raw) > 256 {
		return errors.New("invalid token file")
	}
	token := strings.TrimSpace(string(raw))
	tokenBytes, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil || len(tokenBytes) != 32 {
		return errors.New("invalid token")
	}
	pemCA, e := os.ReadFile(*serverCA)
	if e != nil {
		return e
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemCA) {
		return errors.New("invalid HTTPS CA")
	}
	deviceCAPEM, e := os.ReadFile(*deviceCA)
	if e != nil {
		return e
	}
	deviceRoots := x509.NewCertPool()
	if !deviceRoots.AppendCertsFromPEM(deviceCAPEM) {
		return errors.New("invalid device CA")
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	pkcs, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return e
	}
	keyPath := filepath.Join(*dir, "device-key.pem")
	if e = createPrivate(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs})); e != nil {
		return e
	}
	sig := ed25519.Sign(key, append([]byte("aegis-v4-enrollment-v1\x00"), []byte(token)...))
	body, e := json.Marshal(map[string]string{"token": token, "public_key": base64.RawURLEncoding.EncodeToString(pub), "signature": base64.RawURLEncoding.EncodeToString(sig)})
	if e != nil {
		return e
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect not allowed") }}
	req, e := http.NewRequestWithContext(context.Background(), http.MethodPost, u.String(), bytes.NewReader(body))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := client.Do(req)
	if e != nil {
		return fmt.Errorf("enrollment request failed; local key remains at %s: %w", keyPath, e)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		return fmt.Errorf("enrollment rejected (HTTP %d); local key remains at %s", res.StatusCode, keyPath)
	}
	var result struct {
		ID          string `json:"id"`
		Role        string `json:"role"`
		Certificate string `json:"certificate_pem"`
	}
	dec := json.NewDecoder(io.LimitReader(res.Body, 64<<10))
	if e = dec.Decode(&result); e != nil {
		return e
	}
	block, _ := pem.Decode([]byte(result.Certificate))
	if block == nil {
		return errors.New("invalid issued certificate")
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return e
	}
	certPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, certPub) {
		return errors.New("certificate key mismatch")
	}
	if _, e = cert.Verify(x509.VerifyOptions{Roots: deviceRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return fmt.Errorf("device certificate verification: %w", e)
	}
	certPath := filepath.Join(*dir, "device-cert.pem")
	if e = createPrivate(certPath, []byte(result.Certificate)); e != nil {
		return fmt.Errorf("certificate write failed after enrollment; contact admin: %w", e)
	}
	fmt.Printf("Enrolled device %s (%s); key and certificate saved in %s. Use only with status-enabled v4 endpoints; other services do not enforce revocation.\n", result.ID, result.Role, *dir)
	return nil
}
