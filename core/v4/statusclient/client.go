// Package statusclient verifies fresh, signed identity status assertions.
package statusclient

import (
	"aegis-core/v4/identity"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	base   *url.URL
	http   *http.Client
	signer ed25519.PublicKey
}

func New(origin string, httpsCA, deviceCA []byte) (*Client, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("status URL must be a plain HTTPS origin")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(httpsCA) {
		return nil, errors.New("invalid status HTTPS CA")
	}
	block, _ := pem.Decode(deviceCA)
	if block == nil {
		return nil, errors.New("invalid device CA")
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return nil, e
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("invalid device CA")
	}
	key, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("device CA must use Ed25519")
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}, DisableKeepAlives: true}
	return &Client{base: u, http: &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect not allowed") }}, signer: key}, nil
}
func (c *Client) Check(ctx context.Context, peer *x509.Certificate, role string) error {
	if peer == nil {
		return errors.New("missing peer certificate")
	}
	id := peer.Subject.CommonName
	v, e := hex.DecodeString(id)
	if e != nil || len(v) != 16 || id != strings.ToLower(id) {
		return errors.New("invalid device identity")
	}
	u := *c.base
	u.Path = "/v4/device-status/" + id
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if e != nil {
		return e
	}
	res, e := c.http.Do(req)
	if e != nil {
		return fmt.Errorf("status service: %w", e)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("status service HTTP %d", res.StatusCode)
	}
	var status identity.SignedStatus
	d := json.NewDecoder(io.LimitReader(res.Body, 8192))
	d.DisallowUnknownFields()
	if e = d.Decode(&status); e != nil {
		return e
	}
	var trailing any
	if e = d.Decode(&trailing); !errors.Is(e, io.EOF) {
		if e == nil {
			return errors.New("unexpected trailing status data")
		}
		return e
	}
	return identity.VerifyStatus(status, c.signer, peer, role, time.Now())
}
