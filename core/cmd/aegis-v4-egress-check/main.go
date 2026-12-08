//go:build linux

// aegis-v4-egress-check checks one HTTPS observer through a selected Linux
// interface. It does not establish general no-leak or DNS guarantees.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	iface := flag.String("interface", "", "home tunnel interface")
	ip := flag.String("observer-ip", "", "numeric observer server address; no DNS lookup")
	port := flag.Int("port", 443, "observer HTTPS port")
	name := flag.String("server-name", "", "TLS DNS name of the observer")
	ca := flag.String("ca", "", "observer server CA PEM")
	expected := flag.String("expected-ip", "", "independently measured home WAN public address")
	flag.Parse()
	if *iface == "" || *name == "" || *ca == "" || *port < 1 || *port > 65535 {
		return errors.New("interface, observer-ip, server-name, ca and expected-ip required")
	}
	observer, e := netip.ParseAddr(*ip)
	if e != nil {
		return e
	}
	want, e := netip.ParseAddr(*expected)
	if e != nil {
		return e
	}
	observer = observer.Unmap()
	want = want.Unmap()
	if observer.Is4() != want.Is4() {
		return errors.New("observer and expected IP must use same family")
	}
	if _, e = net.InterfaceByName(*iface); e != nil {
		return e
	}
	pem, e := os.ReadFile(*ca)
	if e != nil {
		return e
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("invalid observer CA")
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: func(network, address string, c syscall.RawConn) error {
		var opt error
		if e := c.Control(func(fd uintptr) {
			opt = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, *iface)
		}); e != nil {
			return e
		}
		return opt
	}}
	target := net.JoinHostPort(observer.String(), strconv.Itoa(*port))
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: *name}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		network := "tcp4"
		if observer.Is6() {
			network = "tcp6"
		}
		return dialer.DialContext(ctx, network, target)
	}, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	c := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect not allowed") }}
	req, e := http.NewRequest(http.MethodGet, "https://"+net.JoinHostPort(*name, strconv.Itoa(*port))+"/v4/egress", nil)
	if e != nil {
		return e
	}
	res, e := c.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("observer HTTP status %d", res.StatusCode)
	}
	var body struct {
		Observed string `json:"observed_ip"`
	}
	if e = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&body); e != nil {
		return e
	}
	got, e := netip.ParseAddr(body.Observed)
	if e != nil {
		return e
	}
	got = got.Unmap()
	if got != want {
		return fmt.Errorf("egress mismatch: observed %s, expected %s", got, want)
	}
	fmt.Printf("Egress observation matched %s for this single bound HTTPS request. This is not a DNS, IPv6, leak or downstream-client test.\n", got)
	return nil
}
