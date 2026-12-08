//go:build linux || windows

// aegis-v4 provides a single-session IP packet bridge for controlled desktop
// deployments. Routing, firewall, NAT, DNS and OS hotspot setup are external.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"aegis-core/homepolicy"
	"aegis-core/tun"
	"aegis-core/v4/bridge"
	"aegis-core/v4/rendezvous"
	"aegis-core/v4/statusclient"
)

const alpn = "aegis-ip-stream-v4"

type prefixes []netip.Prefix

func (p *prefixes) String() string { return fmt.Sprint([]netip.Prefix(*p)) }
func (p *prefixes) Set(s string) error {
	v, e := netip.ParsePrefix(s)
	if e != nil {
		return e
	}
	if v != v.Masked() {
		return errors.New("prefix must be canonical")
	}
	*p = append(*p, v)
	return nil
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
func run() error {
	role := flag.String("role", "", "home or client")
	endpoint := flag.String("endpoint", "", "home listen or client dial address; relay address when -via-relay")
	viaRelay := flag.Bool("via-relay", false, "connect outward to a blind relay")
	relayName := flag.String("relay-server-name", "", "relay TLS server name")
	relayCA := flag.String("relay-ca", "", "relay server CA PEM")
	relayCert := flag.String("relay-cert", "", "relay client-auth certificate PEM")
	relayKey := flag.String("relay-key", "", "relay client-auth private key PEM")
	relaySecret := flag.String("relay-secret", "", "file with exactly 32 random pairing bytes")
	certPath := flag.String("cert", "", "local PEM certificate")
	keyPath := flag.String("key", "", "local PEM private key")
	caPath := flag.String("ca", "", "peer CA PEM file")
	serverName := flag.String("server-name", "", "TLS server DNS name or IP (client)")
	statusURL := flag.String("status-url", "", "HTTPS origin of identity status service")
	statusCA := flag.String("status-ca", "", "CA PEM for identity status HTTPS service")
	clientSPKI := flag.String("client-spki-sha256", "", "hex SHA-256 of authorized client public key (home)")
	ifname := flag.String("tun", "aegis4", "TUN adapter name")
	homeAddress := flag.String("home-address", "", "optional home TUN IPv4 address/prefix, e.g. 10.77.77.1/24")
	homeWAN := flag.String("home-wan", "", "home WAN interface, required with home-address")
	homeHelper := flag.String("home-helper", "", "absolute path to Linux home firewall helper")
	replaceGuard := flag.Bool("replace-home-guard", false, "atomically replace existing reserved home firewall table")
	ipBin := flag.String("ip-bin", "/sbin/ip", "absolute path to Linux ip command")
	ack := flag.Bool("ack-incomplete", false, "acknowledge this single-session path is not production ready")
	var allowed, denied prefixes
	flag.Var(&allowed, "source", "session-owned CIDR, repeatable")
	flag.Var(&denied, "deny-destination", "protected CIDR, repeatable; include all home/local/control networks")
	flag.Parse()
	if !*ack {
		return errors.New("incomplete v4 data path: read V4_IMPLEMENTATION_STATUS.md; requires -ack-incomplete")
	}
	if (*role != "home" && *role != "client") || *endpoint == "" || *certPath == "" || *keyPath == "" || *caPath == "" || len(allowed) == 0 || len(denied) == 0 {
		return errors.New("role, endpoint, cert, key, ca, source and deny-destination are required")
	}
	if *role == "client" && *serverName == "" {
		return errors.New("client requires server-name")
	}
	if len(*ifname) == 0 || len(*ifname) > 15 || strings.ContainsAny(*ifname, "/ \t\n") {
		return errors.New("invalid TUN name")
	}
	pair, err := tls.LoadX509KeyPair(*certPath, *keyPath)
	if err != nil {
		return err
	}
	pem, err := os.ReadFile(*caPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("CA PEM contains no certificates")
	}
	if *statusURL == "" || *statusCA == "" {
		return errors.New("status-url and status-ca are required for revocation checks")
	}
	statusPEM, err := os.ReadFile(*statusCA)
	if err != nil {
		return err
	}
	status, err := statusclient.New(*statusURL, statusPEM, pem)
	if err != nil {
		return err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, NextProtos: []string{alpn}}
	var carrier net.Conn
	if *viaRelay {
		if *relayName == "" || *relayCA == "" || *relayCert == "" || *relayKey == "" || *relaySecret == "" {
			return errors.New("relay mode requires relay-server-name, relay-ca, relay-cert, relay-key and relay-secret")
		}
		relayPair, e := tls.LoadX509KeyPair(*relayCert, *relayKey)
		if e != nil {
			return e
		}
		relayPEM, e := os.ReadFile(*relayCA)
		if e != nil {
			return e
		}
		relayRoots := x509.NewCertPool()
		if !relayRoots.AppendCertsFromPEM(relayPEM) {
			return errors.New("invalid relay CA")
		}
		secret, e := os.ReadFile(*relaySecret)
		if e != nil {
			return e
		}
		if e = rendezvous.CheckSecret(secret); e != nil {
			return e
		}
		dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 15 * time.Second}, Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: relayRoots, Certificates: []tls.Certificate{relayPair}, ServerName: *relayName, NextProtos: []string{"aegis-relay-v4"}}}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		carrier, e = dialer.DialContext(ctx, "tcp", *endpoint)
		if e != nil {
			return e
		}
		defer carrier.Close()
		if carrier.(*tls.Conn).ConnectionState().NegotiatedProtocol != "aegis-relay-v4" {
			return errors.New("relay ALPN mismatch")
		}
		rr := rendezvous.Client
		if *role == "home" {
			rr = rendezvous.Home
		}
		if e = rendezvous.Join(carrier, secret, rr, 75*time.Second); e != nil {
			return fmt.Errorf("relay pairing: %w", e)
		}
	}
	var conn net.Conn
	if *role == "home" {
		expected, e := hex.DecodeString(*clientSPKI)
		if e != nil || len(expected) != sha256.Size {
			return errors.New("home requires 64 hex characters in client-spki-sha256")
		}
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
				return errors.New("unverified peer")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(sum[:], expected) != 1 {
				return errors.New("client public key not authorized")
			}
			return nil
		}
		if *viaRelay {
			c := tls.Server(carrier, cfg)
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			if e = c.Handshake(); e != nil {
				return fmt.Errorf("inner TLS handshake: %w", e)
			}
			_ = c.SetDeadline(time.Time{})
			conn = c
		} else {
			listener, e := net.Listen("tcp", *endpoint)
			if e != nil {
				return e
			}
			defer listener.Close()
			log.Printf("waiting for one authenticated client on %s", listener.Addr())
			for {
				raw, acceptErr := listener.Accept()
				if acceptErr != nil {
					return acceptErr
				}
				c := tls.Server(raw, cfg)
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				if handshakeErr := c.Handshake(); handshakeErr != nil {
					_ = raw.Close()
					log.Printf("rejected direct connection during TLS handshake: %v", handshakeErr)
					continue
				}
				_ = c.SetDeadline(time.Time{})
				state := c.ConnectionState()
				if state.NegotiatedProtocol != alpn || len(state.PeerCertificates) == 0 {
					_ = c.Close()
					log.Print("rejected direct connection with invalid ALPN or missing certificate")
					continue
				}
				if authErr := status.Check(context.Background(), state.PeerCertificates[0], "client"); authErr != nil {
					_ = c.Close()
					log.Printf("rejected direct client authorization: %v", authErr)
					continue
				}
				conn = c
				break
			}
		}
	} else {
		cfg.RootCAs = roots
		cfg.ServerName = *serverName
		if *viaRelay {
			c := tls.Client(carrier, cfg)
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			if err = c.Handshake(); err != nil {
				return fmt.Errorf("inner TLS handshake: %w", err)
			}
			_ = c.SetDeadline(time.Time{})
			conn = c
		} else {
			d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 15 * time.Second}, Config: cfg}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			conn, err = d.DialContext(ctx, "tcp", *endpoint)
			if err != nil {
				return err
			}
		}
	}
	defer conn.Close()
	c := conn.(*tls.Conn)
	if c.ConnectionState().NegotiatedProtocol != alpn {
		return errors.New("peer did not negotiate v4 ALPN")
	}
	state := c.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return errors.New("missing peer certificate")
	}
	peer := state.PeerCertificates[0]
	peerRole := "router"
	if *role == "home" {
		peerRole = "client"
	}
	if err = status.Check(context.Background(), peer, peerRole); err != nil {
		return fmt.Errorf("peer authorization: %w", err)
	}
	monitorDone := make(chan struct{})
	defer close(monitorDone)
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-monitorDone:
				return
			case <-ticker.C:
				if e := status.Check(context.Background(), peer, peerRole); e != nil {
					log.Printf("peer status unavailable or revoked; closing session: %v", e)
					_ = c.Close()
					return
				}
			}
		}
	}()
	dev, err := tun.Create(*ifname, 1280)
	if err != nil {
		return err
	}
	defer dev.Close()
	if *homeAddress != "" || *homeWAN != "" || *homeHelper != "" {
		if *role != "home" || runtime.GOOS != "linux" || *homeAddress == "" || *homeWAN == "" || *homeHelper == "" || !filepath.IsAbs(*homeHelper) || !filepath.IsAbs(*ipBin) {
			return errors.New("home setup requires Linux home role, home-address, home-wan and absolute home-helper/ip-bin paths")
		}
		var source4, source6 netip.Prefix
		for _, prefix := range allowed {
			if prefix.Addr().Is4() {
				if source4.IsValid() {
					return errors.New("only one IPv4 source supported by home setup")
				}
				source4 = prefix
			} else if prefix.Addr().Is6() && !prefix.Addr().Is4In6() {
				if source6.IsValid() {
					return errors.New("only one IPv6 source supported by home setup")
				}
				source6 = prefix
			} else {
				return errors.New("invalid source family")
			}
		}
		if !source4.IsValid() {
			return errors.New("home setup requires one IPv4 source prefix")
		}
		address, e := netip.ParsePrefix(*homeAddress)
		if e != nil || !address.Addr().Is4() {
			return errors.New("invalid home-address")
		}
		if !address.Masked().Contains(source4.Addr()) || address.Bits() > source4.Bits() || source4.Contains(address.Addr()) {
			return errors.New("home-address network must contain source prefix but the home address must not be a client source")
		}
		for _, args := range [][]string{{"link", "set", "dev", dev.Name(), "mtu", "1280", "up"}, {"addr", "add", address.String(), "dev", dev.Name()}} {
			out, e := exec.Command(*ipBin, args...).CombinedOutput()
			if e != nil {
				return fmt.Errorf("home TUN configuration failed: %w: %s", e, out)
			}
		}
		helperArgs := []string{"-tunnel", dev.Name(), "-wan", *homeWAN, "-source", source4.String(), "-apply", "-ack-incomplete"}
		if source6.IsValid() {
			// Caller must have a prefix genuinely delegated/routed by the home ISP.
			out, e := exec.Command(*ipBin, "-6", "route", "add", source6.String(), "dev", dev.Name()).CombinedOutput()
			if e != nil {
				return fmt.Errorf("home IPv6 return route failed: %w: %s", e, out)
			}
			helperArgs = append(helperArgs, "-source6", source6.String())
		}
		if *replaceGuard {
			helperArgs = append(helperArgs, "-replace-guard")
		}
		out, e := exec.Command(*homeHelper, helperArgs...).CombinedOutput()
		if e != nil {
			return fmt.Errorf("home firewall setup failed; no packet bridge was started: %w: %s", e, out)
		}
		log.Print("home address and firewall helper configured; external firewall compatibility and WAN egress not verified")
	} else {
		log.Printf("authenticated session; TUN %s opened. No routes, firewall, NAT, DNS or fail-closed protection were configured", dev.Name())
	}
	p := homepolicy.Policy{AllowedSources: allowed, DeniedDestinations: denied}
	r := bridge.Client
	if *role == "home" {
		r = bridge.Home
	}
	return bridge.Run(conn, dev, p, r)
}
