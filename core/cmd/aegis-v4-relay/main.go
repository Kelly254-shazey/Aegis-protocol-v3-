// aegis-v4-relay is a single-pair blind byte forwarder, not an internet exit.
package main

import (
	"aegis-core/v4/rendezvous"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"time"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
func run() error {
	addr := flag.String("listen", "", "TCP bind address")
	cert := flag.String("cert", "", "relay TLS certificate")
	key := flag.String("key", "", "relay TLS private key")
	ca := flag.String("client-ca", "", "CA trusted for both relay-side peer certificates")
	secretPath := flag.String("pair-secret", "", "file containing exactly 32 random bytes")
	ack := flag.Bool("ack-incomplete", false, "acknowledge deployment limitations")
	flag.Parse()
	if !*ack || *addr == "" || *cert == "" || *key == "" || *ca == "" || *secretPath == "" {
		return errors.New("incomplete relay: requires -ack-incomplete, listen, cert, key, client-ca and pair-secret")
	}
	secret, err := os.ReadFile(*secretPath)
	if err != nil {
		return err
	}
	if err = rendezvous.CheckSecret(secret); err != nil {
		return err
	}
	broker, err := rendezvous.NewBroker(secret, 60*time.Second)
	if err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		return err
	}
	pem, err := os.ReadFile(*ca)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return errors.New("invalid client CA")
	}
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	defer l.Close()
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, NextProtos: []string{"aegis-relay-v4"}}
	slots := make(chan struct{}, 128)
	log.Printf("single-pair blind relay listening on %s; not an internet gateway", l.Addr())
	for {
		raw, err := l.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			c := tls.Server(raw, cfg)
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			if c.Handshake() != nil || c.ConnectionState().NegotiatedProtocol != "aegis-relay-v4" {
				raw.Close()
				return
			}
			broker.ServeConn(c)
		}()
	}
}
