//go:build linux

// aegis-v4-control runs a single-operator enrollment API, not production IAM.
package main

import (
	"aegis-core/v4/identity"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func privateFile(p string) ([]byte, error) {
	fd, e := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "secret")
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || s.Uid != uint32(os.Geteuid()) || st.Size() > 1<<20 {
		return nil, errors.New("secret must be private, regular and owned by current user")
	}
	return os.ReadFile("/proc/self/fd/" + fmt.Sprint(fd))
}
func run() error {
	listen := flag.String("listen", "", "HTTPS bind host:port")
	tlsCert := flag.String("tls-cert", "", "HTTPS PEM cert")
	tlsKey := flag.String("tls-key", "", "HTTPS PEM key")
	caCert := flag.String("device-ca", "", "device CA PEM cert")
	caKey := flag.String("device-ca-key", "", "device CA PKCS8 PEM key")
	admin := flag.String("admin-token-file", "", "private base64url random token file")
	state := flag.String("state", "", "identity state file")
	ack := flag.Bool("ack-incomplete", false, "acknowledge this is not production identity infrastructure")
	flag.Parse()
	if !*ack || *listen == "" || *tlsCert == "" || *tlsKey == "" || *caCert == "" || *caKey == "" || *admin == "" || *state == "" {
		return errors.New("requires -ack-incomplete and all certificate, state and listen flags")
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
	raw, e = privateFile(*caKey)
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
	adminRaw, e := privateFile(*admin)
	if e != nil {
		return e
	}
	token := strings.TrimSpace(string(adminRaw))
	lock, e := os.OpenFile(*state+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("identity state already locked")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	store, e := identity.Open(*state, ca, signer)
	if e != nil {
		return e
	}
	handler, e := identity.NewAPI(store, token)
	if e != nil {
		return e
	}
	server := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	fmt.Fprintln(os.Stderr, "WARNING: revocation requires status-enabled endpoints; service is not production ready")
	return server.ListenAndServeTLS(*tlsCert, *tlsKey)
}
