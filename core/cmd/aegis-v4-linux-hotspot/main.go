//go:build linux

// aegis-v4-linux-hotspot starts hostapd and DHCP only after invoking the
// dedicated gateway firewall/routing helper. Requires a dedicated radio.
package main

import (
	"aegis-core/v4/linuxhotspot"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
func run() error {
	iface := flag.String("interface", "", "dedicated, unbridged AP-capable radio")
	tun := flag.String("tunnel", "", "already configured and connected home TUN")
	ssid := flag.String("ssid", "", "ASCII hotspot name (letters, digits, space, hyphen, underscore)")
	pwfile := flag.String("password-file", "", "root-owned private file containing WPA2 passphrase")
	country := flag.String("country", "", "two-letter regulatory country code")
	channel := flag.Int("channel", 1, "2.4GHz channel 1-11; must be allowed locally")
	subnet := flag.String("subnet", "", "downstream IPv4 CIDR")
	gateway := flag.String("gateway", "", "IPv4 address already assigned to downstream interface")
	start := flag.String("pool-start", "", "DHCP pool start")
	end := flag.String("pool-end", "", "DHCP pool end")
	dns := flag.String("dns", "", "public IPv4 DNS server reachable through home")
	table := flag.Int("table", 177, "dedicated route table")
	priority := flag.Int("priority", 17000, "dedicated rule priority")
	gatewayBin := flag.String("gateway-bin", "/usr/sbin/aegis-v4-linux-gateway", "absolute path to gateway helper")
	hostapdBin := flag.String("hostapd-bin", "/usr/sbin/hostapd", "absolute path to hostapd")
	dnsmasqBin := flag.String("dnsmasq-bin", "/usr/sbin/dnsmasq", "absolute path to dnsmasq")
	ack := flag.Bool("ack-incomplete", false, "acknowledge limitations and dedicated-radio requirement")
	flag.Parse()
	if !*ack {
		return errors.New("requires -ack-incomplete; see V4_IMPLEMENTATION_STATUS.md")
	}
	if os.Geteuid() != 0 {
		return errors.New("requires root")
	}
	for _, p := range []string{*gatewayBin, *hostapdBin, *dnsmasqBin} {
		if !filepath.IsAbs(p) {
			return errors.New("binary paths must be absolute")
		}
		if st, e := os.Stat(p); e != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("executable unavailable: %s", p)
		}
	}
	if !filepath.IsAbs(*pwfile) {
		return errors.New("password-file must be absolute")
	}
	fd, err := syscall.Open(*pwfile, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	pf := os.NewFile(uintptr(fd), "password")
	defer pf.Close()
	st, err := pf.Stat()
	if err != nil {
		return err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || stat.Uid != 0 || st.Size() > 256 {
		return errors.New("password file must be root-owned, regular, private and at most 256 bytes")
	}
	pw := make([]byte, st.Size())
	n, err := pf.Read(pw)
	if err != nil {
		return err
	}
	if n != len(pw) {
		return errors.New("incomplete password file")
	}
	password := strings.TrimSuffix(string(pw), "\n")
	prefix, err := netip.ParsePrefix(*subnet)
	if err != nil {
		return err
	}
	g, err := netip.ParseAddr(*gateway)
	if err != nil {
		return err
	}
	lo, err := netip.ParseAddr(*start)
	if err != nil {
		return err
	}
	hi, err := netip.ParseAddr(*end)
	if err != nil {
		return err
	}
	d, err := netip.ParseAddr(*dns)
	if err != nil {
		return err
	}
	c := linuxhotspot.Config{Interface: *iface, SSID: *ssid, Passphrase: password, Country: *country, Channel: *channel, Subnet: prefix, Gateway: g, PoolStart: lo, PoolEnd: hi, DNS: d}
	dir, err := os.MkdirTemp("/run", "aegis-hotspot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	hostCfg, dnsCfg, err := linuxhotspot.Render(c, filepath.Join(dir, "leases"))
	if err != nil {
		return err
	}
	dev, err := net.InterfaceByName(*iface)
	if err != nil {
		return err
	}
	addresses, err := dev.Addrs()
	if err != nil {
		return err
	}
	found := false
	for _, a := range addresses {
		p, e := netip.ParsePrefix(a.String())
		if e == nil && p.Addr() == g && p.Masked() == prefix {
			found = true
		}
	}
	if !found {
		return errors.New("gateway address and subnet must already be configured on dedicated interface")
	}
	// Do not start hostapd on a radio with an existing carrier; the administrator
	// must supply a dedicated interface. This does not prove exclusive ownership.
	carrier, err := os.ReadFile("/sys/class/net/" + *iface + "/carrier")
	if err != nil || strings.TrimSpace(string(carrier)) != "0" {
		return errors.New("radio must be dedicated and have no existing carrier")
	}
	for path, content := range map[string]string{filepath.Join(dir, "hostapd.conf"): hostCfg, filepath.Join(dir, "dnsmasq.conf"): dnsCfg} {
		if err = os.WriteFile(path, []byte(content), 0600); err != nil {
			return err
		}
	}
	// Install the forwarding guard before enabling DHCP or the access point.
	setup := exec.Command(*gatewayBin, "-downstream", *iface, "-tunnel", *tun, "-subnet", prefix.String(), "-table", fmt.Sprint(*table), "-priority", fmt.Sprint(*priority), "-apply", "-ack-incomplete")
	setup.Stdout = os.Stdout
	setup.Stderr = os.Stderr
	if err = setup.Run(); err != nil {
		return fmt.Errorf("gateway setup failed: %w", err)
	}
	dhcp := exec.Command(*dnsmasqBin, "--keep-in-foreground", "--conf-file="+filepath.Join(dir, "dnsmasq.conf"))
	dhcp.Stdout = os.Stdout
	dhcp.Stderr = os.Stderr
	if err = dhcp.Start(); err != nil {
		return fmt.Errorf("dnsmasq start failed (guard remains): %w", err)
	}
	ap := exec.Command(*hostapdBin, filepath.Join(dir, "hostapd.conf"))
	ap.Stdout = os.Stdout
	ap.Stderr = os.Stderr
	if err = ap.Start(); err != nil {
		_ = dhcp.Process.Kill()
		_ = dhcp.Wait()
		return fmt.Errorf("hostapd start failed (guard remains): %w", err)
	}
	done := make(chan string, 2)
	go func() { done <- fmt.Sprintf("dnsmasq exited: %v", dhcp.Wait()) }()
	go func() { done <- fmt.Sprintf("hostapd exited: %v", ap.Wait()) }()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	fmt.Println("Hotspot processes started; readiness, home egress and client isolation are not verified. IPv6 forwarding is blocked.")
	var msg string
	graceful := false
	select {
	case s := <-sig:
		msg = fmt.Sprintf("received %s", s)
		graceful = true
	case msg = <-done:
	}
	_ = ap.Process.Signal(syscall.SIGTERM)
	_ = dhcp.Process.Signal(syscall.SIGTERM)
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
	_ = ap.Process.Kill()
	_ = dhcp.Process.Kill()
	if graceful {
		fmt.Fprintln(os.Stderr, msg+"; forwarding guard remains installed")
		return nil
	}
	return fmt.Errorf("%s; forwarding guard remains installed", msg)
}
