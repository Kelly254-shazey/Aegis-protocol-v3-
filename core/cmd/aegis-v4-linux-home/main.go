//go:build linux

// aegis-v4-linux-home installs a restricted home WAN forwarding policy for an
// already configured Linux TUN. It does not provision or configure a router.
package main

import (
	"aegis-core/v4/linuxhome"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
func run() error {
	tun := flag.String("tunnel", "", "home Linux TUN interface")
	wan := flag.String("wan", "", "existing home internet WAN interface")
	source := flag.String("source", "", "session's canonical private IPv4 prefix")
	source6 := flag.String("source6", "", "optional routed global IPv6 session prefix")
	apply := flag.Bool("apply", false, "apply rules, otherwise print")
	replace := flag.Bool("replace-guard", false, "atomically replace existing reserved Aegis home table")
	fw4Rules := flag.Bool("fw4-rules", false, "print fw4 forward-chain include only; does not install it")
	ack := flag.Bool("ack-incomplete", false, "acknowledge limitations")
	flag.Parse()
	p, err := netip.ParsePrefix(*source)
	if err != nil {
		return fmt.Errorf("source: %w", err)
	}
	var p6 netip.Prefix
	if *source6 != "" {
		p6, err = netip.ParsePrefix(*source6)
		if err != nil {
			return fmt.Errorf("source6: %w", err)
		}
	}
	cfg := linuxhome.Config{Tunnel: *tun, WAN: *wan, Source: p, Source6: p6}
	plan, err := linuxhome.Build(cfg)
	if err != nil {
		return err
	}
	if *fw4Rules {
		if *apply {
			return errors.New("fw4-rules is print-only")
		}
		rules, e := linuxhome.FW4ForwardRules(cfg)
		if e != nil {
			return e
		}
		fmt.Print(rules)
		return nil
	}
	if !*apply {
		fmt.Print(plan)
		if p6.IsValid() {
			fmt.Println("# Routed IPv6 enabled in this plan; ISP delegation, return routes and firewall acceptance are not verified.")
		} else {
			fmt.Println("# Drops TUN access to router services and all forwarded IPv6. Does not enable IPv4 forwarding.")
		}
		return nil
	}
	if !*ack {
		return errors.New("apply requires -ack-incomplete; this is not a production-ready router agent")
	}
	if os.Geteuid() != 0 {
		return errors.New("root/network administration privileges required")
	}
	lock, err := os.OpenFile("/run/aegis-v4-home.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	ti, err := net.InterfaceByName(*tun)
	if err != nil {
		return err
	}
	wi, err := net.InterfaceByName(*wan)
	if err != nil {
		return err
	}
	if ti.Flags&net.FlagUp == 0 || wi.Flags&net.FlagUp == 0 {
		return errors.New("TUN and WAN must be up")
	}
	b, err := os.ReadFile("/sys/class/net/" + *tun + "/tun_flags")
	if err != nil {
		return errors.New("not a Linux TUN")
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 0, 32)
	if err != nil || n&1 == 0 || n&2 != 0 {
		return errors.New("interface must be a layer-3 TUN")
	}
	b, err = os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil || strings.TrimSpace(string(b)) != "1" {
		return errors.New("IPv4 forwarding must be enabled by an administrator")
	}
	if p6.IsValid() {
		b, err = os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
		if err != nil || strings.TrimSpace(string(b)) != "1" {
			return errors.New("IPv6 forwarding must be enabled by an administrator")
		}
	}
	rules, e := exec.Command("nft", "list", "ruleset").CombinedOutput()
	if e != nil {
		return fmt.Errorf("cannot inspect nft ruleset: %w: %s", e, rules)
	}
	if bytes.Contains(rules, []byte("flowtable")) || bytes.Contains(rules, []byte("flow add")) {
		return errors.New("flow offload requires review; refusing to apply")
	}
	out, e := exec.Command("nft", "list", "table", "inet", "aegis_v4_home").CombinedOutput()
	if e == nil {
		if !*replace {
			return errors.New("home table exists; refusing overwrite without -replace-guard")
		}
		// nft applies the deletion and replacement as one atomic transaction.
		plan = "delete table inet aegis_v4_home\n" + plan
	} else if !bytes.Contains(out, []byte("No such file or directory")) {
		return fmt.Errorf("cannot check home table: %w: %s", e, out)
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(plan)
	if out, e = cmd.CombinedOutput(); e != nil {
		return fmt.Errorf("nft failed: %w: %s", e, out)
	}
	fmt.Println("Home guard and IPv4 WAN masquerade installed. IPv6 requires a routed delegated prefix; routes, DNS and WAN egress remain unverified.")
	return nil
}
