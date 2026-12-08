//go:build linux

// aegis-v4-linux-gateway installs a persistent firewall guard and policy
// routing for an already configured Linux downstream interface and TUN.
package main

import (
	"aegis-core/v4/linuxgateway"
	"bytes"
	"encoding/json"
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
	downstream := flag.String("downstream", "", "existing AP or Ethernet interface")
	tunnel := flag.String("tunnel", "", "existing home TUN interface")
	subnet := flag.String("subnet", "", "canonical downstream RFC1918 IPv4 CIDR")
	subnet6 := flag.String("subnet6", "", "optional home-routed global IPv6 downstream prefix")
	table := flag.Int("table", 177, "dedicated IPv4 route table number 1-252")
	priority := flag.Int("priority", 17000, "dedicated consecutive rule priorities")
	apply := flag.Bool("apply", false, "apply changes; otherwise print plan")
	ack := flag.Bool("ack-incomplete", false, "acknowledge experimental limited gateway and safety requirements")
	flag.Parse()
	p, err := netip.ParsePrefix(*subnet)
	if err != nil {
		return fmt.Errorf("subnet: %w", err)
	}
	var p6 netip.Prefix
	if *subnet6 != "" {
		p6, err = netip.ParsePrefix(*subnet6)
		if err != nil {
			return fmt.Errorf("subnet6: %w", err)
		}
	}
	cfg := linuxgateway.Config{Downstream: *downstream, Tunnel: *tunnel, Subnet: p, Subnet6: p6, Table: *table, Priority: *priority}
	plan, err := linuxgateway.Build(cfg)
	if err != nil {
		return err
	}
	if !*apply {
		fmt.Println("# NFTABLES (installed first)")
		fmt.Print(plan.NFT)
		for _, c := range plan.Commands {
			fmt.Println(linuxgateway.ShellQuoteDisplay(c))
		}
		if p6.IsValid() {
			fmt.Println("# IPv6 requires verified home delegation, return route, downstream addressing and DNS; none are configured here.")
		} else {
			fmt.Println("# IPv6 forwarding from downstream is blocked; DHCP/DNS/AP and TUN setup are not included.")
		}
		return nil
	}
	if !*ack {
		return errors.New("apply requires -ack-incomplete; read V4_IMPLEMENTATION_STATUS.md")
	}
	if os.Geteuid() != 0 {
		return errors.New("apply requires root/network administration privileges")
	}
	// Prevent concurrent invocations from racing the collision check.
	lock, err := os.OpenFile("/run/aegis-v4-gateway.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("gateway lock: %w", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	down, err := net.InterfaceByName(cfg.Downstream)
	if err != nil {
		return err
	}
	tun, err := net.InterfaceByName(cfg.Tunnel)
	if err != nil {
		return err
	}
	if down.Flags&net.FlagUp == 0 || tun.Flags&net.FlagUp == 0 {
		return errors.New("both interfaces must be up")
	}
	flags, err := os.ReadFile("/sys/class/net/" + cfg.Tunnel + "/tun_flags")
	if err != nil {
		return errors.New("tunnel interface is not a detectable Linux TUN device")
	}
	tunFlags, err := strconv.ParseUint(strings.TrimSpace(string(flags)), 0, 32)
	if err != nil || tunFlags&1 == 0 || tunFlags&2 != 0 {
		return errors.New("tunnel must be a layer-3 TUN, not TAP")
	}
	for _, path := range []string{"/sys/class/net/" + cfg.Downstream + "/master", "/sys/class/net/" + cfg.Downstream + "/bridge"} {
		if _, err := os.Stat(path); err == nil {
			return errors.New("bridged downstream is not supported: bridge forwarding may bypass the guard")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if addrs, e := down.Addrs(); e != nil {
		return e
	} else {
		found := false
		for _, a := range addrs {
			q, e := netip.ParsePrefix(a.String())
			if e == nil && cfg.Subnet.Contains(q.Addr()) {
				found = true
			}
		}
		if !found {
			return errors.New("downstream has no address in configured subnet")
		}
	}
	if addrs, e := tun.Addrs(); e != nil {
		return e
	} else {
		found := false
		for _, a := range addrs {
			q, e := netip.ParsePrefix(a.String())
			if e == nil && q.Addr().Is4() && !q.Addr().IsUnspecified() {
				found = true
			}
		}
		if !found {
			return errors.New("tunnel needs an IPv4 address for masquerade")
		}
	}
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil || strings.TrimSpace(string(b)) != "1" {
		return errors.New("IPv4 forwarding must already be enabled by the administrator")
	}
	if cfg.Subnet6.IsValid() {
		v6forward, e := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
		if e != nil || strings.TrimSpace(string(v6forward)) != "1" {
			return errors.New("IPv6 forwarding must already be enabled by the administrator")
		}
		addrs, e := down.Addrs()
		if e != nil {
			return e
		}
		found := false
		for _, a := range addrs {
			q, e := netip.ParsePrefix(a.String())
			if e == nil && cfg.Subnet6.Contains(q.Addr()) {
				found = true
			}
		}
		if !found {
			return errors.New("downstream needs an address within the IPv6 prefix")
		}
	}
	if err = checkConflicts(cfg); err != nil {
		return err
	}
	nft := exec.Command("nft", "-f", "-")
	nft.Stdin = strings.NewReader(plan.NFT)
	if out, e := nft.CombinedOutput(); e != nil {
		return fmt.Errorf("nft install failed: %w: %s", e, out)
	}
	// Once the guard is installed, never remove it automatically on failure.
	for _, c := range plan.Commands {
		out, e := exec.Command(c.Name, c.Args...).CombinedOutput()
		if e != nil {
			return fmt.Errorf("%s failed: %w: %s; nft guard remains installed; keep downstream disabled until an administrator repairs configuration", linuxgateway.ShellQuoteDisplay(c), e, out)
		}
	}
	if cfg.Subnet6.IsValid() {
		fmt.Println("IPv4 and IPv6 gateway rules installed; home IPv6 return routing, prefix delegation and DNS remain unverified.")
	} else {
		fmt.Println("IPv4 gateway rules installed. IPv6 forwarding from downstream is blocked.")
	}
	fmt.Println("The guard persists after process exit; do not remove it while downstream remains active.")
	return nil
}
func checkConflicts(c linuxgateway.Config) error {
	ruleset, e := exec.Command("nft", "list", "ruleset").CombinedOutput()
	if e != nil {
		return fmt.Errorf("cannot inspect nft ruleset: %w: %s", e, ruleset)
	}
	if bytes.Contains(ruleset, []byte("flowtable")) || bytes.Contains(ruleset, []byte("flow add")) {
		return errors.New("existing nft flow offload requires review; refusing to apply")
	}
	if out, e := exec.Command("nft", "list", "table", "inet", "aegis_v4_gateway").CombinedOutput(); e == nil {
		return errors.New("aegis_v4_gateway table already exists; refusing overwrite")
	} else if !strings.Contains(string(out), "No such file or directory") {
		return fmt.Errorf("cannot check nft table: %w: %s", e, out)
	}
	families := []string{"-4"}
	if c.Subnet6.IsValid() {
		families = append(families, "-6")
	}
	for _, family := range families {
		out, err := exec.Command("ip", "-N", "-j", family, "rule", "show").Output()
		if err != nil {
			return fmt.Errorf("read routing rules: %w", err)
		}
		var rules []struct {
			Priority int `json:"priority"`
			Table    any `json:"table"`
		}
		if err = json.Unmarshal(out, &rules); err != nil {
			return err
		}
		for _, r := range rules {
			if r.Priority == c.Priority || r.Priority == c.Priority+1 || fmt.Sprint(r.Table) == strconv.Itoa(c.Table) {
				return errors.New("routing priority or table already in use")
			}
		}
		cmd := exec.Command("ip", family, "route", "show", "table", strconv.Itoa(c.Table))
		out, err = cmd.CombinedOutput()
		if err != nil && !bytes.Contains(out, []byte("FIB table does not exist")) {
			return fmt.Errorf("cannot check route table: %w: %s", err, out)
		}
		if err == nil && len(bytes.TrimSpace(out)) > 0 {
			return errors.New("route table is not empty")
		}
	}
	return nil
}
