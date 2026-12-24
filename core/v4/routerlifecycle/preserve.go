package routerlifecycle

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// NetworkBaseline records critical router connectivity and firewall invariants.
type NetworkBaseline struct {
	WANInterface       string   `json:"wan_interface"`
	WANIP              string   `json:"wan_ip"`
	DefaultGateway     string   `json:"default_gateway"`
	LANInterfaces      []string `json:"lan_interfaces"`
	DHCPActive         bool     `json:"dhcp_active"`
	DNSServers         []string `json:"dns_servers"`
	NATActive          bool     `json:"nat_active"`
	FirewallRuleCount  int      `json:"firewall_rule_count"`
	WiFiSSIDs          []string `json:"wifi_ssids,omitempty"`
	RoutingTableDigest string   `json:"routing_table_digest"`
	VLANs              []string `json:"vlans,omitempty"`
	ExistingVPNs       []string `json:"existing_vpns,omitempty"`
	ManagementServices []string `json:"management_services,omitempty"`
}

// AuthorizedDelta records explicit owner-approved modifications, if any.
type AuthorizedDelta struct {
	AllowRoutingChange bool
	AllowFirewallAdd   bool
}

// VerifyPreserved ensures existing WAN, LAN, DHCP, DNS, NAT, firewall, Wi-Fi,
// VLAN, VPN, and management configurations were not silently broken or flushed.
func VerifyPreserved(before, after NetworkBaseline, auth AuthorizedDelta) error {
	var violations []string
	if before.WANInterface != after.WANInterface || before.WANIP != after.WANIP || before.DefaultGateway != after.DefaultGateway {
		violations = append(violations, "wan_or_gateway_changed")
	}
	if !slices.Equal(sortedCopy(before.LANInterfaces), sortedCopy(after.LANInterfaces)) {
		violations = append(violations, "lan_interfaces_changed")
	}
	if before.DHCPActive && !after.DHCPActive {
		violations = append(violations, "dhcp_disabled")
	}
	if !slices.Equal(sortedCopy(before.DNSServers), sortedCopy(after.DNSServers)) {
		violations = append(violations, "dns_servers_changed")
	}
	if before.NATActive && !after.NATActive {
		violations = append(violations, "nat_disabled")
	}
	if after.FirewallRuleCount < before.FirewallRuleCount || (before.FirewallRuleCount > 0 && after.FirewallRuleCount == 0) {
		violations = append(violations, "firewall_rules_flushed_or_reduced")
	}
	if !auth.AllowFirewallAdd && after.FirewallRuleCount != before.FirewallRuleCount && after.FirewallRuleCount < before.FirewallRuleCount {
		violations = append(violations, "unauthorized_firewall_mutation")
	}
	if !slices.Equal(sortedCopy(before.WiFiSSIDs), sortedCopy(after.WiFiSSIDs)) {
		violations = append(violations, "wifi_configuration_changed")
	}
	if !auth.AllowRoutingChange && before.RoutingTableDigest != after.RoutingTableDigest {
		violations = append(violations, "routing_table_modified_without_authorization")
	}
	if !slices.Equal(sortedCopy(before.VLANs), sortedCopy(after.VLANs)) {
		violations = append(violations, "vlan_configuration_changed")
	}
	if !slices.Equal(sortedCopy(before.ExistingVPNs), sortedCopy(after.ExistingVPNs)) {
		violations = append(violations, "existing_vpn_changed")
	}
	if !slices.Equal(sortedCopy(before.ManagementServices), sortedCopy(after.ManagementServices)) {
		violations = append(violations, "management_services_changed")
	}
	if len(violations) > 0 {
		return fmt.Errorf("router baseline preservation failed: %s", strings.Join(violations, ", "))
	}
	if after.WANInterface == "" && before.WANInterface != "" {
		return errors.New("WAN interface lost")
	}
	return nil
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	slices.Sort(out)
	return out
}
