package provisioning

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"aegis-core/v4/compat"
)

var safeToken = regexp.MustCompile(`^[A-Za-z0-9._:/-]+$`)

// OpenWrtTarget drives a real OpenWrt router over an owner-authorized CommandRunner.
type OpenWrtTarget struct {
	Runner      compat.CommandRunner
	SourceLabel string
}

func (t *OpenWrtTarget) Inspect(ctx context.Context) ([]compat.Observation, compat.HardwareSpecs, error) {
	if t.Runner == nil {
		return nil, compat.HardwareSpecs{}, errors.New("openwrt target: nil runner")
	}
	return compat.InspectOpenWrt(ctx, t.Runner, t.SourceLabel)
}

func (t *OpenWrtTarget) CreateBackup(ctx context.Context) (string, error) {
	if t.Runner == nil {
		return "", errors.New("openwrt target: nil runner")
	}
	id := fmt.Sprintf("aegis-backup-%d", time.Now().UTC().Unix())
	cmd := fmt.Sprintf("mkdir -p /etc/aegis-backups && sysupgrade -b /etc/aegis-backups/%s.tar.gz", id)
	if _, err := t.Runner.Run(ctx, cmd); err != nil {
		return "", err
	}
	return id, nil
}

func (t *OpenWrtTarget) StageArtifact(ctx context.Context, remotePath string, artifact []byte, sha256Hex string) error {
	if t.Runner == nil || !safeToken.MatchString(remotePath) || !safeToken.MatchString(sha256Hex) {
		return errors.New("openwrt target: invalid stage parameters")
	}
	// Transfer via bounded base64 chunked write and verify SHA-256 on target before install.
	if _, err := t.Runner.Run(ctx, fmt.Sprintf(": > %s.b64", remotePath)); err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(artifact)
	const chunk = 4096
	for i := 0; i < len(encoded); i += chunk {
		end := i + chunk
		if end > len(encoded) {
			end = len(encoded)
		}
		if _, err := t.Runner.Run(ctx, fmt.Sprintf("printf '%%s' '%s' >> %s.b64", encoded[i:end], remotePath)); err != nil {
			return err
		}
	}
	verifyCmd := fmt.Sprintf("base64 -d %s.b64 > %s && rm -f %s.b64 && echo '%s  %s' | sha256sum -c -", remotePath, remotePath, remotePath, sha256Hex, remotePath)
	_, err := t.Runner.Run(ctx, verifyCmd)
	return err
}

func (t *OpenWrtTarget) InstallPackage(ctx context.Context, remotePath string, pkgMgr string) error {
	if t.Runner == nil || !safeToken.MatchString(remotePath) {
		return errors.New("openwrt target: invalid install parameters")
	}
	switch pkgMgr {
	case "apk":
		_, err := t.Runner.Run(ctx, fmt.Sprintf("apk add --allow-untrusted %s", remotePath))
		return err
	case "opkg":
		_, err := t.Runner.Run(ctx, fmt.Sprintf("opkg install %s", remotePath))
		return err
	default:
		return fmt.Errorf("openwrt target: unsupported package manager %q", pkgMgr)
	}
}

func (t *OpenWrtTarget) ConfigureAndStartAgent(ctx context.Context, cfg AgentConfig) error {
	if t.Runner == nil {
		return errors.New("openwrt target: nil runner")
	}
	if err := cfg.validate(); err != nil {
		return fmt.Errorf("openwrt target: invalid configuration: %w", err)
	}
	tun := cfg.TUNName
	if tun == "" {
		tun = "aegis4"
	}
	cmds := []string{
		// The package ships an empty template; make sure the named section exists.
		"touch /etc/config/aegis-v4",
		"uci -q get aegis-v4.home >/dev/null 2>&1 || uci set aegis-v4.home='home'",
		uciSet("home", "enabled", "1"),
		// Provision already requires explicit owner authorization, and the agent
		// itself refuses to run without -ack-incomplete.
		uciSet("home", "acknowledge_incomplete", "1"),
		uciSet("home", "endpoint", cfg.ControlURL),
		uciSet("home", "certificate", cfg.CertificatePath),
		uciSet("home", "private_key", cfg.PrivateKeyPath),
		uciSet("home", "device_ca", cfg.DeviceCAPath),
		uciSet("home", "client_spki_sha256", cfg.ClientSPKISHA256),
		uciSet("home", "status_url", cfg.StatusURL),
		uciSet("home", "status_ca", cfg.StatusCA),
		uciSet("home", "home_address", cfg.HomeAddress),
		uciSet("home", "home_wan", cfg.HomeWAN),
		uciSet("home", "tun_name", tun),
		// The service owns the reserved aegis_v4_home table, so a restart must
		// replace it atomically rather than fail with "table exists".
		uciSet("home", "replace_guard", "1"),
	}
	if cfg.HomeNetwork != "" {
		cmds = append(cmds, uciSet("home", "home_network", cfg.HomeNetwork))
	}
	if cfg.HomeHelper != "" {
		cmds = append(cmds, uciSet("home", "home_helper", cfg.HomeHelper))
	}
	if cfg.IPBin != "" {
		cmds = append(cmds, uciSet("home", "ip_bin", cfg.IPBin))
	}
	if cfg.RouterDeviceID != "" {
		cmds = append(cmds, uciSet("home", "router_device_id", cfg.RouterDeviceID))
	} else {
		cmds = append(cmds, "uci -q delete aegis-v4.home.router_device_id 2>/dev/null || true")
	}
	cmds = append(cmds,
		"uci -q delete aegis-v4.home.source 2>/dev/null || true",
		uciAddList("home", "source", cfg.SourcePrefix),
	)
	if cfg.Source6Prefix != "" {
		cmds = append(cmds, uciAddList("home", "source", cfg.Source6Prefix))
	}
	cmds = append(cmds, "uci -q delete aegis-v4.home.deny_destination 2>/dev/null || true")
	for _, prefix := range cfg.DenyDestinations {
		cmds = append(cmds, uciAddList("home", "deny_destination", prefix))
	}
	if cfg.ViaRelay {
		cmds = append(cmds,
			uciSet("home", "via_relay", "1"),
			uciSet("home", "relay_server_name", cfg.RelayServerName),
			uciSet("home", "relay_ca", cfg.RelayCAPath),
			uciSet("home", "relay_certificate", cfg.RelayCertPath),
			uciSet("home", "relay_private_key", cfg.RelayKeyPath),
			uciSet("home", "relay_secret", cfg.RelaySecretPath),
		)
	} else {
		cmds = append(cmds, uciSet("home", "via_relay", "0"))
	}
	cmds = append(cmds,
		"uci commit aegis-v4",
		"/etc/init.d/aegis-v4 enable",
		"/etc/init.d/aegis-v4 restart",
	)
	for _, cmd := range cmds {
		if _, err := t.Runner.Run(ctx, cmd); err != nil {
			return err
		}
	}
	return nil
}

func uciSet(section, option, value string) string {
	return fmt.Sprintf("uci set aegis-v4.%s.%s='%s'", section, option, value)
}

func uciAddList(section, option, value string) string {
	return fmt.Sprintf("uci add_list aegis-v4.%s.%s='%s'", section, option, value)
}

var safeUCIValue = func(v string) bool {
	if v == "" || len(v) > 512 {
		return false
	}
	// Values are emitted inside single quotes; reject anything that can break
	// out of the quote or inject a second command.
	return !strings.ContainsAny(v, "'\n\r\x00")
}

var safeTunName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

func isRouterAbsPath(p string) bool {
	// Router paths are POSIX paths even when the provisioning helper runs on
	// Windows, so do not use filepath.IsAbs here.
	return path.IsAbs(p) && safeUCIValue(p)
}

func (c AgentConfig) validate() error {
	required := []struct {
		name  string
		value string
	}{
		{"control URL", c.ControlURL},
		{"home address", c.HomeAddress},
		{"home WAN", c.HomeWAN},
		{"source prefix", c.SourcePrefix},
		{"certificate", c.CertificatePath},
		{"private key", c.PrivateKeyPath},
		{"device CA", c.DeviceCAPath},
		{"client SPKI", c.ClientSPKISHA256},
		{"status URL", c.StatusURL},
		{"status CA", c.StatusCA},
	}
	for _, f := range required {
		if !safeUCIValue(f.value) {
			return fmt.Errorf("%s is missing or contains an unsafe value", f.name)
		}
	}
	for name, p := range map[string]string{
		"certificate": c.CertificatePath,
		"private key": c.PrivateKeyPath,
		"device CA":   c.DeviceCAPath,
		"status CA":   c.StatusCA,
	} {
		if !isRouterAbsPath(p) {
			return fmt.Errorf("%s must be an absolute router path", name)
		}
	}
	if c.HomeNetwork != "" && !safeToken.MatchString(c.HomeNetwork) {
		return errors.New("home network name contains an unsafe value")
	}
	if c.TUNName != "" && !safeTunName.MatchString(c.TUNName) {
		return errors.New("invalid TUN name")
	}
	if c.HomeHelper != "" && !isRouterAbsPath(c.HomeHelper) {
		return errors.New("home helper must be an absolute router path")
	}
	if c.IPBin != "" && !isRouterAbsPath(c.IPBin) {
		return errors.New("ip binary must be an absolute router path")
	}
	address, err := netip.ParsePrefix(c.HomeAddress)
	if err != nil || !address.Addr().Is4() {
		return errors.New("home address must be an IPv4 address/prefix")
	}
	source, err := netip.ParsePrefix(c.SourcePrefix)
	if err != nil || !source.Addr().Is4() || source != source.Masked() {
		return errors.New("source prefix must be a canonical IPv4 prefix")
	}
	if !address.Masked().Contains(source.Addr()) || address.Bits() > source.Bits() || source.Contains(address.Addr()) {
		return errors.New("home address network must contain the source prefix and stay outside it")
	}
	if c.Source6Prefix != "" {
		source6, err := netip.ParsePrefix(c.Source6Prefix)
		if err != nil || !source6.Addr().Is6() || source6.Addr().Is4In6() || source6 != source6.Masked() {
			return errors.New("source6 prefix must be a canonical IPv6 prefix")
		}
	}
	if len(c.DenyDestinations) == 0 {
		return errors.New("at least one deny destination is required")
	}
	for _, raw := range c.DenyDestinations {
		p, err := netip.ParsePrefix(raw)
		if err != nil || p != p.Masked() || (!p.Addr().Is4() && !p.Addr().Is6()) {
			return fmt.Errorf("invalid deny destination %q", raw)
		}
	}
	spki, err := hex.DecodeString(c.ClientSPKISHA256)
	if err != nil || len(spki) != 32 || c.ClientSPKISHA256 != strings.ToLower(c.ClientSPKISHA256) {
		return errors.New("client SPKI must be 64 lowercase hex characters")
	}
	statusURL, err := url.Parse(c.StatusURL)
	if err != nil || statusURL.Scheme != "https" || statusURL.Host == "" || statusURL.User != nil || statusURL.RawQuery != "" || statusURL.Fragment != "" || (statusURL.Path != "" && statusURL.Path != "/") {
		return errors.New("status URL must be a plain HTTPS origin")
	}
	if c.ViaRelay {
		relay := []struct {
			name  string
			value string
		}{
			{"relay server name", c.RelayServerName},
			{"relay CA", c.RelayCAPath},
			{"relay certificate", c.RelayCertPath},
			{"relay private key", c.RelayKeyPath},
			{"relay secret", c.RelaySecretPath},
		}
		for _, f := range relay {
			if !safeUCIValue(f.value) {
				return fmt.Errorf("relay mode requires a safe %s", f.name)
			}
		}
		for name, p := range map[string]string{
			"relay CA":          c.RelayCAPath,
			"relay certificate": c.RelayCertPath,
			"relay private key": c.RelayKeyPath,
			"relay secret":      c.RelaySecretPath,
		} {
			if !isRouterAbsPath(p) {
				return fmt.Errorf("%s must be an absolute router path", name)
			}
		}
	}
	return nil
}

func (t *OpenWrtTarget) VerifyAgentHealth(ctx context.Context) (AgentHealth, error) {
	if t.Runner == nil {
		return AgentHealth{}, errors.New("openwrt target: nil runner")
	}
	out, err := t.Runner.Run(ctx, "/etc/init.d/aegis-v4 running && nft list table inet aegis_v4_home >/dev/null 2>&1 && echo AEGIS_HEALTHY")
	if err != nil || !strings.Contains(string(out), "AEGIS_HEALTHY") {
		return AgentHealth{}, fmt.Errorf("openwrt agent health check failed: %v", err)
	}
	// Report the configured identity so the engine can detect a stale or
	// mismatched installation. This reads back the committed UCI value; it does
	// not parse the agent certificate.
	id, _ := t.Runner.Run(ctx, "uci -q get aegis-v4.home.router_device_id")
	tun, _ := t.Runner.Run(ctx, "uci -q get aegis-v4.home.tun_name")
	tunName := strings.TrimSpace(string(tun))
	if tunName == "" {
		tunName = "aegis4"
	}
	return AgentHealth{
		Running:        true,
		FirewallReady:  true,
		RouterDeviceID: strings.TrimSpace(string(id)),
		TUNName:        tunName,
	}, nil
}

func (t *OpenWrtTarget) Rollback(ctx context.Context, backupID string) error {
	if t.Runner == nil || !safeToken.MatchString(backupID) {
		return errors.New("openwrt target: invalid rollback backup ID")
	}
	_, err := t.Runner.Run(ctx, fmt.Sprintf("/etc/init.d/aegis-v4 stop 2>/dev/null || true; uci set aegis-v4.main.enabled='0'; uci commit aegis-v4; sysupgrade -r /etc/aegis-backups/%s.tar.gz", backupID))
	return err
}
