package provisioning

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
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
	for _, field := range []string{cfg.HomeAddress, cfg.HomeWAN, cfg.SourcePrefix} {
		if field == "" || !safeToken.MatchString(field) {
			return errors.New("openwrt target: invalid UCI configuration parameter")
		}
	}
	cmds := []string{
		"uci set aegis-v4.main.enabled='1'",
		fmt.Sprintf("uci set aegis-v4.main.home_address='%s'", cfg.HomeAddress),
		fmt.Sprintf("uci set aegis-v4.main.home_wan='%s'", cfg.HomeWAN),
		fmt.Sprintf("uci delete aegis-v4.main.source 2>/dev/null || true; uci add_list aegis-v4.main.source='%s'", cfg.SourcePrefix),
		"uci commit aegis-v4",
		"/etc/init.d/aegis-v4 enable",
		"/etc/init.d/aegis-v4 restart",
	}
	for _, cmd := range cmds {
		if _, err := t.Runner.Run(ctx, cmd); err != nil {
			return err
		}
	}
	return nil
}

func (t *OpenWrtTarget) VerifyAgentHealth(ctx context.Context) (AgentHealth, error) {
	if t.Runner == nil {
		return AgentHealth{}, errors.New("openwrt target: nil runner")
	}
	out, err := t.Runner.Run(ctx, "/etc/init.d/aegis-v4 running && nft list table inet aegis_v4_home >/dev/null 2>&1 && echo OK")
	if err != nil || !strings.Contains(string(out), "OK") {
		return AgentHealth{}, fmt.Errorf("openwrt agent health check failed: %v", err)
	}
	return AgentHealth{Running: true, FirewallReady: true, TUNName: "aegis4"}, nil
}

func (t *OpenWrtTarget) Rollback(ctx context.Context, backupID string) error {
	if t.Runner == nil || !safeToken.MatchString(backupID) {
		return errors.New("openwrt target: invalid rollback backup ID")
	}
	_, err := t.Runner.Run(ctx, fmt.Sprintf("/etc/init.d/aegis-v4 stop 2>/dev/null || true; uci set aegis-v4.main.enabled='0'; uci commit aegis-v4; sysupgrade -r /etc/aegis-backups/%s.tar.gz", backupID))
	return err
}
