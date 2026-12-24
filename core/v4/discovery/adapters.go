package discovery

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var validSSHUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// SSHRequest specifies an owner-authorized, read-only SSH preflight request.
type SSHRequest struct {
	RouterIP        string `json:"router_ip"`
	SSHUser         string `json:"ssh_user"`
	OwnerAuthorized bool   `json:"owner_authorized"`
	Timeout         time.Duration
}

// CommandRunner executes an external SSH command and is injectable for tests.
type CommandRunner func(ctx context.Context, binary string, args []string, stdin []byte) (stdout, stderr []byte, code int, err error)

// SSHAdapter performs bounded read-only preflight over SSH with host-key verification.
type SSHAdapter struct {
	Script []byte
	Runner CommandRunner
}

// Discover executes the fixed preflight script over ssh without interpolating router output.
func (a SSHAdapter) Discover(ctx context.Context, req SSHRequest) (Observation, error) {
	if !req.OwnerAuthorized {
		return Observation{}, errors.New("owner authorization and SSH host-key verification required")
	}
	addr, err := ValidatePrivateAddress(req.RouterIP)
	if err != nil {
		return Observation{}, err
	}
	if !validSSHUser.MatchString(req.SSHUser) {
		return Observation{}, errors.New("invalid SSH username")
	}
	if len(a.Script) == 0 || len(a.Script) > 64*1024 {
		return Observation{}, errors.New("invalid preflight script")
	}
	timeout := req.Timeout
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	runner := a.Runner
	if runner == nil {
		runner = defaultCommandRunner
	}
	args := []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "ConnectTimeout=8",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=2",
		"-l", req.SSHUser,
		addr.String(),
		"sh", "-s",
	}
	stdout, stderr, code, err := runner(ctx, "ssh", args, a.Script)
	if err != nil || code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		if err != nil {
			return Observation{}, fmt.Errorf("ssh preflight failed: %w (%s)", err, msg)
		}
		return Observation{}, fmt.Errorf("ssh preflight exited %d: %s", code, msg)
	}
	return ParseOpenWrtPreflight(string(stdout), addr.String(), time.Now().UTC())
}

func defaultCommandRunner(ctx context.Context, binary string, args []string, stdin []byte) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &outBuf, rem: 128 * 1024}
	cmd.Stderr = &limitedWriter{w: &errBuf, rem: 16 * 1024}
	err := cmd.Run()
	code := 0
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	return outBuf.Bytes(), errBuf.Bytes(), code, err
}

type limitedWriter struct {
	w   io.Writer
	rem int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.rem <= 0 {
		return len(p), nil
	}
	n := len(p)
	if n > l.rem {
		p = p[:l.rem]
	}
	written, err := l.w.Write(p)
	l.rem -= written
	if err != nil {
		return written, err
	}
	return n, nil
}

// NeighborEntry represents a local ARP or DHCP neighbor record.
type NeighborEntry struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Interface string `json:"interface,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
}

// ParseARPTable parses Linux /proc/net/arp tabular lines.
func ParseARPTable(raw string) []NeighborEntry {
	var out []NeighborEntry
	for i, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		fields := strings.Fields(line)
		if i == 0 && len(fields) > 0 && strings.EqualFold(fields[0], "IP") {
			continue
		}
		if len(fields) < 6 {
			continue
		}
		if _, err := ValidatePrivateAddress(fields[0]); err != nil {
			continue
		}
		out = append(out, NeighborEntry{
			IP:        fields[0],
			MAC:       strings.ToLower(fields[3]),
			Interface: fields[5],
		})
	}
	return out
}

// ParseDHCPLeases parses dnsmasq-style DHCP lease entries (`expiry mac ip hostname clientid`).
func ParseDHCPLeases(raw string) []NeighborEntry {
	var out []NeighborEntry
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if _, err := ValidatePrivateAddress(fields[2]); err != nil {
			continue
		}
		host := fields[3]
		if host == "*" {
			host = ""
		}
		out = append(out, NeighborEntry{
			IP:       fields[2],
			MAC:      strings.ToLower(fields[1]),
			Hostname: host,
		})
	}
	return out
}

// FetchUPnPDescription performs a bounded, no-redirect HTTP GET pinned to the expected router host.
func FetchUPnPDescription(ctx context.Context, rawURL string, expectedHost string) (Observation, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil {
		return Observation{}, errors.New("invalid UPnP description URL")
	}
	addr, err := ValidatePrivateAddress(u.Hostname())
	if err != nil {
		return Observation{}, err
	}
	if expectedHost != "" && addr.String() != expectedHost {
		return Observation{}, errors.New("UPnP location host does not match expected router address")
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects disallowed for UPnP discovery")
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Observation{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return Observation{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Observation{}, fmt.Errorf("UPnP HTTP %d", resp.StatusCode)
	}
	return ParseUPnPXML(io.LimitReader(resp.Body, 64*1024), rawURL, time.Now().UTC())
}

// ParseUPnPXML parses a bounded UPnP rootDesc XML document into low/partial hints.
func ParseUPnPXML(r io.Reader, source string, now time.Time) (Observation, error) {
	data, err := io.ReadAll(io.LimitReader(r, 64*1024+1))
	if err != nil {
		return Observation{}, err
	}
	if len(data) > 64*1024 {
		return Observation{}, errors.New("UPnP XML exceeds 64 KiB limit")
	}
	var doc struct {
		Device struct {
			Manufacturer string `xml:"manufacturer"`
			ModelName    string `xml:"modelName"`
			ModelNumber  string `xml:"modelNumber"`
		} `xml:"device"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return Observation{}, fmt.Errorf("malformed UPnP XML: %w", err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	obs := Observation{Method: "upnp-ssdp", Source: source, CollectedAt: now.UTC()}
	initUnknownFields(&obs.Fields)
	if v := strings.TrimSpace(doc.Device.Manufacturer); v != "" {
		obs.Fields.Manufacturer = ObservedField{Value: v, Method: "upnp-ssdp", EvidenceSource: source + "#manufacturer", Confidence: ConfidencePartial, Timestamp: obs.CollectedAt}
	}
	if v := strings.TrimSpace(doc.Device.ModelName); v != "" {
		obs.Fields.ProductModel = ObservedField{Value: v, Method: "upnp-ssdp", EvidenceSource: source + "#modelName", Confidence: ConfidencePartial, Timestamp: obs.CollectedAt}
	}
	if v := strings.TrimSpace(doc.Device.ModelNumber); v != "" {
		obs.Fields.HardwareRevision = ObservedField{Value: v, Method: "upnp-ssdp", EvidenceSource: source + "#modelNumber", Confidence: ConfidencePartial, Timestamp: obs.CollectedAt}
	}
	return obs, nil
}

// SNMPRequest captures an explicitly enabled and owner-authorized SNMP read probe.
type SNMPRequest struct {
	RouterIP        string
	Enabled         bool
	OwnerAuthorized bool
	SysDescr        string
	SysObjectID     string
}

// SNMPDiscover parses explicit SNMP read-only metadata only when enabled and authorized.
func SNMPDiscover(req SNMPRequest) (Observation, error) {
	if !req.Enabled || !req.OwnerAuthorized {
		return Observation{}, errors.New("SNMP discovery requires explicit enablement and owner authorization")
	}
	addr, err := ValidatePrivateAddress(req.RouterIP)
	if err != nil {
		return Observation{}, err
	}
	now := time.Now().UTC()
	obs := Observation{Method: "snmp", Source: addr.String(), CollectedAt: now}
	initUnknownFields(&obs.Fields)
	if d := strings.TrimSpace(req.SysDescr); d != "" {
		obs.Fields.OperatingSystem = ObservedField{Value: d, Method: "snmp", EvidenceSource: "SNMPv2-MIB::sysDescr.0", Confidence: ConfidencePartial, Timestamp: now}
		if strings.Contains(strings.ToLower(d), "openwrt") {
			obs.Fields.FirmwareName = ObservedField{Value: "OpenWrt", Method: "snmp", EvidenceSource: "SNMPv2-MIB::sysDescr.0", Confidence: ConfidencePartial, Timestamp: now}
		}
	}
	return obs, nil
}

// ProbeHTTPManagement performs a bounded read-only HTTP HEAD/GET fingerprint on a local router UI.
func ProbeHTTPManagement(ctx context.Context, rawURL string) (Observation, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return Observation{}, errors.New("invalid management URL")
	}
	addr, err := ValidatePrivateAddress(u.Hostname())
	if err != nil {
		return Observation{}, err
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects disallowed")
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Observation{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return Observation{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return Observation{}, err
	}
	now := time.Now().UTC()
	obs := Observation{Method: "http-management", Source: addr.String(), CollectedAt: now}
	initUnknownFields(&obs.Fields)
	lower := strings.ToLower(string(body) + " " + resp.Header.Get("Server"))
	if strings.Contains(lower, "luci") || strings.Contains(lower, "openwrt") {
		obs.Fields.FirmwareName = ObservedField{Value: "OpenWrt", Method: "http-management", EvidenceSource: u.String(), Confidence: ConfidencePartial, Timestamp: now}
	}
	return obs, nil
}

// ParseAgentReport converts an existing agent's self-report into an unverified observation.
func ParseAgentReport(routerIP, manufacturer, model, revision, firmwareName, firmwareVersion, arch, abi string) (Observation, error) {
	addr, err := ValidatePrivateAddress(routerIP)
	if err != nil {
		return Observation{}, err
	}
	now := time.Now().UTC()
	obs := Observation{Method: "agent-report", Source: addr.String(), CollectedAt: now}
	initUnknownFields(&obs.Fields)
	set := func(val, src string) ObservedField {
		val = strings.TrimSpace(val)
		if isUnavailable(val) {
			return unknownField()
		}
		return ObservedField{Value: val, Method: "agent-report", EvidenceSource: src, Confidence: ConfidencePartial, Timestamp: now}
	}
	obs.Fields.Manufacturer = set(manufacturer, "agent:manufacturer")
	obs.Fields.ProductModel = set(model, "agent:model")
	obs.Fields.HardwareRevision = set(revision, "agent:revision")
	obs.Fields.FirmwareName = set(firmwareName, "agent:firmware_name")
	obs.Fields.FirmwareVersion = set(firmwareVersion, "agent:firmware_version")
	obs.Fields.CPUArchitecture = set(arch, "agent:arch")
	obs.Fields.ABI = set(abi, "agent:abi")
	return obs, nil
}
