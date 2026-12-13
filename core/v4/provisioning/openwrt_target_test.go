package provisioning

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type recordingRunner struct {
	commands []string
	output   func(string) ([]byte, error)
}

func (r *recordingRunner) Run(_ context.Context, command string) ([]byte, error) {
	r.commands = append(r.commands, command)
	if r.output != nil {
		return r.output(command)
	}
	return nil, nil
}

func (r *recordingRunner) joined() string {
	return strings.Join(r.commands, "\n")
}

func validAgentConfig() AgentConfig {
	return AgentConfig{
		RouterDeviceID:   "0123456789abcdef0123456789abcdef",
		ControlURL:       "0.0.0.0:7443",
		HomeAddress:      "10.77.0.1/16",
		HomeWAN:          "eth0",
		HomeNetwork:      "wan",
		SourcePrefix:     "10.77.40.0/24",
		DenyDestinations: []string{"192.168.0.0/16", "10.0.0.0/8"},
		CertificatePath:  "/etc/aegis/router-cert.pem",
		PrivateKeyPath:   "/etc/aegis/router-key.pem",
		DeviceCAPath:     "/etc/aegis/ca.pem",
		ClientSPKISHA256: strings.Repeat("ab", 32),
		StatusURL:        "https://control.lab.example:8443",
		StatusCA:         "/etc/aegis/tls-ca.pem",
	}
}

func TestConfigureAndStartAgentWritesHomeSection(t *testing.T) {
	runner := &recordingRunner{}
	target := &OpenWrtTarget{Runner: runner}
	if err := target.ConfigureAndStartAgent(context.Background(), validAgentConfig()); err != nil {
		t.Fatal(err)
	}
	got := runner.joined()
	for _, want := range []string{
		"aegis-v4.home.enabled='1'",
		"aegis-v4.home.acknowledge_incomplete='1'",
		"aegis-v4.home.endpoint='0.0.0.0:7443'",
		"aegis-v4.home.certificate='/etc/aegis/router-cert.pem'",
		"aegis-v4.home.private_key='/etc/aegis/router-key.pem'",
		"aegis-v4.home.device_ca='/etc/aegis/ca.pem'",
		"aegis-v4.home.client_spki_sha256='abab",
		"aegis-v4.home.status_url='https://control.lab.example:8443'",
		"aegis-v4.home.status_ca='/etc/aegis/tls-ca.pem'",
		"aegis-v4.home.home_address='10.77.0.1/16'",
		"aegis-v4.home.home_wan='eth0'",
		"aegis-v4.home.home_network='wan'",
		"aegis-v4.home.tun_name='aegis4'",
		"aegis-v4.home.replace_guard='1'",
		"aegis-v4.home.router_device_id='0123456789abcdef0123456789abcdef'",
		"uci add_list aegis-v4.home.source='10.77.40.0/24'",
		"uci add_list aegis-v4.home.deny_destination='192.168.0.0/16'",
		"uci add_list aegis-v4.home.deny_destination='10.0.0.0/8'",
		"uci commit aegis-v4",
		"/etc/init.d/aegis-v4 enable",
		"/etc/init.d/aegis-v4 restart",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing command fragment %q\ncommands:\n%s", want, got)
		}
	}
	if strings.Contains(got, "aegis-v4.main") {
		t.Errorf("wrote the unread aegis-v4.main section:\n%s", got)
	}
}

func TestConfigureAndStartAgentWritesRelayAndIPv6(t *testing.T) {
	cfg := validAgentConfig()
	cfg.Source6Prefix = "2001:db8:100::/64"
	cfg.ViaRelay = true
	cfg.RelayServerName = "relay.lab.example"
	cfg.RelayCAPath = "/etc/aegis/relay-ca.pem"
	cfg.RelayCertPath = "/etc/aegis/relay-cert.pem"
	cfg.RelayKeyPath = "/etc/aegis/relay-key.pem"
	cfg.RelaySecretPath = "/etc/aegis/relay-secret.bin"
	runner := &recordingRunner{}
	target := &OpenWrtTarget{Runner: runner}
	if err := target.ConfigureAndStartAgent(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	got := runner.joined()
	for _, want := range []string{
		"uci add_list aegis-v4.home.source='2001:db8:100::/64'",
		"aegis-v4.home.via_relay='1'",
		"aegis-v4.home.relay_server_name='relay.lab.example'",
		"aegis-v4.home.relay_ca='/etc/aegis/relay-ca.pem'",
		"aegis-v4.home.relay_certificate='/etc/aegis/relay-cert.pem'",
		"aegis-v4.home.relay_private_key='/etc/aegis/relay-key.pem'",
		"aegis-v4.home.relay_secret='/etc/aegis/relay-secret.bin'",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing command fragment %q\ncommands:\n%s", want, got)
		}
	}
}

func TestConfigureAndStartAgentDisablesStaleRelay(t *testing.T) {
	runner := &recordingRunner{}
	target := &OpenWrtTarget{Runner: runner}
	if err := target.ConfigureAndStartAgent(context.Background(), validAgentConfig()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(runner.joined(), "aegis-v4.home.via_relay='0'") {
		t.Fatalf("relay mode was not explicitly disabled:\n%s", runner.joined())
	}
}

func TestConfigureAndStartAgentRejectsBadConfigBeforeRunningAnything(t *testing.T) {
	cases := map[string]func(*AgentConfig){
		"missing control URL":  func(c *AgentConfig) { c.ControlURL = "" },
		"missing source":       func(c *AgentConfig) { c.SourcePrefix = "" },
		"missing deny list":    func(c *AgentConfig) { c.DenyDestinations = nil },
		"relative cert path":   func(c *AgentConfig) { c.CertificatePath = "router-cert.pem" },
		"missing status CA":    func(c *AgentConfig) { c.StatusCA = "" },
		"relative status path": func(c *AgentConfig) { c.StatusCA = "tls-ca.pem" },
		"short SPKI":           func(c *AgentConfig) { c.ClientSPKISHA256 = "abcd" },
		"uppercase SPKI":       func(c *AgentConfig) { c.ClientSPKISHA256 = strings.Repeat("AB", 32) },
		"status not an origin": func(c *AgentConfig) { c.StatusURL = "https://control.lab.example:8443/path" },
		"status not https":     func(c *AgentConfig) { c.StatusURL = "http://control.lab.example:8443" },
		"source outside home":  func(c *AgentConfig) { c.SourcePrefix = "10.88.40.0/24" },
		"home inside source":   func(c *AgentConfig) { c.HomeAddress = "10.77.40.1/24" },
		"non-canonical home":   func(c *AgentConfig) { c.HomeAddress = "2001:db8::1/64" },
		"bad tun name":         func(c *AgentConfig) { c.TUNName = "bad/name" },
		"bad home network":     func(c *AgentConfig) { c.HomeNetwork = "wan'; reboot #" },
		"incomplete relay": func(c *AgentConfig) {
			c.ViaRelay = true
			c.RelayServerName = "relay.lab.example"
		},
		"relative relay path": func(c *AgentConfig) {
			c.ViaRelay = true
			c.RelayServerName = "relay.lab.example"
			c.RelayCAPath = "relay-ca.pem"
			c.RelayCertPath = "/etc/aegis/relay-cert.pem"
			c.RelayKeyPath = "/etc/aegis/relay-key.pem"
			c.RelaySecretPath = "/etc/aegis/relay-secret.bin"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validAgentConfig()
			mutate(&cfg)
			runner := &recordingRunner{}
			target := &OpenWrtTarget{Runner: runner}
			err := target.ConfigureAndStartAgent(context.Background(), cfg)
			if err == nil {
				t.Fatal("accepted invalid configuration")
			}
			if len(runner.commands) != 0 {
				t.Fatalf("ran commands before validation: %v", runner.commands)
			}
		})
	}
}

func TestVerifyAgentHealthReportsConfiguredIdentity(t *testing.T) {
	runner := &recordingRunner{output: func(command string) ([]byte, error) {
		switch {
		case strings.Contains(command, "AEGIS_HEALTHY"):
			return []byte("AEGIS_HEALTHY\n"), nil
		case strings.Contains(command, "router_device_id"):
			return []byte("0123456789abcdef0123456789abcdef\n"), nil
		case strings.Contains(command, "tun_name"):
			return []byte("aegis4\n"), nil
		}
		return nil, errors.New("unexpected command")
	}}
	target := &OpenWrtTarget{Runner: runner}
	health, err := target.VerifyAgentHealth(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !health.Running || !health.FirewallReady {
		t.Fatalf("unexpected health: %+v", health)
	}
	if health.RouterDeviceID != "0123456789abcdef0123456789abcdef" || health.TUNName != "aegis4" {
		t.Fatalf("identity not reported: %+v", health)
	}
}

func TestVerifyAgentHealthFailsWhenServiceOrGuardIsDown(t *testing.T) {
	runner := &recordingRunner{output: func(string) ([]byte, error) {
		return nil, errors.New("exit status 1")
	}}
	target := &OpenWrtTarget{Runner: runner}
	if _, err := target.VerifyAgentHealth(context.Background()); err == nil {
		t.Fatal("reported healthy when service/guard check failed")
	}
}
