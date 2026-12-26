package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testUUID = "01234567-89ab-cdef-0123-456789abcdef"

func serverState() *State {
	return &State{SchemaVersion: 2, Role: "server", Server: &ServerConfig{
		Domain: "server.example", Port: 443, Path: "/tunnel",
		Users: []User{{ID: "test", UUID: testUUID}},
		Cert:  CertConfig{CertFile: "/etc/den/cert.pem", KeyFile: "/etc/den/key.pem"},
	}}
}

func clientState() *State {
	return &State{SchemaVersion: 2, Role: "client", Client: &ClientConfig{
		LanInterface: "eth0", LanCIDR: "192.0.2.0/24",
		ChinaDNS: []string{"192.0.2.53", "[2001:db8::53]:53"}, FallbackDoH: "https://dns.example/dq",
		PrimaryTag: "main", Nodes: []NodeConfig{{
			Tag: "main", Domain: "2001:db8::1", Port: 443, UUID: testUUID, Path: "/tunnel",
		}},
		Routing: &RoutingConfig{
			Groups: []PolicyGroup{{Tag: "ai", Nodes: []string{"main"}}},
			Rules:  []RoutingRule{{Group: "ai"}, {Outbound: "direct"}, {Outbound: "main"}},
		},
	}}
}

func TestValidateRoles(t *testing.T) {
	landing := serverState()
	landing.Role = "landing"
	relay := &State{SchemaVersion: 2, Role: "relay", Server: &ServerConfig{ForwardEngine: "nft"}}
	for _, st := range []*State{serverState(), clientState(), landing, relay} {
		t.Run(st.Role, func(t *testing.T) {
			if err := st.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateRejectsInvalidState(t *testing.T) {
	for _, test := range []struct {
		name, field string
		state       func() *State
		edit        func(*State)
	}{
		{"version", "schemaVersion", serverState, func(s *State) { s.SchemaVersion = 1 }},
		{"missing server", "server", serverState, func(s *State) { s.Server = nil }},
		{"domain", "server.domain", serverState, func(s *State) { s.Server.Domain = "-bad.example" }},
		{"port", "server.port", serverState, func(s *State) { s.Server.Port = 65536 }},
		{"relative certificate", "certFile", serverState, func(s *State) { s.Server.Cert.CertFile = "cert.pem" }},
		{"filesystem traversal", "keyFile", serverState, func(s *State) { s.Server.Cert.KeyFile = "/etc/den/../key.pem" }},
		{"URL traversal", "server.path", serverState, func(s *State) { s.Server.Path = "/a/%2e%2e%2fb" }},
		{"UUID", "uuid", serverState, func(s *State) { s.Server.Users[0].UUID = "invalid" }},
		{"server forward conflict", "conflicts", serverState, func(s *State) {
			s.Server.Forwards = []ForwardRule{{ListenPort: 443, TargetHost: "192.0.2.1", TargetPort: 443}}
		}},
		{"UI conflict", "ui.port", serverState, func(s *State) { s.UI = &UIConfig{Enabled: true, Port: 443} }},
		{"invalid CIDR", "lanCidr", clientState, func(s *State) { s.Client.LanCIDR = "192.0.2.1/33" }},
		{"primary", "primaryTag", clientState, func(s *State) { s.Client.PrimaryTag = "unknown" }},
		{"group", "unknown outbound or group", clientState, func(s *State) { s.Client.Routing.Rules[0].Group = "unknown" }},
		{"outbound", "unknown outbound or group", clientState, func(s *State) { s.Client.Routing.Rules[1].Outbound = "unknown" }},
		{"reserved port", "conflicts", clientState, func(s *State) { s.Client.Fwd0 = &FwdConfig{Enabled: true, ListenPort: 12345} }},
		{"WireGuard conflict", "conflicts", clientState, func(s *State) {
			s.Client.WireGuard = &WireGuardConfig{Enabled: true, ListenPort: 51820}
			s.Client.Fwd1 = &FwdConfig{Enabled: true, ListenPort: 51820}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			st := test.state()
			test.edit(st)
			if err := st.Validate(); err == nil || !strings.Contains(err.Error(), test.field) {
				t.Fatalf("Validate() = %v, want error mentioning %s", err, test.field)
			}
		})
	}
}

func TestSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config", "state.json")
	st := serverState()
	if err := Save(path, st); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, st); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("mode = %o, want 0600", got)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Domain != st.Server.Domain || loaded.Server.Users[0] != st.Server.Users[0] {
		t.Fatal("state values changed during round trip")
	}
}

func TestLoadRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	for _, test := range []struct{ name, data, want string }{
		{"unknown nested field", `{"schemaVersion":2,"role":"relay","server":{"forwardEngin":"nft"}}`, "unknown field"},
		{"trailing object", `{"schemaVersion":2,"role":"relay","server":{}}{}`, "exactly one JSON object"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(path, []byte(test.data), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Load() = %v, want error mentioning %s", err, test.want)
			}
		})
	}
}

func TestRedact(t *testing.T) {
	server := serverState()
	server.Server.Warp = &WarpConfig{PrivateKey: "warp-private"}
	server.Server.Cert.Token = "cert-token"
	server.DDNS = &DDNSConfig{Token: "ddns-token"}
	server.UI = &UIConfig{PasswordHash: "password-hash"}
	client := clientState()
	client.Client.Fwd0 = &FwdConfig{Users: []User{{ID: "first", UUID: testUUID}}}
	client.Client.Fwd1 = &FwdConfig{Users: []User{{ID: "second", UUID: testUUID}}}
	client.Client.RproxyC = &RproxyConfig{UUID: testUUID}
	client.Client.WireGuard = &WireGuardConfig{
		PrivateKey: "wireguard-private",
		Peers:      []WGPeer{{PrivateKey: "peer-private", PresharedKey: "peer-shared"}},
	}
	for _, test := range []struct {
		st      *State
		secrets []string
		count   int
	}{
		{server, []string{testUUID, "warp-private", "cert-token", "ddns-token", "password-hash"}, 5},
		{client, []string{testUUID, "wireguard-private", "peer-private", "peer-shared"}, 7},
	} {
		t.Run(test.st.Role, func(t *testing.T) {
			redacted, err := json.Marshal(test.st.Redact())
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range test.secrets {
				if strings.Contains(string(redacted), secret) {
					t.Fatal("redacted output contains an original secret")
				}
			}
			if strings.Count(string(redacted), `"***"`) != test.count {
				t.Fatal("unexpected number of redacted fields")
			}
		})
	}
	copy := client.Redact()
	copy.Client.ChinaDNS[0] = "new"
	copy.Client.Routing.Groups[0].Nodes[0] = "new"
	if client.Client.ChinaDNS[0] == "new" || client.Client.Routing.Groups[0].Nodes[0] == "new" ||
		client.Client.Nodes[0].UUID != testUUID || server.Server.Warp.PrivateKey != "warp-private" {
		t.Fatal("Redact mutated source state or shared nested slices")
	}
}

func TestValidateLayeredRouting(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*RoutingConfig)
	}{
		{"valid", nil},
		{"unknown preset", func(c *RoutingConfig) { c.Presets[0].Name = "other" }},
		{"duplicate preset", func(c *RoutingConfig) { c.Presets = append(c.Presets, c.Presets[0]) }},
		{"two targets", func(c *RoutingConfig) { c.Presets[0].Outbound = "direct" }},
		{"missing target", func(c *RoutingConfig) { c.Lan[0].Outbound = "" }},
		{"unknown target", func(c *RoutingConfig) { c.Lan[0].Outbound = "missing" }},
		{"duplicate LAN name", func(c *RoutingConfig) { c.Lan = append(c.Lan, c.Lan[0]) }},
		{"invalid LAN name", func(c *RoutingConfig) { c.Lan[0].Name = "bad name" }},
		{"empty LAN source", func(c *RoutingConfig) { c.Lan[0].Source = nil }},
		{"invalid LAN source", func(c *RoutingConfig) { c.Lan[0].Source = []string{"fe80::1%eth0"} }},
		{"invalid custom source", func(c *RoutingConfig) { c.Rules[0].Source = []string{"192.0.2.1/33"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := clientState()
			cfg := st.Client.Routing
			cfg.Presets = []PresetRule{{Name: "netflix", Group: "ai"}}
			cfg.Lan = []LanRule{{Name: "office", Source: []string{"192.0.2.10", "2001:db8::/64"}, Outbound: "main"}}
			cfg.Rules[0].Source = []string{"192.0.2.0/24", "2001:db8::1"}
			if tc.edit != nil {
				tc.edit(cfg)
			}
			if err := st.Validate(); (err != nil) != (tc.edit != nil) {
				t.Fatalf("unexpected validation result: %v", err)
			}
		})
	}
}
