package render

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
)

const uuid = "97283309-0ab9-4f18-840c-6989ed992039"

func serverFixture() *state.State {
	return &state.State{SchemaVersion: 2, Role: "server", IPv6: true, Server: &state.ServerConfig{
		Domain: "server.example", Port: 443, Path: "/tunnel", Users: []state.User{{ID: "one", UUID: uuid}},
	}}
}

func clientFixture() *state.State {
	return &state.State{SchemaVersion: 2, Role: "client", Client: &state.ClientConfig{
		LanInterface: "eth0", LanCIDR: "192.168.1.1/24", ChinaDNS: []string{"223.5.5.5"},
	}}
}

func targetMap(t *testing.T, items []txn.Target) map[string]txn.Target {
	t.Helper()
	targets := make(map[string]txn.Target)
	for _, item := range items {
		name := filepath.Base(item.Path)
		if _, found := targets[name]; found || !filepath.IsAbs(item.Path) || len(item.Content) == 0 {
			t.Fatalf("invalid or duplicate target %s", name)
		}
		targets[name] = item
	}
	return targets
}

func includes(t *testing.T, content []byte, fragments ...string) {
	t.Helper()
	for _, fragment := range fragments {
		if !strings.Contains(string(content), fragment) {
			t.Errorf("rendered target is missing expected syntax %q", fragment)
		}
	}
}

func TestServerRender(t *testing.T) {
	st := serverFixture()
	paths, err := RenderServer(st, Options{RunDir: "/run/custom"})
	if err != nil {
		t.Fatal(err)
	}
	targets := targetMap(t, paths)
	if len(targets) != 6 || targets["xray-server.json"].Mode != 0600 || targets["nginx-den.conf"].Mode != 0644 {
		t.Fatalf("wrong server target count or modes")
	}
	for name, file := range targets {
		if strings.Contains(name, "mosdns") || strings.Contains(string(file.Content), "geoip") || strings.Contains(string(file.Content), "geosite") {
			t.Fatalf("unexpected client rules in server target %s", name)
		}
	}
	includes(t, targets["xray-server.json"].Content, `"listen": "/run/custom/xray-xhttp.sock,0666"`, `"protocol": "vless"`, `"network": "xhttp"`)
	var xray map[string]json.RawMessage
	if err := json.Unmarshal(targets["xray-server.json"].Content, &xray); err != nil || xray["routing"] != nil {
		t.Fatal("default server routing must be absent")
	}
	includes(t, targets["nginx-den.conf"].Content, "listen 443 ssl;", "listen [::]:443 ssl;", "http2 on;",
		"grpc_pass grpc://unix:/run/custom/xray-xhttp.sock;", "location = /dq", "proxy_pass http://127.0.0.1:1053", "root /var/www/den")
	includes(t, targets["den-xray.service"].Content, "RuntimeDirectory=custom\nRuntimeDirectoryMode=0755\n")
	includes(t, targets["unbound-den.conf"].Content, "interface: 127.0.0.1", "port: 5353", "qname-minimisation: yes", "prefetch: yes")
	includes(t, targets["den-doh-bridge.service"].Content, "127.0.0.1:5353", "Requires=unbound.service")
}

func TestServerFeatures(t *testing.T) {
	st := serverFixture()
	st.IPv6 = false
	st.DNS = &state.DNSConfig{Mode: "upstream", Upstreams: []string{"[2001:4860:4860::8888]:53"}, DoHPath: "/dns-query"}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	st.Server.Warp = &state.WarpConfig{Enabled: true, PrivateKey: key, PublicKey: key, Address: []string{"192.0.2.2/32"}, Endpoint: "192.0.2.10:2408"}
	st.Server.Forwards = []state.ForwardRule{{ListenPort: 8443, TargetHost: "192.0.2.30", TargetPort: 443, Proto: "tcp,udp"}}
	st.Server.Cert = state.CertConfig{CertFile: "/etc/den/ssl/fullchain.pem", KeyFile: "/etc/den/ssl/privkey.pem", TokenFile: "/etc/den/ssl/cf-token"}
	st.DDNS = &state.DDNSConfig{Enabled: true, Domain: "server.example", IntervalMin: 8}
	st.AutoUpdate = &state.AutoUpdateConfig{Enabled: true, BinaryCron: "20 04 * * 0"}
	files, err := RenderServer(st, Options{})
	if err != nil {
		t.Fatal(err)
	}
	targets := targetMap(t, files)
	if _, ok := targets["unbound-den.conf"]; ok || strings.Contains(string(targets["nginx-den.conf"].Content), "[::]:") {
		t.Fatal("unexpected Unbound output or IPv6 listener")
	}
	includes(t, targets["nginx-den.conf"].Content, "listen 443 ssl;", "http2 on;")
	includes(t, targets["xray-server.json"].Content, `"protocol": "wireguard"`, `"outboundTag": "warp"`, `"protocol": "dokodemo-door"`)
	includes(t, targets["den-doh-bridge.service"].Content, "--upstream [2001:4860:4860::8888]:53 --path /dns-query")
	includes(t, targets["den-ddns.timer"].Content, "OnUnitActiveSec=8min")
	includes(t, targets["den-autoupdate-binary.timer"].Content, "OnCalendar=Sun *-*-* 4:20:00")
	includes(t, targets["den-autoupdate-binary.service"].Content, "ExecStart=/usr/local/bin/den update")
	includes(t, targets["den-cert-renew.service"].Content, "ExecStart=/usr/local/bin/den cert renew --state /etc/den/state.json")
	includes(t, targets["den-cert-renew.timer"].Content, "OnCalendar=daily")
}

func TestClientDefault(t *testing.T) {
	files, err := RenderClient(clientFixture(), nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	targets := targetMap(t, files)
	if strings.Contains(string(targets["den-xray.service"].Content), "RuntimeDirectoryMode=") {
		t.Fatal("client Xray unit must not configure the server runtime directory mode")
	}
	includes(t, targets["xray-client.json"].Content, `"port": 12345`, `"port": 10808`, `"outboundTag": "block"`, "ext:geoip-lite.dat:private")
	includes(t, targets["mosdns-client.yaml"].Content, `listen: "192.168.1.1:53"`, `socks5: "127.0.0.1:10808"`,
		"qname $direct_list", "!qname $direct_list", "exec: reject 2", "matches: qtype 28")
	nft := targets["nft-den.conf"]
	includes(t, nft.Content, "table inet den {", "chain dns_redirect", "chain dns_policy", "chain forward_guard",
		"th dport 853 counter drop", "ip daddr @doh4",
		"meta l4proto { tcp, udp } tproxy ip to :12345 meta mark set 0x1 accept", "output_guard")
	if strings.Contains(string(nft.Content), "set cn6") || strings.Contains(string(nft.Content), "flowtable") {
		t.Fatal("unexpected IPv6 or flowtable rule")
	}
	for _, name := range []string{"xray-client.json", "mosdns-client.yaml", "nft-den.conf"} {
		if targets[name].Mode != 0600 {
			t.Errorf("%s did not use 0600", name)
		}
	}
	if targets["tproxy-route.sh"].Mode != 0755 {
		t.Error("route script is not executable")
	}
}

func TestClientDNSListen(t *testing.T) {
	for _, tc := range []struct {
		name, cidr, lanIP, listen, want string
	}{
		{"network fallback", "10.0.0.0/24", "", "", "0.0.0.0"},
		{"host prefix", "10.0.0.5/32", "", "", "10.0.0.5"},
		{"interface address", "10.0.0.0/24", "10.0.0.5", "", "10.0.0.5"},
		{"explicit override", "10.0.0.0/24", "10.0.0.5", "10.0.0.6:53", "10.0.0.6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := clientFixture()
			st.Client.LanCIDR = tc.cidr
			st.DNS = &state.DNSConfig{Listen: tc.listen}
			files, err := RenderClient(st, nil, Options{LanIP: tc.lanIP})
			if err != nil {
				t.Fatal(err)
			}
			targets := targetMap(t, files)
			if count := strings.Count(string(targets["mosdns-client.yaml"].Content), `listen: "`+tc.want+`:53"`); count != 2 {
				t.Errorf("found %d matching DNS listeners, want TCP and UDP", count)
			}
			if tc.want == "0.0.0.0" {
				includes(t, targets["nft-den.conf"].Content, "th dport 53 redirect to :53")
			} else {
				includes(t, targets["nft-den.conf"].Content, "th dport 53 dnat ip to "+tc.want+":53")
			}
		})
	}
}

func TestClientFeatures(t *testing.T) {
	st := clientFixture()
	st.IPv6 = true
	st.AutoUpdate = &state.AutoUpdateConfig{Enabled: true, BinaryCron: "@daily"}
	c := st.Client
	c.PrimaryTag = "main"
	c.Nodes = []state.NodeConfig{
		{Tag: "main", Domain: "main.example", Port: 443, UUID: uuid, Protocol: "vless", Transport: "tcp", TLS: true},
		{Tag: "other", Domain: "other.example", Port: 443, UUID: uuid, Protocol: "vmess", Transport: "ws", Path: "/ws", TLS: true, HasDoH: true},
	}
	c.Routing = &state.RoutingConfig{Groups: []state.PolicyGroup{{Tag: "stream", Nodes: []string{"main", "other"}}},
		Rules: []state.RoutingRule{{Domain: []string{"geosite:streaming"}, Group: "stream"}}}
	c.Fwd0 = &state.FwdConfig{Enabled: true, Users: []state.User{{ID: "one", UUID: uuid}}}
	c.Fwd1 = &state.FwdConfig{Enabled: true, Transport: "tcp", Users: []state.User{{ID: "one", UUID: uuid}}}
	c.RproxyC = &state.RproxyConfig{Enabled: true, ServerHost: "relay.example", ServerPort: 443, UUID: uuid, Security: "tls",
		Mappings: []state.RproxyMapping{{Name: "home", Tag: "home", ExtPort: 18443, TargetHost: "127.0.0.1", TargetPort: 18443}}}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	c.WireGuard = &state.WireGuardConfig{Enabled: true, PrivateKey: key, ListenPort: 51820, SubnetCIDR: "10.10.0.1/24",
		Peers: []state.WGPeer{{Name: "peer", Address: "10.10.0.2/32", PublicKey: key}}}
	c.Perf = &state.PerfConfig{CNDirect: true, Flowtable: true, CAKE: true, CAKEBandwidth: "100mbit"}
	c.Adblock = &state.AdblockConfig{Enabled: true, Allow: []string{"allow.example"}, Block: []string{"block.example"}}
	cache := []byte("# sha256=" + strings.Repeat("a", 64) + " ipv6=true\n" +
		"set cn4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 }; }\n" +
		"set cn6 { type ipv6_addr; flags interval; elements = { 2001:db8::/32 }; }\n")
	files, err := RenderClient(st, cache, Options{})
	if err != nil {
		t.Fatal(err)
	}
	targets := targetMap(t, files)
	includes(t, targets["den-autoupdate.service"].Content, "ExecStart=/usr/local/bin/den rules update --state /etc/den/state.json --rules-dir /etc/den/rules")
	includes(t, targets["den-autoupdate-binary.service"].Content, "ExecStart=/usr/local/bin/den update")
	includes(t, targets["xray-client.json"].Content, "observatory", "leastPing", "ext:geosite-lite.dat:streaming",
		`"port": 18443`, `"port": 18444`, `"protocol": "vmess"`, `"fingerprint": "ios"`, `"redirect": "127.0.0.1:18443"`)
	mosdns := targets["mosdns-client.yaml"].Content
	includes(t, mosdns, "https://other.example:443/dq", "'!qname $adblock_allow'", "adblock-list.txt", `listen: "[::]:53"`)
	if strings.Contains(string(mosdns), "socks5:") {
		t.Fatal("standard DoH should go directly to the server")
	}
	includes(t, targets["nft-den.conf"].Content, "192.0.2.0/24", "2001:db8::/32", "ip daddr @cn4 return", "ip6 daddr @cn6 return", "flowtable den_ft",
		"meta l4proto { tcp, udp } tproxy ip6 to [::1]:12345 meta mark set 0x1 accept")
	includes(t, targets["tproxy-route.sh"].Content, "cake bandwidth 100mbit", "-6 route replace local ::/0")
	includes(t, targets["wg0.conf"].Content, "AllowedIPs = 10.10.0.2/32")
	if targets["wg0.conf"].Mode != 0600 {
		t.Fatal("WireGuard private key file must be 0600")
	}
}

func TestRenderRejectsInjectionAndConflicts(t *testing.T) {
	st := serverFixture()
	st.Server.Path = "/tunnel;include"
	if _, err := RenderServer(st, Options{}); err == nil {
		t.Fatal("accepted unsafe nginx path")
	}
	client := clientFixture()
	bad := []byte("# sha256=" + strings.Repeat("a", 64) + " ipv6=false\nset cn4 { type ipv4_addr; flags interval; elements = { 1.1.1.1;delete table inet den }; }\n")
	if _, err := RenderClient(client, bad, Options{}); err == nil {
		t.Fatal("accepted injected nft syntax")
	}
	client.Client.Fwd0 = &state.FwdConfig{Enabled: true}
	client.Client.Fwd1 = &state.FwdConfig{Enabled: true, ListenPort: 18443}
	if _, err := RenderClient(client, nil, Options{}); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatal("default and explicit FWD ports should conflict")
	}
}

func TestRproxyVLESSReverse(t *testing.T) {
	for _, tc := range []struct {
		name, host, security, sni, wantSecurity, wantSNI string
	}{
		{"tls", "relay.example", "tls", "reverse.example", "tls", "reverse.example"},
		{"default", "relay.example", "", "", "tls", "relay.example"},
		{"none", "192.168.1.3", "none", "reverse.example", "none", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := clientFixture()
			st.Client.RproxyC = &state.RproxyConfig{
				Enabled: true, ServerHost: tc.host, ServerPort: 443, UUID: uuid, Security: tc.security, SNI: tc.sni,
				Mappings: []state.RproxyMapping{{Name: "home", Tag: "custom", ExtPort: 18443, Proto: "tcp,udp",
					TargetHost: "192.168.1.2", TargetPort: 8443}},
			}
			files, err := RenderClient(st, nil, Options{})
			if err != nil {
				t.Fatal(err)
			}
			var config struct {
				Reverse   json.RawMessage
				Outbounds []map[string]any
				Routing   struct{ Rules []map[string]any }
			}
			if err := json.Unmarshal(targetMap(t, files)["xray-client.json"].Content, &config); err != nil {
				t.Fatal("cannot decode rendered Xray configuration")
			}
			if config.Reverse != nil {
				t.Fatal("legacy top-level reverse configuration is present")
			}
			outbounds := make(map[string]map[string]any)
			for _, outbound := range config.Outbounds {
				tag, _ := outbound["tag"].(string)
				outbounds[tag] = outbound
			}
			stream := map[string]any{"network": "tcp", "security": tc.wantSecurity, "sockopt": map[string]any{
				"mark": float64(2), "tcpNoDelay": true, "tcpKeepAliveInterval": float64(15), "tcpKeepAliveIdle": float64(60),
			}}
			if tc.wantSNI != "" {
				stream["tlsSettings"] = map[string]any{"serverName": tc.wantSNI, "fingerprint": "ios"}
			}
			wantBridge := map[string]any{
				"tag": "rproxy-bridge", "protocol": "vless", "streamSettings": stream,
				"settings": map[string]any{"address": tc.host, "port": float64(443), "id": uuid,
					"encryption": "none", "reverse": map[string]any{"tag": "bridge"}},
			}
			if !reflect.DeepEqual(outbounds["rproxy-bridge"], wantBridge) {
				t.Fatal("VLESS reverse outbound differs from expected configuration")
			}
			wantMapping := map[string]any{
				"tag": "rproxy-map-home", "protocol": "freedom",
				"streamSettings": map[string]any{"sockopt": map[string]any{"mark": float64(2)}},
				"settings":       map[string]any{"redirect": "192.168.1.2:8443", "finalRules": []any{map[string]any{"action": "allow"}}},
			}
			if !reflect.DeepEqual(outbounds["rproxy-map-home"], wantMapping) {
				t.Fatal("freedom mapping outbound differs from expected configuration")
			}
			wantRules := []map[string]any{
				{"type": "field", "inboundTag": []any{"bridge"}, "ip": []any{"127.0.0.1"}, "port": "18443",
					"network": "tcp,udp", "outboundTag": "rproxy-map-home"},
				{"type": "field", "inboundTag": []any{"bridge"}, "outboundTag": "block"},
			}
			if len(config.Routing.Rules) < len(wantRules) || !reflect.DeepEqual(config.Routing.Rules[:len(wantRules)], wantRules) {
				t.Fatal("reverse mapping and block fallback must precede the general routing rules")
			}
		})
	}
}

func TestLayeredRoutingOrderAndCNDirectExceptions(t *testing.T) {
	st := clientFixture()
	st.IPv6 = true
	c := st.Client
	c.PrimaryTag = "main"
	c.Nodes = []state.NodeConfig{{Tag: "main", Domain: "relay.example", Port: 443, UUID: uuid, Transport: "tcp"}}
	c.RproxyC = &state.RproxyConfig{Enabled: true, ServerHost: "relay.example", ServerPort: 443, UUID: uuid}
	c.Fwd0 = &state.FwdConfig{Enabled: true, Users: []state.User{{ID: "main", UUID: uuid}}}
	c.Perf = &state.PerfConfig{CNDirect: true}
	c.Routing = &state.RoutingConfig{
		Rules: []state.RoutingRule{
			{Source: []string{"192.168.1.12", "2001:db8:1::8/64"}, Domain: []string{"full:test.example"}, IP: []string{"203.0.113.0/24"}, Outbound: "block"},
			{Source: []string{"192.168.1.13"}, Outbound: "direct"},
		},
		Presets: []state.PresetRule{{Name: "netflix", Outbound: "proxy"}},
		Lan: []state.LanRule{
			{Name: "media", Source: []string{"192.168.1.14", "192.168.1.128/25", "2001:db8:2::8"}, Outbound: "main"},
			{Name: "work", Source: []string{"192.168.1.15"}, Outbound: "direct"},
		},
	}
	cache := []byte("# sha256=" + strings.Repeat("a", 64) + " ipv6=true\n" +
		"set cn4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 }; }\n" +
		"set cn6 { type ipv6_addr; flags interval; elements = { 2001:db8::/32 }; }\n")
	files, err := RenderClient(st, cache, Options{})
	if err != nil {
		t.Fatal(err)
	}
	targets := targetMap(t, files)
	var cfg struct {
		Routing struct{ Rules []map[string]any }
	}
	if err := json.Unmarshal(targets["xray-client.json"].Content, &cfg); err != nil {
		t.Fatal(err)
	}
	got := cfg.Routing.Rules
	want := []map[string]any{
		{"inboundTag": []any{"bridge"}, "outboundTag": "block"},
		{"inboundTag": []any{"socks-dns"}},
		{"inboundTag": []any{"fwd0"}},
		{"source": []any{"192.168.1.12", "2001:db8:1::8/64"}, "domain": []any{"full:test.example"}, "ip": []any{"203.0.113.0/24"}, "outboundTag": "block"},
		{"source": []any{"192.168.1.13"}, "network": "tcp,udp", "outboundTag": "direct"},
		{"domain": []any{"ext:geosite-lite.dat:netflix"}, "outboundTag": "den-node-0-main"},
		{"ip": []any{"ext:geoip-lite.dat:netflix"}, "outboundTag": "den-node-0-main"},
		{"source": []any{"192.168.1.14", "192.168.1.128/25", "2001:db8:2::8"}, "ip": []any{"ext:geoip-lite.dat:private"}, "outboundTag": "direct"},
		{"source": []any{"192.168.1.14", "192.168.1.128/25", "2001:db8:2::8"}, "network": "tcp,udp", "outboundTag": "den-node-0-main"},
		{"source": []any{"192.168.1.15"}, "network": "tcp,udp", "outboundTag": "direct"},
		{"ip": []any{"ext:geoip-lite.dat:private"}, "outboundTag": "direct"},
		{"domain": []any{"ext:geosite-lite.dat:cn"}, "outboundTag": "direct"},
		{"ip": []any{"ext:geoip-lite.dat:cn"}, "outboundTag": "direct"},
		{"network": "tcp,udp", "outboundTag": "den-node-0-main"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d routes, want %d", len(got), len(want))
	}
	for i, route := range want {
		for key, value := range route {
			if !reflect.DeepEqual(got[i][key], value) {
				t.Errorf("rule %d field %s = %v, want %v", i, key, got[i][key], value)
			}
		}
	}
	nft := string(targets["nft-den.conf"].Content)
	for _, family := range []struct {
		name, cn, proxy string
		sources         []string
	}{
		{"ip", "cn4", ":12345", []string{"192.168.1.12", "192.168.1.14", "192.168.1.128/25"}},
		{"ip6", "cn6", "[::1]:12345", []string{"2001:db8:1::/64", "2001:db8:2::8"}},
	} {
		bypass := strings.Index(nft, family.name+" daddr @"+family.cn+" return")
		for _, source := range family.sources {
			line := family.name + " saddr " + source + " " + family.name + " daddr @" + family.cn +
				" meta l4proto { tcp, udp } tproxy " + family.name + " to " + family.proxy + " meta mark set 0x1 accept"
			if i := strings.Index(nft, line); i < 0 || i >= bypass {
				t.Errorf("missing source exception before CN bypass: %s", source)
			}
		}
	}
	if strings.Contains(nft, "ip saddr 192.168.1.13 ") || strings.Contains(nft, "ip saddr 192.168.1.15 ") {
		t.Fatal("direct sources should not bypass CN direct")
	}
}
