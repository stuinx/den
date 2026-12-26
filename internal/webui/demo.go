package webui

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stuinx/den/internal/app"
	"github.com/stuinx/den/internal/cert"
	"github.com/stuinx/den/internal/speedtest"
	"github.com/stuinx/den/internal/state"
)

type demoStore struct {
	mu      sync.Mutex
	report  app.StatusReport
	nodes   []app.NodeSummary
	routing state.RoutingConfig
	dns     app.DNSOverview
	forward []state.ForwardRule
	cert    cert.Info
	logs    []DNSLog
}

func NewDemoHandler() http.Handler {
	now := time.Now().UTC()
	expiry := now.AddDate(0, 5, 0)
	d := &demoStore{
		report: app.StatusReport{Hostname: "den-client-kvm", Role: "client", Version: "2.0.0-dev", OS: "Debian 13",
			Kernel: "6.12.57", Arch: "amd64", IPv6: true, UI: true, DDNS: true, AutoUpdate: true,
			SSLExpiry: &expiry, SSLStatus: app.Active, Client: &app.ClientStatus{
				PrimaryTag: "tokyo", Nodes: 4, Groups: 3, Fwd0: true, Fwd1: true, RproxyC: true, WireGuard: true,
				Adblock: true, AllowCount: 2, BlockCount: 2,
				Perf:  state.PerfConfig{CNDirect: true, Flowtable: true, CAKE: true, CAKEBandwidth: "500mbit"},
				Rules: map[string]bool{"cn-nft.cache": true, "geoip-lite.dat": true, "geosite-lite.dat": true, "direct-list.txt": true, "adblock-list.txt": true},
			}, Services: []app.ServiceStatus{
				{Name: "Xray", Badge: app.Active}, {Name: "mosdns", Badge: app.Active},
				{Name: "防火墙", Badge: app.Active}, {Name: "透明代理", Badge: app.Active},
				{Name: "WireGuard", Badge: app.Active}, {Name: "动态 DNS", Badge: app.Active},
				{Name: "自动更新", Badge: app.Active}, {Name: "Web UI", Badge: app.Active},
			}},
		nodes: []app.NodeSummary{
			{Tag: "tokyo", Host: "tyo.node.example", Port: 443, Protocol: "vless", Transport: "xhttp", Primary: true, DoH: true},
			{Tag: "singapore", Host: "sin.node.example", Port: 443, Protocol: "vless", Transport: "xhttp", DoH: true},
			{Tag: "los-angeles", Host: "lax.node.example", Port: 8443, Protocol: "vless", Transport: "tcp", DoH: true},
			{Tag: "frankfurt", Host: "fra.node.example", Port: 443, Protocol: "vmess", Transport: "ws"},
		},
		routing: state.RoutingConfig{Groups: []state.PolicyGroup{
			{Tag: "ai", Strategy: "leastPing", Nodes: []string{"tokyo", "los-angeles"}},
			{Tag: "streaming", Strategy: "leastPing", Nodes: []string{"tokyo", "singapore", "frankfurt"}},
			{Tag: "cn-direct", Strategy: "direct"},
		}, Rules: []state.RoutingRule{
			{Domain: []string{"geosite:openai"}, Group: "ai"},
			{Domain: []string{"geosite:netflix", "geosite:youtube"}, Group: "streaming"},
			{IP: []string{"geoip:cn"}, Outbound: "direct"},
		}},
		dns: app.DNSOverview{Mode: "node", Adblock: true, Upstreams: 2,
			Allow: []string{"updates.example.net", "portal.example.net"}, Block: []string{"ads.example.com", "metrics.example.org"}},
		cert: cert.Info{Subject: "CN=home.example.net", DNSNames: []string{"home.example.net", "lan.example.net"},
			NotBefore: now.AddDate(0, -1, 0), NotAfter: expiry},
		logs: []DNSLog{
			{Time: now.Add(-31 * time.Second), Domain: "portal.example.net", Type: "A", Result: "ok"},
			{Time: now.Add(-25 * time.Second), Domain: "ads.example.com", Type: "A", Result: "blocked", Blocked: true},
			{Time: now.Add(-19 * time.Second), Domain: "docs.example.org", Type: "HTTPS", Result: "ok"},
			{Time: now.Add(-13 * time.Second), Domain: "metrics.example.org", Type: "AAAA", Result: "blocked", Blocked: true},
			{Time: now.Add(-9 * time.Second), Domain: "video.example.net", Type: "A", Result: "ok"},
			{Time: now.Add(-3 * time.Second), Domain: "updates.example.net", Type: "AAAA", Result: "ok"},
		},
	}
	return handler(d, d.queryLogs, &auth{}, true)
}

func (d *demoStore) Status(context.Context) (*app.StatusReport, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	report, client := d.report, *d.report.Client
	report.Services = slices.Clone(d.report.Services)
	report.Client = &client
	return &report, nil
}

func (d *demoStore) Apply(context.Context) error { return nil }

func (d *demoStore) NodeList(context.Context) ([]app.NodeSummary, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.nodes), nil
}

func (d *demoStore) NodeUse(_ context.Context, tag string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !slices.ContainsFunc(d.nodes, func(n app.NodeSummary) bool { return n.Tag == tag }) {
		return invalidInput
	}
	for i := range d.nodes {
		d.nodes[i].Primary = d.nodes[i].Tag == tag
	}
	d.report.Client.PrimaryTag = tag
	d.dns.Mode = "fallback"
	for _, node := range d.nodes {
		if node.DoH {
			d.dns.Mode = "node"
			break
		}
	}
	return nil
}

func (d *demoStore) NodeSpeedtest(_ context.Context, tag string) ([]speedtest.Result, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var result []speedtest.Result
	total := []float64{38.4, 59.1, 136.8, 212.6}
	for i, node := range d.nodes {
		if tag != "" && node.Tag != tag {
			continue
		}
		result = append(result, speedtest.Result{Tag: node.Tag, Host: node.Host, Port: node.Port,
			TCPMS: total[i] * .45, TLSMS: total[i] * .55, TotalMS: total[i], OK: true})
	}
	if len(result) == 0 {
		return nil, invalidInput
	}
	return result, nil
}

func (d *demoStore) RoutingList(context.Context) (*state.RoutingConfig, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return &state.RoutingConfig{Groups: slices.Clone(d.routing.Groups), Rules: slices.Clone(d.routing.Rules)}, nil
}

func (d *demoStore) RoutingRuleAdd(_ context.Context, rule state.RoutingRule) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	fixture := &state.State{SchemaVersion: 2, Role: "client", Client: &state.ClientConfig{
		LanInterface: "eth0", LanCIDR: "192.0.2.1/24", PrimaryTag: d.report.Client.PrimaryTag,
		Routing: &state.RoutingConfig{Rules: []state.RoutingRule{rule}},
	}}
	for _, node := range d.nodes {
		fixture.Client.Nodes = append(fixture.Client.Nodes, state.NodeConfig{
			Tag: node.Tag, Domain: node.Host, Port: node.Port,
			UUID: "00000000-0000-4000-8000-000000000000", Path: "/demo",
		})
	}
	for _, g := range d.routing.Groups {
		if g.Strategy == "direct" {
			g.Strategy = ""
		}
		fixture.Client.Routing.Groups = append(fixture.Client.Routing.Groups, g)
	}
	if fixture.Validate() != nil {
		return invalidInput
	}
	for _, value := range append(slices.Clone(rule.Domain), rule.IP...) {
		if strings.ContainsAny(value, "@$\r\n\t") {
			return invalidInput
		}
	}
	d.routing.Rules = append(d.routing.Rules, rule)
	return nil
}

func (d *demoStore) RoutingRuleDel(_ context.Context, index int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if index < 1 || index > len(d.routing.Rules) {
		return invalidInput
	}
	d.routing.Rules = slices.Delete(d.routing.Rules, index-1, index)
	return nil
}

func (d *demoStore) DNSOverview(context.Context) (app.DNSOverview, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg := d.dns
	cfg.Allow, cfg.Block = slices.Clone(cfg.Allow), slices.Clone(cfg.Block)
	return cfg, nil
}

func (d *demoStore) AdblockSet(_ context.Context, enabled bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dns.Adblock, d.report.Client.Adblock = enabled, enabled
	return nil
}

func (d *demoStore) AdblockAllow(_ context.Context, domain string, add bool) error {
	return d.setDomain(domain, add, true)
}

func (d *demoStore) AdblockBlock(_ context.Context, domain string, add bool) error {
	return d.setDomain(domain, add, false)
}

func (d *demoStore) setDomain(domain string, add, allow bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	items, other := &d.dns.Block, d.dns.Allow
	if allow {
		items, other = &d.dns.Allow, d.dns.Block
	}
	index := slices.Index(*items, domain)
	if (add && (index >= 0 || slices.Contains(other, domain))) || (!add && index < 0) {
		return invalidInput
	}
	if add {
		*items = append(*items, domain)
	} else {
		*items = slices.Delete(*items, index, index+1)
	}
	d.report.Client.AllowCount, d.report.Client.BlockCount = len(d.dns.Allow), len(d.dns.Block)
	return nil
}

func (d *demoStore) queryLogs(context.Context) ([]DNSLog, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	logs := slices.Clone(d.logs)
	for i := range logs {
		domain := logs[i].Domain
		blocked := d.dns.Adblock && slices.Contains(d.dns.Block, domain) && !slices.Contains(d.dns.Allow, domain)
		logs[i].Blocked, logs[i].Result = blocked, "ok"
		if blocked {
			logs[i].Result = "blocked"
		}
	}
	return logs, nil
}

func (d *demoStore) PerfSet(_ context.Context, edit func(*state.PerfConfig)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	edit(&d.report.Client.Perf)
	return nil
}

func (d *demoStore) IPv6Set(_ context.Context, enabled bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.report.IPv6 = enabled
	return nil
}

func (d *demoStore) WarpSet(context.Context, func(*state.WarpConfig)) error {
	return invalidInput
}

func (d *demoStore) DDNSSet(_ context.Context, edit func(*state.DDNSConfig)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg := state.DDNSConfig{Enabled: d.report.DDNS}
	edit(&cfg)
	d.report.DDNS = cfg.Enabled
	for i := range d.report.Services {
		if d.report.Services[i].Name == "动态 DNS" {
			d.report.Services[i].Badge = demoBadge(cfg.Enabled)
		}
	}
	return nil
}

func (d *demoStore) AutoUpdateSet(_ context.Context, edit func(*state.AutoUpdateConfig)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg := state.AutoUpdateConfig{Enabled: d.report.AutoUpdate}
	edit(&cfg)
	d.report.AutoUpdate = cfg.Enabled
	for i := range d.report.Services {
		if d.report.Services[i].Name == "自动更新" {
			d.report.Services[i].Badge = demoBadge(cfg.Enabled)
		}
	}
	return nil
}

func demoBadge(enabled bool) string {
	if enabled {
		return app.Active
	}
	return app.Disabled
}

func (d *demoStore) ForwardList(context.Context) ([]state.ForwardRule, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.forward), nil
}

func (d *demoStore) ForwardAdd(_ context.Context, forward state.ForwardRule) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if forward.ListenPort <= 0 || forward.ListenPort > 65535 || forward.TargetPort <= 0 || forward.TargetPort > 65535 ||
		(net.ParseIP(forward.TargetHost) == nil && !dnsName.MatchString(forward.TargetHost)) ||
		slices.ContainsFunc(d.forward, func(f state.ForwardRule) bool {
			return f.Name == forward.Name || f.ListenPort == forward.ListenPort
		}) {
		return invalidInput
	}
	d.forward = append(d.forward, forward)
	return nil
}

func (d *demoStore) ForwardDel(_ context.Context, name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	i := slices.IndexFunc(d.forward, func(f state.ForwardRule) bool { return f.Name == name })
	if i < 0 {
		return invalidInput
	}
	d.forward = slices.Delete(d.forward, i, i+1)
	return nil
}

func (d *demoStore) CertificateSummary(context.Context) (*cert.Info, error) {
	result := d.cert
	return &result, nil
}
