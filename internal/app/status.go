package app

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/stuinx/den/internal/cert"
	"github.com/stuinx/den/internal/state"
)

const (
	Active   = "[ ✓ ]"
	Inactive = "[ ✕ ]"
	Disabled = "[ - ]"
	Unknown  = "[ ! ]"
)

type ServiceStatus struct {
	Name  string `json:"name"`
	Badge string `json:"badge"`
}

type NodeSummary struct {
	Tag       string `json:"tag"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Primary   bool   `json:"primary"`
	DoH       bool   `json:"doh"`
}

type ServerStatus struct {
	Domain   string `json:"domain"`
	Port     int    `json:"port"`
	Users    int    `json:"users"`
	Forwards int    `json:"forwards"`
	WARP     bool   `json:"warp"`
	DoHMode  string `json:"dohMode"`
}

type ClientStatus struct {
	PrimaryTag string           `json:"primaryTag"`
	Nodes      int              `json:"nodes"`
	Groups     int              `json:"groups"`
	Rules      map[string]bool  `json:"rules"`
	Fwd0       bool             `json:"fwd0"`
	Fwd1       bool             `json:"fwd1"`
	RproxyC    bool             `json:"rproxyC"`
	WireGuard  bool             `json:"wireguard"`
	Perf       state.PerfConfig `json:"perf"`
	Adblock    bool             `json:"adblock"`
	AllowCount int              `json:"allowCount"`
	BlockCount int              `json:"blockCount"`
}

type StatusReport struct {
	Hostname   string          `json:"hostname"`
	Role       string          `json:"role"`
	Version    string          `json:"version"`
	OS         string          `json:"os"`
	Kernel     string          `json:"kernel"`
	Arch       string          `json:"arch"`
	IPv6       bool            `json:"ipv6"`
	Services   []ServiceStatus `json:"services"`
	SSLExpiry  *time.Time      `json:"sslExpiry,omitempty"`
	SSLStatus  string          `json:"sslStatus"`
	Server     *ServerStatus   `json:"server,omitempty"`
	Client     *ClientStatus   `json:"client,omitempty"`
	DDNS       bool            `json:"ddns"`
	AutoUpdate bool            `json:"autoUpdate"`
	UI         bool            `json:"ui"`
}

func nodeSummaries(st *state.State) []NodeSummary {
	redact := publicText(st)
	list := make([]NodeSummary, 0, len(st.Client.Nodes))
	for _, n := range st.Client.Nodes {
		protocol, transport := n.Protocol, n.Transport
		if protocol == "" {
			protocol = "vless"
		}
		if transport == "" {
			if protocol == "vmess" {
				transport = "ws"
			} else {
				transport = "xhttp"
			}
		}
		list = append(list, NodeSummary{Tag: redact(n.Tag), Host: redact(n.Domain), Port: n.Port,
			Protocol: redact(protocol), Transport: redact(transport), Primary: n.Tag == st.Client.PrimaryTag, DoH: n.HasDoH})
	}
	return list
}

func (a *App) Status(ctx context.Context) (*StatusReport, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	redact := publicText(st)
	host, _ := os.Hostname()
	report := &StatusReport{Hostname: redact(host), Role: st.Role, Version: redact(a.Version), OS: runtime.GOOS, Arch: runtime.GOARCH,
		Kernel: redact(kernel(ctx)), IPv6: st.IPv6, SSLStatus: Disabled,
		DDNS: st.DDNS != nil && st.DDNS.Enabled, AutoUpdate: st.AutoUpdate != nil && st.AutoUpdate.Enabled,
		UI: st.UI != nil && st.UI.Enabled}
	if cfg, err := certConfig(st); err == nil {
		chain, _ := a.certPaths(*cfg)
		if _, err := os.Stat(chain); !os.IsNotExist(err) {
			report.SSLStatus = Unknown
			if info, err := cert.ReadLeaf(chain); err == nil {
				report.SSLExpiry, report.SSLStatus = &info.NotAfter, Inactive
				now := time.Now()
				if !now.Before(info.NotBefore) && now.Before(info.NotAfter) {
					report.SSLStatus = Active
				}
			}
		}
	}
	if s := st.Server; s != nil {
		mode := "unbound"
		if st.DNS != nil && st.DNS.Mode != "" {
			mode = st.DNS.Mode
		}
		report.Server = &ServerStatus{Domain: redact(s.Domain), Port: s.Port, Users: len(s.Users),
			Forwards: len(s.Forwards), WARP: s.Warp != nil && s.Warp.Enabled, DoHMode: mode}
	}
	if c := st.Client; c != nil {
		client := &ClientStatus{PrimaryTag: redact(c.PrimaryTag), Nodes: len(c.Nodes), Rules: make(map[string]bool),
			Fwd0: c.Fwd0 != nil && c.Fwd0.Enabled, Fwd1: c.Fwd1 != nil && c.Fwd1.Enabled,
			RproxyC: c.RproxyC != nil && c.RproxyC.Enabled, WireGuard: c.WireGuard != nil && c.WireGuard.Enabled,
			Adblock: c.Adblock != nil && c.Adblock.Enabled}
		if c.Adblock != nil {
			client.AllowCount, client.BlockCount = len(c.Adblock.Allow), len(c.Adblock.Block)
		}
		if c.Perf != nil {
			client.Perf = *c.Perf
			client.Perf.CAKEBandwidth = redact(client.Perf.CAKEBandwidth)
		}
		if c.Routing != nil {
			client.Groups = len(c.Routing.Groups)
		}
		for _, name := range []string{"cn-nft.cache", "geoip-lite.dat", "geosite-lite.dat", "direct-list.txt", "adblock-list.txt"} {
			info, err := os.Stat(filepath.Join(a.options().RulesDir, name))
			client.Rules[name] = err == nil && info.Mode().IsRegular()
		}
		report.Client = client
	}
	report.Services = a.serviceStatus(ctx, st, report)
	return report, nil
}

func (a *App) serviceStatus(ctx context.Context, st *state.State, report *StatusReport) []ServiceStatus {
	type service struct {
		unit    string
		label   string
		enabled bool
	}
	var choices []service
	switch st.Role {
	case "server":
		choices = []service{{"den-xray.service", "Xray", true}, {"nginx.service", "Nginx", true},
			{"den-doh-bridge.service", "DoH 桥", true}, {"unbound.service", "递归 DNS", report.Server.DoHMode == "unbound"}}
	case "client":
		choices = []service{{"den-nft.service", "防火墙", true}, {"den-xray.service", "Xray", true},
			{"den-mosdns.service", "mosdns", true}, {"den-tproxy.service", "透明代理", true},
			{"den-wg.service", "WireGuard", report.Client.WireGuard}}
	}
	update := "den-autoupdate.timer"
	if st.Role == "server" {
		update = "den-autoupdate-binary.timer"
	}
	choices = append(choices, service{"den-ddns.timer", "动态 DNS", report.DDNS},
		service{update, "自动更新", report.AutoUpdate}, service{"den-ui.service", "Web UI", report.UI})
	check, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
	defer cancel()
	statuses := make([]ServiceStatus, len(choices))
	var wg sync.WaitGroup
	for i, item := range choices {
		statuses[i] = ServiceStatus{Name: item.label, Badge: Disabled}
		if !item.enabled {
			continue
		}
		statuses[i].Badge = Unknown
		if a.Runner != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				active, err := a.Runner.IsActive(check, item.unit)
				if err == nil {
					statuses[i].Badge = Inactive
					if active {
						statuses[i].Badge = Active
					}
				}
			}()
		}
	}
	wg.Wait()
	return statuses
}

func kernel(ctx context.Context) string {
	if version, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		return strings.TrimSpace(string(version))
	}
	probe, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	if version, err := exec.CommandContext(probe, "uname", "-r").Output(); err == nil {
		return strings.TrimSpace(string(version))
	}
	return "unknown"
}

type DNSOverview struct {
	Mode      string   `json:"mode"`
	Adblock   bool     `json:"adblock"`
	Allow     []string `json:"allow"`
	Block     []string `json:"block"`
	Upstreams int      `json:"upstreams"`
}

func (a *App) DNSOverview(context.Context) (DNSOverview, error) {
	st, err := a.load()
	if err != nil {
		return DNSOverview{}, err
	}
	info := DNSOverview{Mode: "unbound", Allow: []string{}, Block: []string{}}
	if st.Server != nil {
		if st.DNS != nil && st.DNS.Mode == "upstream" {
			info.Mode, info.Upstreams = "upstream", len(st.DNS.Upstreams)
		}
		return info, nil
	}
	if st.Client == nil {
		return info, nil
	}
	info.Mode, info.Upstreams = "fallback", len(st.Client.ChinaDNS)
	if info.Upstreams == 0 {
		info.Upstreams = 2
	}
	for _, node := range st.Client.Nodes {
		if node.HasDoH {
			info.Mode = "node"
			break
		}
	}
	if cfg := st.Client.Adblock; cfg != nil {
		info.Adblock = cfg.Enabled
		mask := publicText(st)
		for _, domain := range cfg.Allow {
			info.Allow = append(info.Allow, mask(domain))
		}
		for _, domain := range cfg.Block {
			info.Block = append(info.Block, mask(domain))
		}
	}
	return info, nil
}

func (a *App) CertificateSummary(context.Context) (*cert.Info, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	cfg, err := certConfig(st)
	if err != nil {
		return nil, nil
	}
	path, _ := a.certPaths(*cfg)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, nil
	}
	info, err := cert.ReadLeaf(path)
	if err != nil {
		return nil, err
	}
	mask := publicText(st)
	info.Subject = mask(info.Subject)
	for i := range info.DNSNames {
		info.DNSNames[i] = mask(info.DNSNames[i])
	}
	return info, nil
}

func (a *App) DNSLogSettings() (string, func(string) string, error) {
	st, err := a.load()
	if err != nil {
		return "", nil, err
	}
	opts := a.options()
	path := opts.DNSLogPath
	if path == "" {
		path = filepath.Join(opts.EtcDir, "mosdns.log")
	}
	return path, publicText(st), nil
}

func (a *App) UITLSPaths() (string, string, error) {
	st, err := a.load()
	if err != nil {
		return "", "", err
	}
	cfg, err := certConfig(st)
	if err != nil {
		cfg = &state.CertConfig{}
	}
	chain, key := a.certPaths(*cfg)
	return chain, key, nil
}
