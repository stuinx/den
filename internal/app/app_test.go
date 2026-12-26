package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stuinx/den/internal/cert"
	"github.com/stuinx/den/internal/render"
	"github.com/stuinx/den/internal/rules"
	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
	"github.com/stuinx/den/internal/updater"
)

const (
	nodeUUID = "01234567-89ab-4cde-8123-456789abcdef"
	token    = "test-token-in-config"
	hash     = "test-password-hash"
)

type fakeRunner struct {
	mu            sync.Mutex
	restarts      []string
	failOnce      bool
	onXrayRestart func() error
}

func (r *fakeRunner) DaemonReload(context.Context) error             { return nil }
func (r *fakeRunner) Enable(context.Context, string) error           { return nil }
func (r *fakeRunner) Disable(context.Context, string) error          { return nil }
func (r *fakeRunner) Stop(context.Context, string) error             { return nil }
func (r *fakeRunner) IsActive(context.Context, string) (bool, error) { return true, nil }
func (r *fakeRunner) Restart(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.restarts = append(r.restarts, name)
	if r.failOnce && name == "den-xray.service" {
		r.failOnce = false
		return errors.New(nodeUUID)
	}
	if name == "den-xray.service" && r.onXrayRestart != nil {
		return r.onXrayRestart()
	}
	return nil
}

func newApp(t *testing.T) (*App, *fakeRunner) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeRunner{}
	a := &App{Version: "m3-test", Runner: r, Opts: render.Options{
		EtcDir: dir + "/etc", RunDir: "/run/den", RulesDir: dir + "/rules",
		SystemdDir: dir + "/systemd", SysctlDir: dir + "/sysctl",
		NginxConfPath: dir + "/nginx.conf", NginxSiteDir: dir + "/www", UnboundConfPath: dir + "/unbound.conf",
	}, Txn: txn.Manager{StatePath: dir + "/state.json", StatePrevPath: dir + "/state.prev.json",
		TxnDir: dir + "/txn", LockPath: dir + "/txn/lock"}}
	return a, r
}

func installServer(t *testing.T, a *App) {
	t.Helper()
	if err := a.InstallServer(context.Background(), InstallServerRequest{
		Config: state.ServerConfig{Domain: "server.example", Port: 8443, Path: "/endpoint"},
	}); err != nil {
		t.Fatal(err)
	}
}

func installClient(t *testing.T, a *App) {
	t.Helper()
	if err := a.InstallClient(context.Background(), InstallClientRequest{
		Config: state.ClientConfig{LanInterface: "eth0", LanCIDR: "192.168.4.1/24"},
	}); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestInstallAndUserManagement(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	var checked bool
	a.ValidateConfig = func(_ context.Context, st *state.State, stage string, files []txn.Target) error {
		checked = true
		if _, err := state.Load(filepath.Join(stage, "state.json")); err != nil {
			return err
		}
		for _, target := range files {
			if _, err := os.Stat(filepath.Join(stage, "targets", strings.TrimPrefix(target.Path, "/"))); err != nil {
				return err
			}
		}
		return nil
	}
	installServer(t, a)
	if !checked {
		t.Fatal("configuration validator bypassed")
	}
	if err := a.UserAdd(ctx, "first user", ""); err != nil {
		t.Fatal(err)
	}
	users, err := a.UserList(ctx)
	if err != nil || len(users) != 1 || users[0] != "first user" {
		t.Fatalf("unexpected user list: %v, %v", users, err)
	}
	link, err := a.UserShow(ctx, "first user")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "vless" || u.Port() != "8443" || u.Query().Get("sni") != "server.example" ||
		u.Query().Get("path") != "/endpoint" || u.Query().Get("type") != "xhttp" || len(u.User.Username()) != 36 ||
		u.User.Username()[14] != '4' || !strings.Contains("89ab", u.User.Username()[19:20]) {
		t.Fatal("user link does not contain a standard v4 UUID and configured TLS/XHTTP parameters")
	}
	if err := a.UserDel(ctx, "first user"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.UserShow(ctx, "first user"); err == nil {
		t.Fatal("deleted user still exists")
	}
	if _, err := state.Load(a.Txn.StatePrevPath); err != nil {
		t.Fatal("transaction did not retain the previous state")
	}
}

func writeAssets(t *testing.T, dir string, alternate bool) {
	t.Helper()
	ip := byte(192)
	if alternate {
		ip = 198
	}
	ipList := rules.GeoIPList{Entries: []rules.GeoIP{
		{CountryCode: "CN", CIDRs: []rules.CIDR{{IP: []byte{ip, 0, 2, 0}, Prefix: 24}}},
		{CountryCode: "PRIVATE", CIDRs: []rules.CIDR{{IP: []byte{10, 0, 0, 0}, Prefix: 8}}},
	}}
	siteList := rules.GeoSiteList{Entries: []rules.GeoSite{
		{CountryCode: "CN", Domains: []rules.Domain{{Type: rules.RootDomain, Value: "cn.example"}}},
		{CountryCode: "CATEGORY-ADS-ALL", Domains: []rules.Domain{{Type: rules.RootDomain, Value: "ads.example"}}},
		{CountryCode: "AI", Domains: []rules.Domain{{Type: rules.RootDomain, Value: "ai.example"}}},
	}}
	data := rules.EncodeGeoIPList(ipList)
	for name, contents := range map[string][]byte{"geoip.dat": data, "geosite.dat": rules.EncodeGeoSiteList(siteList),
		"rules-manifest.json": []byte(fmt.Sprintf(`{"geoipSha256":"%x"}`, sha256.Sum256(data)))} {
		if err := state.WriteAtomic(filepath.Join(dir, name), contents, 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInstallClientPublishesMissingRulesBeforeActivation(t *testing.T) {
	names := []string{"cn-nft.cache", "geoip-lite.dat", "geosite-lite.dat"}
	for _, missing := range append([]string{"all"}, names...) {
		t.Run(missing, func(t *testing.T) {
			a, runner := newApp(t)
			dir := a.Opts.RulesDir
			writeAssets(t, dir, false)
			if missing != "all" {
				ip, site := filepath.Join(dir, "geoip.dat"), filepath.Join(dir, "geosite.dat")
				if _, err := rules.CompileCNSet(ip, filepath.Join(dir, "rules-manifest.json"), false, filepath.Join(dir, names[0])); err != nil {
					t.Fatal(err)
				}
				if _, err := rules.CompileLiteGeo(ip, site, nil, nil, dir); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(dir, missing)); err != nil {
					t.Fatal(err)
				}
			}

			a.ValidateConfig = func(_ context.Context, _ *state.State, _ string, targets []txn.Target) error {
				for i, name := range names {
					if targets[i].Path != filepath.Join(dir, name) || len(targets[i].Content) == 0 {
						t.Errorf("%s must be staged ahead of the live configs", name)
					}
					if missing == "all" || missing == name {
						if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
							t.Errorf("%s appeared in RulesDir before commit: %v", name, err)
						}
					}
				}
				return nil
			}
			started := false
			runner.onXrayRestart = func() error {
				started = true
				for _, name := range names {
					info, err := os.Stat(filepath.Join(dir, name))
					if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
						t.Errorf("%s was not published before Xray restart: %v", name, err)
						return errors.New("missing Xray rule asset")
					}
				}
				return nil
			}
			installClient(t, a)
			if !started {
				t.Fatal("install never restarted Xray")
			}
		})
	}
}

func TestApplyCompilesAndRollsBack(t *testing.T) {
	a, runner := newApp(t)
	ctx := context.Background()
	writeAssets(t, a.Opts.RulesDir, false)
	installClient(t, a)
	cache := filepath.Join(a.Opts.RulesDir, "cn-nft.cache")
	config := filepath.Join(a.Opts.EtcDir, "nft-den.conf")
	if !bytes.Contains(read(t, config), []byte("192.0.2.0/24")) {
		t.Fatal("render did not incorporate compiled cache")
	}
	if err := a.RoutingRuleAdd(ctx, state.RoutingRule{Domain: []string{"geosite:ai"}, Outbound: "direct"}); err != nil {
		t.Fatal(err)
	}
	lite := filepath.Join(a.Opts.RulesDir, "geosite-lite.dat")
	decoded, err := rules.DecodeGeoSiteList(read(t, lite))
	if err != nil || len(decoded.Entries) != 2 {
		t.Fatal("required routing tag did not enter lite assets")
	}
	original := map[string][]byte{}
	for _, path := range []string{a.Txn.StatePath, cache, config, filepath.Join(a.Opts.RulesDir, "geoip-lite.dat")} {
		original[path] = read(t, path)
	}
	writeAssets(t, a.Opts.RulesDir, true)
	runner.failOnce = true
	err = a.IPv6Set(ctx, true)
	if err == nil || !strings.Contains(err.Error(), "service activation failed: restart den-xray.service failed") ||
		strings.Contains(err.Error(), nodeUUID) {
		t.Fatal("activation did not report the failed service without exposing the runner diagnostic")
	}
	for path, want := range original {
		if !bytes.Equal(read(t, path), want) {
			t.Errorf("rollback did not restore %s", filepath.Base(path))
		}
	}
	if _, err := os.Stat(filepath.Join(a.Txn.TxnDir, "journal.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("recoverable activation failure left a journal")
	}
	a.ValidateConfig = func(context.Context, *state.State, string, []txn.Target) error { return errors.New(nodeUUID) }
	if err := a.Apply(ctx); err == nil || strings.Contains(err.Error(), nodeUUID) || !bytes.Equal(read(t, cache), original[cache]) {
		t.Fatal("validator failure modified live assets or exposed diagnostic")
	}
	a.ValidateConfig = nil
	if err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(read(t, config), []byte("198.0.2.0/24")) {
		t.Fatal("retry did not install updated rule assets")
	}
}

func TestApplyDiscoversClientLANIP(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skip("local interfaces are unavailable")
	}
	// The loopback address tests discovery without changing the host network.
	const ip = "127.0.0.1"
	const cidr = "127.0.0.0/30"
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil || prefix.Addr().String() != ip {
				continue
			}
			a, _ := newApp(t)
			st := &state.State{SchemaVersion: 2, Role: "client",
				Client: &state.ClientConfig{LanInterface: iface.Name, LanCIDR: cidr}}
			if err := state.Save(a.Txn.StatePath, st); err != nil {
				t.Fatal(err)
			}
			if err := a.Apply(context.Background()); err != nil {
				t.Fatal(err)
			}
			mosdns := read(t, filepath.Join(a.Opts.EtcDir, "mosdns-client.yaml"))
			if bytes.Count(mosdns, []byte(`listen: "127.0.0.1:53"`)) != 2 {
				t.Fatal("Apply did not bind both DNS listeners to the local interface address")
			}
			return
		}
	}
	t.Skip("no local IPv4 loopback address")
}

func TestNodeImportRoutingAndSwitches(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	writeAssets(t, a.Opts.RulesDir, false)
	installClient(t, a)
	vless := "vless://" + nodeUUID + "@one.example:443?type=xhttp&security=tls&path=%2Fdemo"
	if err := a.NodeImport(ctx, "one", vless, true, true, "override.example"); err != nil {
		t.Fatal(err)
	}
	vmess := `{"v":"2","add":"two.example","port":"8443","id":"` + nodeUUID +
		`","net":"ws","host":"dns.example","path":"/ws","tls":"tls","aid":0}`
	if err := a.NodeImport(ctx, "two", "vmess://"+base64.RawStdEncoding.EncodeToString([]byte(vmess)), false, false, ""); err != nil {
		t.Fatal(err)
	}
	st, err := a.load()
	if err != nil || st.Client.Nodes[0].HasDoH || st.Client.Nodes[0].SNI != "override.example" ||
		st.Client.Nodes[1].Protocol != "vmess" || !st.Client.Nodes[1].TLS || st.Client.Nodes[1].WSHost != "dns.example" {
		t.Fatalf("imported node configuration incorrect: %v", err)
	}
	if err := a.RoutingGroupAdd(ctx, state.PolicyGroup{Tag: "ai", Nodes: []string{"one", "two"}}); err != nil {
		t.Fatal(err)
	}
	if err := a.RoutingRuleAdd(ctx, state.RoutingRule{Domain: []string{"geosite:ai"}, Group: "ai"}); err != nil {
		t.Fatal(err)
	}
	if err := a.RoutingRuleDel(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if err := a.NodeDel(ctx, "one", "two"); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func() error{
		func() error { return a.IPv6Set(ctx, true) },
		func() error { return a.AdblockSet(ctx, true) },
		func() error { return a.AdblockAllow(ctx, "allowed.example", true) },
		func() error { return a.AdblockBlock(ctx, "blocked.example", true) },
		func() error {
			return a.PerfSet(ctx, func(cfg *state.PerfConfig) { cfg.CAKE = true; cfg.CAKEBandwidth = "100mbit" })
		},
		func() error {
			return a.UISet(ctx, func(cfg *state.UIConfig) { cfg.Enabled, cfg.PasswordHash = true, hash })
		},
		func() error {
			return a.DDNSSet(ctx, func(cfg *state.DDNSConfig) {
				cfg.Enabled, cfg.IPv4, cfg.Domain, cfg.TokenFile, cfg.Token = true, true, "ddns.example", a.Opts.EtcDir+"/token", token
			})
		},
		func() error { return a.AutoUpdateSet(ctx, func(cfg *state.AutoUpdateConfig) { cfg.Enabled = true }) },
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
	}
	report, err := a.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !report.IPv6 || !report.UI || !report.DDNS || !report.AutoUpdate || !report.Client.Adblock || !report.Client.Perf.CAKE ||
		report.Client.PrimaryTag != "two" || report.Client.Groups != 1 || report.Client.Nodes != 1 {
		t.Fatal("status did not reflect committed feature changes")
	}
	body, _ := json.Marshal(report)
	for _, secret := range []string{nodeUUID, token, hash} {
		if bytes.Contains(body, []byte(secret)) {
			t.Fatal("status exposed a credential")
		}
	}
	group, err := a.RoutingList(ctx)
	if err != nil || len(group.Rules) != 0 || len(group.Groups[0].Nodes) != 1 || group.Groups[0].Nodes[0] != "two" {
		t.Fatal("replacement node did not update routing group")
	}
}

func TestConcurrentEditsPreserveBothChanges(t *testing.T) {
	a, _ := newApp(t)
	installServer(t, a)
	ctx := context.Background()
	results := make(chan error, 2)
	go func() { results <- a.UserAdd(ctx, "one", "") }()
	go func() { results <- a.UserAdd(ctx, "two", "") }()
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	users, err := a.UserList(ctx)
	if err != nil || len(users) != 2 {
		t.Fatal("one concurrent transaction lost the other edit")
	}
}

func TestRulesUpdateCompilesReloadsAndRollsBack(t *testing.T) {
	a, runner := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	src := t.TempDir()
	writeAssets(t, src, false)
	for name, body := range map[string]string{"direct-list.txt": "domain:example.com\n", "cn.txt": "192.0.2.0/24\n"} {
		if err := state.WriteAtomic(filepath.Join(src, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"geoip.dat", "geosite.dat", "direct-list.txt", "cn.txt"}
	writeChecksums := func() {
		for _, name := range names {
			sum := sha256.Sum256(read(t, filepath.Join(src, name)))
			if err := state.WriteAtomic(filepath.Join(src, name+".sha256sum"), []byte(fmt.Sprintf("%x\n", sum)), 0644); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeChecksums()
	if _, err := a.RulesUpdate(ctx, updater.RulesOptions{OfflineDir: src}, true); err != nil {
		t.Fatal(err)
	}
	lite := filepath.Join(a.Opts.RulesDir, "geoip-lite.dat")
	if _, err := os.Stat(lite); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("no-apply unexpectedly rendered lite assets")
	}
	if err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(a.Opts.RulesDir, "geoip.dat")
	manifest := filepath.Join(a.Opts.RulesDir, "rules-manifest.json")
	previous := map[string][]byte{lite: read(t, lite), rulesPath: read(t, rulesPath), manifest: read(t, manifest)}
	writeAssets(t, src, true)
	writeChecksums()
	runner.failOnce = true
	if _, err := a.RulesUpdate(ctx, updater.RulesOptions{OfflineDir: src}, false); err == nil {
		t.Fatal("expected rule activation failure")
	}
	for path, content := range previous {
		if !bytes.Equal(read(t, path), content) {
			t.Errorf("%s was not rolled back", filepath.Base(path))
		}
	}
	if _, err := a.RulesUpdate(ctx, updater.RulesOptions{OfflineDir: src}, false); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(read(t, lite), previous[lite]) {
		t.Fatal("updated sources did not reach the lite rule assets")
	}
}

func TestRproxyManagement(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	req := RproxyEnableRequest{ServerHost: "relay.example", ServerPort: 443, UUID: nodeUUID}
	if err := a.RproxyEnable(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := a.RproxyAdd(ctx, "home", 18443, "127.0.0.1", 18443, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.RproxyAdd(ctx, "dns", 18443, "127.0.0.1", 53, "udp", ""); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, tag, proto, want string
		port                   int
	}{
		{"home", "different", "tcp", "unique", 9000},
		{"different", "home", "tcp", "unique", 9000},
		{"other", "other", "tcp,udp", "port conflict", 18443},
	} {
		err := a.RproxyAdd(ctx, tc.name, tc.port, "127.0.0.1", 80, tc.proto, tc.tag)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected %s, got %v", tc.want, err)
		}
	}
	list, err := a.RproxyList(ctx)
	if err != nil || !list.Enabled || list.SNI != req.ServerHost || list.Security != "tls" ||
		len(list.Mappings) != 2 || list.Mappings[0].Proto != "tcp" || list.Mappings[0].Tag != "home" {
		t.Fatalf("unexpected rproxy configuration: %v", err)
	}
	if err := a.RproxyDisable(ctx); err != nil {
		t.Fatal(err)
	}
	list, err = a.RproxyList(ctx)
	if err != nil || list.Enabled || len(list.Mappings) != 2 {
		t.Fatalf("disable lost mappings or left rproxy enabled: %v", err)
	}
	req.Security = "none"
	if err := a.RproxyEnable(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := a.RproxyDel(ctx, "dns"); err != nil {
		t.Fatal(err)
	}
	list, err = a.RproxyList(ctx)
	if err != nil || !list.Enabled || len(list.Mappings) != 1 || list.Security != "none" || list.SNI != "" {
		t.Fatalf("unexpected rproxy configuration after re-enable and delete: %v", err)
	}
	status, err := a.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{list, status} {
		data, err := json.Marshal(value)
		if err != nil || bytes.Contains(data, []byte(nodeUUID)) {
			t.Fatal("rproxy list or status exposed a UUID")
		}
	}
}

func forwardingCert(t *testing.T, dir string, serial int64) (string, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"home.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	chainPath, keyPath, zipPath := dir+"/fullchain.pem", dir+"/privkey.pem", dir+"/cert.zip"
	for path, block := range map[string]*pem.Block{
		chainPath: {Type: "CERTIFICATE", Bytes: der},
		keyPath:   {Type: "EC PRIVATE KEY", Bytes: private},
	} {
		if err := state.WriteAtomic(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := cert.ExportZip(chainPath, keyPath, zipPath); err != nil {
		t.Fatal(err)
	}
	return chainPath, keyPath, zipPath
}

func TestFwdManagement(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	chain, key, archive := forwardingCert(t, t.TempDir(), 1)
	req := FwdEnableRequest{Domain: "home.example", PublicHost: "public.example", PublicPort: 443, ZipPath: archive}
	for i, which := range []string{"fwd0", "fwd1"} {
		t.Run(which, func(t *testing.T) {
			if err := a.FwdEnable(ctx, which, req); err != nil {
				t.Fatal(err)
			}
			st, err := a.load()
			if err != nil {
				t.Fatal(err)
			}
			slot, err := fwdSlot(st, which)
			if err != nil || (*slot).Path != "/"+which || (*slot).ListenPort != 18443+i {
				t.Fatalf("forwarding defaults not persisted: %v", err)
			}
			base := filepath.Join(a.Opts.EtcDir, "ssl", which)
			if (*slot).Cert.CertFile != base+"-fullchain.pem" || (*slot).Cert.KeyFile != base+"-privkey.pem" {
				t.Fatal("state did not reference permanent certificate locations")
			}
			for _, file := range []struct {
				path, source string
				mode         os.FileMode
			}{
				{base + "-fullchain.pem", chain, 0644}, {base + "-privkey.pem", key, 0600},
			} {
				info, err := os.Stat(file.path)
				if err != nil || info.Mode().Perm() != file.mode || !bytes.Equal(read(t, file.path), read(t, file.source)) {
					t.Fatalf("installed certificate material or mode incorrect: %v", err)
				}
			}
			if err := a.FwdUserAdd(ctx, which, "guest", nodeUUID); err != nil {
				t.Fatal(err)
			}
			list, err := a.FwdUserList(ctx, which)
			if err != nil || strings.Join(list, ",") != "main,guest" {
				t.Fatalf("forwarding list should contain only user IDs: %v", err)
			}
			share, err := a.FwdShow(ctx, which, "guest")
			if err != nil || share.Transport != "xhttp" {
				t.Fatalf("cannot show XHTTP link: %v", err)
			}
			link, err := url.Parse(share.Link)
			if err != nil || link.Scheme != "vless" || link.User.Username() != nodeUUID || link.Host != "public.example:443" ||
				link.Query().Get("path") != "/"+which || link.Query().Get("sni") != req.Domain {
				t.Fatal("incorrect XHTTP pairing link")
			}
			if err := a.FwdSetTransport(ctx, which, "tcp"); err != nil {
				t.Fatal(err)
			}
			share, err = a.FwdShow(ctx, which, "")
			if err != nil || share.Transport != "tcp" || !strings.Contains(share.Link, "type=tcp") ||
				strings.Contains(share.Link, "path=") || !strings.HasSuffix(share.Link, "#main") {
				t.Fatal("incorrect default-user TCP pairing link")
			}
			if err := a.FwdUserDel(ctx, which, "guest"); err != nil {
				t.Fatal(err)
			}
			if _, err := a.FwdShow(ctx, which, "guest"); err == nil {
				t.Fatal("deleted user still has a pairing link")
			}
			if err := a.FwdDisable(ctx, which); err != nil {
				t.Fatal(err)
			}
			if _, err := a.FwdShow(ctx, which, ""); err == nil {
				t.Fatal("disabled entry still returns a pairing link")
			}
		})
	}
}

func TestFwdCertificateRollback(t *testing.T) {
	a, runner := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	chain, key, archive := forwardingCert(t, t.TempDir(), 1)
	req := FwdEnableRequest{Domain: "home.example", PublicHost: "public.example", PublicPort: 443, CertPath: chain, KeyPath: key, ZipPath: archive}
	if err := a.FwdEnable(ctx, "fwd0", req); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatal("ZIP and PEM options must be mutually exclusive")
	}
	req.ZipPath = ""
	if err := a.FwdEnable(ctx, "fwd0", req); err != nil {
		t.Fatal(err)
	}
	req.CertPath, req.KeyPath = "", ""
	if err := a.FwdEnable(ctx, "fwd0", req); err != nil {
		t.Fatalf("existing certificate pair was not reusable: %v", err)
	}
	_, _, req.ZipPath = forwardingCert(t, t.TempDir(), 2)
	req.Transport = "tcp"
	base := filepath.Join(a.Opts.EtcDir, "ssl", "fwd0")
	files := []string{a.Txn.StatePath, filepath.Join(a.Opts.EtcDir, "xray-client.json"), base + "-fullchain.pem", base + "-privkey.pem"}
	old := make([][]byte, len(files))
	for i, file := range files {
		old[i] = read(t, file)
	}
	a.ValidateConfig = func(context.Context, *state.State, string, []txn.Target) error { return errors.New(nodeUUID) }
	if err := a.FwdEnable(ctx, "fwd0", req); err == nil || strings.Contains(err.Error(), nodeUUID) {
		t.Fatal("validation failure was ignored or leaked credentials")
	}
	for i, file := range files {
		if !bytes.Equal(old[i], read(t, file)) {
			t.Fatalf("validation failure modified %s", filepath.Base(file))
		}
	}
	a.ValidateConfig = nil
	runner.failOnce = true
	if err := a.FwdEnable(ctx, "fwd0", req); err == nil || strings.Contains(err.Error(), nodeUUID) {
		t.Fatal("activation failure was ignored or leaked credentials")
	}
	for i, file := range files {
		if !bytes.Equal(old[i], read(t, file)) {
			t.Fatalf("rollback failed to restore %s", filepath.Base(file))
		}
	}
}

func TestRoutingGroupDelete(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	if err := a.NodeImport(ctx, "one", "vless://"+nodeUUID+"@one.example:443?type=tcp", true, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := a.RoutingGroupAdd(ctx, state.PolicyGroup{Tag: "media", Nodes: []string{"one"}}); err != nil {
		t.Fatal(err)
	}
	for _, rule := range []state.RoutingRule{
		{Domain: []string{"full:media.example"}, Group: "media"},
		{Domain: []string{"full:media.example"}, Outbound: "media"},
	} {
		if err := a.RoutingRuleAdd(ctx, rule); err != nil {
			t.Fatal(err)
		}
		if err := a.RoutingGroupDel(ctx, "media"); err == nil || !strings.Contains(err.Error(), "referenced by rule 1") {
			t.Fatalf("referenced group deletion should identify the rule: %v", err)
		}
		if err := a.RoutingRuleDel(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.RoutingGroupDel(ctx, "media"); err != nil {
		t.Fatal(err)
	}
	routing, err := a.RoutingList(ctx)
	if err != nil || len(routing.Groups) != 0 {
		t.Fatalf("routing group still exists: %v", err)
	}
}

func TestLayeredRoutingManagement(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	writeAssets(t, a.Opts.RulesDir, false)
	installClient(t, a)
	for _, edit := range []func() error{
		func() error { return a.RoutingGroupAdd(ctx, state.PolicyGroup{Tag: "media"}) },
		func() error { return a.RoutingPresetSet(ctx, "ads", "", "media") },
		func() error { return a.RoutingLanAdd(ctx, "office", []string{"192.168.4.22"}, "media", "") },
		func() error {
			return a.RoutingRuleAdd(ctx, state.RoutingRule{Source: []string{"2001:db8::/64"}, Group: "media"})
		},
	} {
		if err := edit(); err != nil {
			t.Fatal(err)
		}
	}
	presets, err := a.RoutingPresetList(ctx)
	if err != nil || len(presets) != 1 || presets[0].Name != "ads" || presets[0].Group != "media" {
		t.Fatalf("incorrect preset list: %v", err)
	}
	lan, err := a.RoutingLanList(ctx)
	if err != nil || len(lan) != 1 || len(lan[0].Source) != 1 || lan[0].Source[0] != "192.168.4.22" {
		t.Fatalf("incorrect LAN list: %v", err)
	}
	cfg, err := a.RoutingList(ctx)
	if err != nil || len(cfg.Rules) != 1 || len(cfg.Rules[0].Source) != 1 || cfg.Rules[0].Source[0] != "2001:db8::/64" {
		t.Fatalf("incorrect source-only rule: %v", err)
	}
	if !bytes.Contains(read(t, filepath.Join(a.Opts.RulesDir, "lite-manifest.json")), []byte("category-ads-all")) {
		t.Fatal("preset tag was not built into lite assets")
	}
	for _, tc := range []struct {
		want string
		edit func() error
	}{
		{"rule 1", func() error { return a.RoutingRuleDel(ctx, 1) }},
		{"preset 1", func() error { return a.RoutingPresetSet(ctx, "ads", "block", "") }},
		{"LAN rule 1", func() error { return a.RoutingLanDel(ctx, "office") }},
	} {
		err := a.RoutingGroupDel(ctx, "media")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected reference to %s: %v", tc.want, err)
		}
		if err := tc.edit(); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.RoutingGroupDel(ctx, "media"); err != nil {
		t.Fatal(err)
	}
	presets, err = a.RoutingPresetList(ctx)
	if err != nil || len(presets) != 1 || presets[0].Outbound != "block" || presets[0].Group != "" {
		t.Fatalf("preset set did not update the existing entry: %v", err)
	}
	if err := a.RoutingPresetDel(ctx, "ads"); err != nil {
		t.Fatal(err)
	}
	lan, err = a.RoutingLanList(ctx)
	if err != nil || len(lan) != 0 {
		t.Fatalf("LAN deletion did not persist: %v", err)
	}
	presets, err = a.RoutingPresetList(ctx)
	if err != nil || len(presets) != 0 {
		t.Fatalf("preset deletion did not persist: %v", err)
	}
}
