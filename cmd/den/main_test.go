package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stuinx/den/internal/app"
	"github.com/stuinx/den/internal/render"
	"github.com/stuinx/den/internal/rules"
	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
	"github.com/stuinx/den/internal/webui"
)

const cliUUID = "01234567-89ab-4cde-8123-456789abcdef"

func cliFixture(t *testing.T) (*app.App, string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &app.App{
		Version: version, Opts: render.Options{EtcDir: base + "/etc", SystemdDir: base + "/systemd",
			SysctlDir: base + "/sysctl", NginxConfPath: base + "/nginx.conf",
			UnboundConfPath: base + "/unbound.conf", NginxSiteDir: base + "/www"},
		Txn: txn.Manager{StatePath: base + "/state.json", StatePrevPath: base + "/state.prev.json",
			TxnDir: base + "/txn", LockPath: base + "/txn/lock"},
		Dialer: func(context.Context, string) (net.Conn, error) { return nil, errors.New(cliUUID) },
	}, base
}

func cli(a *app.App, args ...string) (string, error) {
	var out bytes.Buffer
	err := runCLI(context.Background(), a, strings.NewReader("Q\n"), &out, false, args)
	return out.String(), err
}

func series(t *testing.T, a *app.App, fields ...[]string) {
	t.Helper()
	for _, command := range fields {
		body, err := cli(a, command...)
		if err != nil {
			t.Fatalf("command %s failed: %v", command[0], err)
		}
		if strings.Contains(body, cliUUID) {
			t.Fatalf("command %s printed a secret", command[0])
		}
	}
}

func TestCLIHelpCompatibilityAndStatus(t *testing.T) {
	a, dir := cliFixture(t)
	text, err := cli(a, "help")
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{"General", "Management", "Rules", "Deployment", "Certificates"} {
		if !strings.Contains(text, group) {
			t.Errorf("help missing group %s", group)
		}
	}
	text, err = cli(a, "version")
	if err != nil || strings.TrimSpace(text) != version {
		t.Fatal("version command regressed")
	}
	series(t, a, []string{"install", "server", "--domain", "server.example", "--path", "/xhttp"},
		[]string{"state", "validate", a.Txn.StatePath},
		[]string{"user", "add", "test", cliUUID}, []string{"user", "list"},
		[]string{"render", "--state", a.Txn.StatePath, "--out-dir", dir + "/preview"},
		[]string{"doh-bridge", "--help"}, []string{"cert", "inspect", "--help"}, []string{"cert", "extract", "--help"},
		[]string{"cert", "export", "--help"}, []string{"forward", "add", "web", "8443", "host.example", "443"},
		[]string{"forward", "list"}, []string{"forward", "del", "web"},
		[]string{"ddns", "enable", "--domain", "server.example", "--token-file", dir + "/token"},
		[]string{"autoupdate", "enable"}, []string{"ui", "enable", "--password-hash", "test-password-hash"},
		[]string{"ipv6", "enable"}, []string{"cert", "sync", "add", "host", "admin@target.example"},
		[]string{"cert", "sync", "list"}, []string{"cert", "sync", "del", "host"}, []string{"apply"},
		[]string{"menu"})
	text, err = cli(a, "status", "--json")
	if err != nil || strings.Contains(text, cliUUID) || strings.Contains(text, "test-password-hash") {
		t.Fatal("status error or credential disclosure")
	}
	var report app.StatusReport
	if json.Unmarshal([]byte(text), &report) != nil || report.Role != "server" || report.Server.Users != 1 ||
		!report.IPv6 || !report.AutoUpdate || !report.UI || !report.DDNS {
		t.Fatal("status did not report configured features")
	}
	text, err = cli(a, "user", "show", "test")
	if err != nil || !strings.HasPrefix(text, "vless://"+cliUUID+"@") {
		t.Fatal("explicit share command did not return pairing link")
	}
	_, err = cli(a, "ddns", "run", "--state", a.Txn.StatePath, "--force")
	if err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatal("legacy explicit-state DDNS run did not validate token file")
	}
	if _, err := os.Stat(dir + "/preview/xray-server.json"); err != nil {
		t.Fatal(err)
	}
}

func TestCLINodesRulesAndSpeedtest(t *testing.T) {
	a, dir := cliFixture(t)
	a.Opts.RulesDir = dir
	ip := rules.EncodeGeoIPList(rules.GeoIPList{Entries: []rules.GeoIP{
		{CountryCode: "CN", CIDRs: []rules.CIDR{{IP: []byte{192, 0, 2, 0}, Prefix: 24}}},
		{CountryCode: "PRIVATE", CIDRs: []rules.CIDR{{IP: []byte{10, 0, 0, 0}, Prefix: 8}}},
	}})
	site := rules.EncodeGeoSiteList(rules.GeoSiteList{Entries: []rules.GeoSite{
		{CountryCode: "CATEGORY-ADS-ALL", Domains: []rules.Domain{{Type: rules.RootDomain, Value: "ads.example"}}},
		{CountryCode: "CN", Domains: []rules.Domain{{Type: rules.RootDomain, Value: "cn.example"}}},
	}})
	for name, data := range map[string][]byte{"geoip.dat": ip, "geosite.dat": site,
		"rules-manifest.json": []byte(fmt.Sprintf(`{"geoipSha256":"%x"}`, sha256.Sum256(ip)))} {
		if err := state.WriteAtomic(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	series(t, a, []string{"rules", "compile", "--geoip", dir + "/geoip.dat", "--geosite", dir + "/geosite.dat",
		"--manifest", dir + "/rules-manifest.json", "--out-dir", dir + "/rules-out"},
		[]string{"install", "client", "--lan-iface", "eth0", "--lan-cidr", "192.0.2.1/24"},
		[]string{"node", "add", "one", "host.example", cliUUID, "--transport", "tcp", "--tls=false"},
		[]string{"node", "import", "two", "vless://" + cliUUID + "@two.example:443?security=tls&type=xhttp&path=%2Fx", "--no-doh"},
		[]string{"node", "use", "one"}, []string{"node", "list"},
		[]string{"routing", "group", "add", "demo", "one", "two"},
		[]string{"routing", "rule", "add", "-source", "192.0.2.55", "--group", "demo"},
		[]string{"routing", "preset", "set", "ads", "-outbound", "block"},
		[]string{"routing", "lan", "add", "office", "-source", "192.0.2.4,2001:db8::/64", "-group", "demo"},
		[]string{"routing", "list"}, []string{"routing", "rule", "del", "1"},
		[]string{"adblock", "enable"}, []string{"adblock", "allow", "demo.example"},
		[]string{"perf", "cake", "on", "--bandwidth", "100mbit"})
	for _, tc := range []struct{ command, want string }{{"preset", "ads"}, {"lan", "office"}} {
		body, err := cli(a, "routing", tc.command, "list")
		if err != nil || !strings.Contains(body, tc.want) {
			t.Fatalf("missing configured %s: %v", tc.command, err)
		}
	}
	if _, err := cli(a, "routing", "group", "del", "demo"); err == nil || !strings.Contains(err.Error(), "LAN rule") {
		t.Fatalf("LAN reference did not protect group: %v", err)
	}
	series(t, a, []string{"routing", "lan", "del", "office"}, []string{"routing", "preset", "del", "ads"},
		[]string{"routing", "group", "del", "demo"})
	text, err := cli(a, "node", "speedtest")
	if err != nil || strings.Count(text, "TCP failed") != 2 || strings.Contains(text, cliUUID) {
		t.Fatal("speedtest results are missing or include sensitive error detail")
	}
	text, err = cli(a, "node", "ping", "two")
	if err != nil || strings.Count(text, "TCP failed") != 1 || !strings.Contains(text, "two.example") {
		t.Fatal("ping did not select the requested node")
	}
	if _, err := cli(a, "node", "import", "bad", "vless://"+cliUUID+"@"); err == nil || strings.Contains(err.Error(), cliUUID) {
		t.Fatal("invalid import was accepted or exposed the pairing UUID")
	}
}

func TestCLIPasswdAndWebHelp(t *testing.T) {
	a, _ := cliFixture(t)
	var out bytes.Buffer
	if err := runCLI(context.Background(), a, strings.NewReader("fixture-password\r\n"), &out, false,
		[]string{"ui", "passwd"}); err != nil {
		t.Fatal(err)
	}
	if !webui.VerifyPassword("fixture-password", strings.TrimSpace(out.String())) ||
		strings.Contains(out.String(), "fixture-password") {
		t.Fatal("password command did not emit only the salted verifier")
	}
	usage, err := cli(a, "ui", "serve", "--help")
	if err != nil || !strings.Contains(usage, "-demo") || !strings.Contains(usage, "-listen") {
		t.Fatal("Web UI serve flags missing")
	}
}

func TestCLIReverseProxyAndRoutingGroupDeletion(t *testing.T) {
	a, _ := cliFixture(t)
	helpText, err := cli(a, "help")
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"rproxy enable", "fwd0 enable", "fwd1 enable", "group del <tag>"} {
		if !strings.Contains(helpText, command) {
			t.Errorf("help missing %s", command)
		}
	}
	series(t, a,
		[]string{"install", "client", "--lan-iface", "eth0", "--lan-cidr", "192.0.2.1/24"},
		[]string{"rproxy", "enable", "--server", "[2001:db8::5]:443", "--uuid", cliUUID, "--sni", "relay.example"},
		[]string{"rproxy", "add", "home", "18443", "127.0.0.1", "18443", "--proto", "tcp,udp", "--tag", "home-proxy"},
	)
	body, err := cli(a, "rproxy", "list")
	var summary app.RproxySummary
	if err != nil || strings.Contains(body, cliUUID) || json.Unmarshal([]byte(body), &summary) != nil ||
		!summary.Enabled || summary.ServerHost != "2001:db8::5" || len(summary.Mappings) != 1 ||
		summary.Mappings[0].Tag != "home-proxy" || summary.Mappings[0].Proto != "tcp,udp" {
		t.Fatal("rproxy list lost mapping options or exposed credentials")
	}
	if _, err := cli(a, "rproxy", "add", "other", "18443", "127.0.0.1", "53", "--proto", "udp"); err == nil {
		t.Fatal("overlapping mapping port was accepted")
	}
	if _, err := cli(a, "rproxy", "enable", "--server", cliUUID, "--uuid", cliUUID); err == nil || strings.Contains(err.Error(), cliUUID) {
		t.Fatal("invalid endpoint accepted or leaked input")
	}
	series(t, a,
		[]string{"rproxy", "del", "home"}, []string{"rproxy", "disable"},
		[]string{"node", "add", "one", "host.example", cliUUID, "--transport", "tcp", "--tls=false"},
		[]string{"routing", "group", "add", "demo", "one"},
		[]string{"routing", "rule", "add", "--domain", "full:demo.example", "--group", "demo"},
	)
	if _, err := cli(a, "routing", "group", "del", "demo"); err == nil || !strings.Contains(err.Error(), "referenced by rule 1") {
		t.Fatal("CLI did not reject deletion of a referenced group")
	}
	series(t, a, []string{"routing", "rule", "del", "1"}, []string{"routing", "group", "del", "demo"})
}

func TestCLIForwardingEntries(t *testing.T) {
	a, dir := cliFixture(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"home.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, public, private)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	chain, key, archive := dir+"/source.pem", dir+"/source-key.pem", dir+"/source.zip"
	for path, block := range map[string]*pem.Block{
		chain: {Type: "CERTIFICATE", Bytes: der},
		key:   {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := state.WriteAtomic(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	series(t, a,
		[]string{"install", "client", "--lan-iface", "eth0", "--lan-cidr", "192.0.2.1/24"},
		[]string{"cert", "export", "--cert", chain, "--key", key, "--out", archive},
	)
	for _, which := range []string{"fwd0", "fwd1"} {
		t.Run(which, func(t *testing.T) {
			enable := []string{which, "enable", "--domain", "home.example", "--public-host", "relay.example",
				"--public-port", "8443", "--path", "/custom", "--cert-zip", archive}
			if _, err := cli(a, append(enable, "--cert", chain, "--key", key)...); err == nil ||
				!strings.Contains(err.Error(), "cannot be combined") {
				t.Fatal("CLI accepted conflicting certificate flags")
			}
			series(t, a, enable, []string{which, "user", "add", "guest", cliUUID})
			body, err := cli(a, which, "user", "list")
			if err != nil || !strings.Contains(body, "guest") || strings.Contains(body, cliUUID) {
				t.Fatal("forwarding user list is incomplete or exposed a UUID")
			}
			body, err = cli(a, which, "show", "guest")
			if err != nil || !strings.HasPrefix(body, "vless://"+cliUUID+"@relay.example:8443?") ||
				!strings.Contains(body, "path=%2Fcustom") || !strings.Contains(body, "Transport: xhttp") {
				t.Fatal("show did not print the expected XHTTP pairing information")
			}
			series(t, a, []string{which, "transport", "tcp"})
			body, err = cli(a, which, "show", "guest")
			if err != nil || !strings.Contains(body, "type=tcp") || strings.Contains(body, "path=") {
				t.Fatal("show did not reflect the TCP transport")
			}
			series(t, a, []string{which, "user", "del", "guest"}, []string{which, "disable"})
		})
	}
}
