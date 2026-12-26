package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	ip := rules.EncodeGeoIPList(rules.GeoIPList{Entries: []rules.GeoIP{
		{CountryCode: "CN", CIDRs: []rules.CIDR{{IP: []byte{192, 0, 2, 0}, Prefix: 24}}},
		{CountryCode: "PRIVATE", CIDRs: []rules.CIDR{{IP: []byte{10, 0, 0, 0}, Prefix: 8}}},
	}})
	site := rules.EncodeGeoSiteList(rules.GeoSiteList{Entries: []rules.GeoSite{
		{CountryCode: "CN", Domains: []rules.Domain{{Type: rules.RootDomain, Value: "cn.example"}}},
	}})
	for name, data := range map[string][]byte{"geoip.dat": ip, "geosite.dat": site,
		"manifest.json": []byte(fmt.Sprintf(`{"geoipSha256":"%x"}`, sha256.Sum256(ip)))} {
		if err := state.WriteAtomic(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	series(t, a, []string{"rules", "compile", "--geoip", dir + "/geoip.dat", "--geosite", dir + "/geosite.dat",
		"--manifest", dir + "/manifest.json", "--out-dir", dir + "/rules-out"},
		[]string{"install", "client", "--lan-iface", "eth0", "--lan-cidr", "192.0.2.1/24"},
		[]string{"node", "add", "one", "host.example", cliUUID, "--transport", "tcp", "--tls=false"},
		[]string{"node", "import", "two", "vless://" + cliUUID + "@two.example:443?security=tls&type=xhttp&path=%2Fx", "--no-doh"},
		[]string{"node", "use", "one"}, []string{"node", "list"},
		[]string{"routing", "group", "add", "demo", "one", "two"},
		[]string{"routing", "rule", "add", "--domain", "full:demo.example", "--group", "demo"},
		[]string{"routing", "list"}, []string{"routing", "rule", "del", "1"},
		[]string{"adblock", "enable"}, []string{"adblock", "allow", "demo.example"},
		[]string{"perf", "cake", "on", "--bandwidth", "100mbit"})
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
