package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stuinx/den/internal/app"
	"github.com/stuinx/den/internal/render"
	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
)

const (
	secretUUID = "01234567-89ab-4cde-8123-456789abcdef"
	token      = "private-cloud-token"
	key        = "private-wireguard-key"
)

type runner struct {
	mu         sync.Mutex
	uiRestarts int
}

func (*runner) DaemonReload(context.Context) error             { return nil }
func (*runner) Enable(context.Context, string) error           { return nil }
func (*runner) Disable(context.Context, string) error          { return nil }
func (*runner) Stop(context.Context, string) error             { return nil }
func (*runner) IsActive(context.Context, string) (bool, error) { return true, nil }
func (r *runner) Restart(_ context.Context, name string) error {
	if name == "den-ui.service" {
		r.mu.Lock()
		r.uiRestarts++
		r.mu.Unlock()
	}
	return nil
}

func webFixture(t *testing.T, withAuth bool) (*app.App, *state.State, *runner) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &runner{}
	a := &app.App{Version: "web-test", Runner: r, Opts: render.Options{EtcDir: dir + "/etc",
		SystemdDir: dir + "/systemd", SysctlDir: dir + "/sysctl", RulesDir: dir + "/rules",
		NginxConfPath: dir + "/nginx.conf", NginxSiteDir: dir + "/www", UnboundConfPath: dir + "/unbound.conf"},
		Txn: txn.Manager{StatePath: dir + "/state.json", StatePrevPath: dir + "/state.prev.json",
			TxnDir: dir + "/txn", LockPath: dir + "/txn/lock"},
		Dialer: func(_ context.Context, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "two.") {
				return nil, errors.New(secretUUID + token)
			}
			one, other := net.Pipe()
			other.Close()
			return one, nil
		},
	}
	st := &state.State{SchemaVersion: 2, Role: "client", Client: &state.ClientConfig{LanInterface: "eth0",
		LanCIDR: "192.168.10.1/24", PrimaryTag: "one",
		Nodes: []state.NodeConfig{
			{Tag: "one", Domain: "one.example", Port: 443, UUID: secretUUID, Protocol: "vless", Transport: "tcp"},
			{Tag: "two", Domain: "two.example", Port: 443, UUID: secretUUID, Protocol: "vless", Transport: "tcp"},
		},
		WireGuard: &state.WireGuardConfig{PrivateKey: key},
	}, DDNS: &state.DDNSConfig{Token: token}, UI: &state.UIConfig{Enabled: true, Listen: "127.0.0.1", Port: 8080}}
	if withAuth {
		hash, err := HashPassword("fixture-password")
		if err != nil {
			t.Fatal(err)
		}
		st.UI.AuthUser, st.UI.PasswordHash = "admin", hash
	}
	if err := state.Save(a.Txn.StatePath, st); err != nil {
		t.Fatal(err)
	}
	return a, st, r
}

func call(t *testing.T, h http.Handler, method, path, input string, csrf bool, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, strings.NewReader(input))
	r.RemoteAddr = "127.0.0.1:64119"
	if csrf {
		r.Header.Set("X-Requested-With", "den-ui")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func requireCode(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status = %d, want %d (%s)", w.Code, want, w.Body.String())
	}
}

func TestEmbeddedAssets(t *testing.T) {
	h := NewDemoHandler()
	for _, test := range []struct{ path, kind, snippet string }{
		{"/", "text/html", "DNS 与去广告"}, {"/style.css", "text/css", "#0069d6"},
		{"/app.js", "text/javascript", "X-Requested-With"},
	} {
		res := call(t, h, "GET", test.path, "", false, nil)
		requireCode(t, res, 200)
		if !strings.HasPrefix(res.Header().Get("Content-Type"), test.kind) || !strings.Contains(res.Body.String(), test.snippet) {
			t.Fatalf("incorrect embedded asset %s", test.path)
		}
		head := call(t, h, "HEAD", test.path, "", false, nil)
		requireCode(t, head, 200)
		if head.Body.Len() != 0 || head.Header().Get("Content-Type") != res.Header().Get("Content-Type") {
			t.Fatalf("invalid HEAD response for %s", test.path)
		}
	}
	requireCode(t, call(t, h, "GET", "/assets/", "", false, nil), 404)
}

func TestPasswordHash(t *testing.T) {
	hash, err := HashPassword("example password")
	if err != nil || !strings.HasPrefix(hash, "sha256$") || !VerifyPassword("example password", hash) ||
		VerifyPassword("wrong password", hash) || VerifyPassword("example password", hash+"00") ||
		VerifyPassword("", "") || VerifyPassword("example password", "sha256$test$invalid") {
		t.Fatal("invalid password verification result")
	}
	other, err := HashPassword("example password")
	if err != nil || hash == other {
		t.Fatal("password hashing did not generate a unique salt")
	}
	if _, err := HashPassword(""); err == nil {
		t.Fatal("empty password accepted")
	}
}

func TestLoginLogoutCSRFAndRedaction(t *testing.T) {
	a, st, _ := webFixture(t, true)
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, call(t, h, "GET", "/api/status", "", false, nil), 401)
	requireCode(t, call(t, h, "POST", "/api/login", `{"username":"admin","password":"fixture-password"}`, false, nil), 403)
	requireCode(t, call(t, h, "POST", "/api/login", `{"username":"admin","password":"bad"}`, true, nil), 401)
	login := call(t, h, "POST", "/api/login", `{"username":"admin","password":"fixture-password"}`, true, nil)
	requireCode(t, login, 200)
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Value == "" {
		t.Fatal("login did not set a protected cookie")
	}
	cookie := cookies[0]
	for _, path := range []string{"/", "/api/status", "/api/nodes", "/api/session", "/api/dns", "/api/cert"} {
		response := call(t, h, "GET", path, "", false, cookie)
		requireCode(t, response, 200)
		for _, secret := range []string{secretUUID, token, key, st.UI.PasswordHash, "fixture-password", cookie.Value} {
			if strings.Contains(response.Body.String(), secret) {
				t.Fatalf("%s leaked a confidential value", path)
			}
		}
	}
	requireCode(t, call(t, h, "POST", "/api/apply", "", false, cookie), 403)
	r := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/logout", nil)
	r.Header.Set("Origin", "https://other.example")
	r.Header.Set("X-Requested-With", "den-ui")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	requireCode(t, w, 403)
	requireCode(t, call(t, h, "POST", "/api/logout", "", true, cookie), 200)
	requireCode(t, call(t, h, "GET", "/api/status", "", false, cookie), 401)
}

func TestLoopbackAuthenticationPolicy(t *testing.T) {
	a, _, _ := webFixture(t, false)
	if _, err := NewHandler(a, Options{ListenAddr: "0.0.0.0:8080"}); err == nil {
		t.Fatal("unauthenticated non-loopback UI accepted")
	}
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, call(t, h, "GET", "/api/status", "", false, nil), 200)
	r := httptest.NewRequest("GET", "http://other.example/api/status", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	requireCode(t, w, 403)
}

func TestLiveApplyNodesAndRules(t *testing.T) {
	a, _, runner := webFixture(t, false)
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []struct{ method, path, data string }{
		{"POST", "/api/nodes/use", `{"tag":"two"}`},
		{"POST", "/api/routing/rules", `{"domain":["full:office.example"],"outbound":"direct"}`},
		{"DELETE", "/api/routing/rules", `{"index":1}`},
		{"POST", "/api/ipv6", `{"enabled":true}`},
		{"POST", "/api/adblock", `{"list":"allow","domain":"office.example","add":true}`},
		{"POST", "/api/perf", `{"cake":true,"cakeBandwidth":"500mbit"}`},
		{"POST", "/api/apply", ""},
	} {
		requireCode(t, call(t, h, cmd.method, cmd.path, cmd.data, true, nil), 200)
	}
	live, err := state.Load(a.Txn.StatePath)
	if err != nil || live.Client.PrimaryTag != "two" || !live.IPv6 || len(live.Client.Routing.Rules) != 0 ||
		!live.Client.Perf.CAKE || len(live.Client.Adblock.Allow) != 1 {
		t.Fatalf("web mutations were not persisted: %v", err)
	}
	if runner.uiRestarts != 0 {
		t.Fatal("a web request restarted its own UI service")
	}
	unit, err := os.ReadFile(filepath.Join(a.Opts.SystemdDir, "den-ui.service"))
	if err != nil || !bytes.Contains(unit, []byte("ui serve --listen 127.0.0.1:8080 --state ")) {
		t.Fatalf("UI service was not rendered: %v", err)
	}
	mosdns, err := os.ReadFile(filepath.Join(a.Opts.EtcDir, "mosdns-client.yaml"))
	if err != nil || !bytes.Contains(mosdns, []byte("query_summary den-query")) || !bytes.Contains(mosdns, []byte("/mosdns.log")) {
		t.Fatalf("query log source was not rendered: %v", err)
	}
	out := call(t, h, "POST", "/api/nodes/speedtest", "", true, nil)
	requireCode(t, out, 200)
	if !strings.Contains(out.Body.String(), "TCP failed") || strings.Contains(out.Body.String(), secretUUID) || strings.Contains(out.Body.String(), token) {
		t.Fatal("unexpected or unredacted speed results")
	}
	requireCode(t, call(t, h, "POST", "/api/ddns", `{"enabled":true}`, true, nil), 409)
	requireCode(t, call(t, h, "POST", "/api/ipv6", `{"enabled":true,"token":"invalid"}`, true, nil), 400)
}

func TestDNSLogsBoundedAndRedacted(t *testing.T) {
	a, _, _ := webFixture(t, false)
	path := filepath.Join(filepath.Dir(a.Txn.StatePath), "query.log")
	h, err := NewHandler(a, Options{DNSLogPath: path})
	if err != nil {
		t.Fatal(err)
	}
	w := call(t, h, "GET", "/api/dns/logs", "", false, nil)
	requireCode(t, w, 200)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatal("missing file did not return an empty list")
	}
	var entries strings.Builder
	for i := 1; i <= 220; i++ {
		fmt.Fprintf(&entries, `{"ts":1760000000.25,"qname":"node-%d.example.","qtype":1,"rcode":0,"uqid":%d,"error":"%s"}`+"\n", i, i, key)
	}
	fmt.Fprintf(&entries, `{"qname":"%s.example","uqid":221,"msg":"den-block","qtype":28,"rcode":3,"client":"%s"}`+"\n", token, secretUUID)
	fmt.Fprintf(&entries, `{"qname":"%s.example","uqid":221,"msg":"den-query","qtype":28,"rcode":3}`+"\n", token)
	if err := state.WriteAtomic(path, []byte(entries.String()), 0600); err != nil {
		t.Fatal(err)
	}
	w = call(t, h, "GET", "/api/dns/logs", "", false, nil)
	requireCode(t, w, 200)
	var logs []DNSLog
	if err := json.Unmarshal(w.Body.Bytes(), &logs); err != nil || len(logs) != 200 {
		t.Fatalf("wrong DNS tail length: %d (%v)", len(logs), err)
	}
	if !logs[199].Blocked || logs[199].Domain != "***.example" || logs[199].Type != "AAAA" || logs[0].Domain != "node-22.example" {
		t.Fatal("unexpected DNS log order, redaction or block result")
	}
	for _, secret := range []string{secretUUID, token, key} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("DNS log leaked a confidential value")
		}
	}
}

func TestDemoMutationsAreInMemoryAndIsolated(t *testing.T) {
	h := NewDemoHandler()
	for _, action := range []struct{ method, path, data string }{
		{"POST", "/api/nodes/use", `{"tag":"singapore"}`},
		{"POST", "/api/routing/rules", `{"domain":["full:demo.example"],"group":"ai"}`},
		{"DELETE", "/api/routing/rules", `{"index":4}`},
		{"POST", "/api/perf", `{"cakeBandwidth":"300mbit"}`},
		{"POST", "/api/adblock", `{"enabled":false}`},
		{"POST", "/api/ddns", `{"enabled":false}`},
		{"POST", "/api/autoupdate", `{"enabled":false}`},
		{"POST", "/api/apply", ""},
	} {
		requireCode(t, call(t, h, action.method, action.path, action.data, true, nil), 200)
	}
	latest := call(t, h, "GET", "/api/status", "", false, nil)
	fresh := call(t, NewDemoHandler(), "GET", "/api/status", "", false, nil)
	for _, item := range []struct {
		w          *httptest.ResponseRecorder
		tag, speed string
		enabled    bool
	}{
		{latest, "singapore", "300mbit", false}, {fresh, "tokyo", "500mbit", true},
	} {
		var summary app.StatusReport
		if err := json.Unmarshal(item.w.Body.Bytes(), &summary); err != nil || summary.Client.PrimaryTag != item.tag ||
			summary.Client.Perf.CAKEBandwidth != item.speed || summary.DDNS != item.enabled || summary.Client.Adblock != item.enabled {
			t.Fatal("demo state did not reflect changes or leaked across handlers")
		}
	}
	logs := call(t, h, "GET", "/api/dns/logs", "", false, nil)
	if strings.Contains(logs.Body.String(), `"blocked":true`) {
		t.Fatal("demo log results did not reflect changed adblock setting")
	}
	probe := call(t, h, "POST", "/api/nodes/speedtest", "{}", true, nil)
	if probe.Code != 200 || strings.Count(probe.Body.String(), `"ok":true`) != 4 {
		t.Fatal("demo has no realistic probe results")
	}
}

func TestExpiredSession(t *testing.T) {
	a := &auth{user: "admin", sessions: make(map[[32]byte]time.Time)}
	request := httptest.NewRequest("GET", "/", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookie, Value: strings.Repeat("X", 43)})
	key, _ := sessionKey(request)
	a.sessions[key] = time.Now().Add(-time.Second)
	if a.permitted(request) {
		t.Fatal("expired session accepted")
	}
}

func TestServerForwardsAndTLSCookie(t *testing.T) {
	a, st, _ := webFixture(t, true)
	st.Role, st.Client = "server", nil
	st.Server = &state.ServerConfig{Domain: "server.example", Port: 443, Path: "/tunnel", Users: []state.User{{ID: "user-1", UUID: secretUUID}}}
	if err := state.Save(a.Txn.StatePath, st); err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "https://server.example/api/login",
		strings.NewReader(`{"username":"admin","password":"fixture-password"}`))
	r.Header.Set("X-Requested-With", "den-ui")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	requireCode(t, w, 200)
	cookie := w.Result().Cookies()[0]
	if !cookie.Secure {
		t.Fatal("TLS login did not mark the cookie Secure")
	}
	forward := `{"name":"nas","listenPort":8443,"targetHost":"192.0.2.11","targetPort":443,"proto":"tcp"}`
	requireCode(t, call(t, h, "POST", "/api/forwards", forward, true, cookie), 200)
	list := call(t, h, "GET", "/api/forwards", "", false, cookie)
	requireCode(t, list, 200)
	if !strings.Contains(list.Body.String(), "nas") || strings.Contains(list.Body.String(), secretUUID) {
		t.Fatal("forward listing is incorrect")
	}
	requireCode(t, call(t, h, "DELETE", "/api/forwards", `{"name":"nas"}`, true, cookie), 200)
	after, err := state.Load(a.Txn.StatePath)
	if err != nil || len(after.Server.Forwards) != 0 {
		t.Fatal("forward delete did not persist")
	}
}
