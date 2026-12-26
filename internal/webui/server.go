package webui

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/stuinx/den/internal/app"
	"github.com/stuinx/den/internal/cert"
	"github.com/stuinx/den/internal/speedtest"
	"github.com/stuinx/den/internal/state"
)

//go:embed assets/index.html assets/style.css assets/app.js
var assets embed.FS

type Options struct {
	ListenAddr string
	DNSLogPath string
}

type dashboard interface {
	Status(context.Context) (*app.StatusReport, error)
	Apply(context.Context) error
	NodeList(context.Context) ([]app.NodeSummary, error)
	NodeUse(context.Context, string) error
	NodeSpeedtest(context.Context, string) ([]speedtest.Result, error)
	RoutingList(context.Context) (*state.RoutingConfig, error)
	RoutingRuleAdd(context.Context, state.RoutingRule) error
	RoutingRuleDel(context.Context, int) error
	DNSOverview(context.Context) (app.DNSOverview, error)
	AdblockSet(context.Context, bool) error
	AdblockAllow(context.Context, string, bool) error
	AdblockBlock(context.Context, string, bool) error
	PerfSet(context.Context, func(*state.PerfConfig)) error
	IPv6Set(context.Context, bool) error
	WarpSet(context.Context, func(*state.WarpConfig)) error
	DDNSSet(context.Context, func(*state.DDNSConfig)) error
	AutoUpdateSet(context.Context, func(*state.AutoUpdateConfig)) error
	ForwardList(context.Context) ([]state.ForwardRule, error)
	ForwardAdd(context.Context, state.ForwardRule) error
	ForwardDel(context.Context, string) error
	CertificateSummary(context.Context) (*cert.Info, error)
}

type DNSLog struct {
	Time    time.Time `json:"time"`
	Domain  string    `json:"domain"`
	Type    string    `json:"type"`
	Result  string    `json:"result"`
	Blocked bool      `json:"blocked"`
}

func NewHandler(a *app.App, opts Options) (http.Handler, error) {
	if a == nil {
		return nil, errors.New("Web UI requires an app")
	}
	st, err := state.Load(a.Txn.StatePath)
	if err != nil {
		return nil, errors.New("cannot load Web UI state")
	}
	if st.Role != "server" && st.Role != "client" {
		return nil, errors.New("Web UI supports the server and client roles")
	}
	cfg := st.UI
	if cfg == nil {
		cfg = &state.UIConfig{}
	}
	if opts.ListenAddr == "" {
		opts.ListenAddr = cfg.Address()
	}
	host, port, err := net.SplitHostPort(opts.ListenAddr)
	if n, portErr := strconv.Atoi(port); err != nil || portErr != nil || n < 0 || n > 65535 {
		return nil, errors.New("invalid Web UI listen address")
	}
	authn := &auth{user: cfg.AuthUser, password: cfg.PasswordHash, sessions: make(map[[32]byte]time.Time), attempts: make(map[string]attempt)}
	if cfg.AuthUser == "" && cfg.PasswordHash == "" {
		if !isLoopback(host) {
			return nil, errors.New("Web UI requires authentication for non-loopback listeners")
		}
		authn.loopbackOnly = true
	} else if _, _, valid := passwordParts(cfg.PasswordHash); strings.TrimSpace(cfg.AuthUser) == "" || !valid {
		return nil, errors.New("Web UI requires both a username and a valid password hash")
	}
	uiApp := *a
	uiApp.KeepUIRunning = true
	return handler(&uiApp, func(context.Context) ([]DNSLog, error) {
		path, mask, err := uiApp.DNSLogSettings()
		if err != nil {
			return nil, err
		}
		if opts.DNSLogPath != "" {
			path = opts.DNSLogPath
		}
		return dnsTail(path, mask)
	}, authn, false), nil
}

func handler(a dashboard, logs func(context.Context) ([]DNSLog, error), authn *auth, demo bool) http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		reply(w, http.StatusOK, map[string]bool{"required": authn.enabled(), "authenticated": authn.permitted(r), "demo": demo})
	})
	api.HandleFunc("POST /api/login", authn.login)
	api.HandleFunc("POST /api/logout", authn.logout)
	api.HandleFunc("GET /api/status", get(a.Status))
	api.HandleFunc("GET /api/nodes", get(a.NodeList))
	api.HandleFunc("GET /api/routing", get(a.RoutingList))
	api.HandleFunc("GET /api/dns", get(a.DNSOverview))
	api.HandleFunc("GET /api/dns/logs", get(logs))
	api.HandleFunc("GET /api/forwards", get(a.ForwardList))
	api.HandleFunc("GET /api/cert", get(a.CertificateSummary))
	api.HandleFunc("POST /api/apply", func(w http.ResponseWriter, r *http.Request) {
		mutation(w, a.Apply(r.Context()))
	})
	api.HandleFunc("POST /api/nodes/use", post(func(ctx context.Context, req tagRequest) error {
		if !(label.MatchString(req.Tag) && !credentialShape.MatchString(req.Tag)) {
			return invalidInput
		}
		return a.NodeUse(ctx, req.Tag)
	}))
	api.HandleFunc("POST /api/nodes/speedtest", func(w http.ResponseWriter, r *http.Request) {
		req, ok := body[tagRequest](w, r, true)
		if !ok {
			return
		}
		if req.Tag != "" && !(label.MatchString(req.Tag) && !credentialShape.MatchString(req.Tag)) {
			failure(w, http.StatusBadRequest, "节点标签无效")
			return
		}
		result, err := a.NodeSpeedtest(r.Context(), req.Tag)
		if err != nil {
			operationError(w, err)
			return
		}
		reply(w, http.StatusOK, result)
	})
	api.HandleFunc("POST /api/routing/rules", post(func(ctx context.Context, rule state.RoutingRule) error {
		for _, value := range append(slices.Clone(rule.Domain), rule.IP...) {
			if credentialShape.MatchString(value) {
				return invalidInput
			}
		}
		return a.RoutingRuleAdd(ctx, rule)
	}))
	api.HandleFunc("DELETE /api/routing/rules", post(func(ctx context.Context, req struct {
		Index int `json:"index"`
	}) error {
		if req.Index <= 0 {
			return invalidInput
		}
		return a.RoutingRuleDel(ctx, req.Index)
	}))
	api.HandleFunc("POST /api/adblock", post(func(ctx context.Context, req adblockRequest) error {
		if req.Enabled != nil && req.List == "" && req.Domain == "" && req.Add == nil {
			return a.AdblockSet(ctx, *req.Enabled)
		}
		if req.Enabled != nil || req.Add == nil || !dnsName.MatchString(req.Domain) || credentialShape.MatchString(req.Domain) {
			return invalidInput
		}
		switch req.List {
		case "allow":
			return a.AdblockAllow(ctx, req.Domain, *req.Add)
		case "block":
			return a.AdblockBlock(ctx, req.Domain, *req.Add)
		default:
			return invalidInput
		}
	}))
	api.HandleFunc("POST /api/perf", post(func(ctx context.Context, req perfRequest) error {
		if req.Bandwidth != nil && *req.Bandwidth != "" && !bandwidth.MatchString(*req.Bandwidth) {
			return invalidInput
		}
		if req.CNDirect == nil && req.Flowtable == nil && req.CAKE == nil && req.Bandwidth == nil {
			return invalidInput
		}
		return a.PerfSet(ctx, func(cfg *state.PerfConfig) {
			if req.CNDirect != nil {
				cfg.CNDirect = *req.CNDirect
			}
			if req.Flowtable != nil {
				cfg.Flowtable = *req.Flowtable
			}
			if req.CAKE != nil {
				cfg.CAKE = *req.CAKE
			}
			if req.Bandwidth != nil {
				cfg.CAKEBandwidth = *req.Bandwidth
			}
		})
	}))
	api.HandleFunc("POST /api/ipv6", toggle(a.IPv6Set))
	api.HandleFunc("POST /api/warp", toggle(func(ctx context.Context, enabled bool) error {
		return a.WarpSet(ctx, func(cfg *state.WarpConfig) { cfg.Enabled = enabled })
	}))
	api.HandleFunc("POST /api/ddns", toggle(func(ctx context.Context, enabled bool) error {
		return a.DDNSSet(ctx, func(cfg *state.DDNSConfig) { cfg.Enabled = enabled })
	}))
	api.HandleFunc("POST /api/autoupdate", toggle(func(ctx context.Context, enabled bool) error {
		return a.AutoUpdateSet(ctx, func(cfg *state.AutoUpdateConfig) { cfg.Enabled = enabled })
	}))
	api.HandleFunc("POST /api/forwards", post(func(ctx context.Context, forward state.ForwardRule) error {
		if !label.MatchString(forward.Name) || credentialShape.MatchString(forward.Name+" "+forward.TargetHost) {
			return invalidInput
		}
		return a.ForwardAdd(ctx, forward)
	}))
	api.HandleFunc("DELETE /api/forwards", post(func(ctx context.Context, req struct {
		Name string `json:"name"`
	}) error {
		if !label.MatchString(req.Name) {
			return invalidInput
		}
		return a.ForwardDel(ctx, req.Name)
	}))
	static := make(map[string]struct {
		data []byte
		mime string
	})
	for _, entry := range []struct{ path, file, mime string }{
		{"/", "index.html", "text/html; charset=utf-8"},
		{"/index.html", "index.html", "text/html; charset=utf-8"},
		{"/style.css", "style.css", "text/css; charset=utf-8"},
		{"/app.js", "app.js", "text/javascript; charset=utf-8"},
	} {
		data, _ := assets.ReadFile("assets/" + entry.file)
		static[entry.path] = struct {
			data []byte
			mime string
		}{data, entry.mime}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers := w.Header()
		headers.Set("Cache-Control", "no-store")
		headers.Set("X-Content-Type-Options", "nosniff")
		headers.Set("X-Frame-Options", "DENY")
		headers.Set("Referrer-Policy", "no-referrer")
		headers.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")
		if authn.loopbackOnly && (!isLoopback(remoteHost(r.RemoteAddr)) ||
			(!isLoopback(remoteHost(r.Host)) && !strings.EqualFold(remoteHost(r.Host), "localhost"))) {
			failure(w, http.StatusForbidden, "仅允许本机访问")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Method != http.MethodGet && r.Method != http.MethodHead &&
				(r.Header.Get("X-Requested-With") != "den-ui" || !sameOrigin(r)) {
				failure(w, http.StatusForbidden, "请求来源校验失败")
				return
			}
			if r.URL.Path != "/api/session" && r.URL.Path != "/api/login" && r.URL.Path != "/api/logout" && !authn.permitted(r) {
				failure(w, http.StatusUnauthorized, "请先登录")
				return
			}
			api.ServeHTTP(w, r)
			return
		}
		asset, ok := static[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			headers.Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		headers.Set("Content-Type", asset.mime)
		http.ServeContent(w, r, r.URL.Path, time.Time{}, bytes.NewReader(asset.data))
	})
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return r.Header.Get("Sec-Fetch-Site") != "cross-site"
	}
	parsed, err := url.Parse(origin)
	return err == nil && (parsed.Scheme == "https" || parsed.Scheme == "http") &&
		parsed.User == nil && strings.EqualFold(parsed.Host, r.Host)
}

type tagRequest struct {
	Tag string `json:"tag"`
}

type adblockRequest struct {
	Enabled *bool  `json:"enabled"`
	List    string `json:"list"`
	Domain  string `json:"domain"`
	Add     *bool  `json:"add"`
}

type perfRequest struct {
	CNDirect  *bool   `json:"cnDirect"`
	Flowtable *bool   `json:"flowtable"`
	CAKE      *bool   `json:"cake"`
	Bandwidth *string `json:"cakeBandwidth"`
}

var (
	invalidInput    = errors.New("invalid Web UI input")
	label           = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
	bandwidth       = regexp.MustCompile(`^[1-9][0-9]{0,8}[kKmMgG]?bit$`)
	credentialShape = regexp.MustCompile(`(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|sha256\$|-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	dnsName         = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,252}\.?$`)
)

func body[T any](w http.ResponseWriter, r *http.Request, empty bool) (T, bool) {
	var value T
	if r.Body == nil || r.Body == http.NoBody {
		if !empty {
			failure(w, http.StatusBadRequest, "缺少请求内容")
		}
		return value, empty
	}
	var raw json.RawMessage
	input := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	if err := input.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) && empty {
			return value, true
		}
		failure(w, http.StatusBadRequest, "请求内容无效")
		return value, false
	}
	if len(raw) == 0 || raw[0] != '{' || input.Decode(new(json.RawMessage)) != io.EOF {
		failure(w, http.StatusBadRequest, "请求必须是一个 JSON 对象")
		return value, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		failure(w, http.StatusBadRequest, "请求字段无效")
		return value, false
	}
	return value, true
}

func get[T any](read func(context.Context) (T, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		value, err := read(r.Context())
		if err != nil {
			failure(w, http.StatusServiceUnavailable, "无法读取当前信息")
			return
		}
		reply(w, http.StatusOK, value)
	}
}

func post[T any](change func(context.Context, T) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		value, ok := body[T](w, r, false)
		if ok {
			mutation(w, change(r.Context(), value))
		}
	}
}

func toggle(set func(context.Context, bool) error) http.HandlerFunc {
	return post(func(ctx context.Context, v struct {
		Enabled *bool `json:"enabled"`
	}) error {
		if v.Enabled == nil {
			return invalidInput
		}
		return set(ctx, *v.Enabled)
	})
}

func mutation(w http.ResponseWriter, err error) {
	if err != nil {
		operationError(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func operationError(w http.ResponseWriter, err error) {
	if errors.Is(err, invalidInput) {
		failure(w, http.StatusBadRequest, "请求参数无效")
	} else {
		failure(w, http.StatusConflict, "操作未完成，请检查当前配置或服务状态")
	}
}

func failure(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]string{"error": message})
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func dnsTail(path string, mask func(string) string) ([]DNSLog, error) {
	const limit = 256 << 10
	result := make([]DNSLog, 0, 200)
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("DNS log is not a readable regular file")
	}
	offset := max(0, info.Size()-limit)
	data := make([]byte, int(info.Size()-offset))
	n, err := file.ReadAt(data, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	lines := bytes.Split(data[:n], []byte("\n"))
	if offset > 0 {
		lines = lines[1:]
	}
	ids := make(map[uint64]int)
	for i := len(lines) - 1; i >= 0 && len(result) < 200; i-- {
		item, id, ok := parseDNSLog(lines[i], mask)
		if !ok {
			continue
		}
		if pos, duplicate := ids[id]; id != 0 && duplicate {
			// Nested block and query summaries normally arrive consecutively.
			if item.Blocked {
				result[pos].Blocked, result[pos].Result = true, "blocked"
			}
			continue
		}
		ids[id] = len(result)
		result = append(result, item)
	}
	slices.Reverse(result)
	return result, nil
}

func parseDNSLog(line []byte, mask func(string) string) (DNSLog, uint64, bool) {
	var raw struct {
		Stamp   json.RawMessage `json:"ts"`
		Message string          `json:"msg"`
		ID      uint64          `json:"uqid"`
		QName   string          `json:"qname"`
		QType   uint16          `json:"qtype"`
		RCode   *int            `json:"rcode"`
		Blocked bool            `json:"blocked"`
	}
	if len(line) == 0 || len(line) > 8192 || json.Unmarshal(line, &raw) != nil || !dnsName.MatchString(raw.QName) {
		return DNSLog{}, 0, false
	}
	result := DNSLog{Domain: mask(strings.TrimSuffix(raw.QName, ".")), Blocked: raw.Blocked || raw.Message == "den-block", Result: "unknown"}
	if result.Blocked {
		result.Result = "blocked"
	} else if raw.RCode != nil {
		if code, ok := map[int]string{0: "ok", 1: "format", 2: "servfail", 3: "nxdomain", 5: "refused"}[*raw.RCode]; ok {
			result.Result = code
		}
	}
	if kind, ok := map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}[raw.QType]; ok {
		result.Type = kind
	} else if raw.QType != 0 {
		result.Type = strconv.Itoa(int(raw.QType))
	}
	var value string
	var seconds float64
	switch {
	case json.Unmarshal(raw.Stamp, &value) == nil:
		result.Time, _ = time.Parse(time.RFC3339Nano, value)
	case json.Unmarshal(raw.Stamp, &seconds) == nil && seconds > 0 && seconds < 253402300800:
		result.Time = time.Unix(int64(seconds), int64((seconds-float64(int64(seconds)))*1e9)).UTC()
	}
	return result, raw.ID, true
}
