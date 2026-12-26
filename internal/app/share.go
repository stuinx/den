package app

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/stuinx/den/internal/state"
)

func randomUUID() (string, error) {
	var data [16]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", errors.New("cannot generate user UUID")
	}
	data[6] = (data[6] & 0x0f) | 0x40
	data[8] = (data[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", data[:4], data[4:6], data[6:8], data[8:10], data[10:]), nil
}

func userLink(server *state.ServerConfig, user state.User) string {
	query := url.Values{"type": {"xhttp"}, "security": {"tls"}, "encryption": {"none"},
		"path": {server.Path}, "sni": {server.Domain}}
	host, port := server.Domain, server.Port
	if server.ConnectHost != "" {
		host = server.ConnectHost
	}
	if server.PublicPort != 0 {
		port = server.PublicPort
	}
	if server.ConnectPort != 0 {
		port = server.ConnectPort
	}
	return (&url.URL{Scheme: "vless", User: url.User(user.UUID), Host: net.JoinHostPort(host, strconv.Itoa(port)),
		RawQuery: query.Encode(), Fragment: user.ID}).String()
}

func parseNode(tag, raw string, noDoH bool, sniOverride string) (state.NodeConfig, error) {
	var n state.NodeConfig
	var err error
	switch {
	case len(raw) > 64<<10:
		err = errors.New("node link exceeds size limit")
	case strings.HasPrefix(raw, "vless://"):
		n, err = parseVLESS(raw, noDoH)
	case strings.HasPrefix(raw, "vmess://"):
		n, err = parseVMess(strings.TrimPrefix(raw, "vmess://"))
	default:
		err = errors.New("node link must use vless:// or vmess://")
	}
	if err != nil {
		return n, err
	}
	n.Tag = tag
	if sniOverride != "" {
		n.SNI = sniOverride
	}
	if !uuidText.MatchString(n.UUID) || len(n.UUID) != 36 {
		return state.NodeConfig{}, errors.New("node link has an invalid UUID")
	}
	if (n.Protocol == "vless" && n.Transport != "xhttp" && n.Transport != "tcp") ||
		(n.Protocol == "vmess" && n.Transport != "ws" && n.Transport != "tcp") {
		return state.NodeConfig{}, errors.New("unsupported node link transport")
	}
	return n, nil
}

func parseVLESS(raw string, noDoH bool) (state.NodeConfig, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil || u.Hostname() == "" || (u.Path != "" && u.Path != "/") {
		return state.NodeConfig{}, errors.New("malformed VLESS link")
	}
	if _, ok := u.User.Password(); ok {
		return state.NodeConfig{}, errors.New("VLESS link must contain only a UUID in user info")
	}
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil {
			return state.NodeConfig{}, errors.New("invalid VLESS port")
		}
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return state.NodeConfig{}, errors.New("invalid VLESS query")
	}
	for _, key := range []string{"type", "security", "encryption", "sni", "path"} {
		if len(query[key]) > 1 {
			return state.NodeConfig{}, errors.New("VLESS link has repeated connection parameters")
		}
	}
	security, encryption := query.Get("security"), query.Get("encryption")
	if (security != "" && security != "none" && security != "tls") || (encryption != "" && encryption != "none") {
		return state.NodeConfig{}, errors.New("unsupported VLESS link security or encryption")
	}
	transport := query.Get("type")
	if transport == "" {
		transport = "tcp"
	}
	tls := security == "tls"
	path := query.Get("path")
	if transport == "xhttp" && path == "" {
		path = "/"
	}
	return state.NodeConfig{Domain: u.Hostname(), Port: port, UUID: u.User.Username(), Protocol: "vless",
		Transport: transport, Path: path, SNI: query.Get("sni"), TLS: tls, HasDoH: tls && transport == "xhttp" && !noDoH}, nil
}

func parseVMess(payload string) (state.NodeConfig, error) {
	payload, _, _ = strings.Cut(payload, "#")
	var data []byte
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		decoded, err := encoding.DecodeString(payload)
		if err == nil {
			data = decoded
			break
		}
	}
	var input struct {
		Address string          `json:"add"`
		Port    json.RawMessage `json:"port"`
		ID      string          `json:"id"`
		Net     string          `json:"net"`
		TLS     string          `json:"tls"`
		SNI     string          `json:"sni"`
		Host    string          `json:"host"`
		Path    string          `json:"path"`
		Aid     json.RawMessage `json:"aid"`
	}
	if len(data) == 0 || json.Unmarshal(data, &input) != nil {
		return state.NodeConfig{}, errors.New("malformed VMess link")
	}
	port, err := strconv.Atoi(strings.Trim(string(input.Port), "\""))
	if err != nil || (input.TLS != "" && input.TLS != "none" && input.TLS != "tls") {
		return state.NodeConfig{}, errors.New("invalid VMess port or security")
	}
	aid := 0
	if len(input.Aid) != 0 {
		aid, err = strconv.Atoi(strings.Trim(string(input.Aid), "\""))
		if err != nil || aid < 0 || aid > 65535 {
			return state.NodeConfig{}, errors.New("invalid VMess alterId")
		}
	}
	if input.Net == "" {
		input.Net = "tcp"
	}
	if input.Net == "ws" && input.Path == "" {
		input.Path = "/"
	}
	if input.SNI == "" && input.TLS == "tls" {
		input.SNI = input.Host
	}
	return state.NodeConfig{Domain: input.Address, Port: port, UUID: input.ID, Protocol: "vmess", Transport: input.Net,
		TLS: input.TLS == "tls", SNI: input.SNI, Path: input.Path, WSHost: input.Host, AlterID: aid}, nil
}

var uuidText = regexp.MustCompile(`(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}`)

// Public fields can contain user-supplied labels, including pasted credentials.
func publicText(st *state.State) func(string) string {
	var replacements []string
	if st != nil {
		data, _ := json.Marshal(st)
		var root any
		_ = json.Unmarshal(data, &root)
		var walk func(any)
		walk = func(value any) {
			switch entry := value.(type) {
			case map[string]any:
				for key, item := range entry {
					switch key {
					case "uuid", "token", "privateKey", "presharedKey", "passwordHash":
						if secret, ok := item.(string); ok && secret != "" {
							replacements = append(replacements, secret, "***")
						}
					default:
						walk(item)
					}
				}
			case []any:
				for _, item := range entry {
					walk(item)
				}
			}
		}
		walk(root)
	}
	mask := strings.NewReplacer(replacements...)
	return func(value string) string {
		value = uuidText.ReplaceAllString(mask.Replace(value), "***")
		return strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return ' '
			}
			return r
		}, value)
	}
}
