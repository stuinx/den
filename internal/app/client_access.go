package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/stuinx/den/internal/cert"
	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
)

type RproxyEnableRequest struct {
	ServerHost string
	ServerPort int
	UUID       string
	Security   string
	SNI        string
}

type RproxySummary struct {
	Enabled    bool                  `json:"enabled"`
	ServerHost string                `json:"serverHost,omitempty"`
	ServerPort int                   `json:"serverPort,omitempty"`
	Security   string                `json:"security,omitempty"`
	SNI        string                `json:"sni,omitempty"`
	Mappings   []state.RproxyMapping `json:"mappings"`
}

func (a *App) RproxyEnable(ctx context.Context, req RproxyEnableRequest) error {
	if req.Security == "" {
		req.Security = "tls"
	}
	if req.Security == "tls" && req.SNI == "" {
		req.SNI = req.ServerHost
	}
	return a.rproxyEdit(ctx, func(cfg *state.RproxyConfig) error {
		cfg.Enabled = true
		cfg.ServerHost, cfg.ServerPort, cfg.UUID = req.ServerHost, req.ServerPort, req.UUID
		cfg.Security, cfg.SNI = req.Security, req.SNI
		return nil
	})
}

func (a *App) RproxyDisable(ctx context.Context) error {
	return a.rproxyEdit(ctx, func(cfg *state.RproxyConfig) error {
		cfg.Enabled = false
		return nil
	})
}

func (a *App) RproxyList(ctx context.Context) (*RproxySummary, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	if err := clientOnly(st); err != nil {
		return nil, err
	}
	summary := &RproxySummary{Mappings: []state.RproxyMapping{}}
	if cfg := st.Client.RproxyC; cfg != nil {
		mask := publicText(st)
		summary.Enabled, summary.ServerHost, summary.ServerPort = cfg.Enabled, mask(cfg.ServerHost), cfg.ServerPort
		summary.Security, summary.SNI = mask(cfg.Security), mask(cfg.SNI)
		for _, mapping := range cfg.Mappings {
			mapping.Name, mapping.Tag, mapping.TargetHost = mask(mapping.Name), mask(mapping.Tag), mask(mapping.TargetHost)
			mapping.Proto = mask(mapping.Proto)
			summary.Mappings = append(summary.Mappings, mapping)
		}
	}
	return summary, nil
}

func (a *App) RproxyAdd(ctx context.Context, name string, extPort int, targetHost string, targetPort int, proto, tag string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("rproxy mapping requires a name")
	}
	if proto == "" {
		proto = "tcp"
	}
	if tag == "" {
		tag = name
	}
	return a.rproxyEdit(ctx, func(cfg *state.RproxyConfig) error {
		for _, mapping := range cfg.Mappings {
			if mapping.Name == name || mapping.Tag == tag {
				return errors.New("rproxy mapping requires a unique name and tag")
			}
			existingProto := mapping.Proto
			if existingProto == "" {
				existingProto = "tcp"
			}
			if mapping.ExtPort == extPort && (existingProto == proto || existingProto == "tcp,udp" || proto == "tcp,udp") {
				return fmt.Errorf("rproxy mapping has an external port conflict on %d", extPort)
			}
		}
		cfg.Mappings = append(cfg.Mappings, state.RproxyMapping{
			Name: name, ExtPort: extPort, TargetHost: targetHost, TargetPort: targetPort, Proto: proto, Tag: tag,
		})
		return nil
	})
}

func (a *App) RproxyDel(ctx context.Context, name string) error {
	return a.rproxyEdit(ctx, func(cfg *state.RproxyConfig) error {
		i := slices.IndexFunc(cfg.Mappings, func(m state.RproxyMapping) bool { return m.Name == name })
		if i < 0 {
			return errors.New("rproxy mapping does not exist")
		}
		cfg.Mappings = slices.Delete(cfg.Mappings, i, i+1)
		return nil
	})
}

func (a *App) rproxyEdit(ctx context.Context, edit func(*state.RproxyConfig) error) error {
	return a.edit(ctx, func(st *state.State) error {
		if err := clientOnly(st); err != nil {
			return err
		}
		if st.Client.RproxyC == nil {
			st.Client.RproxyC = &state.RproxyConfig{}
		}
		return edit(st.Client.RproxyC)
	})
}

type FwdEnableRequest struct {
	Domain     string
	PublicHost string
	PublicPort int
	ListenPort int
	Transport  string
	Path       string
	User       string
	UUID       string
	CertPath   string
	KeyPath    string
	ZipPath    string
}

type FwdShare struct {
	Link      string `json:"link"`
	Transport string `json:"transport"`
}

func fwdSlot(st *state.State, which string) (**state.FwdConfig, error) {
	if err := clientOnly(st); err != nil {
		return nil, err
	}
	switch which {
	case "fwd0":
		return &st.Client.Fwd0, nil
	case "fwd1":
		return &st.Client.Fwd1, nil
	default:
		return nil, errors.New("forwarding entry must be fwd0 or fwd1")
	}
}

func (a *App) FwdEnable(ctx context.Context, which string, req FwdEnableRequest) error {
	if req.Domain == "" || req.PublicHost == "" || req.PublicPort < 1 || req.PublicPort > 65535 {
		return errors.New("forwarding entry requires a domain, public host, and valid public port")
	}
	if req.ZipPath != "" && (req.CertPath != "" || req.KeyPath != "") {
		return errors.New("--cert-zip cannot be combined with --cert or --key")
	}
	if (req.CertPath == "") != (req.KeyPath == "") {
		return errors.New("--cert and --key must be provided together")
	}
	if req.Transport == "" {
		req.Transport = "xhttp"
	}
	if req.Path == "" {
		req.Path = "/" + which
	}
	if req.User == "" {
		req.User = "main"
	}
	if req.UUID == "" {
		var err error
		req.UUID, err = randomUUID()
		if err != nil {
			return err
		}
	}
	return a.change(ctx, func(st *state.State) (*state.State, []txn.Target, error) {
		if st == nil {
			return nil, nil, errors.New("state is not initialized")
		}
		slot, err := fwdSlot(st, which)
		if err != nil {
			return nil, nil, err
		}
		if *slot == nil {
			*slot = &state.FwdConfig{}
		}
		cfg := *slot
		cfg.Enabled, cfg.Domain, cfg.PublicHost, cfg.PublicPort = true, req.Domain, req.PublicHost, req.PublicPort
		cfg.ListenPort, cfg.Transport, cfg.Path = req.ListenPort, req.Transport, req.Path
		defaultPort := 18443
		if which == "fwd1" {
			defaultPort = 18444
		}
		cfg.ListenPort = cfg.EffectivePort(defaultPort)
		user := state.User{ID: req.User, UUID: req.UUID}
		if i := slices.IndexFunc(cfg.Users, func(u state.User) bool { return u.ID == req.User }); i >= 0 {
			cfg.Users[i] = user
		} else {
			cfg.Users = append(cfg.Users, user)
		}
		if err := st.Validate(); err != nil {
			return nil, nil, err
		}
		chain, key, targets, err := a.fwdCertificate(which, req)
		if err != nil {
			return nil, nil, err
		}
		cfg.Cert.CertFile, cfg.Cert.KeyFile = chain, key
		return st, targets, nil
	}, true)
}

func (a *App) fwdCertificate(which string, req FwdEnableRequest) (chain, key string, targets []txn.Target, err error) {
	dir := filepath.Join(a.options().EtcDir, "ssl")
	chain = filepath.Join(dir, which+"-fullchain.pem")
	key = filepath.Join(dir, which+"-privkey.pem")

	if req.ZipPath == "" && req.CertPath == "" {
		_, chainErr := os.Stat(chain)
		_, keyErr := os.Stat(key)
		if errors.Is(chainErr, os.ErrNotExist) || errors.Is(keyErr, os.ErrNotExist) {
			chain, key = a.certPaths(state.CertConfig{})
		}
		_, err := cert.Inspect(chain, key)
		return chain, key, nil, err
	}
	if req.ZipPath != "" {
		dir, err := os.MkdirTemp(a.Txn.TxnDir, "fwd-cert-")
		if err != nil {
			return "", "", nil, errors.New("cannot stage forwarding certificate ZIP")
		}
		defer os.RemoveAll(dir)
		req.CertPath, req.KeyPath, err = cert.ExtractZip(req.ZipPath, dir)
		if err != nil {
			return "", "", nil, err
		}
	}
	certPEM, keyPEM, err := cert.ReadPair(req.CertPath, req.KeyPath)
	if err != nil {
		return "", "", nil, err
	}
	return chain, key, []txn.Target{
		{Path: chain, Content: certPEM, Mode: 0644},
		{Path: key, Content: keyPEM, Mode: 0600},
	}, nil
}

func (a *App) fwdEdit(ctx context.Context, which string, edit func(*state.FwdConfig) error) error {
	return a.edit(ctx, func(st *state.State) error {
		slot, err := fwdSlot(st, which)
		if err != nil {
			return err
		}
		if *slot == nil {
			return errors.New("forwarding entry is not configured")
		}
		return edit(*slot)
	})
}

func (a *App) FwdDisable(ctx context.Context, which string) error {
	return a.fwdEdit(ctx, which, func(cfg *state.FwdConfig) error {
		cfg.Enabled = false
		return nil
	})
}

func (a *App) FwdSetTransport(ctx context.Context, which, transport string) error {
	if transport != "xhttp" && transport != "tcp" {
		return errors.New("forwarding transport must be xhttp or tcp")
	}
	return a.fwdEdit(ctx, which, func(cfg *state.FwdConfig) error {
		cfg.Transport = transport
		return nil
	})
}

func (a *App) FwdUserList(ctx context.Context, which string) ([]string, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	slot, err := fwdSlot(st, which)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	if cfg := *slot; cfg != nil {
		mask := publicText(st)
		for _, user := range cfg.Users {
			ids = append(ids, mask(user.ID))
		}
	}
	return ids, nil
}

func (a *App) FwdUserAdd(ctx context.Context, which, id, uuid string) error {
	if uuid == "" {
		var err error
		uuid, err = randomUUID()
		if err != nil {
			return err
		}
	}
	return a.fwdEdit(ctx, which, func(cfg *state.FwdConfig) error {
		cfg.Users = append(cfg.Users, state.User{ID: id, UUID: uuid})
		return nil
	})
}

func (a *App) FwdUserDel(ctx context.Context, which, id string) error {
	return a.fwdEdit(ctx, which, func(cfg *state.FwdConfig) error {
		i := slices.IndexFunc(cfg.Users, func(u state.User) bool { return u.ID == id })
		if i < 0 {
			return errors.New("forwarding user does not exist")
		}
		if cfg.Enabled && len(cfg.Users) == 1 {
			return errors.New("an enabled forwarding entry requires at least one user")
		}
		cfg.Users = slices.Delete(cfg.Users, i, i+1)
		return nil
	})
}

func (a *App) FwdShow(ctx context.Context, which, id string) (*FwdShare, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	slot, err := fwdSlot(st, which)
	if err != nil {
		return nil, err
	}
	cfg := *slot
	if cfg == nil || !cfg.Enabled {
		return nil, errors.New("forwarding entry is not enabled")
	}
	if cfg.Domain == "" || cfg.PublicHost == "" || cfg.PublicPort == 0 {
		return nil, errors.New("forwarding public endpoint is not configured")
	}
	for _, user := range cfg.Users {
		if id != "" && user.ID != id {
			continue
		}
		transport := cfg.Transport
		if transport == "" {
			transport = "xhttp"
		}
		query := url.Values{"type": {transport}, "security": {"tls"}, "encryption": {"none"}, "sni": {cfg.Domain}}
		if transport == "xhttp" {
			path := cfg.Path
			if path == "" {
				path = "/" + which
			}
			query.Set("path", path)
		}
		link := &url.URL{Scheme: "vless", User: url.User(user.UUID),
			Host:     net.JoinHostPort(cfg.PublicHost, strconv.Itoa(cfg.PublicPort)),
			RawQuery: query.Encode(), Fragment: publicText(st)(user.ID)}
		return &FwdShare{Link: link.String(), Transport: transport}, nil
	}
	return nil, errors.New("forwarding user does not exist")
}
