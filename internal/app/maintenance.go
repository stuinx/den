package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/stuinx/den/internal/acme"
	"github.com/stuinx/den/internal/cert"
	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
	"github.com/stuinx/den/internal/updater"
)

func (a *App) defaultCFTokenFile() string {
	return filepath.Join(a.options().EtcDir, "ssl", "cf-token")
}

func certDomain(st *state.State) string {
	if st.Server != nil {
		return st.Server.Domain
	}
	if st.Client != nil {
		for _, fwd := range []*state.FwdConfig{st.Client.Fwd0, st.Client.Fwd1} {
			if fwd != nil && fwd.Enabled {
				return fwd.Domain
			}
		}
	}
	return ""
}

func (a *App) CertIssue(ctx context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
	configured, err := a.prepareCertificate(&req, false)
	if err != nil {
		return nil, err
	}
	result, err := acme.Issue(ctx, req)
	if err == nil && configured {
		err = a.pushIssuedCertificate(ctx, result)
	}
	return result, err
}

func (a *App) CertRenew(ctx context.Context, req acme.RenewRequest) (bool, error) {
	configured, err := a.prepareCertificate(&req.IssueRequest, true)
	if err != nil {
		return false, err
	}
	if !configured {
		return false, errors.New("initialize state before renewing certificates")
	}
	req.AfterRenew = a.pushIssuedCertificate
	return acme.RenewIfNeeded(ctx, req)
}

func (a *App) prepareCertificate(req *acme.IssueRequest, renewing bool) (bool, error) {
	if req.TokenFile != "" && !filepath.IsAbs(req.TokenFile) {
		path, err := filepath.Abs(req.TokenFile)
		if err != nil {
			return false, errors.New("invalid Cloudflare token file path")
		}
		req.TokenFile = path
	}
	st, err := state.Load(a.Txn.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		req.CertPath, req.KeyPath = a.certPaths(state.CertConfig{})
		if req.TokenFile == "" {
			req.TokenFile = a.defaultCFTokenFile()
		}
		return false, nil
	}
	if err != nil {
		return false, errors.New("cannot load certificate deployment state")
	}
	cfg, err := certConfig(st)
	if err != nil {
		return false, err
	}
	initial := *cfg
	req.CertPath, req.KeyPath = a.certPaths(initial)
	if req.Domain == "" {
		req.Domain = cfg.ACMEDomain
		if req.Domain == "" {
			req.Domain = certDomain(st)
		}
	}
	if req.Email == "" {
		req.Email = cfg.ACMEEmail
	}
	req.Staging = req.Staging || renewing && cfg.ACMEStaging
	if req.TokenFile == "" {
		req.TokenFile = cfg.TokenFile
	}
	if req.TokenFile == "" {
		req.TokenFile = a.defaultCFTokenFile()
		if req.CFToken == "" {
			req.CFToken = cfg.Token
		}
	}
	req.Install = func(ctx context.Context, chain, key []byte) error {
		deployment := *a
		return deployment.change(ctx, func(current *state.State) (*state.State, []txn.Target, error) {
			if current == nil {
				return nil, nil, errors.New("certificate deployment state was removed")
			}
			cfg, err := certConfig(current)
			if err != nil {
				return nil, nil, err
			}
			if *cfg != initial || certDomain(current) != certDomain(st) {
				return nil, nil, errors.New("certificate configuration changed during issuance")
			}
			deployment.reapplyUI = current.UI != nil && current.UI.TLS
			cfg.CertFile, cfg.KeyFile, cfg.TokenFile = req.CertPath, req.KeyPath, req.TokenFile
			cfg.ACMEDomain, cfg.ACMEEmail, cfg.ACMEStaging = req.Domain, req.Email, req.Staging
			cfg.Token = ""
			mode := req.CertMode
			if mode == 0 {
				mode = 0644
			}
			targets := []txn.Target{{Path: req.KeyPath, Content: key, Mode: 0600},
				{Path: req.CertPath, Content: chain, Mode: mode}}
			if req.CFToken != "" {
				targets = append(targets, txn.Target{Path: req.TokenFile, Content: []byte(strings.TrimSpace(req.CFToken) + "\n"), Mode: 0600})
			}
			return current, targets, nil
		}, true)
	}
	return true, nil
}

func (a *App) pushIssuedCertificate(ctx context.Context, result *acme.IssueResult) error {
	targets, err := cert.ReadTargets(a.syncPath())
	if err != nil {
		return errors.New("certificate installed, but sync targets could not be read")
	}
	for _, outcome := range cert.PushTargets(ctx, result.CertPath, result.KeyPath, targets, a.SSHExec) {
		if outcome.Err != nil {
			return errors.New("certificate installed, but one or more sync targets failed")
		}
	}
	return nil
}

func (a *App) RulesUpdate(ctx context.Context, opts updater.RulesOptions, noApply bool) (*updater.RulesResult, error) {
	copy := *a
	if opts.RulesDir == "" {
		opts.RulesDir = a.options().RulesDir
	}
	dir, err := filepath.Abs(opts.RulesDir)
	if err != nil {
		return nil, errors.New("invalid rules directory")
	}
	opts.RulesDir, copy.Opts.RulesDir = dir, dir
	if _, err := os.Stat(a.Txn.StatePath); errors.Is(err, os.ErrNotExist) {
		return updater.UpdateRules(ctx, opts)
	}
	bundle, err := updater.PrepareRules(ctx, opts)
	if err != nil {
		return nil, err
	}
	if err := copy.change(ctx, func(st *state.State) (*state.State, []txn.Target, error) {
		if st == nil {
			return nil, nil, errors.New("rules deployment state was removed")
		}
		return st, bundle.Targets, nil
	}, !noApply); err != nil {
		return nil, err
	}
	return &bundle.Result, nil
}

func (a *App) BinaryUpdate(ctx context.Context, opts updater.BinaryOptions) (*updater.BinaryResult, error) {
	if opts.TargetPath == "" {
		opts.TargetPath = a.options().DenPath
		if opts.TargetPath == "" {
			opts.TargetPath = "/usr/local/bin/den"
		}
	}
	if opts.FilePath == "" && opts.URL == "" {
		if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
			return nil, errors.New("default release requires Linux amd64 or arm64; provide an explicit source")
		}
		opts.URL = updater.BinaryReleaseURL + "/den-linux-" + runtime.GOARCH
	}
	var err error
	opts.SHA256, err = updater.ResolveBinaryChecksum(ctx, opts)
	if err != nil {
		return nil, err
	}
	return updater.UpdateBinary(ctx, opts)
}
