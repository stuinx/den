package acme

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
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/stuinx/den/internal/cert"
	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
)

const (
	ProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory"
	StagingDirectory    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	responseLimit       = 4 << 20
)

type IssueRequest struct {
	Domain         string
	Email          string
	CFToken        string
	TokenFile      string
	AccountKeyPath string
	CertPath       string
	KeyPath        string
	CertMode       os.FileMode
	Staging        bool
	DirectoryURL   string
	CFBaseURL      string
	HTTPClient     *http.Client
	WaitTXT        func(ctx context.Context, name, value string) error
	PollInterval   time.Duration
	Timeout        time.Duration

	// Install lets an app commit the verified pair within its deployment transaction.
	Install func(ctx context.Context, chainPEM, keyPEM []byte) error
}

type IssueResult struct {
	CertPath string
	KeyPath  string
	Info     *cert.Info
}

type RenewRequest struct {
	IssueRequest
	Days       int
	Force      bool
	AfterRenew func(context.Context, *IssueResult) error
}

var domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func ExpandWildcardSANs(domain string) []string {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	labels := strings.Split(domain, ".")
	if len(labels) < 2 || len(domain) > 251 || !strings.ContainsAny(labels[len(labels)-1], "abcdefghijklmnopqrstuvwxyz") {
		return nil
	}
	for _, label := range labels {
		if !domainLabel.MatchString(label) {
			return nil
		}
	}
	base := domain
	if len(labels) > 3 {
		base = strings.Join(labels[1:], ".")
	}
	if base == domain {
		return []string{"*." + domain, domain}
	}
	return []string{"*." + domain, "*." + base, base}
}

func Issue(ctx context.Context, req IssueRequest) (*IssueResult, error) {
	sans := ExpandWildcardSANs(req.Domain)
	if len(sans) == 0 {
		return nil, errors.New("invalid certificate domain")
	}
	if !safeFilePair(req.CertPath, req.KeyPath) {
		return nil, errors.New("certificate and private key require distinct absolute paths")
	}
	if req.CertMode == 0 {
		req.CertMode = 0644
	}
	if req.CertMode != 0644 && req.CertMode != 0600 {
		return nil, errors.New("certificate mode must be 0644 or 0600")
	}
	if req.AccountKeyPath == "" {
		req.AccountKeyPath = filepath.Join(filepath.Dir(req.KeyPath), "acme-account.pem")
	}
	for _, path := range []string{req.CertPath, req.KeyPath, req.AccountKeyPath, req.TokenFile} {
		if path != "" && (!filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\\\x00\r\n")) {
			return nil, errors.New("ACME files require clean absolute paths")
		}
	}
	if req.AccountKeyPath == req.KeyPath || req.AccountKeyPath == req.CertPath ||
		(req.TokenFile != "" && (req.TokenFile == req.AccountKeyPath || req.TokenFile == req.CertPath || req.TokenFile == req.KeyPath)) {
		return nil, errors.New("ACME file paths overlap")
	}
	if req.Timeout <= 0 {
		req.Timeout = 10 * time.Minute
	}
	if req.PollInterval <= 0 {
		req.PollInterval = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()
	provider, err := newCloudflare(req)
	if err != nil {
		return nil, err
	}
	// Serialize issuance using the account directory, including account-key creation.
	accountDir := filepath.Dir(req.AccountKeyPath)
	if err := os.MkdirAll(accountDir, 0700); err != nil {
		return nil, errors.New("cannot create ACME account directory")
	}
	lock, err := os.Open(accountDir)
	if err != nil {
		return nil, errors.New("cannot open ACME account directory")
	}
	defer lock.Close()
	if err := lockAccount(ctx, lock); err != nil {
		return nil, err
	}
	account, err := accountKey(req.AccountKeyPath)
	if err != nil {
		return nil, err
	}
	if req.DirectoryURL == "" {
		req.DirectoryURL = ProductionDirectory
		if req.Staging {
			req.DirectoryURL = StagingDirectory
		}
	}
	client := acmeClient{http: protectedClient(req.HTTPClient), key: account, interval: req.PollInterval}
	chain, key, err := client.issue(ctx, req, provider, sans)
	if err != nil {
		return nil, err
	}
	info, err := verifyPair(accountDir, chain, key, sans)
	if err != nil {
		return nil, err
	}
	if req.Install != nil {
		if err := req.Install(ctx, chain, key); err != nil {
			return nil, errors.New("verified ACME certificate could not be installed")
		}
	} else {
		targets := []txn.Target{
			{Path: req.KeyPath, Content: key, Mode: 0600},
			{Path: req.CertPath, Content: chain, Mode: req.CertMode},
		}
		if req.CFToken != "" && req.TokenFile != "" {
			targets = append(targets, txn.Target{Path: req.TokenFile, Content: []byte(provider.token + "\n"), Mode: 0600})
		}
		if err := publishPair(ctx, req, targets); err != nil {
			return nil, err
		}
	}
	return &IssueResult{CertPath: req.CertPath, KeyPath: req.KeyPath, Info: info}, nil
}

func safeFilePair(chain, key string) bool {
	return filepath.IsAbs(chain) && filepath.IsAbs(key) && chain != key
}

func publishPair(ctx context.Context, req IssueRequest, targets []txn.Target) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// A distinct subdirectory avoids acquiring the account lock twice.
	dir := filepath.Join(filepath.Dir(req.AccountKeyPath), ".certificate")
	if err := txn.ReplaceFiles(dir, targets); err != nil {
		return errors.New("cannot publish verified ACME certificate pair")
	}
	return nil
}

func RenewIfNeeded(ctx context.Context, req RenewRequest) (bool, error) {
	days := req.Days
	if days == 0 {
		days = 30
	}
	if days < 0 || days > 3650 {
		return false, errors.New("renewal interval must be between 1 and 3650 days")
	}
	sans := ExpandWildcardSANs(req.Domain)
	if len(sans) == 0 {
		return false, errors.New("invalid certificate domain")
	}
	if !req.Force {
		if info, err := cert.Inspect(req.CertPath, req.KeyPath); err == nil &&
			hasSANs(info.DNSNames, sans) && time.Until(info.NotAfter) > time.Duration(days)*24*time.Hour {
			return false, nil
		}
	}
	result, err := Issue(ctx, req.IssueRequest)
	if err != nil {
		return false, err
	}
	if req.AfterRenew != nil {
		if err := req.AfterRenew(ctx, result); err != nil {
			return true, errors.New("certificate renewed, but post-renewal action failed")
		}
	}
	return true, nil
}

func verifyPair(dir string, chain, key []byte, sans []string) (*cert.Info, error) {
	stage, err := os.MkdirTemp(dir, ".acme-pair-")
	if err != nil {
		return nil, errors.New("cannot stage ACME certificate")
	}
	defer os.RemoveAll(stage)
	chainPath, keyPath := filepath.Join(stage, "chain"), filepath.Join(stage, "key")
	if err := state.WriteAtomic(chainPath, chain, 0600); err != nil {
		return nil, errors.New("cannot stage ACME certificate")
	}
	if err := state.WriteAtomic(keyPath, key, 0600); err != nil {
		return nil, errors.New("cannot stage ACME private key")
	}
	info, err := cert.Inspect(chainPath, keyPath)
	if err != nil || !hasSANs(info.DNSNames, sans) {
		return nil, errors.New("ACME certificate, private key or requested SANs do not match")
	}
	return info, nil
}

func hasSANs(got, want []string) bool {
	for _, name := range want {
		if !slices.ContainsFunc(got, func(value string) bool { return strings.EqualFold(value, name) }) {
			return false
		}
	}
	return true
}

func lockAccount(ctx context.Context, file *os.File) error {
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return errors.New("cannot lock ACME account directory")
		}
		if err := wait(ctx, 100*time.Millisecond); err != nil {
			return err
		}
	}
}

func accountKey(path string) (*ecdsa.PrivateKey, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return nil, errors.New("ACME account key must be a 0600 regular file")
		}
		data, err := bounded(f, 8192)
		block, rest := pem.Decode(data)
		if err != nil || block == nil || block.Type != "EC PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("invalid ACME account key format")
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil || key.Curve != elliptic.P256() {
			return nil, errors.New("ACME account key must use P-256")
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("cannot read ACME account key")
	}
	key, encoded, err := newKey()
	if err != nil {
		return nil, err
	}
	if err := state.WriteAtomic(path, encoded, 0600); err != nil {
		return nil, errors.New("cannot save ACME account key")
	}
	return key, nil
}

func newKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, errors.New("cannot generate P-256 private key")
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, errors.New("cannot encode P-256 private key")
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

type directory struct {
	Nonce   string `json:"newNonce"`
	Account string `json:"newAccount"`
	Order   string `json:"newOrder"`
}

type identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type challenge struct {
	Type  string `json:"type"`
	URL   string `json:"url"`
	Token string `json:"token"`
}

type authorization struct {
	Status     string      `json:"status"`
	Identifier identifier  `json:"identifier"`
	Wildcard   bool        `json:"wildcard"`
	Challenges []challenge `json:"challenges"`
}

type order struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate"`
}

type acmeClient struct {
	http     *http.Client
	key      *ecdsa.PrivateKey
	dir      directory
	account  string
	nonce    string
	interval time.Duration
}

var b64 = base64.RawURLEncoding

func (c *acmeClient) issue(ctx context.Context, req IssueRequest, provider *cloudflare, sans []string) ([]byte, []byte, error) {
	meta, headers, code, err := request(ctx, c.http, http.MethodGet, req.DirectoryURL, "", nil, "", "ACME directory")
	if err != nil {
		return nil, nil, err
	}
	if code != http.StatusOK || json.Unmarshal(meta, &c.dir) != nil ||
		c.dir.Nonce == "" || c.dir.Account == "" || c.dir.Order == "" {
		return nil, nil, errors.New("invalid ACME directory response")
	}
	c.nonce = headers.Get("Replay-Nonce")
	account := struct {
		Agreed  bool     `json:"termsOfServiceAgreed"`
		Contact []string `json:"contact,omitempty"`
	}{Agreed: true}
	if req.Email != "" {
		account.Contact = []string{"mailto:" + req.Email}
	}
	_, headers, err = c.post(ctx, c.dir.Account, account, "account registration")
	if err != nil {
		return nil, nil, err
	}
	var ok bool
	if c.account, ok = resolveURL(c.dir.Account, headers.Get("Location")); !ok {
		return nil, nil, errors.New("ACME account response lacks a valid location")
	}
	ids := make([]identifier, 0, len(sans))
	for _, name := range sans {
		ids = append(ids, identifier{Type: "dns", Value: name})
	}
	data, headers, err := c.post(ctx, c.dir.Order, map[string]any{"identifiers": ids}, "order creation")
	if err != nil {
		return nil, nil, err
	}
	orderURL, ok := resolveURL(c.dir.Order, headers.Get("Location"))
	var ord order
	if !ok || json.Unmarshal(data, &ord) != nil || ord.Finalize == "" || len(ord.Authorizations) != len(sans) {
		return nil, nil, errors.New("invalid ACME order response")
	}
	for _, endpoint := range ord.Authorizations {
		if err := c.authorize(ctx, endpoint, provider, req.WaitTXT, sans); err != nil {
			return nil, nil, err
		}
	}
	if err := c.poll(ctx, orderURL, "order readiness", func(data []byte) (bool, error) {
		if json.Unmarshal(data, &ord) != nil {
			return false, errors.New("invalid ACME order status")
		}
		return progress(ord.Status, "ready", "pending")
	}); err != nil {
		return nil, nil, err
	}
	key, keyPEM, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: sans}, key)
	if err != nil {
		return nil, nil, errors.New("cannot create ACME certificate request")
	}
	data, _, err = c.post(ctx, ord.Finalize, map[string]string{"csr": b64.EncodeToString(csr)}, "order finalize")
	if err != nil {
		return nil, nil, err
	}
	if json.Unmarshal(data, &ord) != nil {
		return nil, nil, errors.New("invalid ACME finalize response")
	}
	if ord.Status != "valid" {
		if _, err := progress(ord.Status, "valid", "ready", "processing"); err != nil {
			return nil, nil, err
		}
		if err := c.poll(ctx, orderURL, "order completion", func(data []byte) (bool, error) {
			if json.Unmarshal(data, &ord) != nil {
				return false, errors.New("invalid ACME order status")
			}
			return progress(ord.Status, "valid", "ready", "processing")
		}); err != nil {
			return nil, nil, err
		}
	}
	chain, _, err := c.post(ctx, ord.Certificate, nil, "certificate download")
	if err != nil {
		return nil, nil, err
	}
	return chain, keyPEM, nil
}

func (c *acmeClient) authorize(ctx context.Context, endpoint string, provider *cloudflare, waitTXT func(context.Context, string, string) error, sans []string) (err error) {
	data, _, err := c.post(ctx, endpoint, nil, "authorization lookup")
	if err != nil {
		return err
	}
	var auth authorization
	if json.Unmarshal(data, &auth) != nil {
		return errors.New("invalid ACME authorization")
	}
	domain := auth.Identifier.Value
	name := domain
	if auth.Wildcard {
		name = "*." + domain
	}
	if auth.Identifier.Type != "dns" || !slices.Contains(sans, name) {
		return errors.New("unexpected ACME authorization identifier")
	}
	switch auth.Status {
	case "valid":
		return nil
	case "pending":
	default:
		return errors.New("ACME authorization is not pending or valid")
	}
	var dns challenge
	for _, candidate := range auth.Challenges {
		if candidate.Type == "dns-01" {
			dns = candidate
			break
		}
	}
	if dns.URL == "" || dns.Token == "" {
		return errors.New("ACME authorization lacks a DNS-01 challenge")
	}
	jwk, _ := json.Marshal(c.jwk())
	thumb := sha256.Sum256(jwk)
	digest := sha256.Sum256([]byte(dns.Token + "." + b64.EncodeToString(thumb[:])))
	content := b64.EncodeToString(digest[:])
	fqdn := "_acme-challenge." + domain
	zone, err := provider.zone(ctx, domain)
	if err != nil {
		return err
	}
	id, err := provider.createTXT(ctx, zone, fqdn, content)
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		err = errors.Join(err, provider.deleteTXT(cleanup, zone, id))
	}()
	if waitTXT != nil {
		if err := waitTXT(ctx, fqdn, content); err != nil {
			return errors.Join(errors.New("ACME DNS propagation check failed"), ctx.Err())
		}
	} else if err := c.waitTXT(ctx, fqdn, content); err != nil {
		return err
	}
	if _, _, err := c.post(ctx, dns.URL, struct{}{}, "DNS challenge trigger"); err != nil {
		return err
	}
	return c.poll(ctx, endpoint, "DNS challenge validation", func(data []byte) (bool, error) {
		if json.Unmarshal(data, &auth) != nil {
			return false, errors.New("invalid ACME authorization status")
		}
		return progress(auth.Status, "valid", "pending", "processing")
	})
}

func progress(status, complete string, pending ...string) (bool, error) {
	if status == complete {
		return true, nil
	}
	if slices.Contains(pending, status) {
		return false, nil
	}
	return false, errors.New("ACME resource entered an unsuccessful status")
}

func (c *acmeClient) waitTXT(ctx context.Context, name, want string) error {
	for {
		values, err := net.DefaultResolver.LookupTXT(ctx, name+".")
		if err == nil && slices.Contains(values, want) {
			return nil
		}
		if err := wait(ctx, c.interval); err != nil {
			return fmt.Errorf("ACME DNS propagation: %w", err)
		}
	}
}

func (c *acmeClient) poll(ctx context.Context, url, step string, check func([]byte) (bool, error)) error {
	for {
		body, headers, err := c.post(ctx, url, nil, step)
		if err != nil {
			return err
		}
		done, err := check(body)
		if err != nil {
			return fmt.Errorf("ACME %s: %w", step, err)
		}
		if done {
			return nil
		}
		delay := c.interval
		retry := headers.Get("Retry-After")
		if seconds, err := strconv.ParseInt(retry, 10, 32); err == nil && seconds > 0 {
			delay = max(delay, time.Duration(seconds)*time.Second)
		} else if date, err := http.ParseTime(retry); err == nil {
			delay = max(delay, time.Until(date))
		}
		if err := wait(ctx, delay); err != nil {
			return fmt.Errorf("ACME %s: %w", step, err)
		}
	}
}

func wait(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type jwk struct {
	Curve string `json:"crv"`
	Type  string `json:"kty"`
	X     string `json:"x"`
	Y     string `json:"y"`
}

func (c *acmeClient) jwk() jwk {
	return jwk{"P-256", "EC", b64.EncodeToString(c.key.X.FillBytes(make([]byte, 32))),
		b64.EncodeToString(c.key.Y.FillBytes(make([]byte, 32)))}
}

func (c *acmeClient) post(ctx context.Context, endpoint string, payload any, step string) ([]byte, http.Header, error) {
	var data []byte
	if payload != nil {
		var err error
		data, err = json.Marshal(payload)
		if err != nil {
			return nil, nil, errors.New("cannot encode ACME payload")
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		if c.nonce == "" {
			_, headers, code, err := request(ctx, c.http, http.MethodHead, c.dir.Nonce, "", nil, "", "ACME nonce")
			if err != nil {
				return nil, nil, err
			}
			if c.nonce = headers.Get("Replay-Nonce"); code < 200 || code >= 300 || c.nonce == "" {
				return nil, nil, errors.New("ACME server did not return a replay nonce")
			}
		}
		protected := map[string]any{"alg": "ES256", "url": endpoint, "nonce": c.nonce}
		if c.account == "" {
			protected["jwk"] = c.jwk()
		} else {
			protected["kid"] = c.account
		}
		header, _ := json.Marshal(protected)
		head, encoded := b64.EncodeToString(header), b64.EncodeToString(data)
		digest := sha256.Sum256([]byte(head + "." + encoded))
		r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
		if err != nil {
			return nil, nil, errors.New("cannot sign ACME request")
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		jws, _ := json.Marshal(map[string]string{"protected": head, "payload": encoded, "signature": b64.EncodeToString(sig)})
		reply, headers, code, err := request(ctx, c.http, http.MethodPost, endpoint, "application/jose+json", jws, "", "ACME "+step)
		if err != nil {
			return nil, nil, err
		}
		c.nonce = headers.Get("Replay-Nonce")
		if code >= 200 && code < 300 {
			return reply, headers, nil
		}
		var problem struct{ Type string }
		_ = json.Unmarshal(reply, &problem)
		if attempt == 0 && problem.Type == "urn:ietf:params:acme:error:badNonce" {
			continue
		}
		return nil, nil, fmt.Errorf("ACME %s failed (HTTP %d)", step, code)
	}
	return nil, nil, errors.New("ACME replay nonce retry exhausted")
}

func protectedClient(base *http.Client) *http.Client {
	c := http.Client{Timeout: 30 * time.Second}
	if base != nil {
		c = *base
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func allowedURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "http" && (u.Hostname() == "localhost" || ip.IsLoopback())
}

func resolveURL(base, location string) (string, bool) {
	if location == "" {
		return "", false
	}
	root, err := url.Parse(base)
	if err != nil {
		return "", false
	}
	path, err := url.Parse(location)
	if err != nil {
		return "", false
	}
	full := root.ResolveReference(path).String()
	return full, allowedURL(full)
}

func bounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("invalid or oversized response")
	}
	return data, nil
}

func request(ctx context.Context, c *http.Client, method, endpoint, media string, body []byte, token, step string) ([]byte, http.Header, int, error) {
	if !allowedURL(endpoint) {
		return nil, nil, 0, fmt.Errorf("%s has an invalid endpoint", step)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, nil, 0, fmt.Errorf("cannot create %s request", step)
	}
	if media != "" {
		req.Header.Set("Content-Type", media)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, 0, errors.Join(fmt.Errorf("%s request failed", step), ctx.Err())
	}
	defer resp.Body.Close()
	data, err := bounded(resp.Body, responseLimit)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%s response could not be read", step)
	}
	return data, resp.Header, resp.StatusCode, nil
}
