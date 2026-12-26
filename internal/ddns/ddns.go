package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/stuinx/den/internal/state"
)

const maxReply = 1 << 20

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	IPv4URL    string
	IPv6URL    string
}

type cache struct {
	Domain  string `json:"domain"`
	Proxied bool   `json:"proxied"`
	IPv4    string `json:"ipv4"`
	IPv6    string `json:"ipv6"`
}

var (
	validID    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	validLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

func ReadToken(path string) (string, error) {
	const message = "DDNS token must be a readable 0600 regular file containing one token"
	if path == "" {
		return "", errors.New(message)
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New(message)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return "", errors.New(message)
	}
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	token := strings.TrimSpace(string(data))
	if err != nil || len(data) > 4096 || !validID.MatchString(token) {
		return "", errors.New(message)
	}
	return token, nil
}

func (c Client) Run(ctx context.Context, cfg *state.DDNSConfig, cachePath string, force bool) (bool, error) {
	if cfg == nil || !cfg.Enabled || (cfg.Provider != "" && cfg.Provider != "cloudflare") {
		return false, errors.New("Cloudflare DDNS is not enabled")
	}
	token, err := ReadToken(cfg.TokenFile)
	if err != nil {
		return false, err
	}
	desired := cache{Domain: strings.ToLower(strings.TrimSuffix(cfg.Domain, ".")), Proxied: cfg.Proxied}
	if len(desired.Domain) > 253 || !strings.Contains(desired.Domain, ".") {
		return false, errors.New("invalid DDNS domain")
	}
	for _, label := range strings.Split(desired.Domain, ".") {
		if !validLabel.MatchString(label) {
			return false, errors.New("invalid DDNS domain")
		}
	}
	if !cfg.IPv4 && !cfg.IPv6 {
		return false, errors.New("DDNS requires IPv4 or IPv6")
	}
	if cfg.IPv4 {
		address := c.IPv4URL
		if address == "" {
			address = "https://api.ipify.org"
		}
		desired.IPv4, err = c.discover(ctx, address, true)
		if err != nil {
			return false, err
		}
	}
	if cfg.IPv6 {
		address := c.IPv6URL
		if address == "" {
			address = "https://api6.ipify.org"
		}
		desired.IPv6, err = c.discover(ctx, address, false)
		if err != nil {
			return false, err
		}
	}
	unlock, err := lockCache(ctx, cachePath)
	if err != nil {
		return false, err
	}
	defer unlock()
	previous := readCache(cachePath)
	sameConfig := !force && previous.Domain == desired.Domain && previous.Proxied == desired.Proxied
	if sameConfig && desired == previous {
		return false, nil
	}
	update4 := desired.IPv4 != "" && (!sameConfig || desired.IPv4 != previous.IPv4)
	update6 := desired.IPv6 != "" && (!sameConfig || desired.IPv6 != previous.IPv6)
	if !update4 && !update6 {
		return false, nil
	}
	zone, err := c.zone(ctx, token, desired.Domain)
	if err != nil {
		return false, err
	}
	for _, record := range []struct {
		kind, address string
		update        bool
	}{{"A", desired.IPv4, update4}, {"AAAA", desired.IPv6, update6}} {
		if record.update {
			if err := c.update(ctx, token, zone, desired, record.kind, record.address); err != nil {
				return false, err
			}
		}
	}
	data, err := json.Marshal(desired)
	if err != nil {
		return false, err
	}
	if err := state.WriteAtomic(cachePath, append(data, '\n'), 0600); err != nil {
		return true, errors.New("Cloudflare records updated but DDNS cache write failed")
	}
	return true, nil
}

func lockCache(ctx context.Context, path string) (func(), error) {
	if path == "" || strings.ContainsAny(path, "\\\x00") {
		return nil, errors.New("invalid DDNS cache path")
	}
	for _, part := range strings.Split(path, "/") {
		if part == ".." {
			return nil, errors.New("invalid DDNS cache path")
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, errors.New("cannot create DDNS cache directory")
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, errors.New("cannot open DDNS cache lock")
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		f.Close()
		return nil, errors.New("DDNS cache lock must be a 0600 regular file")
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			f.Close()
			return nil, errors.New("cannot lock DDNS cache")
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		}
	}
}

func readCache(path string) cache {
	var previous cache
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 4096 {
		return previous
	}
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &previous) != nil {
		return cache{}
	}
	return previous
}

func CachePath(statePath string) string {
	return filepath.Dir(statePath) + "/ddns-cache.json"
}

func (c Client) client() *http.Client {
	client := &http.Client{Timeout: 10 * time.Second}
	if c.HTTPClient != nil {
		*client = *c.HTTPClient
	}
	// Keep bearer tokens and mutation requests on their original endpoint.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client
}

func (c Client) discover(ctx context.Context, endpoint string, ipv4 bool) (string, error) {
	family := "IPv6"
	if ipv4 {
		family = "IPv4"
	}
	failure := fmt.Errorf("cannot discover public %s address", family)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", failure
	}
	response, err := c.client().Do(request)
	if err != nil {
		return "", failure
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 128))
	ip, parseErr := netip.ParseAddr(strings.TrimSpace(string(data)))
	if err != nil || response.StatusCode != http.StatusOK || parseErr != nil || ip.Is4In6() ||
		ip.Zone() != "" || ip.Is4() != ipv4 || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return "", failure
	}
	return ip.String(), nil
}

type resultItem struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c Client) zone(ctx context.Context, token, domain string) (string, error) {
	for strings.Contains(domain, ".") {
		var zones []resultItem
		if err := c.request(ctx, token, http.MethodGet, "/zones?name="+url.QueryEscape(domain), nil, &zones); err != nil {
			return "", fmt.Errorf("Cloudflare zone lookup: %w", err)
		}
		var id string
		for _, zone := range zones {
			if strings.EqualFold(zone.Name, domain) {
				if id != "" || !validID.MatchString(zone.ID) {
					return "", errors.New("Cloudflare zone lookup returned an invalid or ambiguous zone")
				}
				id = zone.ID
			}
		}
		if id != "" {
			return id, nil
		}
		_, domain, _ = strings.Cut(domain, ".")
	}
	return "", errors.New("no matching Cloudflare zone")
}

func (c Client) update(ctx context.Context, token, zone string, desired cache, kind, ip string) error {
	path := "/zones/" + zone + "/dns_records"
	var records []resultItem
	query := url.Values{"name": {desired.Domain}, "type": {kind}}
	if err := c.request(ctx, token, http.MethodGet, path+"?"+query.Encode(), nil, &records); err != nil {
		return fmt.Errorf("Cloudflare %s record lookup: %w", kind, err)
	}
	method := http.MethodPost
	if len(records) == 1 && validID.MatchString(records[0].ID) {
		method = http.MethodPut
		path += "/" + records[0].ID
	} else if len(records) != 0 {
		return fmt.Errorf("Cloudflare %s record lookup returned invalid or duplicate records", kind)
	}
	body := struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Content string `json:"content"`
		Proxied bool   `json:"proxied"`
		TTL     int    `json:"ttl"`
	}{kind, desired.Domain, ip, desired.Proxied, 1}
	if err := c.request(ctx, token, method, path, body, nil); err != nil {
		return fmt.Errorf("Cloudflare %s record write: %w", kind, err)
	}
	return nil
}

func (c Client) request(ctx context.Context, token, method, path string, body, result any) error {
	base := strings.TrimRight(c.BaseURL, "/")
	if base == "" {
		base = "https://api.cloudflare.com/client/v4"
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return errors.New("cannot encode API request")
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(payload))
	if err != nil {
		return errors.New("invalid API endpoint")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.client().Do(request)
	if err != nil {
		return errors.New("API request failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("API returned HTTP %d", response.StatusCode)
	}
	var envelope struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxReply+1))
	if err != nil || len(data) > maxReply || json.Unmarshal(data, &envelope) != nil || !envelope.Success {
		return errors.New("API returned an invalid response or rejected the request")
	}
	if result != nil && (len(envelope.Result) == 0 || envelope.Result[0] != '[' || json.Unmarshal(envelope.Result, result) != nil) {
		return errors.New("API returned an invalid result")
	}
	return nil
}
