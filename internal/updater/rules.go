package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/stuinx/den/internal/txn"
)

const (
	defaultRulesURL = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download"
	defaultCNURL    = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt"
)

type RulesOptions struct {
	RulesDir   string
	OfflineDir string
	BaseURL    string
	URLs       map[string]string
	Mirrors    []string
	SHA256     map[string]string
	HTTPClient *http.Client
}

type RulesResult struct {
	RulesDir     string        `json:"rulesDir"`
	ManifestPath string        `json:"manifestPath"`
	Manifest     RulesManifest `json:"manifest"`
}

type RulesManifest struct {
	GeoIPSHA256      string    `json:"geoipSha256"`
	GeoSiteSHA256    string    `json:"geositeSha256"`
	DirectListSHA256 string    `json:"directListSha256"`
	CNTxtSHA256      string    `json:"cnTxtSha256"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type RuleBundle struct {
	Result  RulesResult
	Targets []txn.Target
}

var ruleNames = []string{"geoip.dat", "geosite.dat", "direct-list.txt", "cn.txt"}

func UpdateRules(ctx context.Context, opts RulesOptions) (*RulesResult, error) {
	bundle, err := PrepareRules(ctx, opts)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := txn.ReplaceFiles(bundle.Result.RulesDir, bundle.Targets); err != nil {
		return nil, fmt.Errorf("install rules: %w", err)
	}
	return &bundle.Result, nil
}

// PrepareRules downloads and verifies the entire bundle without touching the live directory.
func PrepareRules(ctx context.Context, opts RulesOptions) (*RuleBundle, error) {
	if opts.RulesDir == "" {
		return nil, errors.New("rules output directory is required")
	}
	dir, err := filepath.Abs(opts.RulesDir)
	if err != nil {
		return nil, errors.New("invalid rules output directory")
	}
	offlineManifest := RulesManifest{}
	if opts.OfflineDir != "" {
		path := filepath.Join(opts.OfflineDir, "rules-manifest.json")
		if data, err := local(path, 64<<10); err == nil {
			_ = json.Unmarshal(data, &offlineManifest)
		}
	}
	actual := make(map[string]string)
	bundle := &RuleBundle{}
	for _, name := range ruleNames {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		endpoint, standard := sourceURL(opts, name)
		want := opts.SHA256[name]
		if want == "" {
			want, err = ruleChecksum(ctx, opts, offlineManifest, name, endpoint, standard)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
		if !validSHA256(want) {
			return nil, fmt.Errorf("%s: missing or invalid SHA256", name)
		}
		var data []byte
		if opts.OfflineDir == "" {
			data, err = mirrored(ctx, opts, endpoint, 96<<20)
		} else {
			data, err = local(filepath.Join(opts.OfflineDir, name), 96<<20)
		}
		if err != nil || len(data) == 0 {
			return nil, fmt.Errorf("%s: cannot read a nonempty rule source", name)
		}
		actual[name] = sum(data)
		if !strings.EqualFold(actual[name], want) {
			return nil, fmt.Errorf("%s: SHA256 mismatch", name)
		}
		bundle.Targets = append(bundle.Targets, txn.Target{Path: filepath.Join(dir, name), Content: data, Mode: 0644})
	}
	manifest := RulesManifest{GeoIPSHA256: actual["geoip.dat"], GeoSiteSHA256: actual["geosite.dat"],
		DirectListSHA256: actual["direct-list.txt"], CNTxtSHA256: actual["cn.txt"], UpdatedAt: time.Now().UTC()}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	bundle.Result = RulesResult{RulesDir: dir, ManifestPath: filepath.Join(dir, "rules-manifest.json"), Manifest: manifest}
	bundle.Targets = append(bundle.Targets, txn.Target{Path: bundle.Result.ManifestPath, Content: append(data, '\n'), Mode: 0644})
	return bundle, nil
}

func sourceURL(opts RulesOptions, name string) (string, bool) {
	if source := opts.URLs[name]; source != "" {
		return source, false
	}
	if opts.BaseURL != "" {
		return strings.TrimRight(opts.BaseURL, "/") + "/" + name, false
	}
	if name == "cn.txt" {
		return defaultCNURL, true
	}
	return defaultRulesURL + "/" + name, true
}

func ruleChecksum(ctx context.Context, opts RulesOptions, manifest RulesManifest, name, endpoint string, standard bool) (string, error) {
	if opts.OfflineDir != "" {
		for _, suffix := range []string{".sha256sum", ".sha256"} {
			data, err := local(filepath.Join(opts.OfflineDir, name+suffix), 8192)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return "", err
			}
			return parseChecksum(data, name)
		}
		return map[string]string{"geoip.dat": manifest.GeoIPSHA256, "geosite.dat": manifest.GeoSiteSHA256,
			"direct-list.txt": manifest.DirectListSHA256, "cn.txt": manifest.CNTxtSHA256}[name], nil
	}
	if standard && (name == "direct-list.txt" || name == "cn.txt") {
		return upstreamTextChecksum(ctx, opts.HTTPClient, name)
	}
	for _, suffix := range []string{".sha256sum", ".sha256"} {
		data, err := mirrored(ctx, opts, endpoint+suffix, 8192)
		if err == nil {
			return parseChecksum(data, name)
		}
	}
	return "", errors.New("upstream SHA256 checksum is unavailable")
}

// The default text sources do not publish sidecars. Use GitHub's release
// digest or the independently retrieved canonical contents, never mirror bytes.
func upstreamTextChecksum(ctx context.Context, client *http.Client, name string) (string, error) {
	if name == "direct-list.txt" {
		data, err := download(ctx, client, "https://api.github.com/repos/Loyalsoldier/v2ray-rules-dat/releases/latest", 2<<20)
		var release struct {
			Assets []struct{ Name, Digest string }
		}
		if err != nil || json.Unmarshal(data, &release) != nil {
			return "", errors.New("cannot read upstream release SHA256 metadata")
		}
		for _, asset := range release.Assets {
			if asset.Name == name && strings.HasPrefix(asset.Digest, "sha256:") {
				return strings.TrimPrefix(asset.Digest, "sha256:"), nil
			}
		}
		return "", errors.New("upstream release lacks the direct-list SHA256")
	}
	data, err := download(ctx, client, "https://api.github.com/repos/Loyalsoldier/geoip/contents/text/cn.txt?ref=release", 2<<20)
	var file struct{ Encoding, Content string }
	if err != nil || json.Unmarshal(data, &file) != nil || file.Encoding != "base64" {
		return "", errors.New("cannot read canonical upstream CN rules")
	}
	canonical, err := base64.StdEncoding.DecodeString(file.Content)
	if err != nil || len(canonical) == 0 {
		return "", errors.New("invalid canonical upstream CN rules")
	}
	return sum(canonical), nil
}

func mirrored(ctx context.Context, opts RulesOptions, endpoint string, limit int64) ([]byte, error) {
	if data, err := download(ctx, opts.HTTPClient, endpoint, limit); err == nil {
		return data, nil
	}
	for _, mirror := range opts.Mirrors {
		if data, err := download(ctx, opts.HTTPClient, strings.TrimRight(mirror, "/")+"/"+endpoint, limit); err == nil {
			return data, nil
		}
	}
	return nil, errors.New("download failed from source and mirrors")
}

func validSHA256(raw string) bool {
	decoded, err := hex.DecodeString(raw)
	return err == nil && len(decoded) == sha256.Size
}

func sum(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func parseChecksum(data []byte, name string) (string, error) {
	line := bytes.TrimSpace(data)
	fields := strings.Fields(string(line))
	if bytes.ContainsRune(line, '\n') || len(fields) < 1 || len(fields) > 2 || !validSHA256(fields[0]) ||
		(len(fields) == 2 && strings.TrimPrefix(fields[1], "*") != name) {
		return "", errors.New("invalid SHA256 checksum file")
	}
	return fields[0], nil
}

func download(ctx context.Context, client *http.Client, raw string, limit int64) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("invalid download URL")
	}
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	safe := *client
	redirect := safe.CheckRedirect
	safe.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if u.Scheme == "https" && next.URL.Scheme != "https" {
			return http.ErrUseLastResponse
		}
		if redirect != nil {
			return redirect(next, via)
		}
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, errors.New("invalid download request")
	}
	resp, err := safe.Do(req)
	if err != nil {
		return nil, errors.New("download request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}
	return limited(resp.Body, limit)
}

func local(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("source must be a regular file within the size limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return limited(file, limit)
}

func limited(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("download or local source exceeds size limit or cannot be read")
	}
	return data, nil
}
