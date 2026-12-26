package rules

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/stuinx/den/internal/state"
)

type LiteManifest struct {
	GeoIPSHA256         string   `json:"geoipSha256"`
	GeoSiteSHA256       string   `json:"geositeSha256"`
	GeoIPTags           []string `json:"geoipTags"`
	GeoSiteTags         []string `json:"geositeTags"`
	GeoIPOriginalSize   int      `json:"geoipOriginalSize"`
	GeoIPLiteSize       int      `json:"geoipLiteSize"`
	GeoSiteOriginalSize int      `json:"geositeOriginalSize"`
	GeoSiteLiteSize     int      `json:"geositeLiteSize"`
}

func CompileCNSet(geoipPath, manifestPath string, ipv6 bool, cachePath string) (bool, error) {
	data, err := os.ReadFile(geoipPath)
	if err != nil {
		return false, err
	}
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return false, err
	}
	var expected struct {
		SHA256 string `json:"geoipSha256"`
	}
	if err := json.Unmarshal(manifest, &expected); err != nil {
		return false, fmt.Errorf("decode rules manifest: %w", err)
	}
	digest := checksum(data)
	if expected.SHA256 != digest {
		return false, errors.New("geoip SHA256 does not match manifest geoipSha256")
	}
	header := fmt.Sprintf("# sha256=%s ipv6=%t\n", digest, ipv6)
	if cache, err := os.Open(cachePath); err == nil {
		line, readErr := bufio.NewReaderSize(cache, 128).ReadSlice('\n')
		cache.Close()
		if readErr == nil && string(line) == header {
			return true, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	var v4, v6 []netip.Prefix
	found := false
	err = listEntries(data, func(raw []byte) error {
		tag, err := entryTag(raw)
		if err != nil || !strings.EqualFold(tag, "cn") {
			return err
		}
		found = true
		entry, err := decodeGeoIP(raw)
		if err != nil {
			return err
		}
		if entry.ReverseMatch {
			return errors.New("geoip CN cannot be a reverse-match entry")
		}
		for _, cidr := range entry.CIDRs {
			addr, ok := netip.AddrFromSlice(cidr.IP)
			if !ok || cidr.Prefix > uint32(addr.BitLen()) {
				return errors.New("geoip CN contains an invalid CIDR")
			}
			prefix := netip.PrefixFrom(addr, int(cidr.Prefix)).Masked()
			if addr.Is4() {
				v4 = append(v4, prefix)
			} else if ipv6 {
				v6 = append(v6, prefix)
			}
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("decode geoip: %w", err)
	}
	if !found {
		return false, errors.New("geoip tag cn is missing")
	}
	var output strings.Builder
	output.WriteString(header)
	writeSet(&output, "cn4", "ipv4_addr", mergePrefixes(v4))
	if ipv6 {
		writeSet(&output, "cn6", "ipv6_addr", mergePrefixes(v6))
	}
	return false, state.WriteAtomic(cachePath, []byte(output.String()), 0644)
}

func mergePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return a.Bits() - b.Bits()
	})
	merged := prefixes[:0]
	for _, current := range prefixes {
		for len(merged) > 0 {
			last := merged[len(merged)-1]
			if last.Contains(current.Addr()) {
				current = last
				merged = merged[:len(merged)-1]
				continue
			}
			if last.Bits() == current.Bits() && last.Bits() > 0 {
				parent := netip.PrefixFrom(last.Addr(), last.Bits()-1).Masked()
				if parent.Contains(current.Addr()) {
					current = parent
					merged = merged[:len(merged)-1]
					continue
				}
			}
			break
		}
		merged = append(merged, current)
	}
	return merged
}

func writeSet(out io.Writer, name, addrType string, prefixes []netip.Prefix) {
	fmt.Fprintf(out, "set %s { type %s; flags interval; elements = { ", name, addrType)
	for i := 0; i < len(prefixes); {
		if i != 0 {
			fmt.Fprint(out, ", ")
		}
		first := prefixes[i]
		last := lastAddress(first)
		next := i + 1
		for next < len(prefixes) && last.Next() == prefixes[next].Addr() {
			last = lastAddress(prefixes[next])
			next++
		}
		if next == i+1 {
			fmt.Fprint(out, first)
		} else {
			fmt.Fprintf(out, "%s-%s", first.Addr(), last)
		}
		i = next
	}
	fmt.Fprintln(out, " }; }")
}

func lastAddress(prefix netip.Prefix) netip.Addr {
	data := prefix.Addr().AsSlice()
	for bit := prefix.Bits(); bit < len(data)*8; bit++ {
		data[bit/8] |= 1 << (7 - bit%8)
	}
	addr, _ := netip.AddrFromSlice(data)
	return addr
}

func checksum(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func CompileLiteGeo(geoipPath, geositePath string, geoipTags, geositeTags []string, outDir string) (*LiteManifest, error) {
	if outDir == "" {
		return nil, errors.New("output directory is required")
	}
	ipTags := normalizedTags(geoipTags, "cn", "private")
	siteTags := normalizedTags(geositeTags, "cn")
	geoip, err := os.ReadFile(geoipPath)
	if err != nil {
		return nil, err
	}
	geosite, err := os.ReadFile(geositePath)
	if err != nil {
		return nil, err
	}
	ipLite, err := trimEntries(geoip, ipTags)
	if err != nil {
		return nil, fmt.Errorf("geoip: %w", err)
	}
	siteLite, err := trimEntries(geosite, siteTags)
	if err != nil {
		return nil, fmt.Errorf("geosite: %w", err)
	}
	manifest := &LiteManifest{
		GeoIPSHA256: checksum(ipLite), GeoSiteSHA256: checksum(siteLite),
		GeoIPTags: ipTags, GeoSiteTags: siteTags,
		GeoIPOriginalSize: len(geoip), GeoIPLiteSize: len(ipLite),
		GeoSiteOriginalSize: len(geosite), GeoSiteLiteSize: len(siteLite),
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	// Join without cleaning so WriteAtomic can reject traversal in outDir.
	for _, output := range []struct {
		name string
		data []byte
	}{
		{"geoip-lite.dat", ipLite},
		{"geosite-lite.dat", siteLite},
		{"lite-manifest.json", append(data, '\n')},
	} {
		if err := state.WriteAtomic(outDir+string(filepath.Separator)+output.name, output.data, 0644); err != nil {
			return nil, err
		}
	}
	return manifest, nil
}

func trimEntries(data []byte, tags []string) ([]byte, error) {
	found := make(map[string]bool, len(tags))
	for _, tag := range tags {
		found[tag] = false
	}
	var lite []byte
	err := listEntries(data, func(raw []byte) error {
		tag, err := entryTag(raw)
		if err != nil {
			return err
		}
		tag = strings.ToLower(tag)
		if _, wanted := found[tag]; wanted {
			found[tag] = true
			// Keep Xray fields that the typed codec does not need to interpret.
			lite = appendBytes(lite, 1, raw)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, tag := range tags {
		if !found[tag] {
			return nil, fmt.Errorf("required tag %q is missing", tag)
		}
	}
	return lite, nil
}

func normalizedTags(tags []string, defaults ...string) []string {
	unique := make(map[string]bool)
	for _, group := range [][]string{tags, defaults} {
		for _, tag := range group {
			if tag = strings.ToLower(strings.TrimSpace(tag)); tag != "" {
				unique[tag] = true
			}
		}
	}
	result := make([]string, 0, len(unique))
	for tag := range unique {
		result = append(result, tag)
	}
	slices.Sort(result)
	return result
}

var standardTag = regexp.MustCompile(`^[a-z0-9_-]+$`)

func ExtractRequiredTags(st *state.State) (geoipTags, geositeTags []string) {
	if st != nil && st.Client != nil && st.Client.Routing != nil {
		cfg := st.Client.Routing
		matches := make([]state.RoutingRule, 0, len(cfg.Rules)+len(cfg.Presets))
		matches = append(matches, cfg.Rules...)
		for _, rule := range cfg.Presets {
			if preset, ok := LookupPreset(rule.Name); ok {
				matches = append(matches, state.RoutingRule{Domain: preset.Domain, IP: preset.IP})
			}
		}
		for _, rule := range matches {
			for _, source := range []struct {
				values []string
				isIP   bool
			}{{rule.IP, true}, {rule.Domain, false}} {
				for _, value := range source.values {
					value = strings.ToLower(strings.TrimSpace(value))
					prefix, tag, qualified := strings.Cut(value, ":")
					isIP := source.isIP
					if qualified {
						switch prefix {
						case "geoip":
							isIP = true
						case "geosite":
							isIP = false
						default:
							continue
						}
					} else {
						tag = value
					}
					tag, _, _ = strings.Cut(strings.TrimPrefix(tag, "!"), "@")
					if !standardTag.MatchString(tag) {
						continue
					}
					if isIP {
						geoipTags = append(geoipTags, tag)
					} else {
						geositeTags = append(geositeTags, tag)
					}
				}
			}
		}
	}
	return normalizedTags(geoipTags, "cn", "private"), normalizedTags(geositeTags, "cn")
}
