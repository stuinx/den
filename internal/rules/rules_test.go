package rules

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stuinx/den/internal/state"
)

type ruleFixture struct {
	geoip, geosite, manifest, outDir string
	ipList                           GeoIPList
	siteList                         GeoSiteList
}

func fixtureRules(t *testing.T) ruleFixture {
	t.Helper()
	dir := t.TempDir()
	f := ruleFixture{
		geoip: filepath.Join(dir, "geoip.dat"), geosite: filepath.Join(dir, "geosite.dat"),
		manifest: filepath.Join(dir, "rules-manifest.json"), outDir: filepath.Join(dir, "out"),
	}
	var cn []CIDR
	for _, value := range []string{
		"192.0.2.128/25", "192.0.2.0/25", "192.0.2.7/32",
		"198.51.100.0/26", "198.51.100.64/26", "198.51.100.128/25",
		"2001:db8:0:1::/64", "2001:db8::/64", "2001:db8::1/128",
		"203.0.113.0/26", "203.0.113.64/27",
	} {
		cn = append(cn, cidrFor(value))
	}
	f.ipList = GeoIPList{Entries: []GeoIP{
		{CountryCode: "CN", CIDRs: cn},
		{CountryCode: "PRIVATE", CIDRs: []CIDR{cidrFor("10.0.0.0/8")}},
		{CountryCode: "US", CIDRs: []CIDR{cidrFor("198.18.0.0/15")}},
		{CountryCode: "AI", CIDRs: []CIDR{cidrFor("198.19.0.0/16")}, ReverseMatch: true},
	}}
	no, number := false, int64(-2)
	f.siteList = GeoSiteList{Entries: []GeoSite{
		{CountryCode: "CN", Domains: []Domain{{Type: RootDomain, Value: "cn.example"}}},
		{CountryCode: "AI", Domains: []Domain{{Type: Full, Value: "ai.example", Attributes: []DomainAttribute{
			{Key: "flag", Bool: &no}, {Key: "number", Int: &number},
		}}}},
		{CountryCode: "STREAMING", Domains: []Domain{{Type: Regex, Value: "stream[0-9]+\\.example"}}},
		{CountryCode: "OTHER", Domains: []Domain{{Type: Plain, Value: "other.example"}}},
	}}
	f.writeIP(t, EncodeGeoIPList(f.ipList))
	writeRulesFile(t, f.geosite, EncodeGeoSiteList(f.siteList))
	return f
}

func cidrFor(value string) CIDR {
	prefix := netip.MustParsePrefix(value)
	return CIDR{IP: prefix.Addr().AsSlice(), Prefix: uint32(prefix.Bits())}
}

func (f ruleFixture) writeIP(t *testing.T, data []byte) {
	t.Helper()
	writeRulesFile(t, f.geoip, data)
	writeRulesFile(t, f.manifest, []byte(`{"geoipSha256":"`+checksum(data)+`"}`))
}

func writeRulesFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func readRulesFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestProto(t *testing.T) {
	f := fixtureRules(t)
	if list, err := DecodeGeoIPList(EncodeGeoIPList(f.ipList)); err != nil || !reflect.DeepEqual(list, f.ipList) {
		t.Fatalf("GeoIP protobuf round trip failed: %v", err)
	}
	if list, err := DecodeGeoSiteList(EncodeGeoSiteList(f.siteList)); err != nil || !reflect.DeepEqual(list, f.siteList) {
		t.Fatalf("GeoSite protobuf round trip failed: %v", err)
	}
	// GeoIPList containing one CN entry with CIDR 192.0.2.0/24.
	known := []byte{0x0a, 0x0e, 0x0a, 0x02, 'C', 'N', 0x12, 0x08, 0x0a, 0x04, 192, 0, 2, 0, 0x10, 24}
	list := GeoIPList{Entries: []GeoIP{{CountryCode: "CN", CIDRs: []CIDR{cidrFor("192.0.2.0/24")}}}}
	if got := EncodeGeoIPList(list); !bytes.Equal(got, known) {
		t.Fatalf("wire encoding = %x, want %x", got, known)
	}
	for _, invalid := range [][]byte{{0x0a, 0x80}, {0x0a, 3, 0x0a, 0x02, 'C'}, {0x08, 1}} {
		if _, err := DecodeGeoIPList(invalid); err == nil {
			t.Errorf("accepted malformed protobuf %x", invalid)
		}
	}
}

func TestCompileCNSet(t *testing.T) {
	f := fixtureRules(t)
	cache := filepath.Join(f.outDir, "cn-nft.cache")
	compile := func(ipv6, wantHit bool) {
		t.Helper()
		hit, err := CompileCNSet(f.geoip, f.manifest, ipv6, cache)
		if err != nil || hit != wantHit {
			t.Fatalf("CompileCNSet(ipv6=%t) = %t, %v, want hit=%t", ipv6, hit, err, wantHit)
		}
	}
	compile(false, false)
	data := string(readRulesFile(t, cache))
	if !strings.Contains(data, "elements = { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0-203.0.113.95 };") || strings.Contains(data, "cn6") {
		t.Fatalf("unexpected IPv4 sets: %s", data)
	}
	compile(false, true)
	compile(true, false)
	data = string(readRulesFile(t, cache))
	if !strings.Contains(data, "set cn6 { type ipv6_addr; flags interval; elements = { 2001:db8::/63 }; }") {
		t.Fatalf("unexpected IPv6 sets: %s", data)
	}
	compile(true, true)
	f.ipList.Entries[0].CIDRs = append(f.ipList.Entries[0].CIDRs, cidrFor("198.18.0.0/15"))
	f.writeIP(t, EncodeGeoIPList(f.ipList))
	compile(true, false)
	if !strings.Contains(string(readRulesFile(t, cache)), "198.18.0.0/15") {
		t.Fatal("cache does not contain updated prefix")
	}
	writeRulesFile(t, f.manifest, []byte(`{"geoipSha256":"wrong"}`))
	if hit, err := CompileCNSet(f.geoip, f.manifest, true, cache); hit || err == nil || !strings.Contains(err.Error(), "SHA256") {
		t.Fatalf("mismatched SHA256 result = %t, %v", hit, err)
	}
}

func TestCacheHitSkipsProtobuf(t *testing.T) {
	f := fixtureRules(t)
	cache := filepath.Join(t.TempDir(), "cn-nft.cache")
	invalid := []byte{0xff}
	f.writeIP(t, invalid)
	writeRulesFile(t, cache, []byte("# sha256="+checksum(invalid)+" ipv6=false\n"))
	if hit, err := CompileCNSet(f.geoip, f.manifest, false, cache); !hit || err != nil {
		t.Fatalf("cache hit parsed protobuf: %t, %v", hit, err)
	}
	if hit, err := CompileCNSet(f.geoip, f.manifest, true, cache); hit || err == nil {
		t.Fatalf("cache miss accepted invalid protobuf: %t, %v", hit, err)
	}
}

func TestCompileLiteGeo(t *testing.T) {
	f := fixtureRules(t)
	manifest, err := CompileLiteGeo(f.geoip, f.geosite, []string{" AI ", "ai", "CN"}, []string{"Streaming", "cn"}, f.outDir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(manifest.GeoIPTags, []string{"ai", "cn", "private"}) ||
		!slices.Equal(manifest.GeoSiteTags, []string{"cn", "streaming"}) {
		t.Fatalf("unexpected tags: %v, %v", manifest.GeoIPTags, manifest.GeoSiteTags)
	}
	ipData := readRulesFile(t, filepath.Join(f.outDir, "geoip-lite.dat"))
	siteData := readRulesFile(t, filepath.Join(f.outDir, "geosite-lite.dat"))
	if manifest.GeoIPOriginalSize != len(EncodeGeoIPList(f.ipList)) || manifest.GeoSiteOriginalSize != len(EncodeGeoSiteList(f.siteList)) ||
		manifest.GeoIPLiteSize != len(ipData) || manifest.GeoSiteLiteSize != len(siteData) ||
		manifest.GeoIPLiteSize >= manifest.GeoIPOriginalSize || manifest.GeoSiteLiteSize >= manifest.GeoSiteOriginalSize ||
		manifest.GeoIPSHA256 != checksum(ipData) || manifest.GeoSiteSHA256 != checksum(siteData) {
		t.Fatalf("unexpected sizes or digest: %+v", manifest)
	}
	ip, err := DecodeGeoIPList(ipData)
	if err != nil || !reflect.DeepEqual(ip.Entries, []GeoIP{f.ipList.Entries[0], f.ipList.Entries[1], f.ipList.Entries[3]}) {
		t.Fatalf("unexpected lite GeoIP: %v", err)
	}
	site, err := DecodeGeoSiteList(siteData)
	if err != nil || !reflect.DeepEqual(site.Entries, []GeoSite{f.siteList.Entries[0], f.siteList.Entries[2]}) {
		t.Fatalf("unexpected lite GeoSite: %v", err)
	}
	var saved LiteManifest
	if err := json.Unmarshal(readRulesFile(t, filepath.Join(f.outDir, "lite-manifest.json")), &saved); err != nil || !reflect.DeepEqual(*manifest, saved) {
		t.Fatalf("manifest on disk does not match result: %v", err)
	}
	for _, name := range []string{"geoip-lite.dat", "geosite-lite.dat", "lite-manifest.json"} {
		info, err := os.Stat(filepath.Join(f.outDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0644 {
			t.Errorf("%s mode = %o, want 0644", name, info.Mode().Perm())
		}
	}
}

func TestCompileLiteGeoMissingTag(t *testing.T) {
	f := fixtureRules(t)
	for _, test := range []struct {
		ip, site []string
		want     string
	}{
		{[]string{"missing-ip"}, nil, "missing-ip"},
		{nil, []string{"missing-site"}, "missing-site"},
	} {
		if _, err := CompileLiteGeo(f.geoip, f.geosite, test.ip, test.site, f.outDir); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("missing tag result = %v, want %s", err, test.want)
		}
		if _, err := os.Stat(f.outDir); !os.IsNotExist(err) {
			t.Fatalf("missing tag should fail before writing output, got %v", err)
		}
	}
}

func TestExtractRequiredTags(t *testing.T) {
	st := &state.State{Client: &state.ClientConfig{Routing: &state.RoutingConfig{
		Rules: []state.RoutingRule{
			{IP: []string{"GeoIP:AI", "geoip:!private", "192.0.2.0/24", "2001:db8::1", "ext:other.dat:skip"}, Group: "ai"},
			{Domain: []string{"geosite:Streaming@video", "streaming", "geosite:AI", "full:api.example", "example.org", "ext:other.dat:skip"}, Group: "streaming"},
		},
	}}}
	ip, site := ExtractRequiredTags(st)
	if !slices.Equal(ip, []string{"ai", "cn", "private"}) || !slices.Equal(site, []string{"ai", "cn", "streaming"}) {
		t.Fatalf("tags = %v, %v", ip, site)
	}
	ip, site = ExtractRequiredTags(nil)
	if !slices.Equal(ip, []string{"cn", "private"}) || !slices.Equal(site, []string{"cn"}) {
		t.Fatalf("default tags = %v, %v", ip, site)
	}
}

func TestPresetCatalogAndLiteCompilation(t *testing.T) {
	f := fixtureRules(t)
	all := Presets()
	wantNames := []string{"ai", "netflix", "disney", "youtube", "tiktok", "spotify", "telegram", "twitter", "google", "apple", "microsoft", "github", "ads"}
	if len(all) != len(wantNames) {
		t.Fatalf("catalog has %d presets, want %d", len(all), len(wantNames))
	}
	st := &state.State{SchemaVersion: 2, Role: "client", Client: &state.ClientConfig{
		LanInterface: "eth0", LanCIDR: "192.0.2.1/24", Routing: &state.RoutingConfig{},
	}}
	for i, name := range wantNames {
		preset, ok := LookupPreset(name)
		if !ok || !reflect.DeepEqual(preset, all[i]) {
			t.Fatalf("bad catalog entry: %s", name)
		}
		st.Client.Routing.Presets = append(st.Client.Routing.Presets, state.PresetRule{Name: name, Outbound: "proxy"})
	}
	if err := st.Validate(); err != nil {
		t.Fatalf("state and catalog disagree: %v", err)
	}
	all[0].Domain[0] = "invalid"
	ai, _ := LookupPreset("ai")
	if !slices.Equal(ai.Domain, []string{"geosite:openai", "geosite:anthropic", "geosite:google-gemini"}) {
		t.Fatal("AI matchers are incorrect or catalog is mutable")
	}
	st.Client.Routing.Presets = st.Client.Routing.Presets[:2]
	st.Client.Routing.Rules = []state.RoutingRule{{Domain: []string{"geosite:streaming", "geosite:netflix"}, Outbound: "block"}}
	f.ipList.Entries = append(f.ipList.Entries, GeoIP{CountryCode: "NETFLIX", CIDRs: []CIDR{cidrFor("198.51.100.0/24")}})
	f.writeIP(t, EncodeGeoIPList(f.ipList))
	for _, tag := range []string{"NETFLIX", "OPENAI", "ANTHROPIC", "GOOGLE-GEMINI"} {
		f.siteList.Entries = append(f.siteList.Entries, GeoSite{CountryCode: tag, Domains: []Domain{{Value: "test.example"}}})
	}
	writeRulesFile(t, f.geosite, EncodeGeoSiteList(f.siteList))
	ip, site := ExtractRequiredTags(st)
	if !slices.Equal(ip, []string{"cn", "netflix", "private"}) ||
		!slices.Equal(site, []string{"anthropic", "cn", "google-gemini", "netflix", "openai", "streaming"}) {
		t.Fatalf("wrong extracted tags: %v %v", ip, site)
	}
	manifest, err := CompileLiteGeo(f.geoip, f.geosite, ip, site, f.outDir)
	if err != nil || !slices.Equal(manifest.GeoIPTags, ip) || !slices.Equal(manifest.GeoSiteTags, site) {
		t.Fatalf("preset lite compilation failed: %v", err)
	}
}
