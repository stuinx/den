package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stuinx/den/internal/state"
)

func fixtureRules(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	for _, name := range ruleNames {
		body := []byte(name + "\nfixture\n")
		files[name] = body
		if dir != "" {
			if err := state.WriteAtomic(filepath.Join(dir, name), body, 0644); err != nil {
				t.Fatal(err)
			}
			if err := state.WriteAtomic(filepath.Join(dir, name+".sha256sum"), []byte(sum(body)+"  "+name+"\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return files
}

func TestUpdateRulesOfflineAndIntegrity(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	files := fixtureRules(t, src)
	opts := RulesOptions{OfflineDir: src, RulesDir: dst}
	result, err := UpdateRules(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	var manifest RulesManifest
	manifestData := read(t, result.ManifestPath)
	if err := json.Unmarshal(manifestData, &manifest); err != nil || manifest.GeoIPSHA256 != sum(files["geoip.dat"]) ||
		manifest.GeoSiteSHA256 != sum(files["geosite.dat"]) || manifest.CNTxtSHA256 != sum(files["cn.txt"]) ||
		manifest.DirectListSHA256 != sum(files["direct-list.txt"]) || manifest.UpdatedAt.IsZero() {
		t.Fatal("rule manifest is incomplete")
	}
	for name, want := range files {
		if !bytes.Equal(read(t, filepath.Join(dst, name)), want) {
			t.Fatalf("wrong published asset: %s", name)
		}
	}
	if err := state.WriteAtomic(filepath.Join(src, "cn.txt"), []byte("corrupted"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateRules(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "SHA256 mismatch") {
		t.Fatalf("bad checksum accepted: %v", err)
	}
	for name, want := range files {
		if !bytes.Equal(read(t, filepath.Join(dst, name)), want) {
			t.Fatal("verification failure modified existing assets")
		}
	}
	if !bytes.Equal(read(t, result.ManifestPath), manifestData) {
		t.Fatal("verification failure replaced manifest")
	}
}

func TestUpdateRulesMirrorFallback(t *testing.T) {
	files := fixtureRules(t, "")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer origin.Close()
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, ok := strings.CutPrefix(r.URL.Path, "/"+origin.URL+"/")
		if !ok {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimSuffix(path, ".sha256sum")
		data, ok := files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if path != name {
			fmt.Fprintf(w, "%s *%s\n", sum(data), name)
		} else {
			_, _ = w.Write(data)
		}
	}))
	defer mirror.Close()
	result, err := UpdateRules(context.Background(), RulesOptions{RulesDir: t.TempDir(), BaseURL: origin.URL, Mirrors: []string{mirror.URL}})
	if err != nil || result.Manifest.GeoIPSHA256 != sum(files["geoip.dat"]) {
		t.Fatalf("mirror update failed: %v", err)
	}
}

func TestUpdateBinaryReplacesAtomically(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	payload := read(t, exe)
	dir := t.TempDir()
	target := filepath.Join(dir, "den")
	if err := state.WriteAtomic(target, []byte("old version"), 0755); err != nil {
		t.Fatal(err)
	}
	old, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	opts := BinaryOptions{FilePath: exe, SHA256: sum(payload), TargetPath: target}
	result, err := UpdateBinary(context.Background(), opts)
	if err != nil || result.SHA256 != opts.SHA256 || !bytes.Equal(read(t, target), payload) {
		t.Fatalf("local binary update failed: %v", err)
	}
	if original, err := io.ReadAll(old); err != nil || string(original) != "old version" {
		t.Fatal("update truncated the original inode")
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0755 {
		t.Fatal("executable permissions not installed")
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sha256") {
			fmt.Fprintf(w, "%s  den-linux-amd64\n", sum(payload))
		} else {
			_, _ = w.Write(payload)
		}
	}))
	defer server.Close()
	opts.FilePath, opts.URL, opts.SHA256 = "", server.URL+"/den-linux-amd64", ""
	opts.SHA256, err = ResolveBinaryChecksum(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateBinary(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(target)
	if err != nil || info.Mode().Perm() != 0755 {
		t.Fatal("HTTP executable permissions not installed")
	}
	opts.SHA256 = strings.Repeat("0", 64)
	if _, err := UpdateBinary(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "SHA256 mismatch") {
		t.Fatalf("bad executable digest accepted: %v", err)
	}
	bad := []byte("not a native executable")
	badPath := filepath.Join(dir, "bad")
	if err := state.WriteAtomic(badPath, bad, 0600); err != nil {
		t.Fatal(err)
	}
	opts.URL, opts.FilePath, opts.SHA256 = "", badPath, sum(bad)
	if _, err := UpdateBinary(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "executable") {
		t.Fatalf("non-executable payload accepted: %v", err)
	}
	if !bytes.Equal(read(t, target), payload) {
		t.Fatal("failed updates changed the installed executable")
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
