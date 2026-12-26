package ddns

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/stuinx/den/internal/state"
)

func TestCloudflareRecordsCacheAndForce(t *testing.T) {
	dir := t.TempDir()
	tokenPath, cachePath := dir+"/token", dir+"/ddns-cache.json"
	const token = "fixture-bearer-token"
	if err := state.WriteAtomic(tokenPath, []byte(token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	writes, apiCalls := 0, 0
	ip4 := "198.51.100.11"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/ip4":
			fmt.Fprint(w, ip4)
			return
		case "/ip6":
			fmt.Fprint(w, "2001:db8::12")
			return
		}
		apiCalls++
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("missing bearer token")
		}
		switch {
		case r.URL.Path == "/zones" && r.Method == "GET":
			if r.URL.Query().Get("name") == "example.net" {
				fmt.Fprint(w, `{"success":true,"result":[{"id":"zone","name":"example.net"}]}`)
			} else {
				fmt.Fprint(w, `{"success":true,"result":[]}`)
			}
		case r.URL.Path == "/zones/zone/dns_records" && r.Method == "GET":
			if r.URL.Query().Get("type") == "A" {
				fmt.Fprint(w, `{"success":true,"result":[{"id":"record4"}]}`)
			} else {
				fmt.Fprint(w, `{"success":true,"result":[]}`)
			}
		case r.URL.Path == "/zones/zone/dns_records/record4" && r.Method == "PUT",
			r.URL.Path == "/zones/zone/dns_records" && r.Method == "POST":
			var payload struct {
				Type, Name, Content string
				Proxied             bool
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error("invalid API payload")
			}
			if payload.Name != "den.example.net" || !payload.Proxied ||
				(r.Method == "PUT" && (payload.Type != "A" || payload.Content != ip4)) ||
				(r.Method == "POST" && (payload.Type != "AAAA" || payload.Content != "2001:db8::12")) {
				t.Errorf("unexpected record payload: %+v", payload)
			}
			writes++
			fmt.Fprint(w, `{"success":true,"result":{}}`)
		default:
			t.Errorf("unexpected Cloudflare endpoint %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	c := Client{BaseURL: server.URL, HTTPClient: server.Client(), IPv4URL: server.URL + "/ip4", IPv6URL: server.URL + "/ip6"}
	cfg := &state.DDNSConfig{Enabled: true, Provider: "cloudflare", Domain: "DEN.example.net.",
		TokenFile: tokenPath, IPv4: true, IPv6: true, Proxied: true}
	for i, step := range []struct {
		force, changed bool
		writes, calls  int
	}{{false, true, 2, 6}, {false, false, 2, 6}, {true, true, 4, 12}, {false, true, 5, 16}} {
		if i == 3 {
			mu.Lock()
			ip4 = "198.51.100.22"
			mu.Unlock()
		}
		changed, err := c.Run(context.Background(), cfg, cachePath, step.force)
		if err != nil || changed != step.changed {
			t.Fatalf("run %d = %t, %v", i, changed, err)
		}
		mu.Lock()
		if writes != step.writes || apiCalls != step.calls {
			t.Errorf("run %d writes=%d calls=%d", i, writes, apiCalls)
		}
		mu.Unlock()
	}
	info, err := os.Stat(cachePath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("invalid cache permissions: %v", err)
	}
	data, err := os.ReadFile(cachePath)
	if err != nil || strings.Contains(string(data), token) {
		t.Fatal("cache unreadable or contains token")
	}
}

func TestTokenPermissionsAndAPIErrors(t *testing.T) {
	dir := t.TempDir()
	tokenPath := dir + "/token"
	const token = "fixture-bearer-token"
	if err := os.WriteFile(tokenPath, []byte(token), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadToken(tokenPath); err == nil || strings.Contains(err.Error(), token) {
		t.Fatal("unsafe token permissions accepted")
	}
	if err := os.Chmod(tokenPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tokenPath, dir+"/link"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadToken(dir + "/link"); err == nil {
		t.Fatal("accepted a symlink token file")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			fmt.Fprint(w, "198.51.100.11")
			return
		}
		fmt.Fprintf(w, `{"success":false,"errors":[{"message":%q}]}`, token)
	}))
	defer server.Close()
	c := Client{BaseURL: server.URL, IPv4URL: server.URL + "/ip"}
	cfg := &state.DDNSConfig{Enabled: true, Domain: "den.example.net", TokenFile: tokenPath, IPv4: true}
	if changed, err := c.Run(context.Background(), cfg, dir+"/cache", false); changed || err == nil || strings.Contains(err.Error(), token) {
		t.Fatal("API failure mishandled or exposed a token")
	}
	if _, err := os.Stat(dir + "/cache"); !os.IsNotExist(err) {
		t.Fatal("API failure wrote a cache")
	}
}
