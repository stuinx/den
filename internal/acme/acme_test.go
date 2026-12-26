package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stuinx/den/internal/cert"
)

const testToken = "mock-cloudflare-token-privileged"

func TestExpandWildcardSANs(t *testing.T) {
	for _, tc := range []struct {
		domain string
		want   []string
	}{
		{"a.b.c.com", []string{"*.a.b.c.com", "*.b.c.com", "b.c.com"}},
		{"B.c.COM.", []string{"*.b.c.com", "b.c.com"}},
		{"example.com", []string{"*.example.com", "example.com"}},
		{"deep.a.b.c.com", []string{"*.deep.a.b.c.com", "*.a.b.c.com", "a.b.c.com"}},
		{"", nil}, {"localhost", nil}, {"-bad.example", nil}, {"x..example.com", nil},
		{"*.example.com", nil}, {"192.0.2.1", nil}, {"a.example.com:443", nil}, {"a例.example.com", nil},
	} {
		if got := ExpandWildcardSANs(tc.domain); !slices.Equal(got, tc.want) {
			t.Errorf("SAN expansion for %q = %v, want %v", tc.domain, got, tc.want)
		}
	}
}

type mockCA struct {
	mu                                                     sync.Mutex
	t                                                      *testing.T
	base                                                   string
	account                                                *ecdsa.PublicKey
	serial, orders, newAccount, badNonce, created, deleted int
	issued                                                 map[string]bool
	records                                                map[string]string
	valid                                                  map[string]bool
	chain                                                  []byte
	lifetime                                               time.Duration
	refuseCF                                               bool
}

func newMock(t *testing.T) (*mockCA, IssueRequest) {
	t.Helper()
	ca := &mockCA{t: t, issued: map[string]bool{}, records: map[string]string{},
		valid: map[string]bool{}, lifetime: 90 * 24 * time.Hour}
	server := httptest.NewServer(http.HandlerFunc(ca.handle))
	ca.base = server.URL
	t.Cleanup(server.Close)
	dir := t.TempDir()
	req := IssueRequest{Domain: "b.c.com", Email: "test@example.com", CFToken: testToken,
		TokenFile: filepath.Join(dir, "token"), CertPath: filepath.Join(dir, "fullchain.pem"),
		KeyPath: filepath.Join(dir, "privkey.pem"), AccountKeyPath: filepath.Join(dir, "account.pem"), CertMode: 0600,
		DirectoryURL: server.URL + "/directory", CFBaseURL: server.URL + "/cf", HTTPClient: server.Client(),
		Timeout: 5 * time.Second, PollInterval: time.Millisecond,
		WaitTXT: func(_ context.Context, name, value string) error {
			ca.mu.Lock()
			defer ca.mu.Unlock()
			if name != "_acme-challenge.b.c.com" || len(ca.records) != 1 {
				return errors.New("TXT was not written before propagation check")
			}
			for _, txt := range ca.records {
				if txt == value {
					return nil
				}
			}
			return errors.New("expected TXT value not present")
		},
	}
	return ca, req
}

func sendJSON(w http.ResponseWriter, value any) {
	_ = json.NewEncoder(w).Encode(value)
}

func (ca *mockCA) nonce(w http.ResponseWriter) {
	ca.serial++
	nonce := strconv.Itoa(ca.serial)
	ca.issued[nonce] = true
	w.Header().Set("Replay-Nonce", nonce)
}

func (ca *mockCA) verify(r *http.Request) ([]byte, bool) {
	var msg struct{ Protected, Payload, Signature string }
	if json.NewDecoder(r.Body).Decode(&msg) != nil || r.Header.Get("Content-Type") != "application/jose+json" {
		return nil, false
	}
	var protected struct {
		Alg, Nonce, URL, Kid string
		Jwk                  *jwk
	}
	header, err := b64.DecodeString(msg.Protected)
	if err != nil || json.Unmarshal(header, &protected) != nil || protected.Alg != "ES256" ||
		protected.URL != ca.base+r.URL.Path || !ca.issued[protected.Nonce] {
		return nil, false
	}
	delete(ca.issued, protected.Nonce)
	if r.URL.Path == "/account" {
		if protected.Jwk == nil || protected.Kid != "" ||
			protected.Jwk.Curve != "P-256" || protected.Jwk.Type != "EC" {
			return nil, false
		}
		x, xErr := b64.DecodeString(protected.Jwk.X)
		y, yErr := b64.DecodeString(protected.Jwk.Y)
		if xErr != nil || yErr != nil || len(x) != 32 || len(y) != 32 {
			return nil, false
		}
		key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if ca.account != nil && !key.Equal(ca.account) {
			return nil, false
		}
		ca.account = key
	} else if protected.Jwk != nil || protected.Kid != ca.base+"/account/1" {
		return nil, false
	}
	sig, err := b64.DecodeString(msg.Signature)
	digest := sha256.Sum256([]byte(msg.Protected + "." + msg.Payload))
	if err != nil || len(sig) != 64 || ca.account == nil ||
		!ecdsa.Verify(ca.account, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, false
	}
	payload, err := b64.DecodeString(msg.Payload)
	return payload, err == nil
}

func (ca *mockCA) handle(w http.ResponseWriter, r *http.Request) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if strings.HasPrefix(r.URL.Path, "/cf/") {
		ca.cloudflare(w, r)
		return
	}
	if r.Header.Get("Authorization") != "" {
		ca.t.Error("ACME request included Cloudflare authorization")
	}
	switch r.URL.Path {
	case "/directory":
		sendJSON(w, directory{Nonce: ca.base + "/nonce", Account: ca.base + "/account", Order: ca.base + "/new-order"})
		return
	case "/nonce":
		if r.Method != http.MethodHead {
			ca.t.Error("newNonce did not use HEAD")
		}
		ca.nonce(w)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	payload, ok := ca.verify(r)
	if !ok || r.Method != http.MethodPost {
		http.Error(w, "invalid mock JWS", 400)
		return
	}
	ca.nonce(w)
	switch r.URL.Path {
	case "/account":
		ca.newAccount++
		if ca.badNonce == 0 {
			ca.badNonce++
			w.WriteHeader(http.StatusBadRequest)
			sendJSON(w, map[string]string{"type": "urn:ietf:params:acme:error:badNonce"})
			return
		}
		w.Header().Set("Location", "/account/1")
		sendJSON(w, map[string]string{"status": "valid"})
	case "/new-order":
		var o struct{ Identifiers []identifier }
		if json.Unmarshal(payload, &o) != nil || !slices.Equal(o.Identifiers, []identifier{{"dns", "*.b.c.com"}, {"dns", "b.c.com"}}) {
			ca.t.Error("incorrect order identifiers")
		}
		ca.orders++
		ca.valid = map[string]bool{}
		ca.chain = nil
		w.Header().Set("Location", ca.base+"/order/1")
		w.WriteHeader(http.StatusCreated)
		sendJSON(w, order{Status: "pending", Authorizations: []string{ca.base + "/auth/1", ca.base + "/auth/2"}, Finalize: ca.base + "/finalize"})
	case "/auth/1", "/auth/2":
		if len(payload) != 0 {
			ca.t.Error("authorization was not POST-as-GET")
		}
		part := strings.TrimPrefix(r.URL.Path, "/auth/")
		status := "pending"
		if ca.valid[part] {
			status = "valid"
		}
		sendJSON(w, authorization{Status: status, Identifier: identifier{"dns", "b.c.com"}, Wildcard: part == "1",
			Challenges: []challenge{{Type: "dns-01", URL: ca.base + "/challenge/" + part, Token: "challenge-" + part}}})
	case "/challenge/1", "/challenge/2":
		part := strings.TrimPrefix(r.URL.Path, "/challenge/")
		key := ca.account
		canonical, _ := json.Marshal(jwk{"P-256", "EC", b64.EncodeToString(key.X.FillBytes(make([]byte, 32))),
			b64.EncodeToString(key.Y.FillBytes(make([]byte, 32)))})
		hash := sha256.Sum256(canonical)
		digest := sha256.Sum256([]byte("challenge-" + part + "." + b64.EncodeToString(hash[:])))
		verified := false
		for _, value := range ca.records {
			verified = verified || value == b64.EncodeToString(digest[:])
		}
		if !verified || string(payload) != "{}" {
			ca.t.Error("incorrect DNS challenge response")
		}
		ca.valid[part] = true
		sendJSON(w, map[string]string{"status": "processing"})
	case "/order/1":
		status := "ready"
		if len(ca.chain) != 0 {
			status = "valid"
		}
		if len(ca.valid) != 2 || len(ca.records) != 0 || len(payload) != 0 {
			ca.t.Error("order polled before authorization and TXT cleanup")
		}
		sendJSON(w, order{Status: status, Finalize: ca.base + "/finalize", Certificate: ca.base + "/certificate"})
	case "/finalize":
		var req struct{ CSR string }
		_ = json.Unmarshal(payload, &req)
		csrDER, _ := b64.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil || csr.CheckSignature() != nil || !slices.Equal(csr.DNSNames, []string{"*.b.c.com", "b.c.com"}) {
			ca.t.Error("invalid finalized CSR")
			http.Error(w, "CSR invalid", 400)
			return
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			http.Error(w, "key", 500)
			return
		}
		now := time.Now()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(ca.orders)), Subject: pkix.Name{CommonName: "b.c.com"},
			DNSNames: csr.DNSNames, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(ca.lifetime)}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, csr.PublicKey, key)
		if err != nil {
			http.Error(w, "certificate", 500)
			return
		}
		ca.chain = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		sendJSON(w, order{Status: "processing"})
	case "/certificate":
		if len(payload) != 0 {
			ca.t.Error("certificate download was not POST-as-GET")
		}
		_, _ = w.Write(ca.chain)
	default:
		http.NotFound(w, r)
	}
}

func (ca *mockCA) cloudflare(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		ca.t.Error("Cloudflare request did not use the fixture token")
	}
	if ca.refuseCF {
		http.Error(w, "upstream diagnostic including "+testToken, 403)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/cf/zones":
		var list = []map[string]string{}
		if r.URL.Query().Get("name") == "c.com" {
			list = append(list, map[string]string{"name": "c.com", "id": "zone"})
		}
		sendJSON(w, map[string]any{"success": true, "result": list})
	case r.Method == http.MethodPost && r.URL.Path == "/cf/zones/zone/dns_records":
		var record struct{ Type, Name, Content string }
		if json.NewDecoder(r.Body).Decode(&record) != nil || record.Type != "TXT" ||
			record.Name != "_acme-challenge.b.c.com" || len(ca.records) != 0 {
			ca.t.Error("invalid or overlapping Cloudflare TXT record")
		}
		ca.created++
		id := fmt.Sprintf("id%d", ca.created)
		ca.records[id] = record.Content
		sendJSON(w, map[string]any{"success": true, "result": map[string]string{"id": id}})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/cf/zones/zone/dns_records/"):
		id := strings.TrimPrefix(r.URL.Path, "/cf/zones/zone/dns_records/")
		if _, ok := ca.records[id]; !ok {
			ca.t.Error("cleanup removed the wrong DNS record")
		}
		delete(ca.records, id)
		ca.deleted++
		sendJSON(w, map[string]any{"success": true})
	default:
		http.NotFound(w, r)
	}
}

func TestIssueAndRenew(t *testing.T) {
	ca, req := newMock(t)
	ctx := context.Background()
	result, err := Issue(ctx, req)
	if err != nil || result.CertPath != req.CertPath {
		t.Fatalf("issue failed: %v", err)
	}
	if _, err := cert.Inspect(req.CertPath, req.KeyPath); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{req.AccountKeyPath, req.TokenFile, req.KeyPath, req.CertPath} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("unexpected certificate, key or token permissions: %v", err)
		}
	}
	ca.mu.Lock()
	if ca.orders != 1 || ca.created != 2 || ca.deleted != 2 || ca.newAccount != 2 || len(ca.records) != 0 {
		t.Error("order, badNonce retry or challenge cleanup was incomplete")
	}
	ca.mu.Unlock()
	req.CFToken = ""
	renew := RenewRequest{IssueRequest: req}
	if renewed, err := RenewIfNeeded(ctx, renew); err != nil || renewed {
		t.Fatalf("90-day certificate should be skipped: %v, %v", renewed, err)
	}
	ca.mu.Lock()
	ca.lifetime = 15 * 24 * time.Hour
	ca.mu.Unlock()
	renew.Force = true
	if renewed, err := RenewIfNeeded(ctx, renew); err != nil || !renewed {
		t.Fatalf("force renewal failed: %v, %v", renewed, err)
	}
	renew.Force = false
	called := false
	renew.AfterRenew = func(context.Context, *IssueResult) error { called = true; return nil }
	if renewed, err := RenewIfNeeded(ctx, renew); err != nil || !renewed || !called {
		t.Fatalf("near-expiry renewal failed: %v, %v", renewed, err)
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.orders != 3 || ca.created != 6 || ca.deleted != 6 || len(ca.records) != 0 {
		t.Fatal("renewals did not reuse the account or clean up DNS")
	}
}

func TestCloudflareErrorsAndPropagationCleanup(t *testing.T) {
	ca, req := newMock(t)
	req.WaitTXT = func(context.Context, string, string) error { return errors.New(testToken) }
	if _, err := Issue(context.Background(), req); err == nil || strings.Contains(err.Error(), testToken) {
		t.Fatal("unsafe propagation error")
	}
	ca.mu.Lock()
	if ca.created != 1 || ca.deleted != 1 || len(ca.records) != 0 {
		t.Error("TXT record remained after propagation failure")
	}
	ca.refuseCF = true
	ca.mu.Unlock()
	if _, err := Issue(context.Background(), req); err == nil || strings.Contains(err.Error(), testToken) {
		t.Fatal("unsafe Cloudflare response error")
	}
	if _, err := os.Stat(req.CertPath); !os.IsNotExist(err) {
		t.Fatal("failed issuance touched the certificate")
	}
}
