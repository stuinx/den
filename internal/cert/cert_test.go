package cert

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stuinx/den/internal/state"
)

func pair(t *testing.T, expired bool) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	notAfter := now.Add(time.Hour)
	if expired {
		notAfter = now.Add(-time.Minute)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "one.example"},
		DNSNames: []string{"one.example", "two.example"}, NotBefore: now.Add(-time.Hour), NotAfter: notAfter}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	chainPath, keyPath := filepath.Join(dir, chainName), filepath.Join(dir, keyName)
	for _, file := range []struct {
		path, typ string
		data      []byte
	}{
		{chainPath, "CERTIFICATE", cert}, {keyPath, "PRIVATE KEY", key},
	} {
		if err := state.WriteAtomic(file.path, pem.EncodeToMemory(&pem.Block{Type: file.typ, Bytes: file.data}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return chainPath, keyPath
}

func TestInspectAndZip(t *testing.T) {
	chain, key := pair(t, false)
	info, err := Inspect(chain, key)
	if err != nil || info.Subject != "CN=one.example" || len(info.DNSNames) != 2 {
		t.Fatalf("Inspect result %v, %v", info, err)
	}
	_, wrong := pair(t, false)
	if _, err := Inspect(chain, wrong); err == nil {
		t.Fatal("accepted wrong private key")
	}
	expired, expiredKey := pair(t, true)
	if _, err := Inspect(expired, expiredKey); err == nil {
		t.Fatal("accepted expired certificate")
	}
	dir := t.TempDir()
	archive := filepath.Join(dir, "backup.zip")
	if err := ExportZip(chain, key, archive); err != nil {
		t.Fatal(err)
	}
	extractedCert, extractedKey, err := ExtractZip(archive, dir+"/import")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{archive, extractedCert, extractedKey} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("unexpected zip or extracted file mode: %v, %v", info, err)
		}
	}
	recovered, err := Inspect(extractedCert, extractedKey)
	if err != nil || !reflect.DeepEqual(recovered, info) {
		t.Fatal("pair changed during ZIP round trip")
	}
}

func TestExtractRejectsUnsafeArchives(t *testing.T) {
	for _, test := range []struct {
		name    string
		entries []string
		link    bool
	}{
		{"relative traversal", []string{"../" + chainName, keyName}, false},
		{"absolute", []string{"/" + chainName, keyName}, false},
		{"backslash", []string{"dir\\" + chainName, keyName}, false},
		{"symlink", []string{chainName, keyName}, true},
		{"extra", []string{chainName, keyName, "extra"}, false},
		{"duplicates", []string{chainName, chainName}, false},
		{"invalid pair", []string{chainName, keyName}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var archive bytes.Buffer
			writer := zip.NewWriter(&archive)
			for i, name := range test.entries {
				header := &zip.FileHeader{Name: name}
				if test.link && i == 0 {
					header.SetMode(os.ModeSymlink | 0600)
				}
				body, err := writer.CreateHeader(header)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = body.Write([]byte("invalid fixture"))
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			archivePath, out := dir+"/in.zip", dir+"/out"
			if err := state.WriteAtomic(archivePath, archive.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := ExtractZip(archivePath, out); err == nil {
				t.Fatal("unsafe archive accepted")
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unsafe archive wrote files")
			}
		})
	}
}

func TestTargetsAndConcurrentPush(t *testing.T) {
	targets := []SyncTarget{{"one", "root@one.example", 22}, {"two", "two.example", 2222}}
	path := t.TempDir() + "/sync.tsv"
	if err := WriteTargets(path, targets); err != nil {
		t.Fatal(err)
	}
	got, err := ReadTargets(path)
	if err != nil || !reflect.DeepEqual(got, targets) {
		t.Fatalf("TSV round trip = %v, %v", got, err)
	}
	chain, key := pair(t, false)
	started := make(chan string, 2)
	release := make(chan struct{})
	done := make(chan []PushResult, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		done <- PushTargets(ctx, chain, key, got, func(ctx context.Context, target SyncTarget, archive []byte) error {
			if len(archive) < 4 || string(archive[:2]) != "PK" {
				return errors.New("bad zip")
			}
			started <- target.Name
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
			if target.Name == "two" {
				return errors.New("test-secret")
			}
			return nil
		})
	}()
	for range 2 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("SSH pushes did not run concurrently")
		}
	}
	close(release)
	result := <-done
	if result[0].Err != nil || result[1].Err == nil || strings.Contains(result[1].Err.Error(), "test-secret") {
		t.Fatalf("unexpected SSH outcomes: %v", result)
	}
}
