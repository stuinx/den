package cert

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/stuinx/den/internal/state"
)

const (
	chainName = "fullchain.pem"
	keyName   = "privkey.pem"
	maxPEM    = 4 << 20
	maxZIP    = 2*maxPEM + 1<<20
)

type Info struct {
	Subject   string    `json:"subject"`
	DNSNames  []string  `json:"dnsNames"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
}

func Inspect(certPath, keyPath string) (*Info, error) {
	_, _, info, err := loadPair(certPath, keyPath)
	return info, err
}

func loadPair(certPath, keyPath string) ([]byte, []byte, *Info, error) {
	chain, err := readFile(certPath, maxPEM)
	if err != nil {
		return nil, nil, nil, errors.New("cannot read certificate chain")
	}
	key, err := readFile(keyPath, maxPEM)
	if err != nil {
		return nil, nil, nil, errors.New("cannot read certificate private key")
	}
	info, err := inspectPair(chain, key)
	return chain, key, info, err
}

func inspectPair(chain, key []byte) (*Info, error) {
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, errors.New("invalid certificate or mismatched private key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, errors.New("invalid leaf certificate")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("certificate is outside its validity period")
	}
	return &Info{Subject: leaf.Subject.String(), DNSNames: leaf.DNSNames, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}, nil
}

// ReadLeaf reads public certificate metadata even if the current certificate is expired.
func ReadLeaf(certPath string) (*Info, error) {
	data, err := readFile(certPath, maxPEM)
	if err != nil {
		return nil, errors.New("cannot read certificate chain")
	}
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid leaf certificate")
		}
		return &Info{Subject: leaf.Subject.String(), DNSNames: leaf.DNSNames, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}, nil
	}
	return nil, errors.New("certificate chain does not contain a certificate")
}

func readLimited(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("certificate input exceeds size limit")
	}
	return data, err
}

func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, limit)
}

func makeZip(chain, key []byte) ([]byte, error) {
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for _, entry := range []struct {
		name string
		data []byte
	}{{chainName, chain}, {keyName, key}} {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		header.SetMode(0600)
		file, err := writer.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := file.Write(entry.data); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func ExportZip(certPath, keyPath, outZip string) error {
	chain, key, _, err := loadPair(certPath, keyPath)
	if err != nil {
		return err
	}
	data, err := makeZip(chain, key)
	if err != nil {
		return err
	}
	return state.WriteAtomic(outZip, data, 0600)
}

// ReadPair verifies and returns the same bytes that will be installed.
func ReadPair(certPath, keyPath string) ([]byte, []byte, error) {
	chain, key, _, err := loadPair(certPath, keyPath)
	return chain, key, err
}

func ReadZip(zipPath string) (chain, key []byte, err error) {
	data, err := readFile(zipPath, maxZIP)
	if err != nil {
		return nil, nil, errors.New("cannot read certificate zip")
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(archive.File) != 2 {
		return nil, nil, errors.New("zip must contain exactly fullchain.pem and privkey.pem")
	}
	entries := make(map[string][]byte, 2)
	for _, item := range archive.File {
		if (item.Name != chainName && item.Name != keyName) || !item.Mode().IsRegular() ||
			item.UncompressedSize64 > maxPEM || entries[item.Name] != nil {
			return nil, nil, errors.New("invalid or duplicate certificate zip entry")
		}
		reader, err := item.Open()
		if err != nil {
			return nil, nil, errors.New("cannot open certificate zip entry")
		}
		body, err := readLimited(reader, maxPEM)
		reader.Close()
		if err != nil || len(body) == 0 {
			return nil, nil, errors.New("invalid certificate zip entry contents")
		}
		entries[item.Name] = body
	}
	if _, err := inspectPair(entries[chainName], entries[keyName]); err != nil {
		return nil, nil, err
	}
	return entries[chainName], entries[keyName], nil
}

func ExtractZip(zipPath, destDir string) (certPath, keyPath string, err error) {
	chain, key, err := ReadZip(zipPath)
	if err != nil {
		return "", "", err
	}
	if destDir == "" || strings.ContainsAny(destDir, "\\\x00\r\n\t") {
		return "", "", errors.New("valid certificate output directory is required")
	}
	for _, part := range strings.Split(destDir, "/") {
		if part == ".." {
			return "", "", errors.New("invalid certificate output directory traversal")
		}
	}
	destDir = filepath.Clean(destDir)
	if err := os.MkdirAll(destDir, 0700); err != nil {
		return "", "", err
	}
	dir, err := os.OpenFile(destDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", "", errors.New("certificate output must be a regular directory")
	}
	defer dir.Close()
	for {
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return "", "", errors.New("cannot lock certificate output directory")
	}

	certPath, keyPath = filepath.Join(destDir, chainName), filepath.Join(destDir, keyName)
	output := []struct {
		path  string
		value []byte
		old   []byte
	}{
		{path: keyPath, value: key},
		{path: certPath, value: chain},
	}
	for i, item := range output {
		info, err := os.Lstat(item.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return "", "", errors.New("certificate destination must be a regular file")
		}
		output[i].old, err = readFile(item.path, maxPEM)
		if err != nil {
			return "", "", errors.New("cannot back up existing certificate file")
		}
	}
	restore := func(n int, cause error) error {
		for i := n - 1; i >= 0; i-- {
			item := output[i]
			var err error
			if item.old != nil {
				err = state.WriteAtomic(item.path, item.old, 0600)
			} else if err = os.Remove(item.path); errors.Is(err, os.ErrNotExist) {
				err = nil
			}
			cause = errors.Join(cause, err)
		}
		return errors.Join(cause, dir.Sync())
	}
	for i, item := range output {
		if err := state.WriteAtomic(item.path, item.value, 0600); err != nil {
			return "", "", restore(i+1, err)
		}
	}
	if _, err := Inspect(certPath, keyPath); err != nil {
		return "", "", restore(len(output), err)
	}
	return certPath, keyPath, nil
}

type SyncTarget struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	Port   int    `json:"port"`
}

type PushResult struct {
	Target SyncTarget
	Err    error
}

type SSHExecFunc func(context.Context, SyncTarget, []byte) error

var (
	syncName  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	sshTarget = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9_.-]*@)?[A-Za-z0-9:][A-Za-z0-9_.:-]*$`)
)

func (t SyncTarget) valid() bool {
	return syncName.MatchString(t.Name) && sshTarget.MatchString(t.Target) && t.Port >= 1 && t.Port <= 65535
}

func ReadTargets(path string) ([]SyncTarget, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var targets []SyncTarget
	names := make(map[string]bool)
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		fields := strings.Split(scanner.Text(), "\t")
		if len(fields) != 3 {
			return nil, fmt.Errorf("invalid sync target on line %d", line)
		}
		port, err := strconv.Atoi(fields[2])
		target := SyncTarget{Name: fields[0], Target: fields[1], Port: port}
		if err != nil || !target.valid() || names[target.Name] {
			return nil, fmt.Errorf("invalid or duplicate sync target on line %d", line)
		}
		names[target.Name] = true
		targets = append(targets, target)
	}
	return targets, scanner.Err()
}

func WriteTargets(path string, targets []SyncTarget) error {
	data, err := EncodeTargets(targets)
	if err != nil {
		return err
	}
	return state.WriteAtomic(path, data, 0600)
}

func EncodeTargets(targets []SyncTarget) ([]byte, error) {
	var output strings.Builder
	names := make(map[string]bool)
	for i, target := range targets {
		if !target.valid() || names[target.Name] {
			return nil, fmt.Errorf("invalid or duplicate sync target %d", i+1)
		}
		names[target.Name] = true
		fmt.Fprintf(&output, "%s\t%s\t%d\n", target.Name, target.Target, target.Port)
	}
	return []byte(output.String()), nil
}

func PushTargets(ctx context.Context, certPath, keyPath string, targets []SyncTarget, sshExec SSHExecFunc) []PushResult {
	results := make([]PushResult, len(targets))
	if len(targets) == 0 {
		return results
	}
	chain, key, _, err := loadPair(certPath, keyPath)
	var archive []byte
	if err == nil {
		archive, err = makeZip(chain, key)
	}
	if sshExec == nil {
		sshExec = pushSSH
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for i, target := range targets {
		results[i].Target = target
		if err != nil {
			results[i].Err = err
			continue
		}
		if !target.valid() {
			results[i].Err = errors.New("invalid SSH sync target")
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				results[i].Err = ctx.Err()
				return
			}
			if ctx.Err() != nil {
				results[i].Err = ctx.Err()
				return
			}
			if err := sshExec(ctx, target, bytes.Clone(archive)); err != nil {
				results[i].Err = errors.New("SSH certificate push failed")
			}
		}()
	}
	wg.Wait()
	return results
}

func pushSSH(ctx context.Context, target SyncTarget, archive []byte) error {
	command := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-p",
		strconv.Itoa(target.Port), "--", target.Target, "den cert import --zip /dev/stdin")
	command.Stdin = bytes.NewReader(archive)
	return command.Run()
}
