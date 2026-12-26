package updater

import (
	"bytes"
	"context"
	"debug/elf"
	"debug/macho"
	"errors"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strings"

	"github.com/stuinx/den/internal/state"
)

const BinaryReleaseURL = "https://github.com/stuinx/den/releases/latest/download"

type BinaryOptions struct {
	FilePath   string
	URL        string
	SHA256     string
	TargetPath string
	HTTPClient *http.Client
}

type BinaryResult struct {
	TargetPath string `json:"targetPath"`
	SHA256     string `json:"sha256"`
	Size       int    `json:"size"`
}

func UpdateBinary(ctx context.Context, opts BinaryOptions) (*BinaryResult, error) {
	if (opts.FilePath == "") == (opts.URL == "") || opts.TargetPath == "" {
		return nil, errors.New("binary update requires a target and exactly one source")
	}
	if !validSHA256(opts.SHA256) {
		return nil, errors.New("binary update requires a valid SHA256")
	}
	var data []byte
	var err error
	if opts.FilePath != "" {
		data, err = local(opts.FilePath, 128<<20)
	} else {
		data, err = download(ctx, opts.HTTPClient, opts.URL, 128<<20)
	}
	if err != nil {
		return nil, errors.New("cannot read binary update source")
	}
	digest := sum(data)
	if !strings.EqualFold(digest, opts.SHA256) {
		return nil, errors.New("binary SHA256 mismatch")
	}
	if !executable(data) {
		return nil, errors.New("update is not an executable ELF or Mach-O image")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// WriteAtomic creates, chmods and syncs a temporary file beside TargetPath.
	if err := state.WriteAtomic(opts.TargetPath, data, 0755); err != nil {
		return nil, errors.New("cannot atomically install binary update")
	}
	return &BinaryResult{TargetPath: opts.TargetPath, SHA256: digest, Size: len(data)}, nil
}

// ResolveBinaryChecksum supports the CLI's .sha256 sidecar convention.
// UpdateBinary itself always requires an expected digest.
func ResolveBinaryChecksum(ctx context.Context, opts BinaryOptions) (string, error) {
	if opts.SHA256 != "" {
		return opts.SHA256, nil
	}
	if opts.FilePath != "" {
		for _, suffix := range []string{".sha256", ".sha256sum"} {
			data, err := local(opts.FilePath+suffix, 8192)
			if err == nil {
				return parseChecksum(data, filepath.Base(opts.FilePath))
			}
		}
		return "", errors.New("local binary requires --sha256 or a checksum sidecar")
	}
	u, err := url.Parse(opts.URL)
	if err != nil || u.Path == "" {
		return "", errors.New("invalid binary release URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" &&
		(strings.EqualFold(u.Hostname(), "localhost") || net.ParseIP(u.Hostname()).IsLoopback())) {
		return "", errors.New("remote checksum metadata requires HTTPS")
	}
	name := path.Base(u.Path)
	u.Path += ".sha256"
	u.RawPath = ""
	data, err := download(ctx, opts.HTTPClient, u.String(), 8192)
	if err != nil {
		return "", errors.New("binary release SHA256 sidecar unavailable; supply --sha256")
	}
	return parseChecksum(data, name)
}

func executable(data []byte) bool {
	if len(data) < 28 {
		return false
	}
	if bytes.HasPrefix(data, []byte(elf.ELFMAG)) {
		e, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			return false
		}
		defer e.Close()
		return (e.Type == elf.ET_EXEC || e.Type == elf.ET_DYN) && e.Entry != 0
	}
	m, err := macho.NewFile(bytes.NewReader(data))
	if err == nil {
		defer m.Close()
		return m.Type == macho.TypeExec
	}
	fat, err := macho.NewFatFile(bytes.NewReader(data))
	if err != nil {
		return false
	}
	defer fat.Close()
	if len(fat.Arches) == 0 {
		return false
	}
	for _, arch := range fat.Arches {
		if arch.Type != macho.TypeExec {
			return false
		}
	}
	return true
}
