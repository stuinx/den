package speedtest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stuinx/den/internal/state"
)

type DialTCP func(ctx context.Context, addr string) (net.Conn, error)

type ProbeOptions struct {
	Timeout     time.Duration
	Concurrency int
	DialTCP     DialTCP
	RootCAs     *x509.CertPool
}

type Result struct {
	Tag     string  `json:"tag"`
	Host    string  `json:"host"`
	Port    int     `json:"port"`
	TCPMS   float64 `json:"tcpMs"`
	TLSMS   float64 `json:"tlsMs"`
	TotalMS float64 `json:"totalMs"`
	OK      bool    `json:"ok"`
	Error   string  `json:"error,omitempty"`
}

var (
	label = regexp.MustCompile(`^[a-zA-Z0-9_.:-]+$`)
	uuid  = regexp.MustCompile(`(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}`)
)

func publicLabel(value, secret string) string {
	if (secret != "" && strings.Contains(strings.ToLower(value), strings.ToLower(secret))) || !label.MatchString(value) {
		return "***"
	}
	return uuid.ReplaceAllString(value, "***")
}

func ProbeAll(ctx context.Context, nodes []state.NodeConfig, opts ProbeOptions) []Result {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 8
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 4 * time.Second
	}
	if opts.DialTCP == nil {
		dialer := &net.Dialer{}
		opts.DialTCP = func(ctx context.Context, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", addr)
		}
	}
	results := make([]Result, len(nodes))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(len(nodes), opts.Concurrency) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = probe(ctx, nodes[i], opts)
			}
		}()
	}
	for i := range nodes {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	slices.SortStableFunc(results, func(a, b Result) int {
		if a.OK != b.OK {
			if a.OK {
				return -1
			}
			return 1
		}
		switch {
		case a.TotalMS < b.TotalMS:
			return -1
		case a.TotalMS > b.TotalMS:
			return 1
		default:
			return 0
		}
	})
	return results
}

func milliseconds(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

func probe(ctx context.Context, node state.NodeConfig, opts ProbeOptions) (res Result) {
	res = Result{Tag: publicLabel(node.Tag, node.UUID), Host: publicLabel(node.Domain, node.UUID), Port: node.Port}
	start := time.Now()
	defer func() { res.TotalMS = milliseconds(time.Since(start)) }()
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	if ctx.Err() != nil {
		res.Error = probeError(ctx, ctx.Err(), "TCP")
		return
	}
	conn, err := opts.DialTCP(ctx, net.JoinHostPort(node.Domain, strconv.Itoa(node.Port)))
	res.TCPMS = milliseconds(time.Since(start))
	if err != nil {
		res.Error = probeError(ctx, err, "TCP")
		return
	}
	defer conn.Close()
	if node.TLS {
		sni := node.SNI
		if sni == "" {
			sni = node.Domain
		}
		begin := time.Now()
		err = tls.Client(conn, &tls.Config{ServerName: sni, RootCAs: opts.RootCAs, MinVersion: tls.VersionTLS12}).HandshakeContext(ctx)
		res.TLSMS = milliseconds(time.Since(begin))
		if err != nil {
			res.Error = probeError(ctx, err, "TLS")
			return
		}
	}
	res.OK = true
	return
}

func probeError(ctx context.Context, err error, phase string) string {
	var netErr net.Error
	switch {
	case errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled):
		return phase + " canceled"
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout()):
		return phase + " timeout"
	default:
		return phase + " failed"
	}
}
