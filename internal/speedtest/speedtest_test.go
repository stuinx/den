package speedtest

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stuinx/den/internal/state"
)

func TestProbeAllConcurrencySortAndTimeout(t *testing.T) {
	const secret = "01234567-89ab-4cde-8123-456789abcdef"
	nodes := []state.NodeConfig{
		{Tag: "slow", Domain: "slow.example", Port: 443, UUID: secret},
		{Tag: "fast", Domain: "fast.example", Port: 443, UUID: secret},
		{Tag: "fail", Domain: "fail.example", Port: 443, UUID: secret},
		{Tag: secret, Domain: "timeout.example", Port: 443, UUID: secret},
	}
	var inFlight, maximum atomic.Int32
	gate := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	started := make(chan struct{}, 4)
	opts := ProbeOptions{Concurrency: 2, Timeout: 150 * time.Millisecond, DialTCP: func(ctx context.Context, addr string) (net.Conn, error) {
		current := inFlight.Add(1)
		defer inFlight.Add(-1)
		for old := maximum.Load(); old < current && !maximum.CompareAndSwap(old, current); old = maximum.Load() {
		}
		started <- struct{}{}
		switch addr {
		case "fail.example:443":
			return nil, errors.New(secret)
		case "timeout.example:443":
			<-ctx.Done()
			return nil, ctx.Err()
		case "slow.example:443":
			select {
			case <-gate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			time.Sleep(30 * time.Millisecond)
		}
		conn, peer := net.Pipe()
		peer.Close()
		return conn, nil
	}}
	done := make(chan []Result, 1)
	go func() { done <- ProbeAll(ctx, nodes, opts) }()
	for range 2 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("probes did not start concurrently")
		}
	}
	close(gate)
	results := <-done
	if maximum.Load() != 2 || len(results) != 4 {
		t.Fatalf("expected bound of two and four results, got %d %d", maximum.Load(), len(results))
	}
	if results[0].Tag != "fast" || results[1].Tag != "slow" || !results[0].OK || !results[1].OK ||
		results[2].OK || results[3].OK || results[3].Error != "TCP timeout" {
		t.Fatalf("unexpected sorted outcomes: %+v", results)
	}
	for _, result := range results {
		if strings.Contains(result.Tag+result.Host+result.Error, secret) {
			t.Fatal("probe output exposed a UUID")
		}
	}
}

func TestProbeTLSUsesSNIAndTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	addr := server.Listener.Addr().(*net.TCPAddr)
	node := state.NodeConfig{Tag: "tls", Domain: addr.IP.String(), Port: addr.Port, TLS: true, SNI: server.Certificate().DNSNames[0]}
	opts := ProbeOptions{RootCAs: pool, Timeout: time.Second}
	results := ProbeAll(context.Background(), []state.NodeConfig{node}, opts)
	if len(results) != 1 || !results[0].OK || results[0].TLSMS <= 0 {
		t.Fatalf("trusted TLS probe did not record handshake: %+v", results)
	}
	node.SNI = "wrong.example"
	if result := ProbeAll(context.Background(), []state.NodeConfig{node}, opts)[0]; result.OK || result.Error != "TLS failed" {
		t.Fatalf("hostname mismatch not reported safely: %+v", result)
	}
}
