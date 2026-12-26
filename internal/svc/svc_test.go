package svc

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubRunner struct {
	mu        sync.Mutex
	reloaded  bool
	enabled   map[string]bool
	restarted chan string
	release   chan struct{}
	polls     map[string]int
	fail      bool
	never     bool
	deadline  time.Time
}

func (s *stubRunner) DaemonReload(ctx context.Context) error {
	s.reloaded = true
	s.deadline, _ = ctx.Deadline()
	return nil
}
func (s *stubRunner) Enable(_ context.Context, name string) error {
	if !s.reloaded || s.fail {
		return errors.New("sensitive fake service diagnostic")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled[name] = true
	return nil
}
func (s *stubRunner) Disable(context.Context, string) error { return nil }
func (s *stubRunner) Stop(context.Context, string) error    { return nil }
func (s *stubRunner) Restart(ctx context.Context, name string) error {
	s.mu.Lock()
	enabled := s.enabled[name]
	s.mu.Unlock()
	if !enabled {
		return errors.New("not enabled")
	}
	if s.restarted != nil {
		s.restarted <- name
		select {
		case <-s.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
func (s *stubRunner) IsActive(_ context.Context, name string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.polls[name]++
	return s.polls[name] >= 2 && !s.never, nil
}

func TestActivateDefaultTimeout(t *testing.T) {
	stub := &stubRunner{}
	start := time.Now()
	if err := Activate(context.Background(), stub, nil, 0, 0); err != nil {
		t.Fatal(err)
	}
	if earliest, latest := start.Add(15*time.Second), time.Now().Add(15*time.Second); stub.deadline.Before(earliest) || stub.deadline.After(latest) {
		t.Fatalf("default activation deadline = %v after start, want 15s", stub.deadline.Sub(start))
	}
}

func TestActivateParallelReadiness(t *testing.T) {
	stub := &stubRunner{enabled: map[string]bool{}, polls: map[string]int{}, restarted: make(chan string, 3), release: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Activate(ctx, stub, []string{"xray", "mosdns", "nft", "nft"}, time.Millisecond, time.Second)
	}()
	names := make(map[string]bool)
	for range 3 {
		select {
		case name := <-stub.restarted:
			names[name] = true
		case <-ctx.Done():
			t.Fatal("restarts were not concurrent")
		}
	}
	close(stub.release)
	if err := <-done; err != nil || len(names) != 3 {
		t.Fatalf("activation result %v, restarts %v", err, names)
	}
}

func TestActivateTimeoutAndRedaction(t *testing.T) {
	for _, fail := range []bool{false, true} {
		stub := &stubRunner{enabled: map[string]bool{}, polls: map[string]int{}, fail: fail, never: true}
		err := Activate(context.Background(), stub, []string{"xray"}, time.Millisecond, 10*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "xray") || strings.Contains(err.Error(), "sensitive") {
			t.Fatalf("unhelpful activation error: %v", err)
		}
		if !fail && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("activation did not time out: %v", err)
		}
	}
}
