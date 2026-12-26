package svc

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Runner interface {
	DaemonReload(context.Context) error
	Enable(context.Context, string) error
	Disable(context.Context, string) error
	Restart(context.Context, string) error
	Stop(context.Context, string) error
	IsActive(context.Context, string) (bool, error)
}

type SystemdRunner struct{}
type OpenRCRunner struct{}

var serviceName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.@-]*$`)

func invoke(ctx context.Context, binary string, args ...string) error {
	// Service programs can print configuration values in their diagnostics.
	return exec.CommandContext(ctx, binary, args...).Run()
}

func status(ctx context.Context, inactiveCode int, binary string, args ...string) (bool, error) {
	err := invoke(ctx, binary, args...)
	var exit *exec.ExitError
	if err == nil {
		return true, nil
	}
	if errors.As(err, &exit) && exit.ExitCode() == inactiveCode {
		return false, nil
	}
	return false, err
}

func (SystemdRunner) DaemonReload(ctx context.Context) error {
	return invoke(ctx, "systemctl", "daemon-reload")
}
func (SystemdRunner) Enable(ctx context.Context, name string) error {
	return invoke(ctx, "systemctl", "enable", "--", name)
}
func (SystemdRunner) Disable(ctx context.Context, name string) error {
	err := invoke(ctx, "systemctl", "disable", "--", name)
	if err != nil && missingUnit(ctx, name) {
		return nil
	}
	return err
}
func (SystemdRunner) Restart(ctx context.Context, name string) error {
	return invoke(ctx, "systemctl", "restart", "--", name)
}
func (SystemdRunner) Stop(ctx context.Context, name string) error {
	err := invoke(ctx, "systemctl", "stop", "--", name)
	if err != nil && missingUnit(ctx, name) {
		return nil
	}
	return err
}

func missingUnit(ctx context.Context, name string) bool {
	// Rollback can remove a newly installed unit before stopping and disabling it.
	output, err := exec.CommandContext(ctx, "systemctl", "show", "--property=LoadState", "--value", "--", name).Output()
	return err == nil && strings.TrimSpace(string(output)) == "not-found"
}
func (SystemdRunner) IsActive(ctx context.Context, name string) (bool, error) {
	return status(ctx, 3, "systemctl", "is-active", "--quiet", "--", name)
}

func (OpenRCRunner) DaemonReload(context.Context) error { return nil }
func (OpenRCRunner) Enable(ctx context.Context, name string) error {
	return invoke(ctx, "rc-update", "add", "--", name, "default")
}
func (OpenRCRunner) Disable(ctx context.Context, name string) error {
	return invoke(ctx, "rc-update", "del", "--", name, "default")
}
func (OpenRCRunner) Restart(ctx context.Context, name string) error {
	return invoke(ctx, "rc-service", "--", name, "restart")
}
func (OpenRCRunner) Stop(ctx context.Context, name string) error {
	return invoke(ctx, "rc-service", "--", name, "stop")
}
func (OpenRCRunner) IsActive(ctx context.Context, name string) (bool, error) {
	return status(ctx, 3, "rc-service", "--", name, "status")
}

const DefaultActivationTimeout = 15 * time.Second

func Activate(ctx context.Context, runner Runner, services []string, pollInterval, timeout time.Duration) error {
	if runner == nil {
		return errors.New("service runner is required")
	}
	if pollInterval <= 0 {
		pollInterval = 25 * time.Millisecond
	}
	if timeout <= 0 {
		timeout = DefaultActivationTimeout
	}
	var unique []string
	seen := make(map[string]bool)
	for _, name := range services {
		if !serviceName.MatchString(name) {
			return errors.New("invalid service name")
		}
		if !seen[name] {
			seen[name] = true
			unique = append(unique, name)
		}
	}
	ready, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := runner.DaemonReload(ready); err != nil {
		return errors.Join(errors.New("service daemon reload failed"), ready.Err())
	}
	results := make([]error, len(unique))
	var wg sync.WaitGroup
	for i, name := range unique {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := runner.Enable(ready, name); err != nil {
				results[i] = fmt.Errorf("enable %s failed", name)
				return
			}
			if err := runner.Restart(ready, name); err != nil {
				results[i] = fmt.Errorf("restart %s failed", name)
			}
		}()
	}
	wg.Wait()
	if err := errors.Join(results...); err != nil {
		return errors.Join(err, ready.Err())
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		active := make([]bool, len(unique))
		for i, name := range unique {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var err error
				active[i], err = runner.IsActive(ready, name)
				if err != nil {
					results[i] = fmt.Errorf("check %s readiness failed", name)
				}
			}()
		}
		wg.Wait()
		if err := errors.Join(results...); err != nil && ready.Err() == nil {
			return err
		}
		var pending []string
		for i, name := range unique {
			if !active[i] {
				pending = append(pending, name)
			}
		}
		if len(pending) == 0 {
			return nil
		}
		select {
		case <-ready.Done():
			return fmt.Errorf("services not ready %v: %w", pending, ready.Err())
		case <-ticker.C:
		}
	}
}
