package txn

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stuinx/den/internal/state"
)

type fixture struct {
	manager   Manager
	existing  string
	newTarget string
	candidate *state.State
}

func setup(t *testing.T) fixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{
		manager: Manager{
			StatePath: filepath.Join(base, "state.json"), StatePrevPath: filepath.Join(base, "state.prev.json"),
			TxnDir: filepath.Join(base, ".txn"), LockPath: filepath.Join(base, ".txn", "lock"),
		},
		existing: filepath.Join(base, "config", "old.conf"), newTarget: filepath.Join(base, "new.conf"),
		candidate: &state.State{SchemaVersion: 2, Role: "server",
			Server: &state.ServerConfig{Domain: "new.example", Port: 443, Path: "/connect"}},
	}
	prev := *f.candidate
	prev.Server = &state.ServerConfig{Domain: "old.example", Port: 443, Path: "/connect"}
	if err := state.Save(f.manager.StatePath, &prev); err != nil {
		t.Fatal(err)
	}
	if err := state.WriteAtomic(f.existing, []byte("old"), 0640); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fixture) render(*state.State) ([]Target, error) {
	return []Target{
		{Path: f.existing, Content: []byte("new"), Mode: 0644},
		{Path: f.newTarget, Content: []byte("sensitive")},
	}, nil
}

func assertFile(t *testing.T, path, want string, mode os.FileMode) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != want {
		t.Errorf("%s has wrong contents", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != mode {
		t.Errorf("%s mode = %o, want %o", path, info.Mode().Perm(), mode)
	}
}

func assertState(t *testing.T, path, domain string) {
	t.Helper()
	st, err := state.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Server.Domain != domain {
		t.Errorf("domain = %q, want %q", st.Server.Domain, domain)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("state mode = %o, want 0600", info.Mode().Perm())
	}
}

func assertMissing(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s exists or cannot be checked: %v", path, err)
		}
	}
}

func assertClean(t *testing.T, m Manager) {
	t.Helper()
	entries, err := os.ReadDir(m.TxnDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(m.LockPath) {
		t.Errorf("transaction directory still contains staging files: %v", entries)
	}
}

func TestApplyCommit(t *testing.T) {
	f := setup(t)
	validated, activated := false, false
	err := f.manager.Apply(f.candidate, f.render,
		func(candidate *state.State, stage string, targets []Target) error {
			validated = true
			assertState(t, filepath.Join(stage, "state.json"), "new.example")
			assertState(t, f.manager.StatePath, "old.example")
			assertFile(t, stagedPath(stage, targets[0].Path), "new", 0600)
			assertFile(t, f.existing, "old", 0640)
			return nil
		},
		func(candidate *state.State, targets []Target) error {
			activated = true
			assertFile(t, f.existing, "new", 0644)
			assertFile(t, f.newTarget, "sensitive", 0600)
			assertState(t, f.manager.StatePath, "new.example")
			return nil
		}, nil)
	if err != nil || !validated || !activated {
		t.Fatalf("Apply() = %v, validated=%t, activated=%t", err, validated, activated)
	}
	assertState(t, f.manager.StatePrevPath, "old.example")
	assertClean(t, f.manager)
}

func TestApplyValidationFailure(t *testing.T) {
	f := setup(t)
	failure := errors.New("validation failed")
	err := f.manager.Apply(f.candidate, f.render,
		func(*state.State, string, []Target) error { return failure },
		func(*state.State, []Target) error { t.Fatal("activate called"); return nil },
		func(*state.State, []Target) error { t.Fatal("rollback called"); return nil })
	if !errors.Is(err, failure) {
		t.Fatalf("Apply() = %v, want validation failure", err)
	}
	assertState(t, f.manager.StatePath, "old.example")
	assertFile(t, f.existing, "old", 0640)
	assertMissing(t, f.newTarget, f.manager.StatePrevPath)
	assertClean(t, f.manager)
}

func TestApplyActivationFailure(t *testing.T) {
	f := setup(t)
	failure := errors.New("activation failed")
	called := false
	err := f.manager.Apply(f.candidate, f.render, nil,
		func(*state.State, []Target) error { return failure },
		func(prev *state.State, targets []Target) error {
			called = true
			if prev.Server.Domain != "old.example" || len(targets) != 2 || string(targets[1].Content) != "sensitive" {
				t.Error("rollback received unexpected state or targets")
			}
			assertState(t, f.manager.StatePath, "old.example")
			assertFile(t, f.existing, "old", 0640)
			assertMissing(t, f.newTarget)
			return nil
		})
	if !errors.Is(err, failure) || !called {
		t.Fatalf("Apply() = %v, rollback called=%t", err, called)
	}
	assertMissing(t, f.manager.StatePrevPath)
	assertClean(t, f.manager)
}

func TestRecoverIfNeeded(t *testing.T) {
	for _, phase := range []string{prepared, swapped, rollingBack, committed} {
		t.Run(phase, func(t *testing.T) {
			f := setup(t)
			m := f.manager
			id := "txn-crashed"
			dir := filepath.Join(m.TxnDir, id)
			journal := Journal{ID: id, Phase: phase}
			for i, path := range []string{f.existing, f.newTarget, m.StatePath} {
				targetMode := os.FileMode(0600)
				if i == 0 {
					targetMode = 0644
				}
				entry, err := backupFile(path, filepath.Join(dir, fmt.Sprintf("backup-%d", i)), targetMode)
				if err != nil {
					t.Fatal(err)
				}
				journal.Targets = append(journal.Targets, entry)
			}
			if err := m.writeJournal(&journal); err != nil {
				t.Fatal(err)
			}
			if err := state.WriteAtomic(f.existing, []byte("new"), 0644); err != nil {
				t.Fatal(err)
			}
			if phase != prepared {
				if err := state.WriteAtomic(f.newTarget, []byte("added"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := state.Save(m.StatePath, f.candidate); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			rollback := func(prev *state.State, targets []Target) error {
				calls++
				if prev.Server.Domain != "old.example" || len(targets) != 2 {
					t.Error("recovery callback received wrong state or targets")
				}
				return nil
			}
			recovered, err := m.RecoverIfNeeded(rollback)
			if err != nil || !recovered {
				t.Fatalf("RecoverIfNeeded() = %t, %v", recovered, err)
			}
			if phase == committed {
				assertState(t, m.StatePath, "new.example")
				assertState(t, m.StatePrevPath, "old.example")
				assertFile(t, f.existing, "new", 0644)
				assertFile(t, f.newTarget, "added", 0600)
				if calls != 0 {
					t.Fatal("committed transaction invoked rollback")
				}
			} else {
				assertState(t, m.StatePath, "old.example")
				assertFile(t, f.existing, "old", 0640)
				assertMissing(t, f.newTarget, m.StatePrevPath)
				if calls != 1 {
					t.Fatal("rollback should run once")
				}
			}
			assertClean(t, m)
			if recovered, err := m.RecoverIfNeeded(rollback); recovered || err != nil {
				t.Fatalf("second recovery = %t, %v", recovered, err)
			}
		})
	}
}

func TestApplyRejectsUnsafeTargets(t *testing.T) {
	f := setup(t)
	alias := filepath.Join(filepath.Dir(f.newTarget), "alias.conf")
	if err := os.Symlink(f.existing, alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Dir(f.existing) + "/../new.conf", f.manager.StatePath, f.manager.journalPath(), alias} {
		err := f.manager.Apply(f.candidate, func(*state.State) ([]Target, error) {
			return []Target{{Path: path, Content: []byte("wrong")}}, nil
		}, nil, nil, nil)
		if err == nil {
			t.Errorf("Apply accepted unsafe target %s", path)
		}
	}
	assertState(t, f.manager.StatePath, "old.example")
	assertFile(t, f.existing, "old", 0640)
	assertMissing(t, f.newTarget)
	assertClean(t, f.manager)
}
