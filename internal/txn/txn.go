package txn

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/stuinx/den/internal/state"
)

type Manager struct {
	StatePath     string
	StatePrevPath string
	TxnDir        string
	LockPath      string
}

type Target struct {
	Path    string
	Content []byte
	Mode    os.FileMode // Zero uses 0600. Set broader modes only for non-sensitive content.
}

type RenderFunc func(candidate *state.State) ([]Target, error)

// ValidateFunc receives live target paths. Their staged copies are at
// stageDir/targets/<absolute path without the leading slash>.
type ValidateFunc func(candidate *state.State, stageDir string, targets []Target) error

type ActivateFunc func(candidate *state.State, targets []Target) error
type RollbackFunc func(prev *state.State, targets []Target) error

type Journal struct {
	ID      string         `json:"id"`
	Phase   string         `json:"phase"`
	Targets []JournalEntry `json:"targets"`
}

type JournalEntry struct {
	Path       string      `json:"path"`
	BackupPath string      `json:"backupPath"`
	Existed    bool        `json:"existed"`
	Mode       os.FileMode `json:"mode"`
	TargetMode os.FileMode `json:"targetMode"`
}

const (
	prepared    = "prepared"
	swapped     = "swapped"
	committed   = "committed"
	rollingBack = "rolling_back"
)

func (m Manager) Apply(candidate *state.State, render RenderFunc, validate ValidateFunc, activate ActivateFunc, rollback RollbackFunc) error {
	return m.apply(func(Manager) (*state.State, error) { return candidate, nil }, render, validate, activate, rollback)
}

// ApplyUpdate reads and edits the current state while holding the same lock used to commit.
func (m Manager) ApplyUpdate(update func(*state.State) (*state.State, error), render RenderFunc, validate ValidateFunc, activate ActivateFunc, rollback RollbackFunc) error {
	return m.apply(func(locked Manager) (*state.State, error) {
		current, err := state.Load(locked.StatePath)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("load current state: %w", err)
		}
		return update(current)
	}, render, validate, activate, rollback)
}

func (m Manager) apply(candidateFor func(Manager) (*state.State, error), render RenderFunc, validate ValidateFunc, activate ActivateFunc, rollback RollbackFunc) error {
	m, unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := m.recover(rollback); err != nil {
		return fmt.Errorf("recover previous transaction: %w", err)
	}
	candidate, err := candidateFor(m)
	if err != nil {
		return err
	}
	if err := candidate.Validate(); err != nil {
		return err
	}
	var targets []Target
	if render != nil {
		targets, err = render(candidate)
		if err != nil {
			return fmt.Errorf("render: %w", err)
		}
	}
	var paths []string
	for i := range targets {
		path, err := canonicalPath(targets[i].Path)
		if err != nil {
			return fmt.Errorf("target %d: %w", i, err)
		}
		targets[i].Path = path
		if targets[i].Mode == 0 {
			targets[i].Mode = 0600
		}
		if targets[i].Mode != targets[i].Mode.Perm() {
			return fmt.Errorf("target %d has invalid file permissions", i)
		}
		paths = append(paths, path)
	}
	if err := m.checkTargets(paths); err != nil {
		return err
	}
	if info, err := os.Lstat(m.StatePrevPath); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("previous state path must be a regular file")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	dir, err := os.MkdirTemp(m.TxnDir, "txn-")
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			os.RemoveAll(dir)
		}
	}()
	stage := filepath.Join(dir, "stage")
	for _, target := range targets {
		if err := state.WriteAtomic(stagedPath(stage, target.Path), target.Content, 0600); err != nil {
			return fmt.Errorf("stage target: %w", err)
		}
	}
	if err := state.Save(filepath.Join(stage, "state.json"), candidate); err != nil {
		return fmt.Errorf("stage state: %w", err)
	}
	if validate != nil {
		if err := validate(candidate, stage, targets); err != nil {
			return fmt.Errorf("validate staged configuration: %w", err)
		}
	}

	journal := Journal{ID: filepath.Base(dir), Phase: prepared}
	for i, path := range append(paths, m.StatePath) {
		backup := filepath.Join(dir, fmt.Sprintf("backup-%d", i))
		targetMode := os.FileMode(0600)
		if i < len(targets) {
			targetMode = targets[i].Mode
		}
		entry, err := backupFile(path, backup, targetMode)
		if err != nil {
			return fmt.Errorf("back up %s: %w", path, err)
		}
		if path == m.StatePath {
			entry.Mode = 0600
		}
		journal.Targets = append(journal.Targets, entry)
	}
	// The journal must only reference durable staging directories and backups.
	if err := syncTree(dir); err != nil {
		return err
	}
	if err := state.SyncDir(m.TxnDir); err != nil {
		return err
	}
	published = true // A directory sync error may occur after the journal rename.
	if err := m.writeJournal(&journal); err != nil {
		return err
	}

	for _, entry := range journal.Targets {
		source := stagedPath(stage, entry.Path)
		if entry.Path == m.StatePath {
			source = filepath.Join(stage, "state.json")
		}
		if err := copyFile(source, entry.Path, entry.TargetMode); err != nil {
			return m.fail(&journal, rollback, fmt.Errorf("replace %s: %w", entry.Path, err))
		}
	}
	journal.Phase = swapped
	if err := m.writeJournal(&journal); err != nil {
		return m.fail(&journal, rollback, err)
	}
	if activate != nil {
		if err := activate(candidate, targets); err != nil {
			return m.fail(&journal, rollback, fmt.Errorf("activate: %w", err))
		}
	}

	// A committed journal makes recovery finish publishing state.prev.json.
	journal.Phase = committed
	if err := m.writeJournal(&journal); err != nil {
		return err
	}
	return m.finishCommit(&journal)
}

func (m Manager) RecoverIfNeeded(rollback RollbackFunc) (bool, error) {
	m, unlock, err := m.lock()
	if err != nil {
		return false, err
	}
	defer unlock()
	return m.recover(rollback)
}

func (m Manager) recover(rollback RollbackFunc) (bool, error) {
	info, err := os.Lstat(m.journalPath())
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("journal must be a regular file")
	}
	data, err := os.ReadFile(m.journalPath())
	if err != nil {
		return false, err
	}
	var journal Journal
	if err := json.Unmarshal(data, &journal); err != nil {
		return false, fmt.Errorf("decode journal: %w", err)
	}
	if err := m.checkJournal(&journal); err != nil {
		return false, err
	}
	if journal.Phase == committed {
		return true, m.finishCommit(&journal)
	}
	return true, m.restore(&journal, rollback)
}

func (m Manager) finishCommit(journal *Journal) error {
	oldState := journal.Targets[len(journal.Targets)-1]
	if oldState.Existed {
		if err := copyFile(oldState.BackupPath, m.StatePrevPath, 0600); err != nil {
			return fmt.Errorf("update previous state: %w", err)
		}
	}
	return m.cleanup(journal)
}

func (m Manager) fail(journal *Journal, rollback RollbackFunc, cause error) error {
	return errors.Join(cause, m.restore(journal, rollback))
}

func (m Manager) restore(journal *Journal, rollback RollbackFunc) error {
	journal.Phase = rollingBack
	if err := m.writeJournal(journal); err != nil {
		return err
	}
	var restoreErr error
	for i := len(journal.Targets) - 1; i >= 0; i-- {
		entry := journal.Targets[i]
		var err error
		if entry.Existed {
			err = copyFile(entry.BackupPath, entry.Path, entry.Mode)
		} else {
			err = removeFile(entry.Path)
		}
		if err != nil {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("restore %s: %w", entry.Path, err))
		}
	}
	if restoreErr != nil {
		return restoreErr
	}
	if rollback != nil {
		var prev *state.State
		if journal.Targets[len(journal.Targets)-1].Existed {
			var err error
			prev, err = state.Load(m.StatePath)
			if err != nil {
				return fmt.Errorf("load restored state: %w", err)
			}
		}
		stage := filepath.Join(m.TxnDir, journal.ID, "stage")
		targets := make([]Target, 0, len(journal.Targets)-1)
		for _, entry := range journal.Targets[:len(journal.Targets)-1] {
			content, err := os.ReadFile(stagedPath(stage, entry.Path))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			targets = append(targets, Target{Path: entry.Path, Mode: entry.TargetMode, Content: content})
		}
		if err := rollback(prev, targets); err != nil {
			return fmt.Errorf("rollback activation: %w", err)
		}
	}
	return m.cleanup(journal)
}

func (m Manager) journalPath() string {
	return filepath.Join(m.TxnDir, "journal.json")
}

func (m Manager) writeJournal(journal *Journal) error {
	data, err := json.MarshalIndent(journal, "", "  ")
	if err != nil {
		return err
	}
	return state.WriteAtomic(m.journalPath(), data, 0600)
}

func (m Manager) cleanup(journal *Journal) error {
	if err := removeFile(m.journalPath()); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(m.TxnDir, journal.ID))
}

func (m Manager) checkJournal(journal *Journal) error {
	switch journal.Phase {
	case prepared, swapped, committed, rollingBack:
	default:
		return errors.New("invalid journal phase")
	}
	if !strings.HasPrefix(journal.ID, "txn-") || filepath.Base(journal.ID) != journal.ID ||
		len(journal.Targets) == 0 || journal.Targets[len(journal.Targets)-1].Path != m.StatePath {
		return errors.New("invalid journal transaction or state path")
	}
	dir := filepath.Join(m.TxnDir, journal.ID)
	var paths []string
	for i, entry := range journal.Targets {
		path, err := canonicalPath(entry.Path)
		if err != nil || path != entry.Path || entry.Mode != entry.Mode.Perm() || entry.TargetMode != entry.TargetMode.Perm() {
			return fmt.Errorf("invalid journal target %d", i)
		}
		backup := filepath.Join(dir, fmt.Sprintf("backup-%d", i))
		if entry.BackupPath != backup {
			return fmt.Errorf("invalid journal backup path for target %d", i)
		}
		if entry.Existed {
			resolved, err := canonicalPath(backup)
			if err != nil || resolved != backup {
				return fmt.Errorf("invalid journal backup for target %d", i)
			}
		}
		if i == len(journal.Targets)-1 {
			if entry.Mode != 0600 || entry.TargetMode != 0600 {
				return errors.New("invalid journal state permissions")
			}
		} else {
			paths = append(paths, path)
		}
	}
	return m.checkTargets(paths)
}

func (m Manager) checkTargets(targets []string) error {
	protected := []string{m.StatePath, m.StatePrevPath, m.LockPath, m.TxnDir}
	for _, path := range targets {
		for _, other := range protected {
			if overlaps(path, other) {
				return fmt.Errorf("target %s overlaps %s", path, other)
			}
		}
		protected = append(protected, path)
	}
	return nil
}

func overlaps(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func (m Manager) lock() (Manager, func(), error) {
	for _, path := range []*string{&m.StatePath, &m.StatePrevPath, &m.TxnDir, &m.LockPath} {
		resolved, err := canonicalPath(*path)
		if err != nil {
			return m, nil, err
		}
		*path = resolved
	}
	for i, path := range []string{m.StatePath, m.StatePrevPath, m.LockPath} {
		if overlaps(path, m.TxnDir) {
			// A lock inside the transaction directory is also valid.
			if i != 2 || !strings.HasPrefix(path, m.TxnDir+"/") ||
				overlaps(path, m.journalPath()) || strings.HasPrefix(strings.TrimPrefix(path, m.TxnDir+"/"), "txn-") {
				return m, nil, errors.New("manager paths overlap transaction storage")
			}
		}
	}
	if overlaps(m.StatePath, m.StatePrevPath) || overlaps(m.LockPath, m.StatePath) || overlaps(m.LockPath, m.StatePrevPath) {
		return m, nil, errors.New("manager state and lock paths overlap")
	}
	if err := os.MkdirAll(m.TxnDir, 0700); err != nil {
		return m, nil, err
	}
	dir, err := os.Stat(m.TxnDir)
	if err != nil {
		return m, nil, err
	}
	if dir.Mode().Perm()&0022 != 0 {
		return m, nil, errors.New("transaction directory must not be writable by group or others")
	}
	if err := state.SyncDir(filepath.Dir(m.TxnDir)); err != nil {
		return m, nil, err
	}
	if err := os.MkdirAll(filepath.Dir(m.LockPath), 0700); err != nil {
		return m, nil, err
	}
	lock, err := os.OpenFile(m.LockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return m, nil, err
	}
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() {
		lock.Close()
		return m, nil, errors.New("lock path must be a regular file")
	}
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		lock.Close()
		return m, nil, err
	}
	return m, func() { lock.Close() }, nil
}

// canonicalPath resolves existing parent aliases and rejects traversal and leaf symlinks.
func canonicalPath(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
		strings.ContainsAny(path, "\\\x00\r\n\t") {
		return "", fmt.Errorf("expected a clean absolute path: %q", path)
	}
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("symlink destination: %s", path)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	dir := filepath.Dir(path)
	for {
		resolved, err := filepath.EvalSymlinks(dir)
		if err == nil {
			suffix, err := filepath.Rel(dir, path)
			if err != nil {
				return "", err
			}
			return filepath.Join(resolved, suffix), nil
		}
		if !errors.Is(err, fs.ErrNotExist) || dir == "/" {
			return "", err
		}
		if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("cannot resolve parent %s", dir)
		}
		dir = filepath.Dir(dir)
	}
}

func stagedPath(stage, livePath string) string {
	return filepath.Join(stage, "targets", strings.TrimPrefix(livePath, "/"))
}

func backupFile(path, backup string, targetMode os.FileMode) (JournalEntry, error) {
	entry := JournalEntry{Path: path, BackupPath: backup, TargetMode: targetMode}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return entry, nil
	}
	if err != nil {
		return entry, err
	}
	if !info.Mode().IsRegular() {
		return entry, errors.New("expected a regular file")
	}
	entry.Existed, entry.Mode = true, info.Mode().Perm()
	return entry, copyFile(path, backup, 0600)
}

func copyFile(source, target string, mode os.FileMode) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return state.WriteAtomic(target, data, mode)
}

func removeFile(path string) error {
	err := os.Remove(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := state.SyncDir(filepath.Dir(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func syncTree(dir string) error {
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return state.SyncDir(path)
		}
		return nil
	})
}
