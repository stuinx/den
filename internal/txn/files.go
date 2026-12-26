package txn

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/stuinx/den/internal/state"
)

// ReplaceFiles replaces prepared standalone files, rolling back on write failure.
// Deployments with state and service activation use Manager instead.
func ReplaceFiles(lockDir string, targets []Target) error {
	if err := os.MkdirAll(lockDir, 0700); err != nil {
		return err
	}
	lock, err := os.Open(lockDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return err
	}
	scratch, err := os.MkdirTemp(lockDir, ".den-backup-")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(scratch)
		}
	}()
	entries := make([]JournalEntry, 0, len(targets))
	seen := make(map[string]bool)
	for i, target := range targets {
		path, err := canonicalPath(target.Path)
		if err != nil {
			return err
		}
		if seen[path] {
			return errors.New("duplicate file replacement target")
		}
		seen[path] = true
		mode := target.Mode.Perm()
		if mode == 0 {
			mode = 0600
		}
		entry, err := backupFile(path, filepath.Join(scratch, fmt.Sprintf("%d", i)), mode)
		if err != nil {
			return err
		}
		entries = append(entries, entry)
	}
	for i, entry := range entries {
		if err := state.WriteAtomic(entry.Path, targets[i].Content, entry.TargetMode); err != nil {
			var restore error
			for j := i; j >= 0; j-- {
				old := entries[j]
				if old.Existed {
					restore = errors.Join(restore, copyFile(old.BackupPath, old.Path, old.Mode))
				} else {
					restore = errors.Join(restore, removeFile(old.Path))
				}
			}
			if restore != nil {
				cleanup = false
				restore = fmt.Errorf("rollback failed; backups retained in %s: %w", scratch, restore)
			}
			return errors.Join(err, restore)
		}
	}
	return nil
}
