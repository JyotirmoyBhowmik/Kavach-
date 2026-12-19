//go:build !windows

package updater

import (
	"fmt"
	"os"
	"path/filepath"
)

// SwapBinary atomically backs up targetPath to backupPath and swaps stagedPath into targetPath.
// Both backupPath and targetPath staging files are written into filepath.Dir(targetPath) first
// so final os.Rename calls execute on the same filesystem without EXDEV failures.
func SwapBinary(stagedPath, targetPath, backupPath string) error {
	if targetPath == "" || stagedPath == "" || backupPath == "" {
		return fmt.Errorf("swap paths must be non-empty")
	}
	targetDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return err
	}

	// Copy active binary -> backupPath.tmp -> rename to backupPath
	if _, err := os.Stat(targetPath); err == nil {
		if err := copyFileAtomicMode(targetPath, backupPath, 0o755); err != nil {
			return fmt.Errorf("backup active binary: %w", err)
		}
	}

	// Stage new binary inside targetDir so final rename over targetPath is POSIX-atomic.
	inDirStage := targetPath + ".new"
	if err := copyFileAtomicMode(stagedPath, inDirStage, 0o755); err != nil {
		return fmt.Errorf("stage new binary next to target: %w", err)
	}
	if err := os.Rename(inDirStage, targetPath); err != nil {
		_ = os.Remove(inDirStage)
		return fmt.Errorf("atomic rename into target binary: %w", err)
	}
	return nil
}

// RollbackSwap restores backupPath over targetPath atomically.
func RollbackSwap(backupPath, targetPath string) error {
	if backupPath == "" || targetPath == "" {
		return fmt.Errorf("rollback paths must be non-empty")
	}
	if _, err := os.Stat(backupPath); err != nil {
		return fmt.Errorf("backup binary missing at %q: %w", backupPath, err)
	}
	inDirRollback := targetPath + ".rollback"
	if err := copyFileAtomicMode(backupPath, inDirRollback, 0o755); err != nil {
		return fmt.Errorf("stage rollback binary: %w", err)
	}
	if err := os.Rename(inDirRollback, targetPath); err != nil {
		_ = os.Remove(inDirRollback)
		return fmt.Errorf("atomic rename rollback binary: %w", err)
	}
	return nil
}
