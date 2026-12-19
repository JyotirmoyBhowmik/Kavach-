//go:build windows

package updater

import (
	"fmt"
	"os"
	"path/filepath"
)

// SwapBinary backs up a potentially running Windows .exe by renaming targetPath -> backupPath
// (Windows permits renaming locked executables, whereas overwriting in place fails with sharing violation)
// and moving the staged binary into targetPath.
func SwapBinary(stagedPath, targetPath, backupPath string) error {
	if targetPath == "" || stagedPath == "" || backupPath == "" {
		return fmt.Errorf("swap paths must be non-empty")
	}
	targetDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return err
	}

	inDirStage := targetPath + ".new"
	if err := copyFileAtomicMode(stagedPath, inDirStage, 0o755); err != nil {
		return fmt.Errorf("stage new binary next to target: %w", err)
	}

	_ = os.Remove(backupPath)
	hadTarget := false
	if _, err := os.Stat(targetPath); err == nil {
		hadTarget = true
		if err := os.Rename(targetPath, backupPath); err != nil {
			_ = os.Remove(inDirStage)
			return fmt.Errorf("rename running executable to backup: %w", err)
		}
	}

	if err := os.Rename(inDirStage, targetPath); err != nil {
		_ = os.Remove(inDirStage)
		if hadTarget {
			_ = os.Rename(backupPath, targetPath)
		}
		return fmt.Errorf("move staged executable into target path: %w", err)
	}
	return nil
}

// RollbackSwap restores backupPath -> targetPath on Windows.
func RollbackSwap(backupPath, targetPath string) error {
	if backupPath == "" || targetPath == "" {
		return fmt.Errorf("rollback paths must be non-empty")
	}
	if _, err := os.Stat(backupPath); err != nil {
		return fmt.Errorf("backup binary missing at %q: %w", backupPath, err)
	}
	failedPath := targetPath + ".failed"
	_ = os.Remove(failedPath)
	if _, err := os.Stat(targetPath); err == nil {
		_ = os.Rename(targetPath, failedPath)
	}
	if err := os.Rename(backupPath, targetPath); err != nil {
		if _, ferr := os.Stat(failedPath); ferr == nil {
			_ = os.Rename(failedPath, targetPath)
		}
		return fmt.Errorf("restore backup binary: %w", err)
	}
	_ = os.Remove(failedPath)
	return nil
}
