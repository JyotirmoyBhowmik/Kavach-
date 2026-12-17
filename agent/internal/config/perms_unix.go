//go:build !windows

package config

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

const (
	DefaultConfigPath = "/etc/kavach-agent/agent.conf"
	DefaultStateDir   = "/var/lib/kavach-agent"
	DefaultSpoolDir   = "/var/lib/kavach-agent/spool"
)

// ValidateStrictFilePermissions ensures the target config or secret file is a regular file,
// not a symlink, owned by root or the effective UID, and has zero group/other permission bits (0600 or stricter).
func ValidateStrictFilePermissions(path string, info fs.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("insecure config %q: symlinks are not permitted", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("insecure config %q: must be a regular file", path)
	}
	perm := info.Mode().Perm()
	if perm&0o077 != 0 {
		return fmt.Errorf("insecure permissions %#o on %q: expected 0600 or 0400 (no group/world access)", perm, path)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		euid := uint32(os.Geteuid())
		if stat.Uid != euid && stat.Uid != 0 {
			return fmt.Errorf("insecure ownership on %q: owned by uid %d, expected %d or root (0)", path, stat.Uid, euid)
		}
	}
	return nil
}

// EnsureRestrictedACL enforces 0700 on directories and 0600 on files on Unix hosts.
func EnsureRestrictedACL(path string, isDir bool) error {
	if isDir {
		return os.Chmod(path, 0o700)
	}
	return os.Chmod(path, 0o600)
}
