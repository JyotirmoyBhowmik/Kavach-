package collectors

import (
	"bytes"
	"context"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxReadBytes = 32 * 1024 * 1024

// Env abstracts read-only host inspection paths and fixed-argument read-only queries
// so every collector can run both on real Linux hosts and against multi-distro unit test fixtures.
type Env struct {
	Platform   string // optional override ("linux" or "windows"); defaults to runtime.GOOS
	RootDir    string
	WinData    *WindowsHostData
	LookPath   func(name string) (string, error)
	RunReadCmd func(ctx context.Context, bin string, args ...string) ([]byte, error)
	Hostname   func() (string, error)
	Interfaces func() ([]net.Interface, error)
	AddrsForIf func(iface net.Interface) ([]net.Addr, error)
	GoArch     string
	Now        func() time.Time
}

func (e Env) effectivePlatform() string {
	if strings.TrimSpace(e.Platform) != "" {
		return strings.ToLower(strings.TrimSpace(e.Platform))
	}
	return runtime.GOOS
}

// DefaultEnv returns a production host inspection environment.
func DefaultEnv() Env {
	return Env{
		RootDir:  "/",
		LookPath: exec.LookPath,
		RunReadCmd: func(ctx context.Context, bin string, args ...string) ([]byte, error) {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(cctx, bin, args...)
			cmd.Env = []string{"LC_ALL=C", "LANG=C", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
			var out bytes.Buffer
			cmd.Stdout = &out
			err := cmd.Run()
			return out.Bytes(), err
		},
		Hostname:   os.Hostname,
		Interfaces: net.Interfaces,
		AddrsForIf: func(i net.Interface) ([]net.Addr, error) { return i.Addrs() },
		GoArch:     runtime.GOARCH,
		Now:        func() time.Time { return time.Now().UTC() },
	}
}

func (e Env) hostPath(abs string) string {
	root := e.RootDir
	if root == "" {
		root = "/"
	}
	cleaned := filepath.Clean("/" + abs)
	if root == "/" {
		return cleaned
	}
	return filepath.Join(root, strings.TrimPrefix(cleaned, "/"))
}

func (e Env) readFile(abs string) ([]byte, error) {
	f, err := os.Open(e.hostPath(abs))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, rerr := f.Read(tmp)
		if n > 0 {
			if len(buf)+n > maxReadBytes {
				return buf, nil
			}
			buf = append(buf, tmp[:n]...)
		}
		if rerr != nil {
			break
		}
	}
	return buf, nil
}

func (e Env) readDir(abs string) ([]fs.DirEntry, error) {
	return os.ReadDir(e.hostPath(abs))
}

func (e Env) readlink(abs string) (string, error) {
	return os.Readlink(e.hostPath(abs))
}

func (e Env) stat(abs string) (fs.FileInfo, error) {
	return os.Stat(e.hostPath(abs))
}

func normArch(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "amd64", "x86_64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	default:
		if arch == "" {
			return "amd64"
		}
		return arch
	}
}

func strPtr(s string) *string {
	t := strings.TrimSpace(s)
	if t == "" {
		return nil
	}
	return &t
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
