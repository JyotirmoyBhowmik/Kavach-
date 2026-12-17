package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadRejectsWorldReadableConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.conf")
	body := `{"server_url":"https://api.kavach.test"}`
	if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(cfgPath, true)
	if err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("expected insecure permissions error, got %v", err)
	}
}

func TestLoadRejectsSymlinkConfig(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.conf")
	linkPath := filepath.Join(dir, "link.conf")
	if err := os.WriteFile(realPath, []byte(`{"server_url":"https://api.kavach.test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatal(err)
	}
	_, err := Load(linkPath, true)
	if err == nil || !strings.Contains(err.Error(), "symlinks are not permitted") {
		t.Fatalf("expected symlink error, got %v", err)
	}
}

func TestLoadValidConfigAndClampBounds(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.conf")
	body := `{
		"server_url": "https://api.kavach.test/",
		"max_memory_mb": 4096,
		"max_cpu_percent": 0,
		"max_spool_mb": 1
	}`
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ServerURL != "https://api.kavach.test" {
		t.Fatalf("unexpected server_url: %s", cfg.ServerURL)
	}
	if cfg.MaxMemoryMB != 512 || cfg.MaxCPUPercent != 1 || cfg.MaxSpoolMB != 16 {
		t.Fatalf("unexpected bounds clamping: %+v", cfg)
	}
}

func TestRejectsHTTPWithoutDevFlag(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.conf")
	if err := os.WriteFile(cfgPath, []byte(`{"server_url":"http://127.0.0.1:8000"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfgPath, true); err == nil {
		t.Fatal("expected HTTP rejection when allow_insecure_http_for_dev is false")
	}
}
