package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// ReleasePublicKeyConfig defines a pinned Ed25519 public key for verifying update manifests.
type ReleasePublicKeyConfig struct {
	KeyID           string `json:"key_id"`
	PublicKeyBase64 string `json:"public_key_base64"`
}

// Config holds strictly validated local startup settings for the Kavach endpoint agent.
type Config struct {
	ServerURL                  string                   `json:"server_url"`
	EnrollmentTokenFile        string                   `json:"enrollment_token_file,omitempty"`
	StateDir                   string                   `json:"state_dir"`
	SpoolDir                   string                   `json:"spool_dir"`
	ProxyURL                   string                   `json:"proxy_url,omitempty"`
	CABundlePath               string                   `json:"ca_bundle_path,omitempty"`
	ServerSPKIPins             []string                 `json:"server_spki_pins,omitempty"`
	AllowJWTPoPFallback        bool                     `json:"allow_jwt_pop_fallback"`
	AllowInsecureHTTPForDev    bool                     `json:"allow_insecure_http_for_dev,omitempty"`
	LogLevel                   string                   `json:"log_level"`
	MaxMemoryMB                int                      `json:"max_memory_mb"`
	MaxCPUPercent              int                      `json:"max_cpu_percent"`
	MaxSpoolMB                 int                      `json:"max_spool_mb"`
	EnableSnap                 bool                     `json:"enable_snap"`
	EnableFlatpak              bool                     `json:"enable_flatpak"`
	EnableWUA                  bool                     `json:"enable_wua"`
	ReleasePublicKeys          []ReleasePublicKeyConfig `json:"release_public_keys,omitempty"`
	AllowedDownloadHosts       []string                 `json:"allowed_download_hosts,omitempty"`
	UpdateCheckIntervalMinutes int                      `json:"update_check_interval_minutes,omitempty"`
	HealthCheckTimeoutSeconds  int                      `json:"health_check_timeout_seconds,omitempty"`
}

// DefaultConfig returns bounded, safe defaults matching docs/agent-protocol.md.
func DefaultConfig() Config {
	return Config{
		StateDir:                   DefaultStateDir,
		SpoolDir:                   DefaultSpoolDir,
		AllowJWTPoPFallback:        true,
		LogLevel:                   "INFO",
		MaxMemoryMB:                128,
		MaxCPUPercent:              5,
		MaxSpoolMB:                 100,
		EnableSnap:                 true,
		EnableFlatpak:              true,
		EnableWUA:                  false,
		UpdateCheckIntervalMinutes: 60,
		HealthCheckTimeoutSeconds:  120,
		AllowedDownloadHosts: []string{
			"github.com",
			"objects.githubusercontent.com",
			"releases.kavach.jyotirmoyb.com",
		},
	}
}

// Load reads, validates file permissions, and parses a JSON agent configuration file.
// When explicit is false and the default file does not exist, DefaultConfig is returned.
func Load(path string, explicit bool) (Config, error) {
	cfg := DefaultConfig()
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigPath
	}

	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return cfg, nil
		}
		return cfg, fmt.Errorf("stat config %q: %w", path, err)
	}

	if err := ValidateStrictFilePermissions(path, info); err != nil {
		return cfg, err
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %q: %w", path, err)
	}

	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config %q: %w", path, err)
	}

	if err := cfg.NormalizeAndValidate(false); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// NormalizeAndValidate applies safe bounds and enforces HTTPS TLS 1.3 unless dev override is set.
func (c *Config) NormalizeAndValidate(dryRun bool) error {
	c.ServerURL = strings.TrimRight(strings.TrimSpace(c.ServerURL), "/")
	if !dryRun {
		if c.ServerURL == "" {
			return errors.New("server_url is required")
		}
		u, err := url.Parse(c.ServerURL)
		if err != nil || u.Host == "" {
			return fmt.Errorf("invalid server_url %q", c.ServerURL)
		}
		switch strings.ToLower(u.Scheme) {
		case "https":
		case "http":
			if !c.AllowInsecureHTTPForDev {
				return errors.New("server_url must use https:// (outbound TLS 1.3 required)")
			}
		default:
			return fmt.Errorf("unsupported server_url scheme %q", u.Scheme)
		}
	}

	if strings.TrimSpace(c.StateDir) == "" {
		c.StateDir = DefaultStateDir
	}
	c.StateDir = filepath.Clean(c.StateDir)

	if strings.TrimSpace(c.SpoolDir) == "" {
		c.SpoolDir = filepath.Join(c.StateDir, "spool")
	}
	c.SpoolDir = filepath.Clean(c.SpoolDir)

	if c.MaxMemoryMB < 32 {
		c.MaxMemoryMB = 32
	} else if c.MaxMemoryMB > 512 {
		c.MaxMemoryMB = 512
	}

	if c.MaxCPUPercent < 1 {
		c.MaxCPUPercent = 1
	} else if c.MaxCPUPercent > 25 {
		c.MaxCPUPercent = 25
	}

	if c.MaxSpoolMB < 16 {
		c.MaxSpoolMB = 16
	} else if c.MaxSpoolMB > 512 {
		c.MaxSpoolMB = 512
	}

	if c.ProxyURL != "" {
		if _, err := url.ParseRequestURI(c.ProxyURL); err != nil {
			return fmt.Errorf("invalid proxy_url %q: %w", c.ProxyURL, err)
		}
	}

	for _, pin := range c.ServerSPKIPins {
		cleaned := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(pin)), "sha256:")
		if len(cleaned) != 64 {
			return fmt.Errorf("invalid SPKI pin %q: expected 64-char sha256 hex", pin)
		}
	}
	return nil
}

// ProvisionConfig writes an installer-provisioned configuration and optional enrollment token
// with strict platform permissions / ACLs (used by MSI silent GPO/Intune deployment).
func ProvisionConfig(configPath string, cfg Config, enrollmentToken string) error {
	if strings.TrimSpace(configPath) == "" {
		configPath = DefaultConfigPath
	}
	if err := cfg.NormalizeAndValidate(false); err != nil {
		return err
	}
	cfgDir := filepath.Dir(configPath)
	for _, d := range []string{cfgDir, cfg.StateDir, cfg.SpoolDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("create dir %q: %w", d, err)
		}
		_ = EnsureRestrictedACL(d, true)
	}

	tok := strings.TrimSpace(enrollmentToken)
	if tok != "" {
		if cfg.EnrollmentTokenFile == "" {
			cfg.EnrollmentTokenFile = filepath.Join(cfgDir, "enrollment.token")
		}
		if err := os.WriteFile(cfg.EnrollmentTokenFile, []byte(tok+"\n"), 0o600); err != nil {
			return fmt.Errorf("write enrollment token: %w", err)
		}
		if err := EnsureRestrictedACL(cfg.EnrollmentTokenFile, false); err != nil {
			return err
		}
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(configPath, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("write config %q: %w", configPath, err)
	}
	return EnsureRestrictedACL(configPath, false)
}
