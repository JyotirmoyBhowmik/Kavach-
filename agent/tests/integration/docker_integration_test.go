//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/client"
	"github.com/jyotirmoyb/kavach/agent/internal/collectors"
	"github.com/jyotirmoyb/kavach/agent/internal/config"
	"github.com/jyotirmoyb/kavach/agent/internal/daemon"
	"github.com/jyotirmoyb/kavach/agent/internal/spool"
)

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func generateTOTP(base32Secret string, now time.Time) (string, error) {
	cleaned := strings.ToUpper(strings.TrimRight(strings.TrimSpace(base32Secret), "="))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil {
		return "", err
	}
	counter := uint64(now.Unix() / 30)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	codeInt := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", codeInt%1000000), nil
}

func doAdminJSON(ctx context.Context, hc *http.Client, method, url, bearer string, body any, out any) (int, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if resp.StatusCode >= 400 {
		return resp.StatusCode, fmt.Errorf("HTTP %d from %s %s: %s", resp.StatusCode, method, url, string(raw))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode %s %s response: %w (%s)", method, url, err, string(raw))
		}
	}
	return resp.StatusCode, nil
}

func copyDirTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o644)
	})
	if err != nil {
		t.Fatalf("copy fixture tree %s -> %s: %v", src, dst, err)
	}
}

func TestDockerComposeEndToEndAgentLifecycle(t *testing.T) {
	baseURL := strings.TrimRight(envOrDefault("KAVACH_INTEGRATION_API_URL", "http://localhost:8000"), "/")
	email := envOrDefault("KAVACH_INTEGRATION_EMAIL", "admin@acme-fintech.kavach.example.com")
	password := envOrDefault("KAVACH_INTEGRATION_PASSWORD", "KavachE2E!Admin#2026")
	totpSecret := envOrDefault("KAVACH_INTEGRATION_TOTP_SECRET", "JBSWY3DPEHPK3PXP")
	tenantSlug := envOrDefault("KAVACH_INTEGRATION_TENANT", "acme-fintech")

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	hc := &http.Client{Timeout: 10 * time.Second}

	// 1. Authenticate admin session (with RFC 6238 TOTP MFA if enabled by seed_e2e.py)
	var loginResp struct {
		MFARequired       bool   `json:"mfa_required"`
		MFAChallengeToken string `json:"mfa_challenge_token"`
		AccessToken       string `json:"access_token"`
		User              *struct {
			GroupIDs []string `json:"group_ids"`
		} `json:"user"`
	}
	_, err := doAdminJSON(ctx, hc, "POST", baseURL+"/api/v1/auth/login", "", map[string]any{
		"email":       email,
		"password":    password,
		"tenant_slug": tenantSlug,
		"client_type": "web",
	}, &loginResp)
	if err != nil {
		t.Fatalf("admin login failed (ensure docker-compose api + seed_e2e.py are running at %s): %v", baseURL, err)
	}

	accessToken := loginResp.AccessToken
	var groupIDs []string
	if loginResp.User != nil {
		groupIDs = loginResp.User.GroupIDs
	}

	if loginResp.MFARequired {
		code, err := generateTOTP(totpSecret, time.Now().UTC())
		if err != nil {
			t.Fatalf("generate TOTP: %v", err)
		}
		var mfaResp struct {
			AccessToken string `json:"access_token"`
			User        *struct {
				GroupIDs []string `json:"group_ids"`
			} `json:"user"`
		}
		_, err = doAdminJSON(ctx, hc, "POST", baseURL+"/api/v1/auth/mfa/verify", "", map[string]any{
			"mfa_challenge_token": loginResp.MFAChallengeToken,
			"code":                code,
			"client_type":         "web",
		}, &mfaResp)
		if err != nil {
			t.Fatalf("MFA verify failed: %v", err)
		}
		accessToken = mfaResp.AccessToken
		if mfaResp.User != nil {
			groupIDs = mfaResp.User.GroupIDs
		}
	}
	if accessToken == "" || len(groupIDs) == 0 {
		t.Fatalf("expected non-empty access_token and at least one group_id, got token=%v groups=%v", accessToken != "", groupIDs)
	}

	// 2. Create short-lived single-use enrollment token scoped to admin's group
	var tokenResp struct {
		EnrollmentToken string `json:"enrollment_token"`
	}
	_, err = doAdminJSON(ctx, hc, "POST", baseURL+"/api/v1/agents/enrollment-tokens", accessToken, map[string]any{
		"owner_group_id":     groupIDs[0],
		"label":              fmt.Sprintf("go-integration-%d", time.Now().Unix()),
		"expires_in_minutes": 15,
		"max_uses":           1,
	}, &tokenResp)
	if err != nil {
		t.Fatalf("create enrollment token failed: %v", err)
	}

	// 3. Copy multi-distro fixture root into a writable temp root so we can verify both full snapshot and delta
	workDir := t.TempDir()
	rootDir := filepath.Join(workDir, "rootfs")
	fixtureSrc := filepath.Join("..", "..", "internal", "collectors", "testdata", "debian12")
	copyDirTree(t, fixtureSrc, rootDir)

	tokenFile := filepath.Join(workDir, "enrollment.token")
	if err := os.WriteFile(tokenFile, []byte(tokenResp.EnrollmentToken+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.ServerURL = baseURL
	cfg.AllowInsecureHTTPForDev = strings.HasPrefix(baseURL, "http://")
	cfg.StateDir = filepath.Join(workDir, "state")
	cfg.SpoolDir = filepath.Join(workDir, "spool")
	cfg.EnrollmentTokenFile = tokenFile
	cfg.EnableSnap = false
	cfg.EnableFlatpak = false
	if err := cfg.NormalizeAndValidate(false); err != nil {
		t.Fatalf("NormalizeAndValidate: %v", err)
	}

	cl, err := client.NewClient(cfg.ServerURL, "", "", nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	sp, err := spool.Open(cfg.SpoolDir, 16*1024*1024, time.Hour)
	if err != nil {
		t.Fatalf("spool.Open: %v", err)
	}
	env := collectors.Env{
		RootDir:    rootDir,
		LookPath:   func(name string) (string, error) { return "", os.ErrNotExist },
		RunReadCmd: func(context.Context, string, ...string) ([]byte, error) { return nil, os.ErrNotExist },
		Hostname:   func() (string, error) { return "go-int-debian-01", nil },
		GoArch:     "amd64",
		Now:        func() time.Time { return time.Now().UTC() },
	}
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	ag := daemon.New(cfg, env, cl, sp, log, tokenFile)

	// 4. Enroll -> Heartbeat -> Full Snapshot
	if err := ag.LoadOrEnroll(ctx); err != nil {
		t.Fatalf("LoadOrEnroll failed: %v", err)
	}
	if _, err := os.Stat(tokenFile); !os.IsNotExist(err) {
		t.Fatalf("expected enrollment token file to be shredded after enrollment")
	}
	if err := ag.SendHeartbeat(ctx); err != nil {
		t.Fatalf("SendHeartbeat failed: %v", err)
	}
	if err := ag.CollectAndUpload(ctx); err != nil {
		t.Fatalf("initial CollectAndUpload failed: %v", err)
	}

	// 5. Mutate installed dpkg status in temp rootfs and run CollectAndUpload -> sends delta
	dpkgPath := filepath.Join(rootDir, "var", "lib", "dpkg", "status")
	dpkgOrig, err := os.ReadFile(dpkgPath)
	if err != nil {
		t.Fatalf("read dpkg fixture: %v", err)
	}
	extraPkg := "\nPackage: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.88.1-10+deb12u8\n"
	if err := os.WriteFile(dpkgPath, append(dpkgOrig, []byte(extraPkg)...), 0o644); err != nil {
		t.Fatalf("append curl package: %v", err)
	}
	if err := ag.CollectAndUpload(ctx); err != nil {
		t.Fatalf("delta CollectAndUpload failed: %v", err)
	}

	// 6. Verify ETag 200 -> 304 on /agent/v1/config
	if _, changed, err := cl.FetchConfig(ctx); err != nil || !changed {
		t.Fatalf("expected 200 OK signed config, got changed=%v err=%v", changed, err)
	}
	if _, changed, err := cl.FetchConfig(ctx); err != nil || changed {
		t.Fatalf("expected 304 Not Modified on second FetchConfig, got changed=%v err=%v", changed, err)
	}

	// 7. Read state.json to locate asset_id and agent_id, then inspect server inventory via admin API
	rawState, err := os.ReadFile(filepath.Join(cfg.StateDir, "state.json"))
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	var st struct {
		AgentID string `json:"agent_id"`
		AssetID string `json:"asset_id"`
	}
	if err := json.Unmarshal(rawState, &st); err != nil {
		t.Fatalf("unmarshal state.json: %v", err)
	}

	var invResp struct {
		AssetID       string `json:"asset_id"`
		PackagesTotal int    `json:"packages_total"`
		Packages      []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		ConfigResultsTotal int `json:"config_results_total"`
	}
	_, err = doAdminJSON(ctx, hc, "GET", fmt.Sprintf("%s/api/v1/assets/%s/inventory", baseURL, st.AssetID), accessToken, nil, &invResp)
	if err != nil {
		t.Fatalf("query asset inventory failed: %v", err)
	}
	foundCurl := false
	for _, p := range invResp.Packages {
		if p.Name == "curl" {
			foundCurl = true
		}
	}
	if !foundCurl || invResp.ConfigResultsTotal == 0 {
		t.Fatalf("expected uploaded delta package 'curl' and config checks on server, got %+v", invResp)
	}

	// 8. Revoke agent and assert subsequent heartbeat fails with 401 AGENT_REVOKED
	_, err = doAdminJSON(ctx, hc, "POST", fmt.Sprintf("%s/api/v1/agents/%s/revoke", baseURL, st.AgentID), accessToken, map[string]any{
		"reason": "integration test cleanup",
	}, nil)
	if err != nil {
		t.Fatalf("revoke agent failed: %v", err)
	}
	hbErr := ag.SendHeartbeat(ctx)
	if !client.IsRevoked(hbErr) {
		t.Fatalf("expected IsRevoked(err) after server revocation, got %v", hbErr)
	}
}
