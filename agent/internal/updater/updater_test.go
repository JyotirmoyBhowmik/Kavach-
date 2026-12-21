package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/client"
	"github.com/jyotirmoyb/kavach/agent/internal/config"
	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

type testPollClient struct {
	pollResp protocol.UpdateManifestPollResponse
	changed  bool
	dlClient *client.Client
}

func (t *testPollClient) FetchUpdateManifest(_ context.Context, _, _ string) (protocol.UpdateManifestPollResponse, bool, error) {
	return t.pollResp, t.changed, nil
}

func (t *testPollClient) DownloadArtifact(ctx context.Context, downloadURL string, allowInsecureDev bool, maxBytes int64, dst io.Writer) (int64, string, error) {
	return t.dlClient.DownloadArtifact(ctx, downloadURL, allowInsecureDev, maxBytes, dst)
}

func buildTarGzBinary(t *testing.T, binaryName string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	hdr := &tar.Header{
		Name: binaryName,
		Mode: 0o755,
		Size: int64(len(content)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("tar write header: %v", err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatalf("tar write body: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func signTestManifest(
	t *testing.T,
	priv ed25519.PrivateKey,
	kid string,
	version string,
	minSupported *string,
	issuedAt time.Time,
	expiresAt time.Time,
	artifacts []protocol.ReleaseArtifact,
) protocol.SignedReleaseManifest {
	t.Helper()
	signedArts := make([]protocol.ReleaseArtifact, 0, len(artifacts))
	canonicalArts := make([]map[string]any, 0, len(artifacts))

	for _, a := range artifacts {
		msg := fmt.Sprintf("kavach-agent-artifact-v1:%s:%s:%s:%s:%d:%s",
			version, strings.ToLower(a.OS), strings.ToLower(a.Arch), strings.ToLower(a.PackageType), a.SizeBytes, strings.ToLower(a.SHA256))
		sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(msg)))
		a.Signature = &sig
		signedArts = append(signedArts, a)

		canonicalArts = append(canonicalArts, map[string]any{
			"os":           strings.ToLower(a.OS),
			"arch":         strings.ToLower(a.Arch),
			"package_type": strings.ToLower(a.PackageType),
			"download_url": a.DownloadURL,
			"sha256":       strings.ToLower(a.SHA256),
			"size_bytes":   a.SizeBytes,
			"signature":    sig,
		})
	}
	sort.Slice(canonicalArts, func(i, j int) bool {
		if canonicalArts[i]["os"].(string) != canonicalArts[j]["os"].(string) {
			return canonicalArts[i]["os"].(string) < canonicalArts[j]["os"].(string)
		}
		if canonicalArts[i]["arch"].(string) != canonicalArts[j]["arch"].(string) {
			return canonicalArts[i]["arch"].(string) < canonicalArts[j]["arch"].(string)
		}
		return canonicalArts[i]["package_type"].(string) < canonicalArts[j]["package_type"].(string)
	})

	var minVal any = nil
	if minSupported != nil {
		minVal = *minSupported
	}
	canonical := map[string]any{
		"schema_version":        "1.0",
		"version":               version,
		"channel":               "stable",
		"min_supported_version": minVal,
		"issued_at":             issuedAt.UTC().Format("2006-01-02T15:04:05+00:00"),
		"expires_at":            expiresAt.UTC().Format("2006-01-02T15:04:05+00:00"),
		"algorithm":             "ed25519",
		"key_id":                kid,
		"artifacts":             canonicalArts,
	}
	rawCanonical, err := json.Marshal(canonical)
	if err != nil {
		t.Fatalf("marshal canonical manifest: %v", err)
	}
	sigManifest := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, rawCanonical))

	return protocol.SignedReleaseManifest{
		SchemaVersion:       "1.0",
		Version:             version,
		Channel:             "stable",
		MinSupportedVersion: minSupported,
		IssuedAt:            issuedAt.UTC().Format("2006-01-02T15:04:05+00:00"),
		ExpiresAt:           expiresAt.UTC().Format("2006-01-02T15:04:05+00:00"),
		Algorithm:           "ed25519",
		KeyID:               kid,
		Signature:           sigManifest,
		Artifacts:           signedArts,
	}
}

func makeUpdaterFixture(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, string, config.Config, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	kid := "rel-testkey01"
	tmpDir := t.TempDir()
	stateDir := filepath.Join(tmpDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	execPath := filepath.Join(tmpDir, "kavach-agent")
	if runtime.GOOS == "windows" {
		execPath += ".exe"
	}
	if err := os.WriteFile(execPath, []byte("KAVACH-BINARY-V1.0.0"), 0o755); err != nil {
		t.Fatalf("write active binary: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.StateDir = stateDir
	cfg.SpoolDir = filepath.Join(tmpDir, "spool")
	cfg.ServerURL = "https://api.kavach.example.com"
	cfg.AllowInsecureHTTPForDev = true
	cfg.HealthCheckTimeoutSeconds = 60
	cfg.ReleasePublicKeys = []config.ReleasePublicKeyConfig{
		{
			KeyID:           kid,
			PublicKeyBase64: base64.RawURLEncoding.EncodeToString(pub),
		},
	}
	return pub, priv, kid, cfg, execPath
}

func TestTamperedUpdateRejected(t *testing.T) {
	_, priv, kid, cfg, execPath := makeUpdaterFixture(t)
	newPayload := []byte("KAVACH-BINARY-V1.2.0-LEGIT")
	tarBytes := buildTarGzBinary(t, "kavach-agent", newPayload)
	sum := sha256.Sum256(tarBytes)

	tamperedBytes := append([]byte{}, tarBytes...)
	tamperedBytes[len(tamperedBytes)-5] ^= 0xFF

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(tamperedBytes)
	}))
	defer srv.Close()

	now := time.Now().UTC()
	manifest := signTestManifest(t, priv, kid, "1.2.0", nil, now.Add(-time.Minute), now.Add(time.Hour), []protocol.ReleaseArtifact{
		{
			OS:          runtime.GOOS,
			Arch:        runtime.GOARCH,
			PackageType: "tar.gz",
			DownloadURL: srv.URL + "/agent.tar.gz",
			SHA256:      hex.EncodeToString(sum[:]),
			SizeBytes:   int64(len(tarBytes)),
		},
	})

	// 1) Tampered manifest signature must fail verification immediately.
	tamperedManifest := manifest
	tamperedManifest.Version = "1.2.1" // alter signed version field without re-signing
	if _, err := VerifyManifest(tamperedManifest, TrustedKeys(cfg.ReleasePublicKeys), "1.0.0", "", nil, runtime.GOOS, runtime.GOARCH, cfg.AllowedDownloadHosts, true, now); err == nil {
		t.Fatalf("expected VerifyManifest to reject tampered version field")
	}

	// 2) Valid manifest pointing to tampered artifact bytes on CDN must fail checksum check without touching active binary.
	cl, err := client.NewClient("https://127.0.0.1", "", "", nil)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	mgr := NewManager(cfg, "1.0.0", execPath, slog.New(slog.NewTextHandler(io.Discard, nil)))
	mgr.StagedSelfCheckFn = func(context.Context, string) error { return nil }

	pc := &testPollClient{
		changed: true,
		dlClient: cl,
		pollResp: protocol.UpdateManifestPollResponse{
			SchemaVersion:   "1.0",
			UpdateAvailable: true,
			Manifest:        &manifest,
		},
	}

	res, err := mgr.PollAndApply(context.Background(), pc, "")
	if err == nil || res.Applied {
		t.Fatalf("expected tampered artifact download to fail, got res=%+v err=%v", res, err)
	}

	// Active binary must remain bit-for-bit untouched.
	got, _ := os.ReadFile(execPath)
	if string(got) != "KAVACH-BINARY-V1.0.0" {
		t.Fatalf("active binary modified after tampered update: %q", string(got))
	}
	status := mgr.StatusForHeartbeat()
	if status == nil || status.State != "failed" || status.LastErrorCode == nil || *status.LastErrorCode != "checksum_mismatch" {
		t.Fatalf("expected heartbeat status failed/checksum_mismatch, got %+v", status)
	}
}

func TestDowngradeAndMinSupportedAttackRejected(t *testing.T) {
	_, priv, kid, cfg, _ := makeUpdaterFixture(t)
	now := time.Now().UTC()
	payload := []byte("KAVACH-OLD-V0.9.0")
	sum := sha256.Sum256(payload)
	baseArt := protocol.ReleaseArtifact{
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		PackageType: "binary",
		DownloadURL: "https://github.com/jyotirmoyb/kavach/releases/download/v0.9.0/kavach-agent",
		SHA256:      hex.EncodeToString(sum[:]),
		SizeBytes:   int64(len(payload)),
	}

	// Case 1: Strict downgrade (0.9.0 < running 1.2.0)
	downgradeManifest := signTestManifest(t, priv, kid, "0.9.0", nil, now.Add(-time.Minute), now.Add(time.Hour), []protocol.ReleaseArtifact{baseArt})
	if _, err := VerifyManifest(downgradeManifest, TrustedKeys(cfg.ReleasePublicKeys), "1.2.0", "", nil, runtime.GOOS, runtime.GOARCH, cfg.AllowedDownloadHosts, false, now); err == nil {
		t.Fatalf("expected downgrade manifest 0.9.0 -> 1.2.0 to be rejected")
	}

	// Case 2: Replay same version (1.2.0 == running 1.2.0)
	sameManifest := signTestManifest(t, priv, kid, "1.2.0", nil, now.Add(-time.Minute), now.Add(time.Hour), []protocol.ReleaseArtifact{baseArt})
	if _, err := VerifyManifest(sameManifest, TrustedKeys(cfg.ReleasePublicKeys), "1.2.0", "", nil, runtime.GOOS, runtime.GOARCH, cfg.AllowedDownloadHosts, false, now); err == nil {
		t.Fatalf("expected same-version replay to be rejected")
	}

	// Case 3: Version newer than running (1.3.0 > 1.2.0) but below min_supported_version (1.5.0)
	belowMinManifest := signTestManifest(t, priv, kid, "1.3.0", nil, now.Add(-time.Minute), now.Add(time.Hour), []protocol.ReleaseArtifact{baseArt})
	if _, err := VerifyManifest(belowMinManifest, TrustedKeys(cfg.ReleasePublicKeys), "1.2.0", "1.5.0", nil, runtime.GOOS, runtime.GOARCH, cfg.AllowedDownloadHosts, false, now); err == nil {
		t.Fatalf("expected manifest below min_supported_version 1.5.0 to be rejected")
	}

	// Case 4: Unallowlisted download host
	evilArt := baseArt
	evilArt.DownloadURL = "https://attacker.evil.example/kavach-agent"
	evilManifest := signTestManifest(t, priv, kid, "1.6.0", nil, now.Add(-time.Minute), now.Add(time.Hour), []protocol.ReleaseArtifact{evilArt})
	if _, err := VerifyManifest(evilManifest, TrustedKeys(cfg.ReleasePublicKeys), "1.2.0", "1.5.0", nil, runtime.GOOS, runtime.GOARCH, cfg.AllowedDownloadHosts, false, now); err == nil {
		t.Fatalf("expected unallowlisted host to be rejected")
	}
}

func TestInterruptedUpdateAndHealthCheckRollback(t *testing.T) {
	_, priv, kid, cfg, execPath := makeUpdaterFixture(t)

	// Part A: Interrupted download cleans up partial tmp files and leaves active binary untouched.
	staleTmp := filepath.Join(cfg.StateDir, "update-download-partial")
	if err := os.WriteFile(staleTmp, []byte("truncated-bytes"), 0o600); err != nil {
		t.Fatalf("write stale tmp: %v", err)
	}
	truncatedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("half-stream"))
	}))
	defer truncatedSrv.Close()

	newBin := []byte("KAVACH-BINARY-V1.3.0")
	tarBytes := buildTarGzBinary(t, "kavach-agent", newBin)
	sum := sha256.Sum256(tarBytes)
	now := time.Now().UTC()
	manifest := signTestManifest(t, priv, kid, "1.3.0", nil, now.Add(-time.Minute), now.Add(time.Hour), []protocol.ReleaseArtifact{
		{
			OS:          runtime.GOOS,
			Arch:        runtime.GOARCH,
			PackageType: "tar.gz",
			DownloadURL: truncatedSrv.URL + "/agent.tar.gz",
			SHA256:      hex.EncodeToString(sum[:]),
			SizeBytes:   int64(len(tarBytes)),
		},
	})

	cl, _ := client.NewClient("https://127.0.0.1", "", "", nil)
	mgr := NewManager(cfg, "1.0.0", execPath, nil)
	mgr.StagedSelfCheckFn = func(context.Context, string) error { return nil }
	if rolledBack, err := mgr.CheckStartupHealth(context.Background()); err != nil || rolledBack {
		t.Fatalf("CheckStartupHealth failed: rolledBack=%v err=%v", rolledBack, err)
	}
	if _, statErr := os.Stat(staleTmp); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected stale download tmp file to be removed on startup")
	}

	pcTrunc := &testPollClient{
		changed:  true,
		dlClient: cl,
		pollResp: protocol.UpdateManifestPollResponse{UpdateAvailable: true, Manifest: &manifest},
	}
	if _, err := mgr.PollAndApply(context.Background(), pcTrunc, ""); err == nil {
		t.Fatalf("expected truncated download to fail")
	}
	got, _ := os.ReadFile(execPath)
	if string(got) != "KAVACH-BINARY-V1.0.0" {
		t.Fatalf("active binary corrupted after interrupted download")
	}

	// Part B: Full download + atomic A/B swap succeeds, then new v1.3.0 fails startup health check and rolls back to v1.0.0.
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(tarBytes)
	}))
	defer goodSrv.Close()
	manifest = signTestManifest(t, priv, kid, "1.3.0", nil, now.Add(-time.Minute), now.Add(time.Hour), []protocol.ReleaseArtifact{
		{
			OS:          runtime.GOOS,
			Arch:        runtime.GOARCH,
			PackageType: "tar.gz",
			DownloadURL: goodSrv.URL + "/agent.tar.gz",
			SHA256:      hex.EncodeToString(sum[:]),
			SizeBytes:   int64(len(tarBytes)),
		},
	})
	pcGood := &testPollClient{
		changed:  true,
		dlClient: cl,
		pollResp: protocol.UpdateManifestPollResponse{UpdateAvailable: true, Manifest: &manifest},
	}
	res, err := mgr.PollAndApply(context.Background(), pcGood, "")
	if err != nil || !res.Applied || !res.RestartRequired {
		t.Fatalf("expected clean swap, got res=%+v err=%v", res, err)
	}
	gotAfterSwap, _ := os.ReadFile(execPath)
	if string(gotAfterSwap) != "KAVACH-BINARY-V1.3.0" {
		t.Fatalf("expected swapped binary content, got %q", string(gotAfterSwap))
	}

	// Simulate booting as v1.3.0 where startup health check fails!
	newMgr := NewManager(cfg, "1.3.0", execPath, nil)
	newMgr.StartupSelfCheckFn = func(context.Context) error {
		return errors.New("collector init panic")
	}
	rolledBack, rbErr := newMgr.CheckStartupHealth(context.Background())
	if rbErr != nil || !rolledBack {
		t.Fatalf("expected automatic rollback on health check failure, got rolledBack=%v err=%v", rolledBack, rbErr)
	}
	gotAfterRollback, _ := os.ReadFile(execPath)
	if string(gotAfterRollback) != "KAVACH-BINARY-V1.0.0" {
		t.Fatalf("expected rollback to restore v1.0.0 binary, got %q", string(gotAfterRollback))
	}

	// Verify v1.3.0 is suppressed (cannot boot-loop) and Heartbeat reports rolled_back.
	hbStatus := newMgr.StatusForHeartbeat()
	if hbStatus == nil || hbStatus.State != "rolled_back" {
		t.Fatalf("expected HeartbeatUpdateStatus state=rolled_back, got %+v", hbStatus)
	}
	st, _ := LoadUpdateState(cfg.StateDir)
	if _, err := VerifyManifest(manifest, TrustedKeys(cfg.ReleasePublicKeys), "1.0.0", "", st.RejectedVersions, runtime.GOOS, runtime.GOARCH, cfg.AllowedDownloadHosts, true, now); err == nil {
		t.Fatalf("expected rolled-back version 1.3.0 to be suppressed from re-applying")
	}

	// Part C: Interrupted mid-swap where PendingVersion is recorded but active binary was wiped -> auto recovery.
	if err := os.WriteFile(execPath, []byte{}, 0o755); err != nil {
		t.Fatalf("truncate active binary: %v", err)
	}
	st.PendingVersion = "1.4.0"
	st.BackupBinaryPath = execPath + ".prev"
	st.TargetBinaryPath = execPath
	_ = SaveUpdateState(cfg.StateDir, st)

	recoveryMgr := NewManager(cfg, "1.0.0", execPath, nil)
	rolledBack, err = recoveryMgr.CheckStartupHealth(context.Background())
	if err != nil || !rolledBack {
		t.Fatalf("expected interrupted swap recovery to restore .prev, got rolledBack=%v err=%v", rolledBack, err)
	}
	gotRecovered, _ := os.ReadFile(execPath)
	if string(gotRecovered) != "KAVACH-BINARY-V1.0.0" {
		t.Fatalf("expected interrupted swap recovery to restore v1.0.0, got %q", string(gotRecovered))
	}
}

func TestBootLoopHealthTimeoutAndManifestHardening(t *testing.T) {
	_, priv, kid, cfg, execPath := makeUpdaterFixture(t)
	now := time.Now().UTC()
	payload := []byte("KAVACH-BINARY-V1.5.0")
	sum := sha256.Sum256(payload)
	art := protocol.ReleaseArtifact{
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		PackageType: "binary",
		DownloadURL: "https://github.com/jyotirmoyb/kavach/releases/download/v1.5.0/kavach-agent",
		SHA256:      hex.EncodeToString(sum[:]),
		SizeBytes:   int64(len(payload)),
	}

	// 1. Expired manifest must be rejected.
	expired := signTestManifest(t, priv, kid, "1.5.0", nil, now.Add(-2*time.Hour), now.Add(-time.Minute), []protocol.ReleaseArtifact{art})
	if _, err := VerifyManifest(expired, TrustedKeys(cfg.ReleasePublicKeys), "1.0.0", "", nil, runtime.GOOS, runtime.GOARCH, cfg.AllowedDownloadHosts, false, now); err == nil {
		t.Fatalf("expected expired manifest to be rejected")
	}

	// 2. Unknown signing key_id must be rejected.
	untrusted := signTestManifest(t, priv, "rel-unknown-key", "1.5.0", nil, now.Add(-time.Minute), now.Add(time.Hour), []protocol.ReleaseArtifact{art})
	if _, err := VerifyManifest(untrusted, TrustedKeys(cfg.ReleasePublicKeys), "1.0.0", "", nil, runtime.GOOS, runtime.GOARCH, cfg.AllowedDownloadHosts, false, now); err == nil {
		t.Fatalf("expected untrusted key_id manifest to be rejected")
	}

	// 3. Boot-loop detection (>2 boot attempts without ConfirmHealthy) rolls back to .prev.
	backupPath := execPath + ".prev"
	if err := os.WriteFile(backupPath, []byte("KAVACH-BINARY-V1.0.0"), 0o755); err != nil {
		t.Fatalf("write backup: %v", err)
	}
	if err := os.WriteFile(execPath, payload, 0o755); err != nil {
		t.Fatalf("write pending binary: %v", err)
	}
	deadline := now.Add(10 * time.Minute)
	if err := SaveUpdateState(cfg.StateDir, UpdateState{
		PendingVersion:   "1.5.0",
		PreviousVersion:  "1.0.0",
		BackupBinaryPath: backupPath,
		TargetBinaryPath: execPath,
		HealthDeadline:   &deadline,
		BootAttempts:     2,
	}); err != nil {
		t.Fatalf("save state: %v", err)
	}
	bootLoopMgr := NewManager(cfg, "1.5.0", execPath, nil)
	bootLoopMgr.NowFn = func() time.Time { return now }
	rolledBack, err := bootLoopMgr.CheckStartupHealth(context.Background())
	if err != nil || !rolledBack {
		t.Fatalf("expected boot-loop rollback, got rolledBack=%v err=%v", rolledBack, err)
	}
	if got, _ := os.ReadFile(execPath); string(got) != "KAVACH-BINARY-V1.0.0" {
		t.Fatalf("expected restored v1.0.0 binary after boot loop, got %q", string(got))
	}
	if st := bootLoopMgr.StatusForHeartbeat(); st == nil || st.LastErrorCode == nil || *st.LastErrorCode != "boot_loop_detected" {
		t.Fatalf("expected boot_loop_detected status, got %+v", st)
	}

	// 4. Health deadline timeout rolls back to .prev.
	if err := os.WriteFile(backupPath, []byte("KAVACH-BINARY-V1.0.0"), 0o755); err != nil {
		t.Fatalf("rewrite backup: %v", err)
	}
	if err := os.WriteFile(execPath, []byte("KAVACH-BINARY-V1.6.0"), 0o755); err != nil {
		t.Fatalf("write v1.6.0 binary: %v", err)
	}
	expiredDeadline := now.Add(-time.Second)
	if err := SaveUpdateState(cfg.StateDir, UpdateState{
		PendingVersion:   "1.6.0",
		PreviousVersion:  "1.0.0",
		BackupBinaryPath: backupPath,
		TargetBinaryPath: execPath,
		HealthDeadline:   &expiredDeadline,
		BootAttempts:     0,
	}); err != nil {
		t.Fatalf("save timeout state: %v", err)
	}
	timeoutMgr := NewManager(cfg, "1.6.0", execPath, nil)
	timeoutMgr.NowFn = func() time.Time { return now }
	if !timeoutMgr.IsHealthExpired() {
		t.Fatalf("expected IsHealthExpired() to return true")
	}
	rolledBack, err = timeoutMgr.CheckStartupHealth(context.Background())
	if err != nil || !rolledBack {
		t.Fatalf("expected health timeout rollback, got rolledBack=%v err=%v", rolledBack, err)
	}
	if got, _ := os.ReadFile(execPath); string(got) != "KAVACH-BINARY-V1.0.0" {
		t.Fatalf("expected restored v1.0.0 binary after timeout, got %q", string(got))
	}
	if st := timeoutMgr.StatusForHeartbeat(); st == nil || st.LastErrorCode == nil || *st.LastErrorCode != "health_check_timeout" {
		t.Fatalf("expected health_check_timeout status, got %+v", st)
	}
}

