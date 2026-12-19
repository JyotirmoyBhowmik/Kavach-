package updater

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/config"
	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

// PollClient abstracts the Kavach control-plane polling & external artifact downloader.
type PollClient interface {
	FetchUpdateManifest(ctx context.Context, osFamily, arch string) (protocol.UpdateManifestPollResponse, bool, error)
	DownloadArtifact(ctx context.Context, downloadURL string, allowInsecureDev bool, maxBytes int64, dst io.Writer) (int64, string, error)
}

// UpdateResult summarizes one auto-update poll & staging cycle.
type UpdateResult struct {
	Checked         bool
	UpdateAvailable bool
	Applied         bool
	RestartRequired bool
	NewVersion      string
}

// Manager coordinates manifest verification, bounded download/extraction,
// atomic A/B binary swap, and startup health-check rollback.
type Manager struct {
	cfg            config.Config
	stateDir       string
	currentVersion string
	targetOS       string
	targetArch     string
	execPath       string
	log            *slog.Logger

	NowFn              func() time.Time
	StagedSelfCheckFn  func(ctx context.Context, stagedBinaryPath string) error
	StartupSelfCheckFn func(ctx context.Context) error
}

// NewManager constructs an auto-update manager for the running agent binary.
func NewManager(cfg config.Config, currentVersion, execPath string, log *slog.Logger) *Manager {
	if execPath == "" {
		if resolved, err := os.Executable(); err == nil {
			execPath = resolved
		}
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Manager{
		cfg:            cfg,
		stateDir:       cfg.StateDir,
		currentVersion: currentVersion,
		targetOS:       runtime.GOOS,
		targetArch:     runtime.GOARCH,
		execPath:       execPath,
		log:            log,
		NowFn:          func() time.Time { return time.Now().UTC() },
	}
}

func (m *Manager) now() time.Time {
	if m.NowFn != nil {
		return m.NowFn().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) trustedKeys() map[string]ed25519.PublicKey {
	return TrustedKeys(m.cfg.ReleasePublicKeys)
}

// CheckStartupHealth cleans interrupted download artifacts and verifies whether a
// pending update succeeded, timed out, or crashed mid-swap—automatically rolling back to .prev if needed.
func (m *Manager) CheckStartupHealth(ctx context.Context) (bool, error) {
	CleanStaleTmpFiles(m.stateDir)

	st, err := LoadUpdateState(m.stateDir)
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(st.PendingVersion) == "" {
		return false, nil
	}

	pending := st.PendingVersion
	now := m.now()

	// Case 1: The newly swapped binary is currently running.
	if protocol.CompareSemver(m.currentVersion, pending) == 0 {
		st.BootAttempts++
		if st.BootAttempts > 2 {
			return m.rollbackWithState(&st, "boot_loop_detected")
		}
		if st.HealthDeadline != nil && now.After(st.HealthDeadline.UTC()) {
			return m.rollbackWithState(&st, "health_check_timeout")
		}
		if m.StartupSelfCheckFn != nil {
			if scErr := m.StartupSelfCheckFn(ctx); scErr != nil {
				m.log.Error("post-update startup self-check failed; rolling back", "pending_version", pending, "err", scErr.Error())
				return m.rollbackWithState(&st, "startup_self_check_failed")
			}
		}

		st.LastStatus = &protocol.HeartbeatUpdateStatus{
			State:         "verifying",
			TargetVersion: &pending,
		}
		if err := SaveUpdateState(m.stateDir, st); err != nil {
			return false, err
		}
		return false, nil
	}

	// Case 2: Running binary does NOT match pending version (e.g., interrupted swap or failed launch).
	// If the target binary on disk is missing/empty/corrupt and a backup exists, restore .prev atomically.
	targetMissingOrEmpty := false
	if st.TargetBinaryPath != "" {
		if info, statErr := os.Stat(st.TargetBinaryPath); statErr != nil || info.Size() == 0 {
			targetMissingOrEmpty = true
		}
	}
	if targetMissingOrEmpty && st.BackupBinaryPath != "" {
		return m.rollbackWithState(&st, "interrupted_swap_recovered")
	}

	// Previous binary is still active and healthy; clear aborted pending transition and suppress if repeated.
	errCode := "interrupted_before_exec"
	st.MarkRejected(pending)
	st.PendingVersion = ""
	st.BootAttempts = 0
	st.HealthDeadline = nil
	st.LastStatus = &protocol.HeartbeatUpdateStatus{
		State:         "rolled_back",
		TargetVersion: &pending,
		LastErrorCode: &errCode,
	}
	if err := SaveUpdateState(m.stateDir, st); err != nil {
		return false, err
	}
	return true, nil
}

// IsHealthExpired returns true when a running pending update exceeded HealthDeadline
// without confirming its first healthy heartbeat.
func (m *Manager) IsHealthExpired() bool {
	st, err := LoadUpdateState(m.stateDir)
	if err != nil || strings.TrimSpace(st.PendingVersion) == "" {
		return false
	}
	if protocol.CompareSemver(m.currentVersion, st.PendingVersion) != 0 {
		return false
	}
	if st.HealthDeadline != nil && m.now().After(st.HealthDeadline.UTC()) {
		return true
	}
	return false
}

// RollbackPending restores the .prev backup binary and suppresses the failed version.
func (m *Manager) RollbackPending(reasonCode string) error {
	st, err := LoadUpdateState(m.stateDir)
	if err != nil {
		return err
	}
	if strings.TrimSpace(st.PendingVersion) == "" {
		return nil
	}
	_, err = m.rollbackWithState(&st, reasonCode)
	return err
}

func (m *Manager) rollbackWithState(st *UpdateState, reasonCode string) (bool, error) {
	pending := st.PendingVersion
	if st.BackupBinaryPath != "" && st.TargetBinaryPath != "" {
		if _, statErr := os.Stat(st.BackupBinaryPath); statErr == nil {
			if rbErr := RollbackSwap(st.BackupBinaryPath, st.TargetBinaryPath); rbErr != nil {
				errStr := "rollback_swap_failed"
				st.LastStatus = &protocol.HeartbeatUpdateStatus{
					State:         "failed",
					TargetVersion: &pending,
					LastErrorCode: &errStr,
				}
				_ = SaveUpdateState(m.stateDir, *st)
				return false, rbErr
			}
		}
	}

	st.MarkRejected(pending)
	st.PendingVersion = ""
	st.BootAttempts = 0
	st.HealthDeadline = nil
	st.LastStatus = &protocol.HeartbeatUpdateStatus{
		State:         "rolled_back",
		TargetVersion: &pending,
		LastErrorCode: &reasonCode,
	}
	if err := SaveUpdateState(m.stateDir, *st); err != nil {
		return false, err
	}
	m.log.Warn("rolled back failed agent update", "rejected_version", pending, "reason", reasonCode)
	return true, nil
}

// ConfirmHealthy marks a pending update as healthy once the agent completes its first heartbeat.
func (m *Manager) ConfirmHealthy() error {
	st, err := LoadUpdateState(m.stateDir)
	if err != nil {
		return err
	}
	if strings.TrimSpace(st.PendingVersion) == "" {
		return nil
	}
	if protocol.CompareSemver(m.currentVersion, st.PendingVersion) != 0 {
		return nil
	}
	ver := st.PendingVersion
	st.PendingVersion = ""
	st.BootAttempts = 0
	st.HealthDeadline = nil
	st.LastStatus = &protocol.HeartbeatUpdateStatus{
		State:         "applied",
		TargetVersion: &ver,
	}
	return SaveUpdateState(m.stateDir, st)
}

// StatusForHeartbeat returns the latest update telemetry status to attach to /agent/v1/heartbeat.
func (m *Manager) StatusForHeartbeat() *protocol.HeartbeatUpdateStatus {
	st, err := LoadUpdateState(m.stateDir)
	if err != nil || st.LastStatus == nil {
		return nil
	}
	cp := *st.LastStatus
	return &cp
}

// PollAndApply checks the Kavach control plane for a staged rollout manifest, verifies its
// Ed25519 signature, anti-downgrade rules, SHA-256, and staged --self-check, then performs an
// atomic A/B swap ready for service restart.
func (m *Manager) PollAndApply(ctx context.Context, cl PollClient, minVersionOverride string) (UpdateResult, error) {
	poll, changed, err := cl.FetchUpdateManifest(ctx, m.targetOS, m.targetArch)
	if err != nil {
		return UpdateResult{}, err
	}
	if !changed {
		return UpdateResult{Checked: true}, nil
	}
	if !poll.UpdateAvailable || poll.Manifest == nil {
		return UpdateResult{Checked: true, UpdateAvailable: false}, nil
	}

	st, err := LoadUpdateState(m.stateDir)
	if err != nil {
		return UpdateResult{Checked: true, UpdateAvailable: true}, err
	}

	effMin := strings.TrimSpace(minVersionOverride)
	if poll.MinSupportedVersion != nil && strings.TrimSpace(*poll.MinSupportedVersion) != "" {
		pMin := strings.TrimSpace(*poll.MinSupportedVersion)
		if effMin == "" || protocol.CompareSemver(pMin, effMin) > 0 {
			effMin = pMin
		}
	}

	artifact, verr := VerifyManifest(
		*poll.Manifest,
		m.trustedKeys(),
		m.currentVersion,
		effMin,
		st.RejectedVersions,
		m.targetOS,
		m.targetArch,
		m.cfg.AllowedDownloadHosts,
		m.cfg.AllowInsecureHTTPForDev,
		m.now(),
	)
	if verr != nil {
		targetVer := poll.Manifest.Version
		errCode := classifyVerifyError(verr)
		st.LastStatus = &protocol.HeartbeatUpdateStatus{
			State:         "failed",
			TargetVersion: &targetVer,
			LastErrorCode: &errCode,
		}
		_ = SaveUpdateState(m.stateDir, st)
		return UpdateResult{Checked: true, UpdateAvailable: true}, verr
	}

	targetVer := strings.TrimSpace(poll.Manifest.Version)
	st.LastStatus = &protocol.HeartbeatUpdateStatus{
		State:         "downloading",
		TargetVersion: &targetVer,
	}
	_ = SaveUpdateState(m.stateDir, st)

	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		return UpdateResult{Checked: true, UpdateAvailable: true}, err
	}

	dlFile, err := os.CreateTemp(m.stateDir, "update-download-*")
	if err != nil {
		return UpdateResult{Checked: true, UpdateAvailable: true}, err
	}
	dlPath := dlFile.Name()
	defer func() { _ = os.Remove(dlPath) }()

	dlBytes, dlSHA, dlErr := cl.DownloadArtifact(ctx, artifact.DownloadURL, m.cfg.AllowInsecureHTTPForDev, maxArtifactSizeBytes, dlFile)
	_ = dlFile.Close()
	if dlErr != nil {
		errCode := "download_failed"
		st.LastStatus = &protocol.HeartbeatUpdateStatus{State: "failed", TargetVersion: &targetVer, LastErrorCode: &errCode}
		_ = SaveUpdateState(m.stateDir, st)
		return UpdateResult{Checked: true, UpdateAvailable: true}, fmt.Errorf("download update %s: %w", targetVer, dlErr)
	}
	if dlBytes != artifact.SizeBytes || !strings.EqualFold(dlSHA, artifact.SHA256) {
		errCode := "checksum_mismatch"
		st.LastStatus = &protocol.HeartbeatUpdateStatus{State: "failed", TargetVersion: &targetVer, LastErrorCode: &errCode}
		_ = SaveUpdateState(m.stateDir, st)
		return UpdateResult{Checked: true, UpdateAvailable: true}, fmt.Errorf("downloaded artifact integrity mismatch (size=%d/%d sha=%s/%s)", dlBytes, artifact.SizeBytes, dlSHA, artifact.SHA256)
	}
	if err := VerifyFileSHA256(dlPath, artifact.SizeBytes, artifact.SHA256); err != nil {
		errCode := "checksum_mismatch"
		st.LastStatus = &protocol.HeartbeatUpdateStatus{State: "failed", TargetVersion: &targetVer, LastErrorCode: &errCode}
		_ = SaveUpdateState(m.stateDir, st)
		return UpdateResult{Checked: true, UpdateAvailable: true}, err
	}

	st.LastStatus = &protocol.HeartbeatUpdateStatus{
		State:         "staging",
		TargetVersion: &targetVer,
	}
	_ = SaveUpdateState(m.stateDir, st)

	stagedPath := filepath.Join(m.stateDir, fmt.Sprintf("update-stage-%s", targetVer))
	if strings.EqualFold(m.targetOS, "windows") {
		stagedPath += ".exe"
	}
	defer func() { _ = os.Remove(stagedPath) }()

	if err := ExtractAgentBinary(dlPath, artifact.PackageType, m.targetOS, stagedPath); err != nil {
		errCode := "extract_failed"
		st.LastStatus = &protocol.HeartbeatUpdateStatus{State: "failed", TargetVersion: &targetVer, LastErrorCode: &errCode}
		_ = SaveUpdateState(m.stateDir, st)
		return UpdateResult{Checked: true, UpdateAvailable: true}, err
	}

	if err := m.runStagedSelfCheck(ctx, stagedPath); err != nil {
		errCode := "staged_self_check_failed"
		st.MarkRejected(targetVer)
		st.LastStatus = &protocol.HeartbeatUpdateStatus{State: "failed", TargetVersion: &targetVer, LastErrorCode: &errCode}
		_ = SaveUpdateState(m.stateDir, st)
		return UpdateResult{Checked: true, UpdateAvailable: true}, fmt.Errorf("staged binary failed --self-check: %w", err)
	}

	if m.execPath == "" {
		return UpdateResult{Checked: true, UpdateAvailable: true}, errors.New("cannot determine active executable path for atomic swap")
	}

	backupPath := m.execPath + ".prev"
	timeoutSec := m.cfg.HealthCheckTimeoutSeconds
	if timeoutSec < 30 {
		timeoutSec = 120
	}
	deadline := m.now().Add(time.Duration(timeoutSec) * time.Second)

	// Persist pending update intent BEFORE touching the target binary so crash-recovery can detect interrupted swaps.
	st.PendingVersion = targetVer
	st.PreviousVersion = m.currentVersion
	st.BackupBinaryPath = backupPath
	st.TargetBinaryPath = m.execPath
	st.HealthDeadline = &deadline
	st.BootAttempts = 0
	st.LastStatus = &protocol.HeartbeatUpdateStatus{
		State:         "verifying",
		TargetVersion: &targetVer,
	}
	if err := SaveUpdateState(m.stateDir, st); err != nil {
		return UpdateResult{Checked: true, UpdateAvailable: true}, err
	}

	if err := SwapBinary(stagedPath, m.execPath, backupPath); err != nil {
		// Restore cleanly if swap failed mid-flight and mark failure.
		errCode := "swap_failed"
		st.PendingVersion = ""
		st.HealthDeadline = nil
		st.BootAttempts = 0
		st.LastStatus = &protocol.HeartbeatUpdateStatus{State: "failed", TargetVersion: &targetVer, LastErrorCode: &errCode}
		_ = SaveUpdateState(m.stateDir, st)
		return UpdateResult{Checked: true, UpdateAvailable: true}, err
	}

	m.log.Info("agent update staged and swapped atomically; restart required to activate new version",
		"from_version", m.currentVersion, "to_version", targetVer, "backup_path", backupPath)

	return UpdateResult{
		Checked:         true,
		UpdateAvailable: true,
		Applied:         true,
		RestartRequired: true,
		NewVersion:      targetVer,
	}, nil
}

func (m *Manager) runStagedSelfCheck(ctx context.Context, stagedPath string) error {
	if m.StagedSelfCheckFn != nil {
		return m.StagedSelfCheckFn(ctx, stagedPath)
	}
	checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	args := []string{"--self-check"}
	if strings.TrimSpace(m.cfg.ServerURL) != "" {
		// Keep default self-check isolated so it validates binary execution & collector baseline.
		args = []string{"--self-check", "--dry-run"}
	}
	cmd := exec.CommandContext(checkCtx, stagedPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func classifyVerifyError(err error) string {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "signature"):
		return "invalid_signature"
	case strings.Contains(msg, "downgrade"):
		return "downgrade_rejected"
	case strings.Contains(msg, "min_supported_version"):
		return "below_min_supported_version"
	case strings.Contains(msg, "expired"):
		return "manifest_expired"
	case strings.Contains(msg, "untrusted"):
		return "untrusted_key"
	case strings.Contains(msg, "suppressed"):
		return "rejected_version"
	case strings.Contains(msg, "allowed_download_hosts"), strings.Contains(msg, "https://"):
		return "untrusted_download_url"
	default:
		return "manifest_verification_failed"
	}
}
