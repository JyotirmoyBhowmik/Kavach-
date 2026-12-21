package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/client"
	"github.com/jyotirmoyb/kavach/agent/internal/collectors"
	"github.com/jyotirmoyb/kavach/agent/internal/config"
	agentcrypto "github.com/jyotirmoyb/kavach/agent/internal/crypto"
	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
	"github.com/jyotirmoyb/kavach/agent/internal/spool"
	"github.com/jyotirmoyb/kavach/agent/internal/updater"
)

// ErrUpdateRestart signals the service supervisor to restart the process into a newly swapped or rolled-back binary.
var ErrUpdateRestart = errors.New("agent binary updated or rolled back; restart required")

// PersistentState is saved atomically (0600) in state_dir/state.json.
type PersistentState struct {
	AgentID             string                              `json:"agent_id"`
	TenantID            string                              `json:"tenant_id"`
	OwnerGroupID        string                              `json:"owner_group_id"`
	AssetID             string                              `json:"asset_id"`
	CertIssuedAt        time.Time                           `json:"cert_issued_at"`
	CertExpiresAt       time.Time                           `json:"cert_expires_at"`
	ConfigPublicKeys    []protocol.ConfigPublicKeyJWK       `json:"config_public_keys"`
	SignedConfig        protocol.SignedAgentConfigEnvelope  `json:"signed_config"`
	LastSequence        int                                 `json:"last_sequence"`
	LastSnapshotID      string                              `json:"last_snapshot_id,omitempty"`
	LastStateDigest     string                              `json:"last_state_digest,omitempty"`
	LastFullSnapshotAt  time.Time                           `json:"last_full_snapshot_at,omitempty"`
	LastSnapshot           *protocol.InventorySnapshotRequest `json:"last_snapshot,omitempty"`
	LastCollectionDurMs    int64                              `json:"last_collection_dur_ms"`
	ConsumedScanNowNonces  []string                           `json:"consumed_scan_now_nonces,omitempty"`
	PendingScanNowAckNonce string                             `json:"pending_scan_now_ack_nonce,omitempty"`
}

// Agent coordinates enrollment, mTLS rotation, heartbeats, snapshots/deltas, disk spooling, and auto-updates.
type Agent struct {
	cfg                 config.Config
	env                 collectors.Env
	client              *client.Client
	spool               *spool.Spool
	log                 *slog.Logger
	startedAt           time.Time
	cpu                 *CPUTracker
	state               *PersistentState
	updater             *updater.Manager
	forceFull           bool
	pendingScanNow      bool
	lastCollectorErrors []protocol.CollectorErrorItem
	enrollFile          string
}

// New constructs an initialized Kavach endpoint agent daemon.
func New(cfg config.Config, env collectors.Env, cl *client.Client, sp *spool.Spool, log *slog.Logger, enrollTokenFile string) *Agent {
	execPath, _ := os.Executable()
	upd := updater.NewManager(cfg, protocol.AgentVersion, execPath, log)
	upd.StartupSelfCheckFn = func(ctx context.Context) error {
		_, _, err := collectors.CollectOSAndKernel(env)
		return err
	}
	return &Agent{
		cfg:        cfg,
		env:        env,
		client:     cl,
		spool:      sp,
		log:        log,
		startedAt:  time.Now().UTC(),
		cpu:        NewCPUTracker(),
		updater:    upd,
		enrollFile: enrollTokenFile,
	}
}

// DryRun executes all enabled read-only collectors and writes the exact inventory payload JSON to out without mutating disk or network.
func DryRun(ctx context.Context, cfg config.Config, env collectors.Env, out io.Writer) error {
	opts := collectors.DefaultOptions(cfg.EnableSnap, cfg.EnableFlatpak)
	opts.IncludeWUA = cfg.EnableWUA
	res, err := collectors.CollectAll(ctx, env, opts, 1)
	if err != nil {
		return err
	}
	preview := map[string]any{
		"mode":             "dry-run",
		"agent_version":    protocol.AgentVersion,
		"schema_version":   protocol.SchemaVersion,
		"collector_errors": res.CollectorErrors,
		"snapshot":         res.Snapshot,
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(preview)
}

func (a *Agent) statePath(name string) string {
	return filepath.Join(a.cfg.StateDir, name)
}

// LoadOrEnroll loads existing mTLS/PoP credentials or performs one-time token enrollment.
func (a *Agent) LoadOrEnroll(ctx context.Context) error {
	if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(a.cfg.StateDir, 0o700)

	if stRaw, err := os.ReadFile(a.statePath("state.json")); err == nil {
		var st PersistentState
		if uerr := json.Unmarshal(stRaw, &st); uerr == nil && st.AgentID != "" {
			if auth, loadErr := a.loadAuthFiles(&st); loadErr == nil {
				if err := a.client.SetAuth(auth); err != nil {
					return err
				}
				a.state = &st
				a.log.Info("loaded enrolled agent identity", "agent_id", st.AgentID, "tenant_id", st.TenantID, "config_version", st.SignedConfig.ConfigVersion)
				return nil
			}
		}
	}

	token, tokenPath, err := a.resolveEnrollmentToken()
	if err != nil {
		return err
	}

	osInfo, _, _ := collectors.CollectOSAndKernel(a.env)
	idSignals := collectors.CollectIdentity(a.env)

	keyPEM, csrPEM, err := agentcrypto.GenerateECDSAP256KeyAndCSR(idSignals.Hostname)
	if err != nil {
		return err
	}
	popPrivPEM, popJWK, err := agentcrypto.GenerateEd25519PoPKeypair()
	if err != nil {
		return err
	}

	req := protocol.EnrollRequest{
		SchemaVersion:      protocol.SchemaVersion,
		EnrollmentToken:    token,
		CSRPEM:             csrPEM,
		AuthModePreference: "mtls",
		PoPPublicKeyJWK:    popJWK,
		AgentVersion:       protocol.AgentVersion,
		OS:                 osInfo,
		IdentitySignals:    idSignals,
	}

	resp, err := a.client.Enroll(ctx, req)
	if err != nil {
		return fmt.Errorf("enroll failed: %w", err)
	}

	if err := protocol.VerifySignedConfig(
		resp.SignedConfig,
		resp.ConfigPublicKeys,
		resp.AgentID,
		resp.TenantID,
		resp.OwnerGroupID,
		1,
		protocol.AgentVersion,
		time.Now().UTC(),
	); err != nil {
		return fmt.Errorf("verify initial signed config: %w", err)
	}

	expTime, err := time.Parse(time.RFC3339, resp.CertExpiresAt)
	if err != nil {
		expTime = time.Now().UTC().Add(7 * 24 * time.Hour)
	}

	st := PersistentState{
		AgentID:          resp.AgentID,
		TenantID:         resp.TenantID,
		OwnerGroupID:     resp.OwnerGroupID,
		AssetID:          resp.AssetID,
		CertIssuedAt:     time.Now().UTC(),
		CertExpiresAt:    expTime.UTC(),
		ConfigPublicKeys: resp.ConfigPublicKeys,
		SignedConfig:     resp.SignedConfig,
	}

	if err := a.persistAuthFiles(keyPEM, resp.ClientCertificatePEM, resp.CAChainPEM, popPrivPEM); err != nil {
		return err
	}
	if err := a.saveState(&st); err != nil {
		return err
	}
	if tokenPath != "" {
		_ = agentcrypto.ShredFile(tokenPath)
	}

	auth, err := a.loadAuthFiles(&st)
	if err != nil {
		return err
	}
	if err := a.client.SetAuth(auth); err != nil {
		return err
	}
	a.state = &st
	a.forceFull = true
	a.log.Info("agent enrolled successfully", "agent_id", st.AgentID, "tenant_id", st.TenantID, "asset_id", st.AssetID)
	return nil
}

func (a *Agent) resolveEnrollmentToken() (string, string, error) {
	tokenPath := strings.TrimSpace(a.enrollFile)
	if tokenPath == "" {
		tokenPath = strings.TrimSpace(a.cfg.EnrollmentTokenFile)
	}
	if tokenPath != "" {
		info, err := os.Lstat(tokenPath)
		if err != nil {
			return "", "", fmt.Errorf("enrollment token file %q: %w", tokenPath, err)
		}
		if err := config.ValidateStrictFilePermissions(tokenPath, info); err != nil {
			return "", "", err
		}
		raw, err := os.ReadFile(tokenPath)
		if err != nil {
			return "", "", err
		}
		tok := strings.TrimSpace(string(raw))
		if len(tok) < 20 {
			return "", "", errors.New("enrollment token too short")
		}
		return tok, tokenPath, nil
	}
	if envTok := strings.TrimSpace(os.Getenv("KAVACH_ENROLLMENT_TOKEN")); envTok != "" {
		return envTok, "", nil
	}
	return "", "", errors.New("not enrolled and no enrollment_token_file or KAVACH_ENROLLMENT_TOKEN provided")
}

func (a *Agent) persistAuthFiles(keyPEM, certPEM, caPEM, popPrivPEM string) error {
	if err := agentcrypto.WriteFileAtomic0600(a.statePath("agent.key"), []byte(keyPEM)); err != nil {
		return err
	}
	if err := agentcrypto.WriteFileAtomic0600(a.statePath("agent.crt"), []byte(certPEM)); err != nil {
		return err
	}
	if err := agentcrypto.WriteFileAtomic0600(a.statePath("ca.crt"), []byte(caPEM)); err != nil {
		return err
	}
	return agentcrypto.WriteFileAtomic0600(a.statePath("pop.key"), []byte(popPrivPEM))
}

func (a *Agent) loadAuthFiles(st *PersistentState) (*client.AuthMaterial, error) {
	keyPEM, err := os.ReadFile(a.statePath("agent.key"))
	if err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(a.statePath("agent.crt"))
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(a.statePath("ca.crt"))
	if err != nil {
		return nil, err
	}
	popRaw, err := os.ReadFile(a.statePath("pop.key"))
	if err != nil {
		return nil, err
	}
	popPriv, kid, err := agentcrypto.ParseEd25519PrivateKeyPEM(string(popRaw))
	if err != nil {
		return nil, err
	}
	return &client.AuthMaterial{
		AgentID:    st.AgentID,
		TenantID:   st.TenantID,
		CertPEM:    certPEM,
		KeyPEM:     keyPEM,
		CAPEM:      caPEM,
		PoPPrivKey: popPriv,
		PoPKID:     kid,
	}, nil
}

func (a *Agent) saveState(st *PersistentState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return agentcrypto.WriteFileAtomic0600(a.statePath("state.json"), raw)
}

func (a *Agent) wipeCredentials() {
	for _, f := range []string{"agent.key", "agent.crt", "ca.crt", "pop.key", "state.json"} {
		_ = agentcrypto.ShredFile(a.statePath(f))
	}
	a.state = nil
}

// Run executes the continuous heartbeat, cert rotation, inventory snapshot/delta, auto-update, and spool drain loop until ctx is canceled.
func (a *Agent) Run(ctx context.Context) error {
	if a.updater != nil {
		rolledBack, updErr := a.updater.CheckStartupHealth(ctx)
		if updErr != nil {
			a.log.Warn("startup update health check encountered an error", "err", updErr.Error())
		}
		if rolledBack {
			a.log.Warn("restarting into rolled-back agent binary")
			return ErrUpdateRestart
		}
	}

	if err := a.LoadOrEnroll(ctx); err != nil {
		return err
	}

	attempt := 0
	if err := a.SendHeartbeat(ctx); err != nil {
		if client.IsRevoked(err) {
			a.log.Error("agent revoked by server; wiping local credentials and stopping")
			a.wipeCredentials()
			return err
		}
		if a.updater != nil && a.updater.IsHealthExpired() {
			a.log.Error("pending agent update failed to report healthy heartbeat before deadline; rolling back")
			_ = a.updater.RollbackPending("heartbeat_health_timeout")
			return ErrUpdateRestart
		}
		a.log.Warn("initial heartbeat failed", "err", err.Error())
	}
	if err := a.CollectAndUpload(ctx); err != nil {
		if client.IsRevoked(err) {
			a.log.Error("agent revoked by server; wiping local credentials and stopping")
			a.wipeCredentials()
			return err
		}
		a.log.Warn("initial inventory cycle failed; queued to offline spool", "err", err.Error())
	}

	updateInterval := time.Duration(maxInt(a.cfg.UpdateCheckIntervalMinutes, 5)) * time.Minute
	lastUpdateCheck := time.Time{}

	for {
		sched := a.state.SignedConfig.Config.Schedule
		hbBase := time.Duration(maxInt(sched.HeartbeatIntervalSeconds, 30)) * time.Second
		invBase := time.Duration(maxInt(sched.DeltaIntervalSeconds, 300)) * time.Second

		hbDelay := client.ApplyJitter(hbBase, sched.JitterPercent)
		invTimer := time.NewTimer(client.ApplyJitter(invBase, sched.JitterPercent))
		hbTimer := time.NewTimer(hbDelay)

		select {
		case <-ctx.Done():
			invTimer.Stop()
			hbTimer.Stop()
			return nil
		case <-hbTimer.C:
			invTimer.Stop()
			if err := a.SendHeartbeat(ctx); err != nil {
				if client.IsRevoked(err) {
					a.log.Error("agent revoked; wiping credentials and exiting")
					a.wipeCredentials()
					return err
				}
				if a.updater != nil && a.updater.IsHealthExpired() {
					a.log.Error("pending agent update exceeded health-check deadline without healthy heartbeat; rolling back")
					_ = a.updater.RollbackPending("heartbeat_health_timeout")
					return ErrUpdateRestart
				}
				attempt++
				backoff := client.FullJitterBackoff(attempt, extractRetryAfter(err))
				a.log.Warn("heartbeat failed; backing off", "attempt", attempt, "backoff", backoff.String(), "err", err.Error())
				if !sleepCtx(ctx, backoff) {
					return nil
				}
				continue
			}
			attempt = 0
			_ = a.drainSpool(ctx)
			if a.pendingScanNow {
				a.pendingScanNow = false
				a.log.Info("executing verified one-time scan_now via fixed read-only collectors")
				if err := a.CollectAndUpload(ctx); err != nil {
					if client.IsRevoked(err) {
						a.log.Error("agent revoked; wiping credentials and exiting")
						a.wipeCredentials()
						return err
					}
					a.log.Warn("scan_now inventory cycle deferred to spool", "err", err.Error())
				}
			}

			if a.updater != nil && a.state.SignedConfig.Config.UpdatePolicy.AutoUpdate && time.Since(lastUpdateCheck) >= updateInterval {
				lastUpdateCheck = time.Now().UTC()
				minVer := ""
				if a.state.SignedConfig.Config.MinAgentVersion != nil {
					minVer = *a.state.SignedConfig.Config.MinAgentVersion
				}
				res, uerr := a.updater.PollAndApply(ctx, a.client, minVer)
				if uerr != nil {
					a.log.Warn("agent auto-update check/apply failed", "err", uerr.Error())
				} else if res.RestartRequired {
					return ErrUpdateRestart
				}
			}
		case <-invTimer.C:
			hbTimer.Stop()
			if err := a.CollectAndUpload(ctx); err != nil {
				if client.IsRevoked(err) {
					a.log.Error("agent revoked; wiping credentials and exiting")
					a.wipeCredentials()
					return err
				}
				a.log.Warn("inventory upload deferred to spool", "err", err.Error())
			}
		}
	}
}

// SendHeartbeat sends heartbeat telemetry, applies verified signed config updates, and rotates certs when needed.
func (a *Agent) SendHeartbeat(ctx context.Context) error {
	spStats := a.spool.Stats()
	if spStats.NeedsFullSnapshot {
		a.forceFull = true
	}

	var digestPtr *string
	if a.state.LastStateDigest != "" {
		d := a.state.LastStateDigest
		digestPtr = &d
	}
	var durPtr *int64
	if a.state.LastCollectionDurMs > 0 {
		d := a.state.LastCollectionDurMs
		durPtr = &d
	}

	var updStatus *protocol.HeartbeatUpdateStatus
	if a.updater != nil {
		updStatus = a.updater.StatusForHeartbeat()
	}

	var ackNoncePtr *string
	if a.state.PendingScanNowAckNonce != "" && !a.pendingScanNow {
		n := a.state.PendingScanNowAckNonce
		ackNoncePtr = &n
	}
	colErrs := a.lastCollectorErrors
	if colErrs == nil {
		colErrs = []protocol.CollectorErrorItem{}
	}
	healthStatus := "healthy"
	if len(colErrs) > 0 {
		healthStatus = "degraded"
	}

	req := protocol.HeartbeatRequest{
		SchemaVersion:         protocol.SchemaVersion,
		SentAt:                time.Now().UTC().Format(time.RFC3339),
		AgentVersion:          protocol.AgentVersion,
		UptimeSeconds:         int64(time.Since(a.startedAt).Seconds()),
		ConfigVersion:         a.state.SignedConfig.ConfigVersion,
		LastInventorySequence: a.state.LastSequence,
		LastSnapshotSHA256:    digestPtr,
		CompletedScanNowNonce: ackNoncePtr,
		UpdateStatus:          updStatus,
		ResourceUse: protocol.HeartbeatResourceUse{
			CPUPercentAvg:            a.cpu.SamplePercent(),
			MemoryRSSBytes:           ReadMemoryRSSBytes(),
			SpoolQueueDepth:          spStats.Depth,
			SpoolBytesUsed:           spStats.BytesUsed,
			DroppedItemsCount:        spStats.DroppedCount,
			LastCollectionDurationMs: durPtr,
		},
		Health: protocol.HeartbeatHealth{
			Status:          healthStatus,
			CollectorErrors: colErrs,
		},
	}

	resp, err := a.client.Heartbeat(ctx, req)
	if err != nil {
		return err
	}
	if ackNoncePtr != nil {
		a.state.PendingScanNowAckNonce = ""
		_ = a.saveState(a.state)
	}

	if a.updater != nil {
		if cerr := a.updater.ConfirmHealthy(); cerr != nil {
			a.log.Warn("failed to persist update health confirmation", "err", cerr.Error())
		}
	}

	if err := a.applySignedConfig(resp.SignedConfig); err != nil {
		return fmt.Errorf("apply signed config from heartbeat: %w", err)
	}
	if resp.ScanNow != nil {
		if verr := protocol.VerifySignedScanNowDirective(
			*resp.ScanNow,
			a.state.ConfigPublicKeys,
			a.state.AgentID,
			a.state.TenantID,
			a.state.OwnerGroupID,
			a.state.ConsumedScanNowNonces,
			time.Now().UTC(),
		); verr != nil {
			a.log.Warn("rejected scan_now directive from heartbeat", "err", verr.Error())
		} else {
			a.state.ConsumedScanNowNonces = protocol.RecordConsumedScanNowNonce(
				a.state.ConsumedScanNowNonces, resp.ScanNow.Nonce,
			)
			a.state.PendingScanNowAckNonce = resp.ScanNow.Nonce
			a.pendingScanNow = true
			if serr := a.saveState(a.state); serr != nil {
				a.log.Warn("failed to persist consumed scan_now nonce", "err", serr.Error())
			}
		}
	}
	if resp.ResyncSnapshotRequired {
		a.forceFull = true
	}
	if resp.RotationRecommended || a.shouldRotateCert(time.Now().UTC()) {
		if rotErr := a.rotateCertificate(ctx); rotErr != nil {
			a.log.Warn("certificate rotation failed", "err", rotErr.Error())
		}
	}
	return nil
}

func (a *Agent) applySignedConfig(env protocol.SignedAgentConfigEnvelope) error {
	if err := protocol.VerifySignedConfig(
		env,
		a.state.ConfigPublicKeys,
		a.state.AgentID,
		a.state.TenantID,
		a.state.OwnerGroupID,
		a.state.SignedConfig.ConfigVersion,
		protocol.AgentVersion,
		time.Now().UTC(),
	); err != nil {
		return err
	}
	a.state.SignedConfig = env
	limits := env.Config.ResourceLimits
	if limits.MaxMemoryMB > 0 || limits.MaxCPUPercent > 0 {
		ApplyResourceLimits(limits.MaxMemoryMB, limits.MaxCPUPercent)
	}
	return a.saveState(a.state)
}

func (a *Agent) shouldRotateCert(now time.Time) bool {
	if a.state.CertExpiresAt.IsZero() {
		return false
	}
	total := a.state.CertExpiresAt.Sub(a.state.CertIssuedAt)
	if total <= 0 {
		return time.Until(a.state.CertExpiresAt) <= 72*time.Hour
	}
	rem := a.state.CertExpiresAt.Sub(now)
	return rem <= (total*40)/100
}

func (a *Agent) rotateCertificate(ctx context.Context) error {
	idSignals := collectors.CollectIdentity(a.env)
	keyPEM, csrPEM, err := agentcrypto.GenerateECDSAP256KeyAndCSR(idSignals.Hostname)
	if err != nil {
		return err
	}
	popPrivPEM, popJWK, err := agentcrypto.GenerateEd25519PoPKeypair()
	if err != nil {
		return err
	}
	resp, err := a.client.Rotate(ctx, protocol.RotateRequest{
		SchemaVersion:   protocol.SchemaVersion,
		CSRPEM:          csrPEM,
		PoPPublicKeyJWK: popJWK,
	})
	if err != nil {
		return err
	}
	expTime, err := time.Parse(time.RFC3339, resp.CertExpiresAt)
	if err != nil {
		expTime = time.Now().UTC().Add(7 * 24 * time.Hour)
	}
	a.state.CertIssuedAt = time.Now().UTC()
	a.state.CertExpiresAt = expTime.UTC()
	if err := a.persistAuthFiles(keyPEM, resp.ClientCertificatePEM, resp.CAChainPEM, popPrivPEM); err != nil {
		return err
	}
	_ = a.applySignedConfig(resp.SignedConfig)
	auth, err := a.loadAuthFiles(a.state)
	if err != nil {
		return err
	}
	if err := a.client.SetAuth(auth); err != nil {
		return err
	}
	a.log.Info("agent credential rotated", "cert_expires_at", resp.CertExpiresAt)
	return nil
}

// CollectAndUpload runs collectors, emits a full snapshot on first run or periodic/resync trigger, or emits compact deltas otherwise.
func (a *Agent) CollectAndUpload(ctx context.Context) error {
	if err := a.drainSpool(ctx); err != nil {
		if client.IsRevoked(err) {
			return err
		}
	}

	ec := a.state.SignedConfig.Config.EnabledCollectors
	opts := collectors.Options{
		EnableOS:             ec.OS,
		EnablePackages:       ec.Packages,
		PackageEcosystems:    ec.PackageEcosystems,
		IncludeSnap:          a.cfg.EnableSnap,
		IncludeFlatpak:       a.cfg.EnableFlatpak,
		IncludeWUA:           a.cfg.EnableWUA,
		EnableListeningPorts: ec.ListeningPorts,
		EnableServices:       ec.Services,
		EnableConfigChecks:   ec.ConfigurationChecks,
	}

	nextSeq := a.state.LastSequence + 1
	res, err := collectors.CollectAll(ctx, a.env, opts, nextSeq)
	if err != nil {
		return err
	}
	a.lastCollectorErrors = res.CollectorErrors
	a.state.LastCollectionDurMs = res.DurationMs

	snapInterval := time.Duration(maxInt(a.state.SignedConfig.Config.Schedule.SnapshotIntervalHours, 24)) * time.Hour
	needFull := a.forceFull ||
		a.state.LastSnapshot == nil ||
		a.spool.ConsumeNeedsFullSnapshot() ||
		time.Since(a.state.LastFullSnapshotAt) >= snapInterval

	if !needFull && a.state.LastSnapshot != nil {
		delta, changed, derr := protocol.ComputeDelta(*a.state.LastSnapshot, res.Snapshot)
		if derr != nil {
			return derr
		}
		if !changed {
			a.log.Debug("inventory unchanged; skipping upload", "digest", res.Snapshot.StateDigestSHA256)
			return a.saveState(a.state)
		}
		rawDelta, err := json.Marshal(delta)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(rawDelta)
		idem := protocol.FormatIdempotencyKey(a.state.AgentID, "delta", nextSeq, hex.EncodeToString(sum[:]))
		if err := a.spool.Enqueue(spool.KindDelta, nextSeq, idem, rawDelta); err != nil {
			return err
		}
		a.state.LastSequence = nextSeq
		a.state.LastStateDigest = res.Snapshot.StateDigestSHA256
		snapCopy := res.Snapshot
		snapCopy.SnapshotID = delta.SnapshotID
		a.state.LastSnapshot = &snapCopy
		a.state.LastSnapshotID = delta.SnapshotID
		_ = a.saveState(a.state)
		return a.drainSpool(ctx)
	}

	rawSnap, err := json.Marshal(res.Snapshot)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(rawSnap)
	idem := protocol.FormatIdempotencyKey(a.state.AgentID, "full", nextSeq, hex.EncodeToString(sum[:]))
	if err := a.spool.Enqueue(spool.KindSnapshot, nextSeq, idem, rawSnap); err != nil {
		return err
	}

	a.forceFull = false
	a.state.LastSequence = nextSeq
	a.state.LastSnapshotID = res.Snapshot.SnapshotID
	a.state.LastStateDigest = res.Snapshot.StateDigestSHA256
	a.state.LastFullSnapshotAt = time.Now().UTC()
	snapCopy := res.Snapshot
	a.state.LastSnapshot = &snapCopy
	if err := a.saveState(a.state); err != nil {
		return err
	}
	return a.drainSpool(ctx)
}

func (a *Agent) drainSpool(ctx context.Context) error {
	entries, err := a.spool.PeekAll()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		isDelta := entry.Kind == spool.KindDelta
		resp, sendErr := a.client.SendInventoryRaw(ctx, isDelta, entry.Payload, entry.IdempotencyKey)
		if sendErr != nil {
			if client.IsDeltaBaseMismatch(sendErr) {
				a.log.Warn("delta base mismatch (409); dropping queued deltas and scheduling full snapshot")
				_, _ = a.spool.DropAllDeltas()
				a.forceFull = true
				return sendErr
			}
			if !client.IsRetryable(sendErr) {
				a.log.Error("dropping non-retryable spooled inventory entry", "id", entry.ID, "err", sendErr.Error())
				_ = a.spool.Remove(entry.ID)
			}
			return sendErr
		}
		if err := a.spool.Remove(entry.ID); err != nil {
			return err
		}
		if resp.SnapshotID != "" {
			a.state.LastSnapshotID = resp.SnapshotID
		}
		a.log.Info("inventory uploaded", "mode", resp.Mode, "sequence", resp.Sequence, "packages", resp.PackagesTotal, "ports", resp.PortsTotal, "deduplicated", resp.Deduplicated)
	}
	return nil
}

func extractRetryAfter(err error) time.Duration {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		return apiErr.RetryAfter
	}
	return 0
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
