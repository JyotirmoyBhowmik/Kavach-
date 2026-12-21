package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// ScanNowAction is the sole allowed action in a SignedScanNowDirective.
	ScanNowAction = "scan_now"
	// ScanNowCollectorProfile restricts execution to compiled-in fixed read-only collectors.
	ScanNowCollectorProfile = "readonly_default"
	// MaxScanNowClockSkew allows minor clock drift on issued_at.
	MaxScanNowClockSkew = 60 * time.Second
	// MaxRememberedScanNowNonces bounds persisted anti-replay nonce storage.
	MaxRememberedScanNowNonces = 64
)

// VerifySignedScanNowDirective verifies an Ed25519-signed one-time scan-now directive:
// - schema_version matches 1.x
// - algorithm == "ed25519"
// - action == "scan_now" and collector_profile == "readonly_default"
// - agent_id, tenant_id, owner_group_id match local agent identity
// - nonce length valid and not present in consumedNonces (anti-replay)
// - issued_at <= now + 60s, expires_at > issued_at, now <= expires_at
// - key_id matches one of the pinned Ed25519 config public keys
// - Ed25519 signature verifies over canonical sorted-key JSON body
func VerifySignedScanNowDirective(
	d SignedScanNowDirective,
	pinnedKeys []ConfigPublicKeyJWK,
	expectedAgentID, expectedTenantID, expectedGroupID string,
	consumedNonces []string,
	now time.Time,
) error {
	if !strings.HasPrefix(d.SchemaVersion, "1.") {
		return fmt.Errorf("unsupported scan_now schema_version %q", d.SchemaVersion)
	}
	if d.Algorithm != "ed25519" {
		return fmt.Errorf("unsupported scan_now signature algorithm %q", d.Algorithm)
	}
	if d.Action != ScanNowAction {
		return fmt.Errorf("unsupported scan_now action %q", d.Action)
	}
	if d.CollectorProfile != ScanNowCollectorProfile {
		return fmt.Errorf("unsupported scan_now collector_profile %q", d.CollectorProfile)
	}
	if d.AgentID != expectedAgentID || d.TenantID != expectedTenantID || d.OwnerGroupID != expectedGroupID {
		return errors.New("scan_now directive identity mismatch (agent_id, tenant_id, or owner_group_id)")
	}
	nonce := strings.TrimSpace(d.Nonce)
	if len(nonce) < 16 || len(nonce) > 128 {
		return fmt.Errorf("invalid scan_now nonce length: %d", len(nonce))
	}
	for _, seen := range consumedNonces {
		if seen == nonce {
			return fmt.Errorf("replayed scan_now nonce rejected: %s", nonce)
		}
	}

	issuedAt, err := time.Parse(time.RFC3339, d.IssuedAt)
	if err != nil {
		return fmt.Errorf("invalid scan_now issued_at %q: %w", d.IssuedAt, err)
	}
	expiresAt, err := time.Parse(time.RFC3339, d.ExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid scan_now expires_at %q: %w", d.ExpiresAt, err)
	}
	nowUTC := now.UTC()
	if issuedAt.UTC().After(nowUTC.Add(MaxScanNowClockSkew)) {
		return fmt.Errorf("scan_now directive issued_at is in the future: %s", issuedAt.UTC().Format(time.RFC3339))
	}
	if !expiresAt.UTC().After(issuedAt.UTC()) {
		return errors.New("scan_now directive expires_at must be after issued_at")
	}
	if nowUTC.After(expiresAt.UTC()) {
		return fmt.Errorf("scan_now directive expired at %s", expiresAt.UTC().Format(time.RFC3339))
	}

	pubKey, err := findPinnedEd25519Key(pinnedKeys, d.KeyID)
	if err != nil {
		return err
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(d.Signature)
	if err != nil {
		return fmt.Errorf("decode scan_now signature: %w", err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("invalid ed25519 signature length: %d", len(sigBytes))
	}

	issuedCandidates := []string{
		issuedAt.UTC().Format("2006-01-02T15:04:05+00:00"),
		d.IssuedAt,
	}
	expiresCandidates := []string{
		expiresAt.UTC().Format("2006-01-02T15:04:05+00:00"),
		d.ExpiresAt,
	}

	for i := range issuedCandidates {
		canonical := map[string]any{
			"action":            d.Action,
			"agent_id":          d.AgentID,
			"algorithm":         d.Algorithm,
			"collector_profile": d.CollectorProfile,
			"expires_at":        expiresCandidates[i],
			"issued_at":         issuedCandidates[i],
			"key_id":            d.KeyID,
			"nonce":             d.Nonce,
			"owner_group_id":    d.OwnerGroupID,
			"schema_version":    d.SchemaVersion,
			"tenant_id":         d.TenantID,
		}
		raw, merr := json.Marshal(canonical)
		if merr != nil {
			continue
		}
		if ed25519.Verify(pubKey, raw, sigBytes) {
			return nil
		}
	}
	return errors.New("scan_now directive Ed25519 signature verification failed")
}

// RecordConsumedScanNowNonce appends nonce and keeps only the most recent MaxRememberedScanNowNonces entries.
func RecordConsumedScanNowNonce(existing []string, nonce string) []string {
	n := strings.TrimSpace(nonce)
	if n == "" {
		return existing
	}
	for _, s := range existing {
		if s == n {
			return existing
		}
	}
	updated := append(existing, n)
	if len(updated) > MaxRememberedScanNowNonces {
		updated = updated[len(updated)-MaxRememberedScanNowNonces:]
	}
	return updated
}
