package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// VerifySignedConfig verifies an Ed25519-signed config envelope returned by the Kavach server:
// - schema_version matches 1.x
// - algorithm == "ed25519"
// - key_id matches one of the pinned Ed25519 JWKs
// - signature verifies over the canonical sorted-key JSON body
// - agent_id, tenant_id, owner_group_id match local agent identity
// - config_version >= lastAppliedVersion (anti-rollback)
// - now <= expires_at
// - min_agent_version <= currentAgentVersion (fail closed!)
func VerifySignedConfig(
	env SignedAgentConfigEnvelope,
	pinnedKeys []ConfigPublicKeyJWK,
	expectedAgentID, expectedTenantID, expectedGroupID string,
	lastAppliedVersion int,
	currentAgentVersion string,
	now time.Time,
) error {
	if !strings.HasPrefix(env.SchemaVersion, "1.") {
		return fmt.Errorf("unsupported config schema_version %q", env.SchemaVersion)
	}
	if env.Algorithm != "ed25519" {
		return fmt.Errorf("unsupported config signature algorithm %q", env.Algorithm)
	}
	if env.AgentID != expectedAgentID || env.TenantID != expectedTenantID || env.OwnerGroupID != expectedGroupID {
		return errors.New("signed config identity mismatch (agent_id, tenant_id, or owner_group_id)")
	}
	if env.ConfigVersion < lastAppliedVersion {
		return fmt.Errorf("signed config rollback rejected: version %d < applied %d", env.ConfigVersion, lastAppliedVersion)
	}

	issuedAt, err := time.Parse(time.RFC3339, env.IssuedAt)
	if err != nil {
		return fmt.Errorf("invalid config issued_at %q: %w", env.IssuedAt, err)
	}
	expiresAt, err := time.Parse(time.RFC3339, env.ExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid config expires_at %q: %w", env.ExpiresAt, err)
	}
	if now.UTC().After(expiresAt.UTC()) {
		return fmt.Errorf("signed config expired at %s", expiresAt.UTC().Format(time.RFC3339))
	}

	pubKey, err := findPinnedEd25519Key(pinnedKeys, env.KeyID)
	if err != nil {
		return err
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil {
		return fmt.Errorf("decode config signature: %w", err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("invalid ed25519 signature length: %d", len(sigBytes))
	}

	// Verify against server canonical timestamps (Python emits UTC "+00:00"; also try raw string fallback).
	candidates := []string{
		issuedAt.UTC().Format("2006-01-02T15:04:05+00:00"),
		env.IssuedAt,
	}
	expCandidates := []string{
		expiresAt.UTC().Format("2006-01-02T15:04:05+00:00"),
		env.ExpiresAt,
	}

	cfgBytes, err := json.Marshal(env.Config)
	if err != nil {
		return err
	}
	var cfgGeneric map[string]any
	if err := json.Unmarshal(cfgBytes, &cfgGeneric); err != nil {
		return err
	}

	verified := false
	for i := range candidates {
		canonical := map[string]any{
			"schema_version": env.SchemaVersion,
			"agent_id":       env.AgentID,
			"tenant_id":      env.TenantID,
			"owner_group_id": env.OwnerGroupID,
			"config_version": env.ConfigVersion,
			"issued_at":      candidates[i],
			"expires_at":     expCandidates[i],
			"algorithm":      env.Algorithm,
			"key_id":         env.KeyID,
			"config":         cfgGeneric,
		}
		raw, err := json.Marshal(canonical)
		if err != nil {
			continue
		}
		if ed25519.Verify(pubKey, raw, sigBytes) {
			verified = true
			break
		}
	}
	if !verified {
		return errors.New("signed config Ed25519 signature verification failed")
	}

	if env.Config.MinAgentVersion != nil && strings.TrimSpace(*env.Config.MinAgentVersion) != "" {
		if compareSemver(currentAgentVersion, strings.TrimSpace(*env.Config.MinAgentVersion)) < 0 {
			return fmt.Errorf("agent version %s is below required min_agent_version %s (failing closed)", currentAgentVersion, *env.Config.MinAgentVersion)
		}
	}
	return nil
}

func findPinnedEd25519Key(keys []ConfigPublicKeyJWK, kid string) (ed25519.PublicKey, error) {
	for _, k := range keys {
		if k.Kid == kid && k.Kty == "OKP" && k.Crv == "Ed25519" {
			raw, err := base64.RawURLEncoding.DecodeString(k.X)
			if err != nil {
				return nil, fmt.Errorf("decode pinned key %q: %w", kid, err)
			}
			if len(raw) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("invalid ed25519 public key length for %q", kid)
			}
			return ed25519.PublicKey(raw), nil
		}
	}
	return nil, fmt.Errorf("unknown or unpinned config key_id %q", kid)
}

// CompareSemver returns -1 if a < b, 0 if equal, 1 if a > b according to SemVer 2.0 precedence.
func CompareSemver(a, b string) int {
	return compareSemver(a, b)
}

func compareSemver(a, b string) int {
	pa, preA := parseSemverParts(a)
	pb, preB := parseSemverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	if preA == "" && preB == "" {
		return 0
	}
	if preA == "" {
		return 1
	}
	if preB == "" {
		return -1
	}
	return comparePrerelease(preA, preB)
}

func comparePrerelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	limit := len(pa)
	if len(pb) < limit {
		limit = len(pb)
	}
	for i := 0; i < limit; i++ {
		ia, erra := strconv.Atoi(pa[i])
		ib, errb := strconv.Atoi(pb[i])
		if erra == nil && errb == nil {
			if ia < ib {
				return -1
			}
			if ia > ib {
				return 1
			}
			continue
		}
		if erra == nil {
			return -1
		}
		if errb == nil {
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

func parseSemverParts(s string) ([3]int, string) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if idx := strings.Index(s, "+"); idx != -1 {
		s = s[:idx]
	}
	pre := ""
	if idx := strings.Index(s, "-"); idx != -1 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		v, _ := strconv.Atoi(parts[i])
		out[i] = v
	}
	return out, pre
}
