package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func testSignEnvelope(t *testing.T, priv ed25519.PrivateKey, kid string, env *SignedAgentConfigEnvelope) ConfigPublicKeyJWK {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	jwk := ConfigPublicKeyJWK{
		Kty: "OKP",
		Crv: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(pub),
		Kid: kid,
	}
	env.Algorithm = "ed25519"
	env.KeyID = kid
	cfgBytes, _ := json.Marshal(env.Config)
	var cfgMap map[string]any
	_ = json.Unmarshal(cfgBytes, &cfgMap)
	body := map[string]any{
		"schema_version": env.SchemaVersion,
		"agent_id":       env.AgentID,
		"tenant_id":      env.TenantID,
		"owner_group_id": env.OwnerGroupID,
		"config_version": env.ConfigVersion,
		"issued_at":      env.IssuedAt,
		"expires_at":     env.ExpiresAt,
		"algorithm":      "ed25519",
		"key_id":         kid,
		"config":         cfgMap,
	}
	raw, _ := json.Marshal(body)
	env.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, raw))
	return jwk
}

func TestVerifySignedConfigValidAndSecurityChecks(t *testing.T) {
	seed := sha256.Sum256([]byte("test-signing-key"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	kid := "cfg-" + hex.EncodeToString(sum[:])[:12]

	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	env := SignedAgentConfigEnvelope{
		SchemaVersion: "1.0",
		AgentID:       "11111111-1111-4111-8111-111111111111",
		TenantID:      "22222222-2222-4222-8222-222222222222",
		OwnerGroupID:  "33333333-3333-4333-8333-333333333333",
		ConfigVersion: 2,
		IssuedAt:      now.Format("2006-01-02T15:04:05+00:00"),
		ExpiresAt:     now.Add(24 * time.Hour).Format("2006-01-02T15:04:05+00:00"),
		Config: PolicyConfig{
			Schedule: ScheduleConfig{HeartbeatIntervalSeconds: 60, DeltaIntervalSeconds: 900, SnapshotIntervalHours: 24, JitterPercent: 15},
			EnabledCollectors: EnabledCollectorsConfig{
				OS: true, Packages: true, PackageEcosystems: []string{"deb"}, ListeningPorts: true, Services: true, ConfigurationChecks: true,
			},
			ResourceLimits: ResourceLimitsConfig{MaxCPUPercent: 5, MaxMemoryMB: 128, MaxSpoolMB: 100},
			UpdatePolicy:   UpdatePolicyConfig{Channel: "stable", AutoUpdate: true},
		},
	}
	jwk := testSignEnvelope(t, priv, kid, &env)

	if err := VerifySignedConfig(env, []ConfigPublicKeyJWK{jwk}, env.AgentID, env.TenantID, env.OwnerGroupID, 1, "1.0.0", now); err != nil {
		t.Fatalf("expected valid signed config verification, got %v", err)
	}

	// Rollback check
	if err := VerifySignedConfig(env, []ConfigPublicKeyJWK{jwk}, env.AgentID, env.TenantID, env.OwnerGroupID, 3, "1.0.0", now); err == nil {
		t.Fatal("expected rollback rejection")
	}

	// Fail closed on min_agent_version > current
	minVer := "2.0.0"
	env.Config.MinAgentVersion = &minVer
	testSignEnvelope(t, priv, kid, &env)
	if err := VerifySignedConfig(env, []ConfigPublicKeyJWK{jwk}, env.AgentID, env.TenantID, env.OwnerGroupID, 1, "1.0.0", now); err == nil {
		t.Fatal("expected min_agent_version fail-closed rejection")
	}

	// Verify per-group 6h schedule with jitter is accepted when signed & monotonic
	env.Config.MinAgentVersion = nil
	env.ConfigVersion = 4
	env.Config.Schedule = ScheduleConfig{
		HeartbeatIntervalSeconds: 60,
		DeltaIntervalSeconds:     21600,
		SnapshotIntervalHours:    24,
		JitterPercent:            15,
	}
	testSignEnvelope(t, priv, kid, &env)
	if err := VerifySignedConfig(env, []ConfigPublicKeyJWK{jwk}, env.AgentID, env.TenantID, env.OwnerGroupID, 2, "1.0.0", now); err != nil {
		t.Fatalf("expected updated 6h schedule signed config to verify, got %v", err)
	}
}
