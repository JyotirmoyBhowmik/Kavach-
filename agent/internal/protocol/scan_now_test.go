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

func testSignScanNow(t *testing.T, priv ed25519.PrivateKey, kid string, d *SignedScanNowDirective) ConfigPublicKeyJWK {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	jwk := ConfigPublicKeyJWK{
		Kty: "OKP",
		Crv: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(pub),
		Kid: kid,
	}
	d.Algorithm = "ed25519"
	d.KeyID = kid
	canonical := map[string]any{
		"action":            d.Action,
		"agent_id":          d.AgentID,
		"algorithm":         d.Algorithm,
		"collector_profile": d.CollectorProfile,
		"expires_at":        d.ExpiresAt,
		"issued_at":         d.IssuedAt,
		"key_id":            d.KeyID,
		"nonce":             d.Nonce,
		"owner_group_id":    d.OwnerGroupID,
		"schema_version":    d.SchemaVersion,
		"tenant_id":         d.TenantID,
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		t.Fatalf("marshal canonical scan_now: %v", err)
	}
	d.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, raw))
	return jwk
}

func TestVerifySignedScanNowDirectiveSecurityChecks(t *testing.T) {
	seed := sha256.Sum256([]byte("test-scan-now-signing-key"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	kid := "cfg-" + hex.EncodeToString(sum[:])[:12]

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	d := SignedScanNowDirective{
		SchemaVersion:    "1.0",
		Action:           ScanNowAction,
		CollectorProfile: ScanNowCollectorProfile,
		AgentID:          "11111111-1111-4111-8111-111111111111",
		TenantID:         "22222222-2222-4222-8222-222222222222",
		OwnerGroupID:     "33333333-3333-4333-8333-333333333333",
		Nonce:            "nonce-unique-1234567890abcdef",
		IssuedAt:         now.Format("2006-01-02T15:04:05+00:00"),
		ExpiresAt:        now.Add(10 * time.Minute).Format("2006-01-02T15:04:05+00:00"),
	}
	jwk := testSignScanNow(t, priv, kid, &d)

	// 1. Valid directive passes.
	if err := VerifySignedScanNowDirective(d, []ConfigPublicKeyJWK{jwk}, d.AgentID, d.TenantID, d.OwnerGroupID, nil, now); err != nil {
		t.Fatalf("expected valid scan_now verification, got %v", err)
	}

	// 2. Replay rejection after nonce recorded.
	nonces := RecordConsumedScanNowNonce(nil, d.Nonce)
	if err := VerifySignedScanNowDirective(d, []ConfigPublicKeyJWK{jwk}, d.AgentID, d.TenantID, d.OwnerGroupID, nonces, now); err == nil {
		t.Fatal("expected replayed scan_now nonce rejection")
	}

	// 3. Expiry rejection.
	if err := VerifySignedScanNowDirective(d, []ConfigPublicKeyJWK{jwk}, d.AgentID, d.TenantID, d.OwnerGroupID, nil, now.Add(11*time.Minute)); err == nil {
		t.Fatal("expected expired scan_now rejection")
	}

	// 4. Future issued_at rejection.
	if err := VerifySignedScanNowDirective(d, []ConfigPublicKeyJWK{jwk}, d.AgentID, d.TenantID, d.OwnerGroupID, nil, now.Add(-5*time.Minute)); err == nil {
		t.Fatal("expected future issued_at scan_now rejection")
	}

	// 5. Wrong agent identity rejection.
	if err := VerifySignedScanNowDirective(d, []ConfigPublicKeyJWK{jwk}, "99999999-9999-4999-8999-999999999999", d.TenantID, d.OwnerGroupID, nil, now); err == nil {
		t.Fatal("expected wrong agent_id rejection")
	}

	// 6. Tampered nonce without re-signing rejected.
	tampered := d
	tampered.Nonce = "nonce-tampered-1234567890abcdef"
	if err := VerifySignedScanNowDirective(tampered, []ConfigPublicKeyJWK{jwk}, d.AgentID, d.TenantID, d.OwnerGroupID, nil, now); err == nil {
		t.Fatal("expected tampered signature rejection")
	}

	// 7. Non-readonly profile rejected even if signed.
	badProfile := d
	badProfile.CollectorProfile = "arbitrary_shell"
	testSignScanNow(t, priv, kid, &badProfile)
	if err := VerifySignedScanNowDirective(badProfile, []ConfigPublicKeyJWK{jwk}, d.AgentID, d.TenantID, d.OwnerGroupID, nil, now); err == nil {
		t.Fatal("expected non-readonly collector_profile rejection")
	}

	// 8. Disallowed action rejected even if signed.
	badAction := d
	badAction.Action = "exec_command"
	testSignScanNow(t, priv, kid, &badAction)
	if err := VerifySignedScanNowDirective(badAction, []ConfigPublicKeyJWK{jwk}, d.AgentID, d.TenantID, d.OwnerGroupID, nil, now); err == nil {
		t.Fatal("expected disallowed action rejection")
	}
}
