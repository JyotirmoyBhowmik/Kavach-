package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGenerateECDSAP256KeyAndCSR(t *testing.T) {
	keyPEM, csrPEM, err := GenerateECDSAP256KeyAndCSR("agent-host-01")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		t.Fatal("failed to decode CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("invalid CSR signature: %v", err)
	}
	if !strings.Contains(keyPEM, "BEGIN PRIVATE KEY") {
		t.Fatal("expected PKCS8 PEM private key")
	}
}

func TestSignAndVerifyPoPJWT(t *testing.T) {
	privPEM, jwk, err := GenerateEd25519PoPKeypair()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	priv, kid, err := ParseEd25519PrivateKeyPEM(privPEM)
	if err != nil || kid != jwk["kid"] {
		t.Fatalf("parse mismatch: err=%v kid=%s", err, kid)
	}
	body := []byte(`{"hello":"world"}`)
	tok, err := SignAgentPoPJWT(priv, kid, "agent-1", "tenant-1", "POST", "/agent/v1/heartbeat", body, time.Now())
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	pub := priv.Public().(ed25519.PublicKey)
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatal("PoP-JWT Ed25519 signature did not verify")
	}
	claimsRaw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	_ = json.Unmarshal(claimsRaw, &claims)
	sum := sha256.Sum256(body)
	if claims["ath"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("unexpected ath claim: %v", claims["ath"])
	}
}

func TestShredFileRemovesToken(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "token")
	if err := WriteFileAtomic0600(tokPath, []byte("kva_enroll_secret_token_123456")); err != nil {
		t.Fatal(err)
	}
	if err := ShredFile(tokPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tokPath); !os.IsNotExist(err) {
		t.Fatalf("expected shredded token file to be deleted")
	}
}
