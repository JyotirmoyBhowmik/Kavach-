package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/config"
)

// GenerateECDSAP256KeyAndCSR generates a fresh ECDSA P-256 private key (PKCS#8 PEM) and PKCS#10 CSR PEM.
func GenerateECDSAP256KeyAndCSR(commonName string) (keyPEM string, csrPEM string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate ecdsa key: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("marshal pkcs8: %w", err)
	}
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			Organization: []string{"Kavach Agent"},
			CommonName:   commonName,
		},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		return "", "", fmt.Errorf("create csr: %w", err)
	}
	csrBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return string(keyBlock), string(csrBlock), nil
}

// GenerateEd25519PoPKeypair creates an Ed25519 keypair (PKCS#8 PEM) and public JWK.
func GenerateEd25519PoPKeypair() (privPEM string, pubJWK map[string]string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, fmt.Errorf("generate ed25519: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", nil, fmt.Errorf("marshal ed25519: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	sum := sha256.Sum256(pub)
	kid := "pop-" + hex.EncodeToString(sum[:])[:12]
	jwk := map[string]string{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   base64.RawURLEncoding.EncodeToString(pub),
		"kid": kid,
	}
	return string(pemBytes), jwk, nil
}

// ParseEd25519PrivateKeyPEM parses an Ed25519 private key from PKCS#8 PEM.
func ParseEd25519PrivateKeyPEM(rawPEM string) (ed25519.PrivateKey, string, error) {
	block, _ := pem.Decode([]byte(rawPEM))
	if block == nil {
		return nil, "", fmt.Errorf("invalid PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, "", err
	}
	edPriv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, "", fmt.Errorf("expected ed25519 private key")
	}
	pub := edPriv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	kid := "pop-" + hex.EncodeToString(sum[:])[:12]
	return edPriv, kid, nil
}

// SignAgentPoPJWT signs a short-lived (60s) EdDSA PoP-JWT bound to tenant, agent, HTTP method, path, and body SHA-256.
func SignAgentPoPJWT(
	priv ed25519.PrivateKey,
	kid, agentID, tenantID, method, path string,
	rawBody []byte,
	now time.Time,
) (string, error) {
	var jtiBytes [12]byte
	if _, err := rand.Read(jtiBytes[:]); err != nil {
		return "", err
	}
	bodySum := sha256.Sum256(rawBody)

	hdr := map[string]string{
		"alg": "EdDSA",
		"typ": "kavach-agent-pop+jwt",
		"kid": kid,
	}
	claims := map[string]any{
		"sub": agentID,
		"tid": tenantID,
		"jti": hex.EncodeToString(jtiBytes[:]),
		"iat": now.UTC().Unix(),
		"exp": now.UTC().Add(60 * time.Second).Unix(),
		"htm": method,
		"htu": path,
		"ath": hex.EncodeToString(bodySum[:]),
	}
	hdrJSON, _ := json.Marshal(hdr)
	claimsJSON, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// WriteFileAtomic0600 writes sensitive state/key material atomically with strict 0600 permissions.
func WriteFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = config.EnsureRestrictedACL(dir, true)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	_ = config.EnsureRestrictedACL(path, false)
	return nil
}

// ShredFile overwrites a bootstrap token file with zeros and deletes it.
func ShredFile(path string) error {
	if path == "" {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err == nil {
		zeros := make([]byte, info.Size())
		_, _ = f.WriteAt(zeros, 0)
		_ = f.Sync()
		_ = f.Close()
	}
	return os.Remove(path)
}
