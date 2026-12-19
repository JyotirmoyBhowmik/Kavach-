package updater

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/jyotirmoyb/kavach/agent/internal/config"
)

// EmbeddedReleaseKeyID and EmbeddedReleasePublicKeyB64 are injected at build time
// via GoReleaser -ldflags so release binaries trust only the pinned offline release key.
var (
	EmbeddedReleaseKeyID        = ""
	EmbeddedReleasePublicKeyB64 = ""
)

// TrustedKeys merges the build-time embedded Ed25519 release public key with any
// additional operator-configured keys in cfg.ReleasePublicKeys.
func TrustedKeys(extra []config.ReleasePublicKeyConfig) map[string]ed25519.PublicKey {
	keys := make(map[string]ed25519.PublicKey)
	if kid := strings.TrimSpace(EmbeddedReleaseKeyID); kid != "" {
		if pub, err := decodeEd25519PublicKey(EmbeddedReleasePublicKeyB64); err == nil {
			keys[kid] = pub
		}
	}
	for _, entry := range extra {
		kid := strings.TrimSpace(entry.KeyID)
		if kid == "" {
			continue
		}
		if pub, err := decodeEd25519PublicKey(entry.PublicKeyBase64); err == nil {
			keys[kid] = pub
		}
	}
	return keys
}

func decodeEd25519PublicKey(rawB64 string) (ed25519.PublicKey, error) {
	cleaned := strings.TrimSpace(rawB64)
	if cleaned == "" {
		return nil, errors.New("empty public key")
	}
	// Accept both RawURLEncoding (server/JWK convention) and StdEncoding.
	var decoded []byte
	var err error
	if strings.ContainsAny(cleaned, "-_") {
		decoded, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(cleaned, "="))
	} else {
		decoded, err = base64.StdEncoding.DecodeString(cleaned)
		if err != nil {
			decoded, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(cleaned, "="))
		}
	}
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		if err == nil {
			err = errors.New("invalid ed25519 public key size")
		}
		return nil, err
	}
	return ed25519.PublicKey(decoded), nil
}
