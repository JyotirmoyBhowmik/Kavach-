package updater

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

const maxArtifactSizeBytes int64 = 128 * 1024 * 1024

// VerifyManifest validates an Ed25519-signed release manifest against pinned release keys,
// rejects downgrades, enforces min_supported_version and rejected-version suppression,
// selects the matching OS/arch artifact, and validates the download URL & artifact signature.
func VerifyManifest(
	manifest protocol.SignedReleaseManifest,
	trustedKeys map[string]ed25519.PublicKey,
	currentVersion string,
	minSupportedOverride string,
	rejectedVersions []string,
	targetOS string,
	targetArch string,
	allowedHosts []string,
	allowInsecureDev bool,
	now time.Time,
) (protocol.ReleaseArtifact, error) {
	if !strings.HasPrefix(strings.TrimSpace(manifest.SchemaVersion), "1.") {
		return protocol.ReleaseArtifact{}, fmt.Errorf("unsupported release manifest schema_version %q", manifest.SchemaVersion)
	}
	if strings.ToLower(strings.TrimSpace(manifest.Algorithm)) != "ed25519" {
		return protocol.ReleaseArtifact{}, fmt.Errorf("unsupported release manifest signature algorithm %q", manifest.Algorithm)
	}
	if len(trustedKeys) == 0 {
		return protocol.ReleaseArtifact{}, errors.New("no trusted release public keys configured or embedded")
	}

	pubKey, ok := trustedKeys[strings.TrimSpace(manifest.KeyID)]
	if !ok {
		return protocol.ReleaseArtifact{}, fmt.Errorf("untrusted release signing key_id %q", manifest.KeyID)
	}

	issuedAt, err := time.Parse(time.RFC3339, manifest.IssuedAt)
	if err != nil {
		return protocol.ReleaseArtifact{}, fmt.Errorf("invalid manifest issued_at %q: %w", manifest.IssuedAt, err)
	}
	expiresAt, err := time.Parse(time.RFC3339, manifest.ExpiresAt)
	if err != nil {
		return protocol.ReleaseArtifact{}, fmt.Errorf("invalid manifest expires_at %q: %w", manifest.ExpiresAt, err)
	}
	if now.UTC().After(expiresAt.UTC()) {
		return protocol.ReleaseArtifact{}, fmt.Errorf("release manifest expired at %s", expiresAt.UTC().Format(time.RFC3339))
	}
	if issuedAt.UTC().After(now.UTC().Add(5 * time.Minute)) {
		return protocol.ReleaseArtifact{}, fmt.Errorf("release manifest issued_at %s is too far in the future", issuedAt.UTC().Format(time.RFC3339))
	}

	sigBytes, err := decodeRawURLOrStdBase64(manifest.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return protocol.ReleaseArtifact{}, errors.New("invalid Ed25519 manifest signature encoding")
	}

	if !verifyCanonicalManifestSignature(pubKey, manifest, issuedAt, expiresAt, sigBytes) {
		return protocol.ReleaseArtifact{}, errors.New("release manifest Ed25519 signature verification failed")
	}

	targetVer := strings.TrimSpace(manifest.Version)
	if targetVer == "" {
		return protocol.ReleaseArtifact{}, errors.New("release manifest version is empty")
	}
	for _, rej := range rejectedVersions {
		if protocol.CompareSemver(targetVer, rej) == 0 {
			return protocol.ReleaseArtifact{}, fmt.Errorf("release version %s was previously rolled back and is suppressed", targetVer)
		}
	}

	// Strict anti-downgrade check: target version must be strictly greater than running version.
	if protocol.CompareSemver(targetVer, currentVersion) <= 0 {
		return protocol.ReleaseArtifact{}, fmt.Errorf("downgrade/replay rejected: manifest version %s <= current version %s", targetVer, currentVersion)
	}

	// Minimum supported version floor (both manifest field and policy override).
	effectiveMin := strings.TrimSpace(minSupportedOverride)
	if manifest.MinSupportedVersion != nil && strings.TrimSpace(*manifest.MinSupportedVersion) != "" {
		mMin := strings.TrimSpace(*manifest.MinSupportedVersion)
		if effectiveMin == "" || protocol.CompareSemver(mMin, effectiveMin) > 0 {
			effectiveMin = mMin
		}
	}
	if effectiveMin != "" && protocol.CompareSemver(targetVer, effectiveMin) < 0 {
		return protocol.ReleaseArtifact{}, fmt.Errorf("release version %s violates min_supported_version %s", targetVer, effectiveMin)
	}

	artifact, err := selectArtifact(manifest.Artifacts, targetOS, targetArch)
	if err != nil {
		return protocol.ReleaseArtifact{}, err
	}
	if artifact.SizeBytes <= 0 || artifact.SizeBytes > maxArtifactSizeBytes {
		return protocol.ReleaseArtifact{}, fmt.Errorf("artifact size_bytes %d out of allowed bounds", artifact.SizeBytes)
	}
	if len(strings.TrimSpace(artifact.SHA256)) != 64 {
		return protocol.ReleaseArtifact{}, errors.New("artifact sha256 must be 64 hex chars")
	}
	if err := validateDownloadURL(artifact.DownloadURL, allowedHosts, allowInsecureDev); err != nil {
		return protocol.ReleaseArtifact{}, err
	}

	if artifact.Signature != nil && strings.TrimSpace(*artifact.Signature) != "" {
		artSig, decErr := decodeRawURLOrStdBase64(strings.TrimSpace(*artifact.Signature))
		if decErr != nil || len(artSig) != ed25519.SignatureSize {
			return protocol.ReleaseArtifact{}, errors.New("invalid artifact Ed25519 signature encoding")
		}
		artMsg := fmt.Sprintf(
			"kavach-agent-artifact-v1:%s:%s:%s:%s:%d:%s",
			targetVer,
			strings.ToLower(artifact.OS),
			strings.ToLower(artifact.Arch),
			strings.ToLower(artifact.PackageType),
			artifact.SizeBytes,
			strings.ToLower(artifact.SHA256),
		)
		if !ed25519.Verify(pubKey, []byte(artMsg), artSig) {
			return protocol.ReleaseArtifact{}, errors.New("artifact Ed25519 signature verification failed")
		}
	}

	return artifact, nil
}

func verifyCanonicalManifestSignature(
	pubKey ed25519.PublicKey,
	manifest protocol.SignedReleaseManifest,
	issuedAt time.Time,
	expiresAt time.Time,
	sigBytes []byte,
) bool {
	canonicalArtifacts := make([]map[string]any, 0, len(manifest.Artifacts))
	for _, a := range manifest.Artifacts {
		sig := ""
		if a.Signature != nil {
			sig = *a.Signature
		}
		canonicalArtifacts = append(canonicalArtifacts, map[string]any{
			"os":           strings.ToLower(a.OS),
			"arch":         strings.ToLower(a.Arch),
			"package_type": strings.ToLower(a.PackageType),
			"download_url": a.DownloadURL,
			"sha256":       strings.ToLower(a.SHA256),
			"size_bytes":   a.SizeBytes,
			"signature":    sig,
		})
	}
	sort.Slice(canonicalArtifacts, func(i, j int) bool {
		if canonicalArtifacts[i]["os"].(string) != canonicalArtifacts[j]["os"].(string) {
			return canonicalArtifacts[i]["os"].(string) < canonicalArtifacts[j]["os"].(string)
		}
		if canonicalArtifacts[i]["arch"].(string) != canonicalArtifacts[j]["arch"].(string) {
			return canonicalArtifacts[i]["arch"].(string) < canonicalArtifacts[j]["arch"].(string)
		}
		return canonicalArtifacts[i]["package_type"].(string) < canonicalArtifacts[j]["package_type"].(string)
	})

	var minVer any = nil
	if manifest.MinSupportedVersion != nil && strings.TrimSpace(*manifest.MinSupportedVersion) != "" {
		minVer = strings.TrimSpace(*manifest.MinSupportedVersion)
	}

	issuedCandidates := []string{
		issuedAt.UTC().Format("2006-01-02T15:04:05+00:00"),
		manifest.IssuedAt,
	}
	expiresCandidates := []string{
		expiresAt.UTC().Format("2006-01-02T15:04:05+00:00"),
		manifest.ExpiresAt,
	}

	for i := range issuedCandidates {
		canonical := map[string]any{
			"schema_version":        manifest.SchemaVersion,
			"version":               strings.TrimSpace(manifest.Version),
			"channel":               strings.ToLower(strings.TrimSpace(manifest.Channel)),
			"min_supported_version": minVer,
			"issued_at":             issuedCandidates[i],
			"expires_at":            expiresCandidates[i],
			"algorithm":             strings.ToLower(strings.TrimSpace(manifest.Algorithm)),
			"key_id":                manifest.KeyID,
			"artifacts":             canonicalArtifacts,
		}
		raw, err := json.Marshal(canonical)
		if err != nil {
			continue
		}
		if ed25519.Verify(pubKey, raw, sigBytes) {
			return true
		}
	}
	return false
}

func selectArtifact(artifacts []protocol.ReleaseArtifact, targetOS, targetArch string) (protocol.ReleaseArtifact, error) {
	wantOS := strings.ToLower(strings.TrimSpace(targetOS))
	wantArch := strings.ToLower(strings.TrimSpace(targetArch))

	priority := map[string]int{
		"binary": 1,
		"tar.gz": 2,
		"zip":    2,
	}
	if wantOS == "windows" {
		priority = map[string]int{
			"zip":    2,
			"binary": 1,
		}
	}

	bestScore := -1
	var best protocol.ReleaseArtifact
	for _, item := range artifacts {
		if strings.ToLower(item.OS) != wantOS || strings.ToLower(item.Arch) != wantArch {
			continue
		}
		pkg := strings.ToLower(strings.TrimSpace(item.PackageType))
		score, ok := priority[pkg]
		if !ok {
			continue
		}
		if score > bestScore {
			bestScore = score
			best = item
		}
	}
	if bestScore < 0 {
		return protocol.ReleaseArtifact{}, fmt.Errorf("no auto-updatable artifact for %s/%s in manifest", wantOS, wantArch)
	}
	return best, nil
}

func validateDownloadURL(rawURL string, allowedHosts []string, allowInsecureDev bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid artifact download_url %q", rawURL)
	}
	if u.User != nil {
		return errors.New("artifact download_url must not contain embedded credentials")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if scheme != "https" {
		if !(allowInsecureDev && scheme == "http" && (host == "127.0.0.1" || host == "localhost")) {
			return fmt.Errorf("artifact download_url must use https:// (got %q)", u.Scheme)
		}
	}
	if allowInsecureDev && (host == "127.0.0.1" || host == "localhost") {
		return nil
	}
	if len(allowedHosts) == 0 {
		return errors.New("allowed_download_hosts cannot be empty")
	}
	for _, allowed := range allowedHosts {
		a := strings.ToLower(strings.TrimSpace(allowed))
		if a == "" {
			continue
		}
		if host == a || strings.HasSuffix(host, "."+a) {
			return nil
		}
	}
	return fmt.Errorf("artifact download host %q is not in allowed_download_hosts", host)
}

func decodeRawURLOrStdBase64(s string) ([]byte, error) {
	cleaned := strings.TrimSpace(s)
	if cleaned == "" {
		return nil, errors.New("empty base64")
	}
	if strings.ContainsAny(cleaned, "-_") {
		return base64.RawURLEncoding.DecodeString(strings.TrimRight(cleaned, "="))
	}
	if b, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(cleaned, "="))
}
