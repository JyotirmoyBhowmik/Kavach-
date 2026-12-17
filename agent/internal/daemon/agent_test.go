package daemon

import (
	"bytes"
	"compress/gzip"
	"context"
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
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/client"
	"github.com/jyotirmoyb/kavach/agent/internal/collectors"
	"github.com/jyotirmoyb/kavach/agent/internal/config"
	agentcrypto "github.com/jyotirmoyb/kavach/agent/internal/crypto"
	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
	"github.com/jyotirmoyb/kavach/agent/internal/spool"
)

func signTestCertFromCSR(t *testing.T, csrPEM string, agentID string) (string, string, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Kavach Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		t.Fatal("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "agent:" + agentID},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leafDER)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return certPEM, caPEM, hex.EncodeToString(sum[:])
}

func buildSignedConfigForTest(priv ed25519.PrivateKey, jwk protocol.ConfigPublicKeyJWK, agentID, tenantID, groupID string) protocol.SignedAgentConfigEnvelope {
	now := time.Now().UTC().Truncate(time.Second)
	env := protocol.SignedAgentConfigEnvelope{
		SchemaVersion: "1.0",
		AgentID:       agentID,
		TenantID:      tenantID,
		OwnerGroupID:  groupID,
		ConfigVersion: 1,
		IssuedAt:      now.Format("2006-01-02T15:04:05+00:00"),
		ExpiresAt:     now.Add(24 * time.Hour).Format("2006-01-02T15:04:05+00:00"),
		Algorithm:     "ed25519",
		KeyID:         jwk.Kid,
		Config: protocol.PolicyConfig{
			Schedule: protocol.ScheduleConfig{HeartbeatIntervalSeconds: 60, DeltaIntervalSeconds: 900, SnapshotIntervalHours: 24, JitterPercent: 10},
			EnabledCollectors: protocol.EnabledCollectorsConfig{
				OS: true, Packages: true, PackageEcosystems: []string{"deb"}, ListeningPorts: true, Services: true, ConfigurationChecks: true,
			},
			ResourceLimits: protocol.ResourceLimitsConfig{MaxCPUPercent: 5, MaxMemoryMB: 128, MaxSpoolMB: 100},
			UpdatePolicy:   protocol.UpdatePolicyConfig{Channel: "stable", AutoUpdate: true},
		},
	}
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
		"key_id":         jwk.Kid,
		"config":         cfgMap,
	}
	raw, _ := json.Marshal(body)
	env.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, raw))
	return env
}

func TestDaemonEnrollSnapshotDeltaOfflineSpoolAndRevoke(t *testing.T) {
	seed := sha256.Sum256([]byte("daemon-test-signing-key"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	pubSum := sha256.Sum256(pub)
	jwk := protocol.ConfigPublicKeyJWK{
		Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub), Kid: "cfg-" + hex.EncodeToString(pubSum[:])[:12],
	}

	const agentID = "11111111-1111-4111-8111-111111111111"
	const tenantID = "22222222-2222-4222-8222-222222222222"
	const groupID = "33333333-3333-4333-8333-333333333333"
	signedCfg := buildSignedConfigForTest(priv, jwk, agentID, tenantID, groupID)

	var fullCount, deltaCount, hbCount atomic.Int32
	var force503, forceRevoke atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forceRevoke.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(protocol.ProblemDetails{Code: "AGENT_REVOKED", Detail: "revoked"})
			return
		}
		if force503.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(protocol.ProblemDetails{Code: "SERVICE_UNAVAILABLE", Detail: "offline"})
			return
		}
		var body []byte
		if r.Header.Get("Content-Encoding") == "gzip" {
			gr, _ := gzip.NewReader(r.Body)
			body, _ = io.ReadAll(gr)
			_ = gr.Close()
		} else {
			body, _ = io.ReadAll(r.Body)
		}
		switch r.URL.Path {
		case "/agent/v1/enroll":
			var er protocol.EnrollRequest
			_ = json.Unmarshal(body, &er)
			certPEM, caPEM, fp := signTestCertFromCSR(t, er.CSRPEM, agentID)
			_ = json.NewEncoder(w).Encode(protocol.EnrollResponse{
				AgentID:              agentID,
				TenantID:             tenantID,
				OwnerGroupID:         groupID,
				AssetID:              "44444444-4444-4444-8444-444444444444",
				ClientCertificatePEM: certPEM,
				CAChainPEM:           caPEM,
				CertFingerprint:      fp,
				CertExpiresAt:        time.Now().UTC().Add(7 * 24 * time.Hour).Format(time.RFC3339),
				ConfigPublicKeys:     []protocol.ConfigPublicKeyJWK{jwk},
				SignedConfig:         signedCfg,
			})
		case "/agent/v1/heartbeat":
			hbCount.Add(1)
			_ = json.NewEncoder(w).Encode(protocol.HeartbeatResponse{
				AgentID: agentID, Status: "active", ServerTime: time.Now().UTC().Format(time.RFC3339), SignedConfig: signedCfg,
			})
		case "/agent/v1/inventory":
			fullCount.Add(1)
			var snap protocol.InventorySnapshotRequest
			_ = json.Unmarshal(body, &snap)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(protocol.InventoryIngestResponse{
				AgentID: agentID, AssetID: "as1", SnapshotID: snap.SnapshotID, Mode: "full", Sequence: snap.Sequence, PackagesTotal: len(snap.Packages),
			})
		case "/agent/v1/inventory/delta":
			deltaCount.Add(1)
			var d protocol.InventoryDeltaRequest
			_ = json.Unmarshal(body, &d)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(protocol.InventoryIngestResponse{
				AgentID: agentID, AssetID: "as1", SnapshotID: d.SnapshotID, Mode: "delta", Sequence: d.Sequence,
			})
		}
	}))
	defer srv.Close()

	workDir := t.TempDir()
	rootDir := filepath.Join(workDir, "root")
	if err := os.MkdirAll(filepath.Join(rootDir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rootDir, "var/lib/dpkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(rootDir, "etc/os-release"), []byte("ID=debian\nVERSION_ID=12\n"), 0o644)
	_ = os.WriteFile(filepath.Join(rootDir, "var/lib/dpkg/status"), []byte("Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2\n"), 0o644)

	tokFile := filepath.Join(workDir, "enroll.tok")
	_ = agentcrypto.WriteFileAtomic0600(tokFile, []byte("kva_enroll_secret_test_token_12345"))

	cfg := config.DefaultConfig()
	cfg.ServerURL = srv.URL
	cfg.AllowInsecureHTTPForDev = true
	cfg.StateDir = filepath.Join(workDir, "state")
	cfg.SpoolDir = filepath.Join(workDir, "spool")

	env := collectors.DefaultEnv()
	env.RootDir = rootDir
	env.GoArch = "amd64"
	env.Hostname = func() (string, error) { return "test-host.internal", nil }
	env.Interfaces = nil
	env.LookPath = func(string) (string, error) { return "", os.ErrNotExist }

	cl, err := client.NewClient(cfg.ServerURL, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := spool.Open(cfg.SpoolDir, 10*1024*1024, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ag := New(cfg, env, cl, sp, slog.New(slog.NewJSONHandler(io.Discard, nil)), tokFile)

	// 1. Dry-run produces auditable JSON without enrolling
	var dryBuf bytes.Buffer
	if err := DryRun(context.Background(), cfg, env, &dryBuf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(dryBuf.Bytes(), []byte(`"mode": "dry-run"`)) {
		t.Fatalf("unexpected dry-run output: %s", dryBuf.String())
	}
	if _, err := os.Stat(tokFile); err != nil {
		t.Fatal("dry-run must NOT shred bootstrap token")
	}

	// 2. Enroll shreds token + sends heartbeat + full snapshot
	if err := ag.LoadOrEnroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tokFile); !os.IsNotExist(err) {
		t.Fatal("expected bootstrap token file to be shredded after enrollment")
	}
	if err := ag.SendHeartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := ag.CollectAndUpload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fullCount.Load() != 1 || hbCount.Load() != 1 {
		t.Fatalf("expected full=1 hb=1, got full=%d hb=%d", fullCount.Load(), hbCount.Load())
	}

	// 3. Mutate package list while server offline -> queued to spool -> drained on reconnect as delta!
	_ = os.WriteFile(filepath.Join(rootDir, "var/lib/dpkg/status"), []byte(
		"Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2\n\n"+
			"Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 8.5\n",
	), 0o644)

	force503.Store(true)
	if err := ag.CollectAndUpload(context.Background()); err == nil {
		t.Fatal("expected 503 error while offline")
	}
	if sp.Stats().Depth != 1 {
		t.Fatalf("expected 1 entry spooled on disk while offline, got %d", sp.Stats().Depth)
	}

	force503.Store(false)
	if err := ag.CollectAndUpload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if deltaCount.Load() != 1 || sp.Stats().Depth != 0 {
		t.Fatalf("expected spooled delta drained (deltaCount=%d, spoolDepth=%d)", deltaCount.Load(), sp.Stats().Depth)
	}

	// 4. Revocation wipes private keys & halts cleanly
	forceRevoke.Store(true)
	err = ag.SendHeartbeat(context.Background())
	if !client.IsRevoked(err) {
		t.Fatalf("expected AGENT_REVOKED, got %v", err)
	}
	ag.wipeCredentials()
	if _, statErr := os.Stat(filepath.Join(cfg.StateDir, "agent.key")); !os.IsNotExist(statErr) {
		t.Fatal("expected agent.key wiped after revocation")
	}
}
