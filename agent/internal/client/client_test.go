package client

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	agentcrypto "github.com/jyotirmoyb/kavach/agent/internal/crypto"
	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

func TestBackoffAndErrorClassification(t *testing.T) {
	revokedErr := &APIError{StatusCode: 401, Code: "AGENT_REVOKED", Detail: "revoked"}
	if !IsRevoked(revokedErr) || IsRetryable(revokedErr) {
		t.Fatalf("expected 401 AGENT_REVOKED to be non-retryable and recognized as revoked")
	}

	mismatchErr := &APIError{StatusCode: 409, Code: "AGENT_DELTA_BASE_MISMATCH", Detail: "mismatch"}
	if !IsDeltaBaseMismatch(mismatchErr) || IsRetryable(mismatchErr) {
		t.Fatalf("expected 409 AGENT_DELTA_BASE_MISMATCH to be non-retryable and trigger resync")
	}

	rateErr := &APIError{StatusCode: 429, Code: "RATE_LIMIT_EXCEEDED", RetryAfter: 12 * time.Second}
	if !IsRetryable(rateErr) {
		t.Fatal("expected 429 to be retryable")
	}
	delay := FullJitterBackoff(0, rateErr.RetryAfter)
	if delay < 12*time.Second {
		t.Fatalf("expected backoff >= Retry-After 12s, got %s", delay)
	}
}

func TestClientGzipPoPJWTAndETag304(t *testing.T) {
	privPEM, _, err := agentcrypto.GenerateEd25519PoPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	priv, kid, err := agentcrypto.ParseEd25519PrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatal(err)
	}

	var gotGzipBody string
	var gotAuthHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent/v1/inventory":
			gotAuthHeader = r.Header.Get("Authorization")
			if r.Header.Get("Content-Encoding") != "gzip" {
				t.Fatalf("expected gzip Content-Encoding, got %s", r.Header.Get("Content-Encoding"))
			}
			gr, _ := gzip.NewReader(r.Body)
			b, _ := io.ReadAll(gr)
			_ = gr.Close()
			gotGzipBody = string(b)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(protocol.InventoryIngestResponse{
				AgentID: "a1", AssetID: "as1", SnapshotID: "s1", Mode: "full", Sequence: 1, StateDigestSHA256: "f",
			})
		case "/agent/v1/config":
			if r.Header.Get("If-None-Match") == `"v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"v1"`)
			_ = json.NewEncoder(w).Encode(protocol.SignedAgentConfigEnvelope{SchemaVersion: "1.0", ConfigVersion: 1})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cl, err := NewClient(srv.URL, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.SetAuth(&AuthMaterial{
		AgentID: "agent-1", TenantID: "tenant-1", PoPPrivKey: priv, PoPKID: kid,
	}); err != nil {
		t.Fatal(err)
	}

	payload := []byte(`{"hello":"kavach"}`)
	sum := sha256.Sum256(payload)
	if _, err := cl.SendInventoryRaw(context.Background(), false, payload, "agent-1:full:1:"+hex.EncodeToString(sum[:8])); err != nil {
		t.Fatal(err)
	}
	if gotGzipBody != string(payload) || gotAuthHeader == "" {
		t.Fatalf("unexpected server observation: body=%s auth=%s", gotGzipBody, gotAuthHeader)
	}

	_, changed1, err := cl.FetchConfig(context.Background())
	if err != nil || !changed1 {
		t.Fatalf("expected initial FetchConfig 200 changed=true, got %v err=%v", changed1, err)
	}
	_, changed2, err := cl.FetchConfig(context.Background())
	if err != nil || changed2 {
		t.Fatalf("expected second FetchConfig 304 changed=false, got %v err=%v", changed2, err)
	}
}
