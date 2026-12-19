package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

// Enroll exchanges a short-lived enrollment token and CSR for an agent mTLS certificate & signed config.
func (c *Client) Enroll(ctx context.Context, reqBody protocol.EnrollRequest) (protocol.EnrollResponse, error) {
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return protocol.EnrollResponse{}, err
	}
	sum := sha256.Sum256(raw)
	idem := protocol.FormatIdempotencyKey("pending", "enroll", 1, hex.EncodeToString(sum[:]))
	respBytes, _, err := c.doJSON(ctx, "POST", "/agent/v1/enroll", raw, idem, false, false, false)
	if err != nil {
		return protocol.EnrollResponse{}, err
	}
	var out protocol.EnrollResponse
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return protocol.EnrollResponse{}, err
	}
	return out, nil
}

// Rotate renews the agent mTLS certificate before expiry.
func (c *Client) Rotate(ctx context.Context, reqBody protocol.RotateRequest) (protocol.RotateResponse, error) {
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return protocol.RotateResponse{}, err
	}
	respBytes, _, err := c.doJSON(ctx, "POST", "/agent/v1/rotate", raw, "", false, false, true)
	if err != nil {
		return protocol.RotateResponse{}, err
	}
	var out protocol.RotateResponse
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return protocol.RotateResponse{}, err
	}
	return out, nil
}

// Heartbeat reports agent health, uptime, and resource telemetry.
func (c *Client) Heartbeat(ctx context.Context, reqBody protocol.HeartbeatRequest) (protocol.HeartbeatResponse, error) {
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return protocol.HeartbeatResponse{}, err
	}
	respBytes, _, err := c.doJSON(ctx, "POST", "/agent/v1/heartbeat", raw, "", true, false, true)
	if err != nil {
		return protocol.HeartbeatResponse{}, err
	}
	var out protocol.HeartbeatResponse
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return protocol.HeartbeatResponse{}, err
	}
	return out, nil
}

// SendInventoryRaw uploads a serialized full snapshot or delta JSON payload with gzip compression and Idempotency-Key.
func (c *Client) SendInventoryRaw(ctx context.Context, isDelta bool, rawJSON []byte, idempotencyKey string) (protocol.InventoryIngestResponse, error) {
	path := "/agent/v1/inventory"
	if isDelta {
		path = "/agent/v1/inventory/delta"
	}
	respBytes, _, err := c.doJSON(ctx, "POST", path, rawJSON, idempotencyKey, true, false, true)
	if err != nil {
		return protocol.InventoryIngestResponse{}, err
	}
	var out protocol.InventoryIngestResponse
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return protocol.InventoryIngestResponse{}, err
	}
	return out, nil
}

// FetchConfig retrieves the signed agent configuration with ETag / If-None-Match caching.
// Returns (envelope, true, nil) on 200 OK or (zero, false, nil) on 304 Not Modified.
func (c *Client) FetchConfig(ctx context.Context) (protocol.SignedAgentConfigEnvelope, bool, error) {
	respBytes, status, err := c.doJSON(ctx, "GET", "/agent/v1/config", nil, "", false, true, true)
	if err != nil {
		return protocol.SignedAgentConfigEnvelope{}, false, err
	}
	if status == 304 {
		return protocol.SignedAgentConfigEnvelope{}, false, nil
	}
	var out protocol.SignedAgentConfigEnvelope
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return protocol.SignedAgentConfigEnvelope{}, false, err
	}
	return out, true, nil
}

// FetchUpdateManifest polls GET /agent/v1/update-manifest with ETag caching.
func (c *Client) FetchUpdateManifest(ctx context.Context, osFamily, arch string) (protocol.UpdateManifestPollResponse, bool, error) {
	path := "/agent/v1/update-manifest?os=" + osFamily + "&arch=" + arch
	respBytes, status, err := c.doJSON(ctx, "GET", path, nil, "", false, true, true)
	if err != nil {
		return protocol.UpdateManifestPollResponse{}, false, err
	}
	if status == 304 {
		return protocol.UpdateManifestPollResponse{}, false, nil
	}
	var out protocol.UpdateManifestPollResponse
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return protocol.UpdateManifestPollResponse{}, false, err
	}
	return out, true, nil
}
