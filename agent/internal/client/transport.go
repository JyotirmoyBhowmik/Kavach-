package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	agentcrypto "github.com/jyotirmoyb/kavach/agent/internal/crypto"
	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

const maxResponseBytes = 4 * 1024 * 1024

// AuthMaterial holds dynamic mTLS certificate + Ed25519 PoP signing keys used by Client.
type AuthMaterial struct {
	AgentID    string
	TenantID   string
	CertPEM    []byte
	KeyPEM     []byte
	CAPEM      []byte
	PoPPrivKey ed25519.PrivateKey
	PoPKID     string
}

// Client is an outbound-only HTTPS TLS 1.3 client for /agent/v1/*.
type Client struct {
	mu           sync.RWMutex
	baseURL      string
	httpClient   *http.Client
	proxyURL     string
	caBundlePath string
	spkiPins     map[string]struct{}
	auth         *AuthMaterial
	lastETag     string
}

// NewClient constructs a hardened outbound-only HTTP client enforcing TLS 1.3.
func NewClient(baseURL, proxyURL, caBundlePath string, spkiPins []string) (*Client, error) {
	c := &Client{
		baseURL:      strings.TrimRight(baseURL, "/"),
		proxyURL:     proxyURL,
		caBundlePath: caBundlePath,
		spkiPins:     make(map[string]struct{}),
	}
	for _, p := range spkiPins {
		cleaned := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(p)), "sha256:")
		if cleaned != "" {
			c.spkiPins[cleaned] = struct{}{}
		}
	}
	if err := c.rebuildTransport(); err != nil {
		return nil, err
	}
	return c, nil
}

// SetAuth updates client mTLS cert + PoP key and rebuilds the TLS transport atomically.
func (c *Client) SetAuth(auth *AuthMaterial) error {
	c.mu.Lock()
	c.auth = auth
	c.mu.Unlock()
	return c.rebuildTransport()
}

func (c *Client) rebuildTransport() error {
	c.mu.RLock()
	auth := c.auth
	c.mu.RUnlock()

	rootPool, err := x509.SystemCertPool()
	if err != nil || rootPool == nil {
		rootPool = x509.NewCertPool()
	}
	if c.caBundlePath != "" {
		raw, readErr := os.ReadFile(c.caBundlePath)
		if readErr != nil {
			return fmt.Errorf("read ca_bundle_path: %w", readErr)
		}
		if !rootPool.AppendCertsFromPEM(raw) {
			return fmt.Errorf("no valid certs in ca_bundle_path %q", c.caBundlePath)
		}
	}
	if auth != nil && len(auth.CAPEM) > 0 {
		rootPool.AppendCertsFromPEM(auth.CAPEM)
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    rootPool,
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256,
			tls.TLS_AES_128_GCM_SHA256,
		},
	}
	if auth != nil && len(auth.CertPEM) > 0 && len(auth.KeyPEM) > 0 {
		pair, keyErr := tls.X509KeyPair(auth.CertPEM, auth.KeyPEM)
		if keyErr != nil {
			return fmt.Errorf("load client mtls keypair: %w", keyErr)
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
	}

	if len(c.spkiPins) > 0 {
		pins := c.spkiPins
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			for _, chain := range verifiedChains {
				for _, cert := range chain {
					sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
					if _, ok := pins[hex.EncodeToString(sum[:])]; ok {
						return nil
					}
				}
			}
			return fmt.Errorf("server SPKI pin verification failed")
		}
	}

	proxyFn := http.ProxyFromEnvironment
	if c.proxyURL != "" {
		parsedProxy, parseErr := url.Parse(c.proxyURL)
		if parseErr != nil {
			return parseErr
		}
		proxyFn = http.ProxyURL(parsedProxy)
	}

	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		Proxy:                 proxyFn,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
	}

	c.mu.Lock()
	c.httpClient = &http.Client{
		Transport: tr,
		Timeout:   45 * time.Second,
	}
	c.mu.Unlock()
	return nil
}

func (c *Client) doJSON(
	ctx context.Context,
	method string,
	path string,
	rawBody []byte,
	idempotencyKey string,
	compress bool,
	useETag bool,
	requireAuth bool,
) ([]byte, int, error) {
	c.mu.RLock()
	hc := c.httpClient
	auth := c.auth
	etag := c.lastETag
	c.mu.RUnlock()

	var wireBody io.Reader
	var contentEncoding string
	if len(rawBody) > 0 {
		if compress {
			var gzBuf bytes.Buffer
			gw := gzip.NewWriter(&gzBuf)
			if _, err := gw.Write(rawBody); err != nil {
				return nil, 0, err
			}
			if err := gw.Close(); err != nil {
				return nil, 0, err
			}
			wireBody = bytes.NewReader(gzBuf.Bytes())
			contentEncoding = "gzip"
		} else {
			wireBody = bytes.NewReader(rawBody)
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, wireBody)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kavach-agent/"+protocol.AgentVersion)
	if len(rawBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if contentEncoding != "" {
		req.Header.Set("Content-Encoding", contentEncoding)
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	if useETag && etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	if requireAuth && auth != nil {
		req.Header.Set("X-Kavach-Agent-Id", auth.AgentID)
		if auth.PoPPrivKey != nil {
			popToken, sigErr := agentcrypto.SignAgentPoPJWT(
				auth.PoPPrivKey,
				auth.PoPKID,
				auth.AgentID,
				auth.TenantID,
				method,
				path,
				rawBody,
				time.Now().UTC(),
			)
			if sigErr != nil {
				return nil, 0, sigErr
			}
			req.Header.Set("Authorization", "Bearer "+popToken)
		}
	}

	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, resp.StatusCode, err
	}

	if useETag && resp.StatusCode == http.StatusOK {
		if newETag := resp.Header.Get("ETag"); newETag != "" {
			c.mu.Lock()
			c.lastETag = newETag
			c.mu.Unlock()
		}
	}

	if resp.StatusCode == http.StatusNotModified {
		return nil, resp.StatusCode, nil
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var pd protocol.ProblemDetails
		_ = json.Unmarshal(respBytes, &pd)
		if pd.Code == "" {
			pd.Code = fmt.Sprintf("HTTP_%d", resp.StatusCode)
		}
		if pd.Detail == "" {
			pd.Detail = http.StatusText(resp.StatusCode)
		}
		return nil, resp.StatusCode, &APIError{
			StatusCode: resp.StatusCode,
			Code:       pd.Code,
			Detail:     pd.Detail,
			RequestID:  pd.RequestID,
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
		}
	}
	return respBytes, resp.StatusCode, nil
}
