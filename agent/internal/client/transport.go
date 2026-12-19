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
	etags        map[string]string
}

// NewClient constructs a hardened outbound-only HTTP client enforcing TLS 1.3.
func NewClient(baseURL, proxyURL, caBundlePath string, spkiPins []string) (*Client, error) {
	c := &Client{
		baseURL:      strings.TrimRight(baseURL, "/"),
		proxyURL:     proxyURL,
		caBundlePath: caBundlePath,
		spkiPins:     make(map[string]struct{}),
		etags:        make(map[string]string),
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
	etagKey := path
	if idx := strings.Index(etagKey, "?"); idx != -1 {
		etagKey = etagKey[:idx]
	}

	c.mu.RLock()
	hc := c.httpClient
	auth := c.auth
	etag := c.etags[etagKey]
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
				etagKey,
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
			if c.etags == nil {
				c.etags = make(map[string]string)
			}
			c.etags[etagKey] = newETag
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

// DownloadArtifact streams an external release artifact over TLS 1.3 (or test HTTP) with size limit enforcement.
func (c *Client) DownloadArtifact(ctx context.Context, downloadURL string, allowInsecureDev bool, maxBytes int64, dst io.Writer) (int64, string, error) {
	parsed, err := url.Parse(downloadURL)
	if err != nil || parsed.Host == "" {
		return 0, "", fmt.Errorf("invalid download URL %q", downloadURL)
	}
	if strings.ToLower(parsed.Scheme) != "https" && !allowInsecureDev {
		return 0, "", fmt.Errorf("release download URL must use https://")
	}

	// Build a dedicated downloader client that does NOT attach agent PoP/mTLS secrets to external CDN hosts
	// and blocks downgrades to non-HTTPS during HTTP redirects.
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13},
		Proxy:           http.ProxyFromEnvironment,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if c.proxyURL != "" {
		if pu, perr := url.Parse(c.proxyURL); perr == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	dlClient := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects downloading release artifact")
			}
			if strings.ToLower(req.URL.Scheme) != "https" && !allowInsecureDev {
				return fmt.Errorf("redirect to non-https scheme %q blocked", req.URL.Scheme)
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "kavach-agent-updater/"+protocol.AgentVersion)

	resp, err := dlClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, "", fmt.Errorf("download failed with HTTP %d", resp.StatusCode)
	}

	h := sha256.New()
	mw := io.MultiWriter(dst, h)
	n, err := io.Copy(mw, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return n, "", err
	}
	if n > maxBytes {
		return n, "", fmt.Errorf("downloaded artifact exceeds allowed size ceiling %d bytes", maxBytes)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
