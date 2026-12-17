package client

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// APIError represents an RFC 9457 ProblemDetails error from the Kavach server.
type APIError struct {
	StatusCode int
	Code       string
	Detail     string
	RequestID  string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	return "api error " + strconv.Itoa(e.StatusCode) + " (" + e.Code + "): " + e.Detail
}

// IsRevoked reports whether the server permanently revoked this agent credential.
func IsRevoked(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusUnauthorized && apiErr.Code == "AGENT_REVOKED"
	}
	return false
}

// IsDeltaBaseMismatch reports HTTP 409 AGENT_DELTA_BASE_MISMATCH requiring full snapshot resync.
func IsDeltaBaseMismatch(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusConflict && apiErr.Code == "AGENT_DELTA_BASE_MISMATCH"
	}
	return false
}

// IsRetryable determines whether an error warrants backoff retry vs immediate drop/halt.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		if apiErr.StatusCode == http.StatusTooManyRequests || apiErr.StatusCode >= 500 {
			return true
		}
		// 400, 401, 403, 409, 413, 422 are non-retryable.
		return false
	}
	return true
}

// FullJitterBackoff computes rand_uniform(0, min(900s, 2s * 2^attempt)) honoring Retry-After when larger.
func FullJitterBackoff(attempt int, retryAfter time.Duration) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 10 {
		attempt = 10
	}
	capDur := 900 * time.Second
	maxDur := (2 * time.Second) << attempt
	if maxDur > capDur {
		maxDur = capDur
	}
	delay := cryptoRandDuration(maxDur)
	if retryAfter > delay {
		return retryAfter
	}
	return delay
}

// ApplyJitter adds symmetric +/- jitterPct% randomness to an interval.
func ApplyJitter(base time.Duration, jitterPct int) time.Duration {
	if jitterPct <= 0 || base <= 0 {
		return base
	}
	if jitterPct > 30 {
		jitterPct = 30
	}
	span := (base * time.Duration(jitterPct)) / 100
	delta := cryptoRandDuration(2*span) - span
	out := base + delta
	if out < time.Second {
		return time.Second
	}
	return out
}

func cryptoRandDuration(maxDur time.Duration) time.Duration {
	if maxDur <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return maxDur / 2
	}
	n := binary.LittleEndian.Uint64(b[:]) % uint64(maxDur)
	return time.Duration(n)
}

func parseRetryAfter(val string) time.Duration {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return 0
	}
	if secs, err := strconv.Atoi(trimmed); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(trimmed); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}
