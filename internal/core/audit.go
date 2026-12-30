package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// AuditEvent is a strictly metadata-only audit entry (never contains raw email
// bodies, search queries, draft contents, or recipient addresses).
type AuditEvent struct {
	Timestamp string `json:"ts"`
	Service   string `json:"service"`
	Account   string `json:"account"`
	Tool      string `json:"tool"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason,omitempty"`
	Count     int    `json:"count,omitempty"`
	Blocked   int    `json:"blocked,omitempty"`
	PeerUID   int    `json:"peer_uid,omitempty"`
}

// AuditLogger appends JSONL events to a 0600 file.
type AuditLogger struct {
	path string
	mu   sync.Mutex
}

func NewAuditLogger(path string) *AuditLogger {
	return &AuditLogger{path: path}
}

func (a *AuditLogger) Log(ev AuditEvent) {
	if a == nil || a.path == "" {
		return
	}
	ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	_ = os.MkdirAll(filepath.Dir(a.path), 0o700)
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

// RateLimiter tracks per-key token buckets (e.g. "gmail:personal:search").
type RateLimiter struct {
	mu       sync.Mutex
	limiters map[string]*rate.Limiter
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{limiters: make(map[string]*rate.Limiter)}
}

func (rl *RateLimiter) Allow(key string, perMinute float64) bool {
	if perMinute <= 0 {
		return true
	}
	rl.mu.Lock()
	lim, ok := rl.limiters[key]
	if !ok {
		burst := int(perMinute / 2)
		if burst < 3 {
			burst = 3
		}
		lim = rate.NewLimiter(rate.Limit(perMinute/60.0), burst)
		rl.limiters[key] = lim
	}
	rl.mu.Unlock()
	return lim.Allow()
}
