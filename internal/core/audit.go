package core

import (
	"encoding/json"
	"fmt"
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
	PeerUID   *int   `json:"peer_uid,omitempty"`
}

// IntPtr returns a pointer to v (used so UID 0 is preserved in audit JSON).
func IntPtr(v int) *int { return &v }

// AuditLogger appends JSONL events to a 0600 file.
type AuditLogger struct {
	path       string
	mu         sync.Mutex
	warnedOnce sync.Once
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

	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		a.warnOnce(err)
		return
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		a.warnOnce(err)
		return
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		a.warnOnce(err)
	}
}

func (a *AuditLogger) warnOnce(err error) {
	a.warnedOnce.Do(func() {
		_, _ = fmt.Fprintf(os.Stderr, "gws-guard: audit log write failed (%s): %v\n", a.path, err)
	})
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
		if burst < 1 {
			burst = 1
		}
		if perMinute >= 6 && burst < 3 {
			burst = 3
		}
		if int(perMinute) > 0 && burst > int(perMinute) {
			burst = int(perMinute)
		}
		lim = rate.NewLimiter(rate.Limit(perMinute/60.0), burst)
		rl.limiters[key] = lim
	}
	rl.mu.Unlock()
	return lim.Allow()
}
