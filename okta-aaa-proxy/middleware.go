package main

import (
	"encoding/json"
	"log"
	"net/http"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// MIDDLEWARE
// ============================================================================

// loggingMiddleware logs all HTTP requests
func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		log.Printf("→ %s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)
		next.ServeHTTP(w, r)
		log.Printf("← %s %s completed in %v", r.Method, r.URL.Path, time.Since(start))
	})
}

// recoveryMiddleware recovers from panics and returns a 500 error
func recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				log.Printf("PANIC: %v\n%s", err, debug.Stack())
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// rateLimitMiddleware implements a simple token bucket rate limiter
func rateLimitMiddleware(next http.Handler, rps int) http.Handler {
	limiter := newRateLimiter(rps)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !limiter.Allow() {
			log.Printf("RATE LIMIT: Request rejected from %s", r.RemoteAddr)
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ============================================================================
// RATE LIMITER
// ============================================================================

type rateLimiter struct {
	tokens     int64
	maxTokens  int64
	refillRate int64 // tokens per second
	lastRefill int64 // unix nano
	mu         sync.Mutex
}

func newRateLimiter(rps int) *rateLimiter {
	return &rateLimiter{
		tokens:     int64(rps),
		maxTokens:  int64(rps),
		refillRate: int64(rps),
		lastRefill: time.Now().UnixNano(),
	}
}

func (rl *rateLimiter) Allow() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now().UnixNano()
	elapsed := now - rl.lastRefill
	tokensToAdd := elapsed * rl.refillRate / int64(time.Second)

	if tokensToAdd > 0 {
		rl.tokens = min(rl.tokens+tokensToAdd, rl.maxTokens)
		rl.lastRefill = now
	}

	if rl.tokens > 0 {
		rl.tokens--
		return true
	}
	return false
}

func min(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// ============================================================================
// HEALTH & METRICS HANDLERS
// ============================================================================

var (
	requestCount uint64
	successCount uint64
	failureCount uint64
	startTime    = time.Now()
)

func handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSONResponse(w, http.StatusOK, map[string]interface{}{
		"status":    "healthy",
		"service":   "okta-aaa-proxy",
		"timestamp": time.Now().Format(time.RFC3339),
		"uptime":    time.Since(startTime).String(),
	})
}

func handleReady(w http.ResponseWriter, r *http.Request) {
	// TODO: Add actual readiness checks (Okta connectivity, etc.)
	writeJSONResponse(w, http.StatusOK, map[string]interface{}{
		"ready": true,
	})
}

func handleMetrics(w http.ResponseWriter, r *http.Request) {
	writeJSONResponse(w, http.StatusOK, map[string]interface{}{
		"requests_total": atomic.LoadUint64(&requestCount),
		"success_total":  atomic.LoadUint64(&successCount),
		"failure_total":  atomic.LoadUint64(&failureCount),
		"uptime_seconds": time.Since(startTime).Seconds(),
	})
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

func writeJSONResponse(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("ERROR: Failed to encode response: %v", err)
	}
}
