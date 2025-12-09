// Security module for Okta AAA Proxy
// Implements security best practices including input validation, sanitization,
// secure headers, and audit logging
package main

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// SECURITY CONSTANTS
// ============================================================================

const (
	// Maximum lengths for input validation
	MaxUsernameLength = 256
	MaxPasswordLength = 128
	MaxNASIPLength    = 45 // IPv6 max length
	MaxClientIPLength = 45

	// Brute force protection
	MaxFailedAttempts   = 5
	LockoutDuration     = 15 * time.Minute
	AttemptWindowPeriod = 5 * time.Minute
)

// Email/username validation regex (RFC 5322 simplified)
var usernameRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

// IP address validation regex
var ipv4Regex = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}$`)
var ipv6Regex = regexp.MustCompile(`^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$`)

// ============================================================================
// BRUTE FORCE PROTECTION
// ============================================================================

type FailedAttempt struct {
	Count     int
	FirstTime time.Time
	LastTime  time.Time
	Locked    bool
	LockUntil time.Time
}

type BruteForceProtection struct {
	mu       sync.RWMutex
	attempts map[string]*FailedAttempt // keyed by username or IP
}

var bruteForce = &BruteForceProtection{
	attempts: make(map[string]*FailedAttempt),
}

// CheckLocked returns true if the user/IP is locked out
func (bf *BruteForceProtection) CheckLocked(key string) bool {
	bf.mu.RLock()
	defer bf.mu.RUnlock()

	attempt, exists := bf.attempts[key]
	if !exists {
		return false
	}

	if attempt.Locked && time.Now().Before(attempt.LockUntil) {
		return true
	}
	return false
}

// RecordFailure records a failed authentication attempt
func (bf *BruteForceProtection) RecordFailure(key string) {
	bf.mu.Lock()
	defer bf.mu.Unlock()

	now := time.Now()
	attempt, exists := bf.attempts[key]

	if !exists {
		bf.attempts[key] = &FailedAttempt{
			Count:     1,
			FirstTime: now,
			LastTime:  now,
		}
		return
	}

	// Reset if window has passed
	if now.Sub(attempt.FirstTime) > AttemptWindowPeriod {
		attempt.Count = 1
		attempt.FirstTime = now
		attempt.LastTime = now
		attempt.Locked = false
		return
	}

	attempt.Count++
	attempt.LastTime = now

	// Lock if too many attempts
	if attempt.Count >= MaxFailedAttempts {
		attempt.Locked = true
		attempt.LockUntil = now.Add(LockoutDuration)
		log.Printf("SECURITY: Account/IP locked: %s until %v", key, attempt.LockUntil)
	}
}

// RecordSuccess clears failed attempts on successful auth
func (bf *BruteForceProtection) RecordSuccess(key string) {
	bf.mu.Lock()
	defer bf.mu.Unlock()
	delete(bf.attempts, key)
}

// ============================================================================
// INPUT VALIDATION & SANITIZATION
// ============================================================================

// ValidationError represents a validation failure
type ValidationError struct {
	Field   string
	Message string
}

func (e ValidationError) Error() string {
	return e.Field + ": " + e.Message
}

// ValidateUsername validates and sanitizes username input
func ValidateUsername(username string) (string, error) {
	// Trim whitespace
	username = strings.TrimSpace(username)

	// Check length
	if len(username) == 0 {
		return "", ValidationError{Field: "username", Message: "cannot be empty"}
	}
	if len(username) > MaxUsernameLength {
		return "", ValidationError{Field: "username", Message: "exceeds maximum length"}
	}

	// Convert to lowercase for consistency
	username = strings.ToLower(username)

	// Validate format (email-like)
	if !usernameRegex.MatchString(username) {
		return "", ValidationError{Field: "username", Message: "invalid format"}
	}

	return username, nil
}

// ValidatePassword validates password input (does NOT log passwords)
func ValidatePassword(password string) error {
	if len(password) == 0 {
		return ValidationError{Field: "password", Message: "cannot be empty"}
	}
	if len(password) > MaxPasswordLength {
		return ValidationError{Field: "password", Message: "exceeds maximum length"}
	}
	return nil
}

// ValidateIPAddress validates IP address format
func ValidateIPAddress(ip string) (string, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return "", nil // Optional field
	}
	if len(ip) > MaxNASIPLength {
		return "", ValidationError{Field: "ip", Message: "exceeds maximum length"}
	}
	if !ipv4Regex.MatchString(ip) && !ipv6Regex.MatchString(ip) {
		return "", ValidationError{Field: "ip", Message: "invalid IP format"}
	}
	return ip, nil
}

// ============================================================================
// SECURITY HEADERS MIDDLEWARE
// ============================================================================

// SecurityHeadersMiddleware adds security headers to all responses
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Prevent MIME type sniffing
		w.Header().Set("X-Content-Type-Options", "nosniff")

		// Prevent clickjacking
		w.Header().Set("X-Frame-Options", "DENY")

		// XSS Protection (legacy browsers)
		w.Header().Set("X-XSS-Protection", "1; mode=block")

		// Content Security Policy
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")

		// Referrer Policy
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")

		// Cache control for sensitive data
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")

		// HSTS (only in production with TLS)
		// w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

		next.ServeHTTP(w, r)
	})
}

// ============================================================================
// REQUEST ID FOR TRACING
// ============================================================================

// GenerateRequestID creates a unique request ID for tracing
func GenerateRequestID() string {
	bytes := make([]byte, 8)
	rand.Read(bytes)
	return hex.EncodeToString(bytes)
}

// RequestIDMiddleware adds a request ID to each request
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := r.Header.Get("X-Request-ID")
		if requestID == "" {
			requestID = GenerateRequestID()
		}
		w.Header().Set("X-Request-ID", requestID)
		next.ServeHTTP(w, r)
	})
}

// ============================================================================
// AUDIT LOGGING
// ============================================================================

// AuditEvent represents a security-relevant event
type AuditEvent struct {
	Timestamp   time.Time `json:"timestamp"`
	RequestID   string    `json:"request_id"`
	EventType   string    `json:"event_type"`
	Username    string    `json:"username,omitempty"`
	SourceIP    string    `json:"source_ip"`
	NASIP       string    `json:"nas_ip,omitempty"`
	Result      string    `json:"result"`
	Details     string    `json:"details,omitempty"`
}

// LogAuditEvent logs a security audit event
func LogAuditEvent(event AuditEvent) {
	// In production, send to SIEM/centralized logging
	log.Printf("AUDIT: type=%s user=%s source=%s nas=%s result=%s details=%s",
		event.EventType, event.Username, event.SourceIP, event.NASIP,
		event.Result, event.Details)
}

