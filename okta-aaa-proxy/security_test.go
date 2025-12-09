package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// ============================================================================
// USERNAME VALIDATION TESTS
// ============================================================================

func TestValidateUsername_Valid(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"admin@example.com", "admin@example.com"},
		{"USER@EXAMPLE.COM", "user@example.com"}, // Should lowercase
		{"  user@test.org  ", "user@test.org"},   // Should trim
		{"user.name@sub.domain.com", "user.name@sub.domain.com"},
		{"user+tag@example.com", "user+tag@example.com"},
	}

	for _, tt := range tests {
		result, err := ValidateUsername(tt.input)
		if err != nil {
			t.Errorf("ValidateUsername(%q) unexpected error: %v", tt.input, err)
		}
		if result != tt.expected {
			t.Errorf("ValidateUsername(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

func TestValidateUsername_Invalid(t *testing.T) {
	tests := []string{
		"",
		"   ",
		"notanemail",
		"@example.com",
		"user@",
		"user@.com",
		"user@example",
		"<script>alert(1)</script>@example.com",
	}

	for _, input := range tests {
		_, err := ValidateUsername(input)
		if err == nil {
			t.Errorf("ValidateUsername(%q) expected error, got nil", input)
		}
	}
}

func TestValidateUsername_TooLong(t *testing.T) {
	// Create a username longer than MaxUsernameLength
	longUsername := make([]byte, MaxUsernameLength+10)
	for i := range longUsername {
		longUsername[i] = 'a'
	}

	_, err := ValidateUsername(string(longUsername) + "@example.com")
	if err == nil {
		t.Error("ValidateUsername with too long input expected error")
	}
}

// ============================================================================
// PASSWORD VALIDATION TESTS
// ============================================================================

func TestValidatePassword_Valid(t *testing.T) {
	tests := []string{
		"password123",
		"SecureP@ssw0rd!",
		"a", // Minimum length is 1
	}

	for _, input := range tests {
		err := ValidatePassword(input)
		if err != nil {
			t.Errorf("ValidatePassword(%q) unexpected error: %v", input, err)
		}
	}
}

func TestValidatePassword_Invalid(t *testing.T) {
	err := ValidatePassword("")
	if err == nil {
		t.Error("ValidatePassword with empty string expected error")
	}
}

func TestValidatePassword_TooLong(t *testing.T) {
	longPassword := make([]byte, MaxPasswordLength+10)
	for i := range longPassword {
		longPassword[i] = 'x'
	}

	err := ValidatePassword(string(longPassword))
	if err == nil {
		t.Error("ValidatePassword with too long input expected error")
	}
}

// ============================================================================
// IP ADDRESS VALIDATION TESTS
// ============================================================================

func TestValidateIPAddress_Valid(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"192.168.1.1", "192.168.1.1"},
		{"10.0.0.1", "10.0.0.1"},
		{"  172.16.0.1  ", "172.16.0.1"},
		{"", ""}, // Empty is valid (optional field)
	}

	for _, tt := range tests {
		result, err := ValidateIPAddress(tt.input)
		if err != nil {
			t.Errorf("ValidateIPAddress(%q) unexpected error: %v", tt.input, err)
		}
		if result != tt.expected {
			t.Errorf("ValidateIPAddress(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

func TestValidateIPAddress_Invalid(t *testing.T) {
	tests := []string{
		"notanip",
		"256.1.1.1",
		"1.2.3.4.5",
		"<script>",
	}

	for _, input := range tests {
		_, err := ValidateIPAddress(input)
		if err == nil {
			t.Errorf("ValidateIPAddress(%q) expected error, got nil", input)
		}
	}
}

// ============================================================================
// BRUTE FORCE PROTECTION TESTS
// ============================================================================

func TestBruteForceProtection_NotLockedInitially(t *testing.T) {
	bf := &BruteForceProtection{
		attempts: make(map[string]*FailedAttempt),
	}

	if bf.CheckLocked("newuser@example.com") {
		t.Error("New user should not be locked")
	}
}

func TestBruteForceProtection_LocksAfterMaxAttempts(t *testing.T) {
	bf := &BruteForceProtection{
		attempts: make(map[string]*FailedAttempt),
	}

	key := "testuser@example.com"

	// Record failures up to the limit
	for i := 0; i < MaxFailedAttempts; i++ {
		bf.RecordFailure(key)
	}

	if !bf.CheckLocked(key) {
		t.Error("User should be locked after max failed attempts")
	}
}

func TestBruteForceProtection_SuccessClearsAttempts(t *testing.T) {
	bf := &BruteForceProtection{
		attempts: make(map[string]*FailedAttempt),
	}

	key := "testuser@example.com"

	// Record some failures
	bf.RecordFailure(key)
	bf.RecordFailure(key)

	// Successful login should clear
	bf.RecordSuccess(key)

	// Should not be locked
	if bf.CheckLocked(key) {
		t.Error("User should not be locked after successful login")
	}
}

// ============================================================================
// SECURITY HEADERS MIDDLEWARE TESTS
// ============================================================================

func TestSecurityHeadersMiddleware(t *testing.T) {
	handler := SecurityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	expectedHeaders := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"X-XSS-Protection":       "1; mode=block",
		"Cache-Control":          "no-store, no-cache, must-revalidate, private",
		"Pragma":                 "no-cache",
	}

	for header, expected := range expectedHeaders {
		if got := rr.Header().Get(header); got != expected {
			t.Errorf("Header %s = %q, want %q", header, got, expected)
		}
	}
}

// ============================================================================
// REQUEST ID MIDDLEWARE TESTS
// ============================================================================

func TestRequestIDMiddleware_GeneratesID(t *testing.T) {
	handler := RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	requestID := rr.Header().Get("X-Request-ID")
	if requestID == "" {
		t.Error("Expected X-Request-ID header to be set")
	}
	if len(requestID) != 16 { // 8 bytes = 16 hex chars
		t.Errorf("Expected 16 char request ID, got %d", len(requestID))
	}
}

func TestRequestIDMiddleware_PreservesExistingID(t *testing.T) {
	handler := RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("X-Request-ID", "existing-id-12345")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	requestID := rr.Header().Get("X-Request-ID")
	if requestID != "existing-id-12345" {
		t.Errorf("Expected existing request ID to be preserved, got %s", requestID)
	}
}

// ============================================================================
// GENERATE REQUEST ID TESTS
// ============================================================================

func TestGenerateRequestID_Unique(t *testing.T) {
	ids := make(map[string]bool)

	for i := 0; i < 1000; i++ {
		id := GenerateRequestID()
		if ids[id] {
			t.Error("Generated duplicate request ID")
		}
		ids[id] = true
	}
}

// ============================================================================
// BENCHMARK TESTS
// ============================================================================

func BenchmarkValidateUsername(b *testing.B) {
	for i := 0; i < b.N; i++ {
		ValidateUsername("user@example.com")
	}
}

func BenchmarkBruteForceCheck(b *testing.B) {
	bf := &BruteForceProtection{
		attempts: make(map[string]*FailedAttempt),
	}

	for i := 0; i < b.N; i++ {
		bf.CheckLocked("user@example.com")
	}
}
