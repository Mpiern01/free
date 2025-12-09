package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func init() {
	// Initialize mock data for tests
	InitializeMockData()
}

// ============================================================================
// AUTHENTICATION HANDLER TESTS
// ============================================================================

func TestHandleAuthn_ValidCredentials(t *testing.T) {
	reqBody := AuthnRequest{
		Username: "admin@example.com",
		Password: "SecureAdmin123!",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/api/v1/authn", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	handleAuthn(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}

	var resp AuthnResponse
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp.Status != "SUCCESS" {
		t.Errorf("Expected status SUCCESS, got %s", resp.Status)
	}
	if resp.SessionToken == "" {
		t.Error("Expected session token in response")
	}
}

func TestHandleAuthn_InvalidPassword(t *testing.T) {
	reqBody := AuthnRequest{
		Username: "admin@example.com",
		Password: "wrongpassword",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/api/v1/authn", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	handleAuthn(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401, got %d", rr.Code)
	}

	var resp AuthnResponse
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp.ErrorCode != "E0000004" {
		t.Errorf("Expected error code E0000004, got %s", resp.ErrorCode)
	}
}

func TestHandleAuthn_NonexistentUser(t *testing.T) {
	reqBody := AuthnRequest{
		Username: "nobody@example.com",
		Password: "password123",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/api/v1/authn", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	handleAuthn(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401, got %d", rr.Code)
	}
}

func TestHandleAuthn_SuspendedUser(t *testing.T) {
	reqBody := AuthnRequest{
		Username: "suspended@example.com",
		Password: "Suspended123!",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/api/v1/authn", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	handleAuthn(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401, got %d", rr.Code)
	}

	var resp AuthnResponse
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp.ErrorCode != "E0000007" {
		t.Errorf("Expected error code E0000007, got %s", resp.ErrorCode)
	}
}

func TestHandleAuthn_MFAUser(t *testing.T) {
	reqBody := AuthnRequest{
		Username: "mfa_user@example.com",
		Password: "SecureMFA123!",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/api/v1/authn", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	handleAuthn(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}

	var resp AuthnResponse
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp.Status != "MFA_REQUIRED" {
		t.Errorf("Expected status MFA_REQUIRED, got %s", resp.Status)
	}
}

func TestHandleAuthn_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/v1/authn", nil)
	rr := httptest.NewRecorder()

	handleAuthn(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected status 405, got %d", rr.Code)
	}
}

func TestHandleAuthn_EmptyUsername(t *testing.T) {
	reqBody := AuthnRequest{
		Username: "",
		Password: "password",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/api/v1/authn", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	handleAuthn(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400, got %d", rr.Code)
	}
}

func TestHandleAuthn_InvalidJSON(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/authn", bytes.NewReader([]byte("invalid")))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	handleAuthn(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400, got %d", rr.Code)
	}
}

// ============================================================================
// USERS API TESTS
// ============================================================================

func TestHandleUsersList(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/v1/users", nil)
	rr := httptest.NewRecorder()

	handleUsersList(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}

	var users []*User
	json.NewDecoder(rr.Body).Decode(&users)

	if len(users) == 0 {
		t.Error("Expected at least one user")
	}
}

func TestHandleUserGroups(t *testing.T) {
	// Get admin user's groups
	req := httptest.NewRequest("GET", "/api/v1/users/usr001/groups", nil)
	rr := httptest.NewRecorder()

	handleUsers(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d: %s", rr.Code, rr.Body.String())
	}
}

// ============================================================================
// HEALTH CHECK TESTS
// ============================================================================

func TestHandleHealth(t *testing.T) {
	req := httptest.NewRequest("GET", "/health", nil)
	rr := httptest.NewRecorder()

	handleHealth(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}

	var health map[string]interface{}
	json.NewDecoder(rr.Body).Decode(&health)

	if health["status"] != "healthy" {
		t.Errorf("Expected status 'healthy', got %v", health["status"])
	}
}

// ============================================================================
// ADMIN API TESTS
// ============================================================================

func TestHandleAdminUsers_List(t *testing.T) {
	req := httptest.NewRequest("GET", "/admin/users", nil)
	rr := httptest.NewRecorder()

	handleAdminUsers(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}
}

func TestHandleAdminUsers_Create(t *testing.T) {
	newUser := map[string]interface{}{
		"login":     "newuser@example.com",
		"email":     "newuser@example.com",
		"firstName": "New",
		"lastName":  "User",
		"password":  "NewUser123!",
		"groups":    []string{"Developers"},
	}
	body, _ := json.Marshal(newUser)

	req := httptest.NewRequest("POST", "/admin/users", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	handleAdminUsers(rr, req)

	if rr.Code != http.StatusCreated && rr.Code != http.StatusConflict {
		t.Errorf("Expected status 201 or 409, got %d", rr.Code)
	}
}

func TestHandleAdminReset(t *testing.T) {
	req := httptest.NewRequest("POST", "/admin/reset", nil)
	rr := httptest.NewRecorder()

	handleAdminReset(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}

	// Verify users are reset
	db.RLock()
	_, exists := db.Users["admin@example.com"]
	db.RUnlock()

	if !exists {
		t.Error("Expected admin user to exist after reset")
	}
}

// ============================================================================
// BENCHMARK TESTS
// ============================================================================

func BenchmarkHandleAuthn(b *testing.B) {
	reqBody := AuthnRequest{
		Username: "admin@example.com",
		Password: "SecureAdmin123!",
	}
	body, _ := json.Marshal(reqBody)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest("POST", "/api/v1/authn", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		handleAuthn(rr, req)
	}
}

