// Integration tests for the complete authentication flow
// These tests require all services to be running via docker-compose
package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"
)

// ============================================================================
// TEST CONFIGURATION
// ============================================================================

var (
	mockOktaURL   = getEnvOrDefault("MOCK_OKTA_URL", "http://localhost:8081")
	aaaProxyURL   = getEnvOrDefault("AAA_PROXY_URL", "http://localhost:8080")
	goAppURL      = getEnvOrDefault("GO_APP_URL", "http://localhost:8082")
)

func getEnvOrDefault(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

// ============================================================================
// HEALTH CHECK TESTS
// ============================================================================

func TestMockOktaHealth(t *testing.T) {
	resp, err := http.Get(mockOktaURL + "/health")
	if err != nil {
		t.Skipf("Mock Okta not running: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Health check returned %d, want 200", resp.StatusCode)
	}

	var health map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&health)
	
	if health["status"] != "healthy" {
		t.Errorf("Health status = %v, want 'healthy'", health["status"])
	}
}

func TestAAAProxyHealth(t *testing.T) {
	resp, err := http.Get(aaaProxyURL + "/health")
	if err != nil {
		t.Skipf("AAA Proxy not running: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Health check returned %d, want 200", resp.StatusCode)
	}
}

func TestGoAppHealth(t *testing.T) {
	resp, err := http.Get(goAppURL + "/health")
	if err != nil {
		t.Skipf("Go App not running: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Health check returned %d, want 200", resp.StatusCode)
	}
}

// ============================================================================
// MOCK OKTA AUTHENTICATION TESTS
// ============================================================================

func TestMockOktaAuthn_Success(t *testing.T) {
	reqBody := map[string]string{
		"username": "admin@example.com",
		"password": "SecureAdmin123!",
	}
	body, _ := json.Marshal(reqBody)

	resp, err := http.Post(mockOktaURL+"/api/v1/authn", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Skipf("Mock Okta not running: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Auth returned %d, want 200", resp.StatusCode)
	}

	var authnResp map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&authnResp)

	if authnResp["status"] != "SUCCESS" {
		t.Errorf("Auth status = %v, want SUCCESS", authnResp["status"])
	}
	if authnResp["sessionToken"] == nil {
		t.Error("Expected sessionToken in response")
	}
}

func TestMockOktaAuthn_InvalidPassword(t *testing.T) {
	reqBody := map[string]string{
		"username": "admin@example.com",
		"password": "wrongpassword",
	}
	body, _ := json.Marshal(reqBody)

	resp, err := http.Post(mockOktaURL+"/api/v1/authn", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Skipf("Mock Okta not running: %v", err)
	}
	defer resp.Body.Close()

	var authnResp map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&authnResp)

	if authnResp["errorCode"] == nil {
		t.Error("Expected error code for invalid password")
	}
}

func TestMockOktaAuthn_SuspendedUser(t *testing.T) {
	reqBody := map[string]string{
		"username": "suspended@example.com",
		"password": "Suspended123!",
	}
	body, _ := json.Marshal(reqBody)

	resp, err := http.Post(mockOktaURL+"/api/v1/authn", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Skipf("Mock Okta not running: %v", err)
	}
	defer resp.Body.Close()

	var authnResp map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&authnResp)

	if authnResp["errorCode"] == nil {
		t.Error("Expected error for suspended user")
	}
}

// ============================================================================
// AAA PROXY RADIUS AUTH TESTS
// ============================================================================

func TestAAAProxyRadiusAuth_Success(t *testing.T) {
	reqBody := map[string]string{
		"username": "admin@example.com",
		"password": "SecureAdmin123!",
		"nas_ip":   "10.0.1.1",
	}
	body, _ := json.Marshal(reqBody)

	resp, err := http.Post(aaaProxyURL+"/radius/auth", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Skipf("AAA Proxy not running: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		t.Errorf("Auth returned %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var radiusResp map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&radiusResp)

	if radiusResp["result"] != "ok" {
		t.Errorf("RADIUS result = %v, want 'ok'", radiusResp["result"])
	}

	// Check reply attributes
	reply, ok := radiusResp["reply"].(map[string]interface{})
	if !ok {
		t.Fatal("Expected reply attributes in response")
	}

	if reply["Filter-Id"] == nil {
		t.Error("Expected Filter-Id in reply")
	}
}

func TestAAAProxyRadiusAuth_InvalidCredentials(t *testing.T) {
	reqBody := map[string]string{
		"username": "admin@example.com",
		"password": "wrongpassword",
		"nas_ip":   "10.0.1.1",
	}
	body, _ := json.Marshal(reqBody)

	resp, err := http.Post(aaaProxyURL+"/radius/auth", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Skipf("AAA Proxy not running: %v", err)
	}
	defer resp.Body.Close()

	var radiusResp map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&radiusResp)

	if radiusResp["result"] != "reject" {
		t.Errorf("RADIUS result = %v, want 'reject'", radiusResp["result"])
	}
}

func TestAAAProxyRadiusAuth_SecurityHeaders(t *testing.T) {
	reqBody := map[string]string{
		"username": "admin@example.com",
		"password": "SecureAdmin123!",
	}
	body, _ := json.Marshal(reqBody)

	resp, err := http.Post(aaaProxyURL+"/radius/auth", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Skipf("AAA Proxy not running: %v", err)
	}
	defer resp.Body.Close()

	// Check security headers
	expectedHeaders := []string{
		"X-Content-Type-Options",
		"X-Frame-Options",
		"X-Request-ID",
	}

	for _, header := range expectedHeaders {
		if resp.Header.Get(header) == "" {
			t.Errorf("Missing security header: %s", header)
		}
	}
}

// ============================================================================
// RATE LIMITING TESTS
// ============================================================================

func TestAAAProxyRateLimiting(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping rate limit test in short mode")
	}

	reqBody := map[string]string{
		"username": "admin@example.com",
		"password": "SecureAdmin123!",
	}
	body, _ := json.Marshal(reqBody)

	// Send many requests quickly
	rateLimitHit := false
	for i := 0; i < 200; i++ {
		resp, err := http.Post(aaaProxyURL+"/radius/auth", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Skipf("AAA Proxy not running: %v", err)
		}
		resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests {
			rateLimitHit = true
			break
		}
	}

	if !rateLimitHit {
		t.Log("Rate limiting not triggered (may be configured higher)")
	}
}

// ============================================================================
// END-TO-END TESTS
// ============================================================================

func TestE2E_FullAuthenticationFlow(t *testing.T) {
	// This test validates the complete flow from AAA Proxy -> Mock Okta -> Response

	testCases := []struct {
		name     string
		username string
		password string
		wantOK   bool
	}{
		{"Admin User", "admin@example.com", "SecureAdmin123!", true},
		{"Operator User", "operator@example.com", "SecureOps456!", true},
		{"Developer User", "developer@example.com", "SecureDev789!", true},
		{"Wrong Password", "admin@example.com", "wrongpassword", false},
		{"Non-existent User", "nobody@example.com", "password", false},
		{"Suspended User", "suspended@example.com", "Suspended123!", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			reqBody := map[string]string{
				"username": tc.username,
				"password": tc.password,
				"nas_ip":   "10.0.1.1",
			}
			body, _ := json.Marshal(reqBody)

			resp, err := http.Post(aaaProxyURL+"/radius/auth", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Skipf("AAA Proxy not running: %v", err)
			}
			defer resp.Body.Close()

			var radiusResp map[string]interface{}
			json.NewDecoder(resp.Body).Decode(&radiusResp)

			gotOK := radiusResp["result"] == "ok"
			if gotOK != tc.wantOK {
				t.Errorf("Auth result = %v, want success=%v", radiusResp["result"], tc.wantOK)
			}
		})
	}
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

func waitForService(url string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url + "/health")
		if err == nil && resp.StatusCode == http.StatusOK {
			resp.Body.Close()
			return nil
		}
		if resp != nil {
			resp.Body.Close()
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("service at %s not ready after %v", url, timeout)
}

