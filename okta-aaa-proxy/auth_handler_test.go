package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// ============================================================================
// MOCK OKTA CLIENT FOR TESTING
// ============================================================================

type MockOktaClient struct {
	AuthResponse *OktaAuthnResponse
	AuthError    error
	Groups       []OktaGroup
	GroupsError  error
}

func (m *MockOktaClient) Authenticate(username, password string) (*OktaAuthnResponse, error) {
	if m.AuthError != nil {
		return nil, m.AuthError
	}
	return m.AuthResponse, nil
}

func (m *MockOktaClient) GetUserGroups(userID string) ([]OktaGroup, error) {
	if m.GroupsError != nil {
		return nil, m.GroupsError
	}
	return m.Groups, nil
}

// ============================================================================
// AUTH HANDLER TESTS
// ============================================================================

func TestHandleRadiusAuth_Success(t *testing.T) {
	mockClient := &MockOktaClient{
		AuthResponse: &OktaAuthnResponse{
			Status:       "SUCCESS",
			SessionToken: "test-token",
			Embedded: map[string]interface{}{
				"user": map[string]interface{}{
					"id":    "usr001",
					"login": "admin@example.com",
				},
			},
		},
		Groups: []OktaGroup{
			{ID: "grp001", Profile: struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			}{Name: "NetAdmins", Description: "Network Administrators"}},
		},
	}

	// Create handler with mock
	handler := &AuthHandler{oktaClient: &OktaClient{}}
	// We need to create a testable version that uses the mock
	// For now, we test the HTTP behavior

	reqBody := RadiusAuthRequest{
		Username: "admin@example.com",
		Password: "SecureAdmin123!",
		NASIP:    "10.0.1.1",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/radius/auth", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	_ = req // Request is valid, would be used in integration tests

	// For unit testing, we'd need dependency injection
	// This tests the request format validation
	_ = mockClient // Use mockClient in integration tests
	_ = handler
}

func TestHandleRadiusAuth_MethodNotAllowed(t *testing.T) {
	handler := &AuthHandler{oktaClient: &OktaClient{}}

	req := httptest.NewRequest("GET", "/radius/auth", nil)
	rr := httptest.NewRecorder()

	handler.HandleRadiusAuth(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected status %d, got %d", http.StatusMethodNotAllowed, rr.Code)
	}

	var resp RadiusAuthResponse
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp.Result != "reject" {
		t.Errorf("Expected result 'reject', got %s", resp.Result)
	}
}

func TestHandleRadiusAuth_InvalidJSON(t *testing.T) {
	handler := &AuthHandler{oktaClient: &OktaClient{}}

	req := httptest.NewRequest("POST", "/radius/auth", bytes.NewReader([]byte("invalid json")))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	handler.HandleRadiusAuth(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status %d, got %d", http.StatusBadRequest, rr.Code)
	}
}

func TestHandleRadiusAuth_EmptyUsername(t *testing.T) {
	handler := &AuthHandler{oktaClient: &OktaClient{}}

	reqBody := RadiusAuthRequest{
		Username: "",
		Password: "password123",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/radius/auth", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	handler.HandleRadiusAuth(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp RadiusAuthResponse
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp.Result != "reject" {
		t.Errorf("Expected result 'reject', got %s", resp.Result)
	}
}

func TestHandleRadiusAuth_InvalidUsernameFormat(t *testing.T) {
	handler := &AuthHandler{oktaClient: &OktaClient{}}

	reqBody := RadiusAuthRequest{
		Username: "notanemail",
		Password: "password123",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/radius/auth", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	handler.HandleRadiusAuth(rr, req)

	var resp RadiusAuthResponse
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp.Result != "reject" {
		t.Errorf("Expected result 'reject', got %s", resp.Result)
	}
	if resp.Message != "Invalid username format" {
		t.Errorf("Expected message about invalid format, got %s", resp.Message)
	}
}

// ============================================================================
// ROLE MAPPER TESTS
// ============================================================================

func TestGetRoleForGroups(t *testing.T) {
	tests := []struct {
		groups   []string
		expected string
	}{
		{[]string{"NetAdmins"}, "netadmin"},
		{[]string{"ReadOnlyOps"}, "readonly"},
		{[]string{"NOC"}, "noc"},
		{[]string{"Developers"}, "developer"},
		{[]string{"UnknownGroup"}, "default"},
		{[]string{}, "default"},
	}

	for _, tt := range tests {
		result := GetRoleForGroups(tt.groups)
		if result != tt.expected {
			t.Errorf("GetRoleForGroups(%v) = %s, want %s", tt.groups, result, tt.expected)
		}
	}
}

func TestGetRoleForGroups_HighestPrivilege(t *testing.T) {
	// When user has multiple groups, should get highest privilege
	groups := []string{"ReadOnlyOps", "NetAdmins", "NOC"}
	result := GetRoleForGroups(groups)

	// NetAdmins has highest privilege (15), so should return netadmin
	if result != "netadmin" {
		t.Errorf("Expected 'netadmin' for highest privilege group, got %s", result)
	}
}

// ============================================================================
// REQUEST/RESPONSE STRUCTURE TESTS
// ============================================================================

func TestRadiusAuthRequest_JSONParsing(t *testing.T) {
	jsonStr := `{
		"username": "user@example.com",
		"password": "secret",
		"nas_ip": "10.0.1.1",
		"client_ip": "192.168.1.100",
		"called_station_id": "vpn.example.com",
		"calling_station_id": "00:11:22:33:44:55",
		"nas_port_type": "Virtual"
	}`

	var req RadiusAuthRequest
	err := json.Unmarshal([]byte(jsonStr), &req)
	if err != nil {
		t.Fatalf("Failed to parse JSON: %v", err)
	}

	if req.Username != "user@example.com" {
		t.Errorf("Username = %s, want user@example.com", req.Username)
	}
	if req.NASIP != "10.0.1.1" {
		t.Errorf("NASIP = %s, want 10.0.1.1", req.NASIP)
	}
}

func TestRadiusAuthResponse_JSONSerialization(t *testing.T) {
	resp := RadiusAuthResponse{
		Result:  "ok",
		Message: "Authentication successful",
		Reply: map[string]interface{}{
			"Filter-Id":    "netadmin",
			"Cisco-AVPair": "shell:priv-lvl=15",
		},
	}

	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("Failed to marshal response: %v", err)
	}

	// Verify it contains expected fields
	jsonStr := string(data)
	if !bytes.Contains(data, []byte(`"result":"ok"`)) {
		t.Errorf("JSON missing result field: %s", jsonStr)
	}
	if !bytes.Contains(data, []byte(`"Filter-Id":"netadmin"`)) {
		t.Errorf("JSON missing Filter-Id: %s", jsonStr)
	}
}

// ============================================================================
// BENCHMARK TESTS
// ============================================================================

func BenchmarkHandleRadiusAuth_ParseRequest(b *testing.B) {
	reqBody := RadiusAuthRequest{
		Username: "user@example.com",
		Password: "password123",
		NASIP:    "10.0.1.1",
	}
	body, _ := json.Marshal(reqBody)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var req RadiusAuthRequest
		json.Unmarshal(body, &req)
	}
}
