package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// ============================================================================
// HEALTH HANDLER TESTS
// ============================================================================

func TestHandleHealth(t *testing.T) {
	app := &App{}

	req := httptest.NewRequest("GET", "/health", nil)
	rr := httptest.NewRecorder()

	app.handleHealth(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp["status"] != "healthy" {
		t.Errorf("Expected status 'healthy', got %v", resp["status"])
	}

	if resp["service"] != "go-app" {
		t.Errorf("Expected service 'go-app', got %v", resp["service"])
	}

	if _, ok := resp["timestamp"]; !ok {
		t.Error("Expected timestamp in response")
	}
}

func TestHandleHealth_ContentType(t *testing.T) {
	app := &App{}

	req := httptest.NewRequest("GET", "/health", nil)
	rr := httptest.NewRecorder()

	app.handleHealth(rr, req)

	contentType := rr.Header().Get("Content-Type")
	if contentType != "application/json" {
		t.Errorf("Expected Content-Type 'application/json', got '%s'", contentType)
	}
}

// ============================================================================
// RADIUS PARSING TESTS
// ============================================================================

func TestParseGroupsFromClass(t *testing.T) {
	tests := []struct {
		name     string
		class    string
		expected []string
	}{
		{
			name:     "Standard format",
			class:    "user=admin;role=netadmin;groups=NetworkAdmins,Operators;source=okta",
			expected: []string{"NetworkAdmins", "Operators"},
		},
		{
			name:     "Single group",
			class:    "user=test;groups=Developers;source=okta",
			expected: []string{"Developers"},
		},
		{
			name:     "No groups",
			class:    "user=test;role=readonly;source=okta",
			expected: nil,
		},
		{
			name:     "Empty string",
			class:    "",
			expected: nil,
		},
		{
			name:     "Groups at start",
			class:    "groups=Admin,User;other=value",
			expected: []string{"Admin", "User"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseGroupsFromClass(tt.class)

			if len(result) != len(tt.expected) {
				t.Errorf("Expected %d groups, got %d", len(tt.expected), len(result))
				return
			}

			for i, g := range result {
				if g != tt.expected[i] {
					t.Errorf("Expected group[%d]='%s', got '%s'", i, tt.expected[i], g)
				}
			}
		})
	}
}

func TestSplitString(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		sep      string
		expected []string
	}{
		{
			name:     "Semicolon separator",
			input:    "a;b;c",
			sep:      ";",
			expected: []string{"a", "b", "c"},
		},
		{
			name:     "Comma separator",
			input:    "one,two,three",
			sep:      ",",
			expected: []string{"one", "two", "three"},
		},
		{
			name:     "No separator found",
			input:    "noseparator",
			sep:      ";",
			expected: []string{"noseparator"},
		},
		{
			name:     "Empty string",
			input:    "",
			sep:      ";",
			expected: nil,
		},
		{
			name:     "Multiple char separator",
			input:    "a::b::c",
			sep:      "::",
			expected: []string{"a", "b", "c"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := splitString(tt.input, tt.sep)

			if len(result) != len(tt.expected) {
				t.Errorf("Expected %d parts, got %d: %v", len(tt.expected), len(result), result)
				return
			}

			for i, p := range result {
				if p != tt.expected[i] {
					t.Errorf("Expected part[%d]='%s', got '%s'", i, tt.expected[i], p)
				}
			}
		})
	}
}

// ============================================================================
// AUTH RESULT TESTS
// ============================================================================

func TestAuthResult_Defaults(t *testing.T) {
	result := &AuthResult{}

	if result.Success {
		t.Error("Expected Success to be false by default")
	}

	if result.Message != "" {
		t.Error("Expected Message to be empty by default")
	}

	if result.FilterID != "" {
		t.Error("Expected FilterID to be empty by default")
	}
}

// ============================================================================
// BENCHMARK TESTS
// ============================================================================

func BenchmarkParseGroupsFromClass(b *testing.B) {
	class := "user=admin;role=netadmin;groups=NetworkAdmins,Operators,Developers;source=okta"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parseGroupsFromClass(class)
	}
}

func BenchmarkSplitString(b *testing.B) {
	input := "a;b;c;d;e;f;g;h;i;j"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		splitString(input, ";")
	}
}

