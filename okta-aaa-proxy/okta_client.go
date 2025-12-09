package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ============================================================================
// OKTA CLIENT - Communicates with Okta (or Mock Okta) APIs
// ============================================================================
// Security Configuration:
// - TLS 1.2 minimum (Okta requirement)
// - Certificate verification enabled by default
// - Configurable CA certificate pool for self-signed certs
// ============================================================================

type OktaClient struct {
	baseURL    string
	mgmtToken  string
	httpClient *http.Client
	transport  *http.Transport
}

// OktaAuthnRequest represents the Okta Authentication API request
type OktaAuthnRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// OktaAuthnResponse represents the Okta Authentication API response
type OktaAuthnResponse struct {
	Status       string                 `json:"status"`
	SessionToken string                 `json:"sessionToken,omitempty"`
	ExpiresAt    string                 `json:"expiresAt,omitempty"`
	Embedded     map[string]interface{} `json:"_embedded,omitempty"`
	ErrorCode    string                 `json:"errorCode,omitempty"`
	ErrorSummary string                 `json:"errorSummary,omitempty"`
}

// OktaUser represents a user from the Okta API
type OktaUser struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Profile struct {
		Login     string `json:"login"`
		Email     string `json:"email"`
		FirstName string `json:"firstName"`
		LastName  string `json:"lastName"`
	} `json:"profile"`
}

// OktaGroup represents a group from the Okta API
type OktaGroup struct {
	ID      string `json:"id"`
	Profile struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	} `json:"profile"`
}

// NewOktaClient creates a new Okta API client with secure defaults
func NewOktaClient(baseURL, mgmtToken string, timeout time.Duration) *OktaClient {
	transport := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100,
		IdleConnTimeout:     90 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS13,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			},
		},
	}

	return &OktaClient{
		baseURL:   baseURL,
		mgmtToken: mgmtToken,
		transport: transport,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
		},
	}
}

// ConfigureTLS configures the TLS settings for the HTTP client
// This is used to set custom CA certificates for self-signed certs in POC
func (c *OktaClient) ConfigureTLS(caCertPool *x509.CertPool, skipVerify bool) {
	if c.transport.TLSClientConfig == nil {
		c.transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}

	if caCertPool != nil {
		c.transport.TLSClientConfig.RootCAs = caCertPool
	}

	// WARNING: Only set InsecureSkipVerify=true for POC with self-signed certs
	// In production, this MUST be false
	c.transport.TLSClientConfig.InsecureSkipVerify = skipVerify
}

// Authenticate validates credentials against Okta Authentication API
func (c *OktaClient) Authenticate(username, password string) (*OktaAuthnResponse, error) {
	body, err := json.Marshal(OktaAuthnRequest{
		Username: username,
		Password: password,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	req, err := http.NewRequest("POST", c.baseURL+"/api/v1/authn", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	// Note: /api/v1/authn does NOT require the management token - it's for end-user auth

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	// Read response body
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	var authnResp OktaAuthnResponse
	if err := json.Unmarshal(respBody, &authnResp); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	return &authnResp, nil
}

// GetUserGroups fetches groups for a user (requires Management API token)
func (c *OktaClient) GetUserGroups(userID string) ([]OktaGroup, error) {
	if c.mgmtToken == "" {
		return nil, fmt.Errorf("management token not configured")
	}

	req, err := http.NewRequest("GET", c.baseURL+"/api/v1/users/"+userID+"/groups", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "SSWS "+c.mgmtToken)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API returned status %d", resp.StatusCode)
	}

	var groups []OktaGroup
	if err := json.NewDecoder(resp.Body).Decode(&groups); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	return groups, nil
}

// GetUser fetches user details by ID or login
func (c *OktaClient) GetUser(userIDOrLogin string) (*OktaUser, error) {
	if c.mgmtToken == "" {
		return nil, fmt.Errorf("management token not configured")
	}

	req, err := http.NewRequest("GET", c.baseURL+"/api/v1/users/"+userIDOrLogin, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "SSWS "+c.mgmtToken)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API returned status %d", resp.StatusCode)
	}

	var user OktaUser
	if err := json.NewDecoder(resp.Body).Decode(&user); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	return &user, nil
}
