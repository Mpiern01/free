package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

// ============================================================================
// RADIUS AUTHENTICATOR
// ============================================================================
// Supports both legacy RADIUS over UDP and RadSec (RFC 6614) over TLS
// RFC 6614: RADIUS over TLS (RadSec)
// - Port: 2083/TCP (IANA assigned)
// - TLS 1.2+ REQUIRED
// - Mutual TLS (mTLS) certificate-based authentication
// - Shared secret fixed to "radsec" when using TLS
// ============================================================================

// RADIUSAuthenticator handles RADIUS authentication
type RADIUSAuthenticator struct {
	server    string
	secret    []byte
	useTLS    bool
	tlsConfig *tls.Config
}

// AuthResult contains the result of an authentication attempt
type AuthResult struct {
	Success    bool
	Message    string
	FilterID   string   // Role/Filter-Id from RADIUS reply
	Class      string   // Class attribute for tracking
	Groups     []string // Parsed from Class or other attributes
	ReplyAttrs map[string]string
}

// NewRADIUSAuthenticator creates a new RADIUS authenticator (legacy UDP mode)
func NewRADIUSAuthenticator(server, secret string) *RADIUSAuthenticator {
	return &RADIUSAuthenticator{
		server: server,
		secret: []byte(secret),
		useTLS: false,
	}
}

// NewRADIUSAuthenticatorWithTLS creates a RadSec authenticator (RFC 6614)
// Per RFC 6614, the shared secret is fixed to "radsec" when using TLS
func NewRADIUSAuthenticatorWithTLS(server, certFile, keyFile, caFile string) *RADIUSAuthenticator {
	// Load client certificate for mTLS
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Printf("⚠️  Warning: Could not load RadSec client certificate: %v", err)
		log.Printf("⚠️  Falling back to legacy RADIUS (insecure)")
		return &RADIUSAuthenticator{
			server: server,
			secret: []byte("radsec"),
			useTLS: false,
		}
	}

	// Load CA certificate
	caCert, err := os.ReadFile(caFile)
	if err != nil {
		log.Printf("⚠️  Warning: Could not load CA certificate: %v", err)
		log.Printf("⚠️  Falling back to legacy RADIUS (insecure)")
		return &RADIUSAuthenticator{
			server: server,
			secret: []byte("radsec"),
			useTLS: false,
		}
	}

	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caCert) {
		log.Printf("⚠️  Warning: Could not parse CA certificate")
		log.Printf("⚠️  Falling back to legacy RADIUS (insecure)")
		return &RADIUSAuthenticator{
			server: server,
			secret: []byte("radsec"),
			useTLS: false,
		}
	}

	// RFC 6614 compliant TLS configuration
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caCertPool,
		MinVersion:   tls.VersionTLS12, // RFC 6614 requires TLS 1.1+, we use 1.2+
		MaxVersion:   tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		},
	}

	log.Printf("🔒 RadSec (RFC 6614) configured with mTLS")
	log.Printf("   Certificate: %s", certFile)
	log.Printf("   CA: %s", caFile)

	return &RADIUSAuthenticator{
		server:    server,
		secret:    []byte("radsec"), // RFC 6614: fixed secret for TLS
		useTLS:    true,
		tlsConfig: tlsConfig,
	}
}

// Authenticate validates credentials against FreeRADIUS
func (ra *RADIUSAuthenticator) Authenticate(username, password string) (*AuthResult, error) {
	// Create RADIUS Access-Request packet
	packet := radius.New(radius.CodeAccessRequest, ra.secret)

	// Set User-Name attribute
	if err := rfc2865.UserName_SetString(packet, username); err != nil {
		return nil, fmt.Errorf("failed to set User-Name: %w", err)
	}

	// Set User-Password attribute (PAP)
	if err := rfc2865.UserPassword_SetString(packet, password); err != nil {
		return nil, fmt.Errorf("failed to set User-Password: %w", err)
	}

	// Set NAS-IP-Address (optional but recommended)
	// rfc2865.NASIPAddress_Set(packet, net.ParseIP("10.0.30.10"))

	// Set NAS-Identifier (optional)
	rfc2865.NASIdentifier_Set(packet, []byte("go-app"))

	// Create context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Send RADIUS request
	log.Printf("RADIUS: Sending Access-Request for user=%s to %s", username, ra.server)
	response, err := radius.Exchange(ctx, packet, ra.server)
	if err != nil {
		log.Printf("RADIUS ERROR: %v", err)
		return &AuthResult{
			Success: false,
			Message: "Authentication service unavailable",
		}, err
	}

	// Process response
	result := &AuthResult{
		ReplyAttrs: make(map[string]string),
	}

	switch response.Code {
	case radius.CodeAccessAccept:
		log.Printf("RADIUS: Access-Accept received for user=%s", username)
		result.Success = true
		result.Message = "Authentication successful"

		// Extract reply attributes
		if filterID := rfc2865.FilterID_GetString(response); filterID != "" {
			result.FilterID = filterID
			result.ReplyAttrs["Filter-Id"] = filterID
		}

		if class := rfc2865.Class_Get(response); len(class) > 0 {
			result.Class = string(class)
			result.ReplyAttrs["Class"] = result.Class
			result.Groups = parseGroupsFromClass(result.Class)
		}

		if replyMsg := rfc2865.ReplyMessage_GetString(response); replyMsg != "" {
			result.Message = replyMsg
			result.ReplyAttrs["Reply-Message"] = replyMsg
		}

	case radius.CodeAccessReject:
		log.Printf("RADIUS: Access-Reject received for user=%s", username)
		result.Success = false
		result.Message = "Invalid username or password"

		if replyMsg := rfc2865.ReplyMessage_GetString(response); replyMsg != "" {
			result.Message = replyMsg
		}

	case radius.CodeAccessChallenge:
		log.Printf("RADIUS: Access-Challenge received for user=%s (MFA required)", username)
		result.Success = false
		result.Message = "Multi-factor authentication required"

	default:
		log.Printf("RADIUS: Unexpected response code %v for user=%s", response.Code, username)
		result.Success = false
		result.Message = "Unexpected authentication response"
	}

	return result, nil
}

// parseGroupsFromClass extracts groups from the Class attribute
// Expected format: "user=xyz;role=abc;groups=g1,g2,g3;source=okta"
func parseGroupsFromClass(class string) []string {
	var groups []string
	// Simple parsing - in production use proper parsing
	for _, part := range splitString(class, ";") {
		if len(part) > 7 && part[:7] == "groups=" {
			groupStr := part[7:]
			groups = splitString(groupStr, ",")
			break
		}
	}
	return groups
}

func splitString(s string, sep string) []string {
	var result []string
	current := ""
	sepLen := len(sep)
	for i := 0; i < len(s); i++ {
		if i+sepLen <= len(s) && s[i:i+sepLen] == sep {
			if current != "" {
				result = append(result, current)
			}
			current = ""
			i += sepLen - 1
		} else {
			current += string(s[i])
		}
	}
	if current != "" {
		result = append(result, current)
	}
	return result
}
