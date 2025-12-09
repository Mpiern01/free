// Mock Okta Server - Simulates Okta Authentication API for POC testing
// This replaces the real Okta SaaS for local development and testing
// ============================================================================
// Security Configuration (per Okta requirements):
// - TLS 1.2 minimum (Okta deprecated TLS 1.0/1.1)
// - HTTPS on port 443
// - Strong cipher suites only
// Reference: https://developer.okta.com/docs/reference/tls/
// ============================================================================
package main

import (
	"context"
	"crypto/tls"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// ============================================================================
// DATA STRUCTURES
// ============================================================================

// User represents a mock user in the system
type User struct {
	ID           string   `json:"id"`
	Login        string   `json:"login"`
	Email        string   `json:"email"`
	FirstName    string   `json:"firstName"`
	LastName     string   `json:"lastName"`
	Status       string   `json:"status"` // ACTIVE, STAGED, PROVISIONED, SUSPENDED, DEPROVISIONED
	PasswordHash string   `json:"-"`      // Stored as plaintext for POC (use bcrypt in production)
	Groups       []string `json:"groups"`
	MFAEnabled   bool     `json:"mfaEnabled"`
	Created      time.Time
	LastLogin    time.Time
}

// Group represents an Okta group
type Group struct {
	ID          string `json:"id"`
	Name        string `json:"profile.name"`
	Description string `json:"profile.description"`
}

// AuthnRequest represents the Okta /api/v1/authn request
type AuthnRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// AuthnResponse represents the Okta /api/v1/authn response
type AuthnResponse struct {
	Status       string                 `json:"status"`
	SessionToken string                 `json:"sessionToken,omitempty"`
	ExpiresAt    string                 `json:"expiresAt,omitempty"`
	Embedded     map[string]interface{} `json:"_embedded,omitempty"`
	ErrorCode    string                 `json:"errorCode,omitempty"`
	ErrorSummary string                 `json:"errorSummary,omitempty"`
	ErrorCauses  []ErrorCause           `json:"errorCauses,omitempty"`
}

// ErrorCause provides detailed error information
type ErrorCause struct {
	ErrorSummary string `json:"errorSummary"`
}

// ============================================================================
// MOCK DATABASE
// ============================================================================

type MockDatabase struct {
	sync.RWMutex
	Users  map[string]*User  // keyed by login
	Groups map[string]*Group // keyed by group ID
}

var db = &MockDatabase{
	Users:  make(map[string]*User),
	Groups: make(map[string]*Group),
}

// InitializeMockData creates default users and groups for testing
func InitializeMockData() {
	db.Lock()
	defer db.Unlock()

	// Create default groups
	db.Groups["grp001"] = &Group{ID: "grp001", Name: "NetAdmins", Description: "Network Administrators - Full access"}
	db.Groups["grp002"] = &Group{ID: "grp002", Name: "ReadOnlyOps", Description: "Read-only Operations"}
	db.Groups["grp003"] = &Group{ID: "grp003", Name: "SecurityTeam", Description: "Security Team - Audit access"}
	db.Groups["grp004"] = &Group{ID: "grp004", Name: "NOC", Description: "Network Operations Center"}
	db.Groups["grp005"] = &Group{ID: "grp005", Name: "Developers", Description: "Development Team"}

	// Create default test users with various roles
	db.Users["admin@example.com"] = &User{
		ID: "usr001", Login: "admin@example.com", Email: "admin@example.com",
		FirstName: "Admin", LastName: "User", Status: "ACTIVE",
		PasswordHash: "SecureAdmin123!", Groups: []string{"NetAdmins", "SecurityTeam"},
		MFAEnabled: false, Created: time.Now(),
	}
	db.Users["operator@example.com"] = &User{
		ID: "usr002", Login: "operator@example.com", Email: "operator@example.com",
		FirstName: "Operator", LastName: "User", Status: "ACTIVE",
		PasswordHash: "SecureOps456!", Groups: []string{"ReadOnlyOps", "NOC"},
		MFAEnabled: false, Created: time.Now(),
	}
	db.Users["developer@example.com"] = &User{
		ID: "usr003", Login: "developer@example.com", Email: "developer@example.com",
		FirstName: "Dev", LastName: "User", Status: "ACTIVE",
		PasswordHash: "SecureDev789!", Groups: []string{"Developers"},
		MFAEnabled: false, Created: time.Now(),
	}
	db.Users["mfa_user@example.com"] = &User{
		ID: "usr004", Login: "mfa_user@example.com", Email: "mfa_user@example.com",
		FirstName: "MFA", LastName: "User", Status: "ACTIVE",
		PasswordHash: "SecureMFA123!", Groups: []string{"SecurityTeam"},
		MFAEnabled: true, Created: time.Now(),
	}
	db.Users["suspended@example.com"] = &User{
		ID: "usr005", Login: "suspended@example.com", Email: "suspended@example.com",
		FirstName: "Suspended", LastName: "User", Status: "SUSPENDED",
		PasswordHash: "Suspended123!", Groups: []string{},
		MFAEnabled: false, Created: time.Now(),
	}

	log.Println("Mock database initialized with test users and groups")
}

// ============================================================================
// TLS CONFIGURATION
// Per Okta requirements: TLS 1.2 minimum, strong cipher suites
// ============================================================================

func getTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
		CipherSuites: []uint16{
			// TLS 1.3 cipher suites (automatically used when TLS 1.3)
			// TLS 1.2 cipher suites (strong only)
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
}

func main() {
	InitializeMockData()

	mux := http.NewServeMux()

	// Okta Authentication API endpoints
	mux.HandleFunc("/api/v1/authn", handleAuthn)

	// Okta Users API endpoints (Management API)
	mux.HandleFunc("/api/v1/users/", handleUsers)
	mux.HandleFunc("/api/v1/users", handleUsersList)

	// Okta Groups API endpoints
	mux.HandleFunc("/api/v1/groups/", handleGroups)
	mux.HandleFunc("/api/v1/groups", handleGroupsList)

	// Health check
	mux.HandleFunc("/health", handleHealth)
	mux.HandleFunc("/api/v1/health", handleHealth)

	// Admin endpoints for POC management
	mux.HandleFunc("/admin/users", handleAdminUsers)
	mux.HandleFunc("/admin/reset", handleAdminReset)

	// Configuration
	tlsEnabled := os.Getenv("TLS_ENABLED") == "true"
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":443"
	}
	httpFallbackAddr := os.Getenv("HTTP_FALLBACK_ADDR")
	if httpFallbackAddr == "" {
		httpFallbackAddr = ":8081"
	}

	// Create server with security settings
	handler := logMiddleware(mux)

	if tlsEnabled {
		certFile := os.Getenv("TLS_CERT_FILE")
		keyFile := os.Getenv("TLS_KEY_FILE")

		if certFile == "" || keyFile == "" {
			log.Fatal("TLS_CERT_FILE and TLS_KEY_FILE must be set when TLS_ENABLED=true")
		}

		server := &http.Server{
			Addr:         addr,
			Handler:      handler,
			TLSConfig:    getTLSConfig(),
			ReadTimeout:  15 * time.Second,
			WriteTimeout: 15 * time.Second,
			IdleTimeout:  60 * time.Second,
		}

		// Start HTTP fallback server for health checks (optional)
		go func() {
			log.Printf("📡 HTTP fallback server on %s (health checks only)", httpFallbackAddr)
			httpMux := http.NewServeMux()
			httpMux.HandleFunc("/health", handleHealth)
			if err := http.ListenAndServe(httpFallbackAddr, httpMux); err != nil {
				log.Printf("HTTP fallback server error: %v", err)
			}
		}()

		// Start HTTPS server
		go func() {
			log.Printf("🔐 Mock Okta Server starting on %s (HTTPS/TLS 1.2+)", addr)
			log.Printf("📋 Default users: admin@example.com, operator@example.com, developer@example.com")
			log.Printf("🔑 Passwords: SecureAdmin123!, SecureOps456!, SecureDev789!")
			log.Printf("🔒 TLS Certificate: %s", certFile)

			if err := server.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
				log.Fatalf("HTTPS server error: %v", err)
			}
		}()

		// Graceful shutdown
		quit := make(chan os.Signal, 1)
		signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
		<-quit
		log.Println("Shutting down server...")

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if err := server.Shutdown(ctx); err != nil {
			log.Fatalf("Server forced to shutdown: %v", err)
		}
		log.Println("Server exited gracefully")
	} else {
		// HTTP mode (for local testing only)
		log.Printf("⚠️  WARNING: Running in HTTP mode (insecure) - for testing only!")
		log.Printf("🔐 Mock Okta Server starting on %s (HTTP)", addr)
		log.Printf("📋 Default users: admin@example.com, operator@example.com, developer@example.com")
		log.Printf("🔑 Passwords: SecureAdmin123!, SecureOps456!, SecureDev789!")

		if err := http.ListenAndServe(addr, handler); err != nil {
			log.Fatalf("Server failed: %v", err)
		}
	}
}
