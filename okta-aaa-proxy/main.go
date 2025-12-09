// Okta AAA Proxy - Bridges FreeRADIUS to Okta (or Mock Okta) via REST API
// ============================================================================
// This is the core authentication service that FreeRADIUS calls via rlm_rest
// Security Configuration:
// - TLS 1.2 minimum (RFC 8446 compliant)
// - Strong cipher suites only
// - Port 8443/TCP for HTTPS
// - Connects to Okta via HTTPS (TLS 1.2+)
// ============================================================================
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// ============================================================================
// CONFIGURATION
// ============================================================================

type Config struct {
	ListenAddr       string
	HTTPFallbackAddr string
	OktaOrgURL       string
	OktaMgmtToken    string // Optional: for Management API (group lookups)
	TLSEnabled       bool
	TLSCertFile      string
	TLSKeyFile       string
	TLSCAFile        string
	TLSMinVersion    string
	TLSSkipVerify    bool
	RequestTimeout   time.Duration
	ShutdownTimeout  time.Duration
	RateLimitEnabled bool
	RateLimitRPS     int
}

func loadConfig() *Config {
	cfg := &Config{
		ListenAddr:       getEnv("LISTEN_ADDR", ":8443"),
		HTTPFallbackAddr: getEnv("HTTP_FALLBACK_ADDR", ":8080"),
		OktaOrgURL:       getEnv("OKTA_ORG_URL", "https://mock-okta:443"),
		OktaMgmtToken:    os.Getenv("OKTA_MGMT_TOKEN"),
		TLSEnabled:       getEnv("TLS_ENABLED", "true") == "true",
		TLSCertFile:      getEnv("TLS_CERT_FILE", "/certs/server/aaa-proxy.crt"),
		TLSKeyFile:       getEnv("TLS_KEY_FILE", "/certs/server/aaa-proxy.key"),
		TLSCAFile:        getEnv("TLS_CA_FILE", "/certs/ca/ca.crt"),
		TLSMinVersion:    getEnv("TLS_MIN_VERSION", "1.2"),
		TLSSkipVerify:    getEnv("TLS_SKIP_VERIFY", "false") == "true",
		RequestTimeout:   parseDuration(getEnv("REQUEST_TIMEOUT", "10s")),
		ShutdownTimeout:  parseDuration(getEnv("SHUTDOWN_TIMEOUT", "30s")),
		RateLimitEnabled: getEnv("RATE_LIMIT_ENABLED", "true") == "true",
		RateLimitRPS:     parseInt(getEnv("RATE_LIMIT_RPS", "100")),
	}

	if cfg.OktaOrgURL == "" {
		log.Fatal("FATAL: OKTA_ORG_URL environment variable is required")
	}

	return cfg
}

// getTLSMinVersion returns the TLS version constant based on config
func getTLSMinVersion(version string) uint16 {
	switch version {
	case "1.3":
		return tls.VersionTLS13
	case "1.2":
		return tls.VersionTLS12
	default:
		return tls.VersionTLS12 // Default to TLS 1.2 minimum
	}
}

// loadCACert loads the CA certificate for client verification
func loadCACert(caFile string) (*x509.CertPool, error) {
	caCert, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}
	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("failed to parse CA certificate")
	}
	return caCertPool, nil
}

func getEnv(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

func parseDuration(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 10 * time.Second
	}
	return d
}

func parseInt(s string) int {
	var n int
	_, _ = fmt.Sscanf(s, "%d", &n)
	if n <= 0 {
		return 100
	}
	return n
}

// ============================================================================
// MAIN
// ============================================================================

func main() {
	cfg := loadConfig()

	// Initialize services with TLS-aware HTTP client
	oktaClient := NewOktaClient(cfg.OktaOrgURL, cfg.OktaMgmtToken, cfg.RequestTimeout)

	// Configure TLS for outbound connections to Okta
	if cfg.TLSEnabled && cfg.TLSCAFile != "" {
		caCertPool, err := loadCACert(cfg.TLSCAFile)
		if err != nil {
			log.Printf("⚠️  Warning: Could not load CA cert: %v (using system CA pool)", err)
		} else {
			oktaClient.ConfigureTLS(caCertPool, cfg.TLSSkipVerify)
		}
	}

	authHandler := NewAuthHandler(oktaClient)

	// Setup routes
	mux := http.NewServeMux()
	mux.HandleFunc("/radius/auth", authHandler.HandleRadiusAuth)
	mux.HandleFunc("/health", handleHealth)
	mux.HandleFunc("/ready", handleReady)
	mux.HandleFunc("/metrics", handleMetrics)

	// Apply middleware (order matters - outermost first)
	var handler http.Handler = mux
	handler = SecurityHeadersMiddleware(handler)
	handler = RequestIDMiddleware(handler)
	handler = loggingMiddleware(handler)
	handler = recoveryMiddleware(handler)
	if cfg.RateLimitEnabled {
		handler = rateLimitMiddleware(handler, cfg.RateLimitRPS)
	}

	// Create server with security settings
	server := &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// TLS configuration with RFC-compliant settings
	if cfg.TLSEnabled {
		tlsConfig := &tls.Config{
			MinVersion:       getTLSMinVersion(cfg.TLSMinVersion),
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
			CipherSuites: []uint16{
				// TLS 1.3 uses its own cipher suites automatically
				// TLS 1.2 cipher suites (strong only, per BCP 195)
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			},
		}

		// Load CA for client certificate verification (optional mTLS)
		if cfg.TLSCAFile != "" {
			caCertPool, err := loadCACert(cfg.TLSCAFile)
			if err != nil {
				log.Printf("⚠️  Warning: Could not load CA for client verification: %v", err)
			} else {
				tlsConfig.ClientCAs = caCertPool
				// Optional: Enable mTLS by setting ClientAuth
				// tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
			}
		}

		server.TLSConfig = tlsConfig
	}

	// Start HTTP fallback server for health checks (optional)
	if cfg.TLSEnabled && cfg.HTTPFallbackAddr != "" {
		go func() {
			log.Printf("📡 HTTP fallback server on %s (health checks only)", cfg.HTTPFallbackAddr)
			httpMux := http.NewServeMux()
			httpMux.HandleFunc("/health", handleHealth)
			httpMux.HandleFunc("/ready", handleReady)
			if err := http.ListenAndServe(cfg.HTTPFallbackAddr, httpMux); err != nil {
				log.Printf("HTTP fallback server error: %v", err)
			}
		}()
	}

	// Start server in goroutine
	go func() {
		log.Printf("🚀 Okta AAA Proxy starting on %s", cfg.ListenAddr)
		log.Printf("📡 Okta endpoint: %s", cfg.OktaOrgURL)
		log.Printf("🔒 TLS enabled: %v (min version: TLS %s)", cfg.TLSEnabled, cfg.TLSMinVersion)

		var err error
		if cfg.TLSEnabled {
			log.Printf("🔐 TLS Certificate: %s", cfg.TLSCertFile)
			err = server.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			log.Printf("⚠️  WARNING: Running in HTTP mode (insecure) - for testing only!")
			err = server.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	// Graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down server...")

	ctx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Fatalf("Server forced to shutdown: %v", err)
	}
	log.Println("Server exited gracefully")
}
