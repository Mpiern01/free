// Go Application - Demonstrates RADIUS authentication to Okta via FreeRADIUS
// ============================================================================
// This is a sample web application that uses RADIUS for user authentication
// Security Configuration:
// - TLS 1.2 minimum for HTTPS
// - RadSec (RFC 6614) support for secure RADIUS over TLS
// - Secure session cookies (HttpOnly, SameSite, Secure)
// ============================================================================
package main

import (
	"context"
	"crypto/tls"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gorilla/sessions"
)

// ============================================================================
// CONFIGURATION
// ============================================================================

type Config struct {
	ListenAddr    string
	TLSEnabled    bool
	TLSCertFile   string
	TLSKeyFile    string
	TLSMinVersion string
	RADIUSServer  string
	RADIUSSecret  string
	RADIUSUseTLS  bool
	RADIUSTLSCert string
	RADIUSTLSKey  string
	RADIUSTLSCa   string
	SessionSecret string
	SessionMaxAge int
}

func loadConfig() *Config {
	return &Config{
		ListenAddr:    getEnv("LISTEN_ADDR", ":443"),
		TLSEnabled:    getEnv("TLS_ENABLED", "true") == "true",
		TLSCertFile:   getEnv("TLS_CERT_FILE", "/certs/server/go-app.crt"),
		TLSKeyFile:    getEnv("TLS_KEY_FILE", "/certs/server/go-app.key"),
		TLSMinVersion: getEnv("TLS_MIN_VERSION", "1.2"),
		// RadSec configuration (RFC 6614)
		RADIUSUseTLS:  getEnv("RADIUS_USE_TLS", "true") == "true",
		RADIUSServer:  getEnv("RADIUS_SERVER", "freeradius:2083"),
		RADIUSTLSCert: getEnv("RADIUS_TLS_CERT", "/certs/radius/radsec-client.crt"),
		RADIUSTLSKey:  getEnv("RADIUS_TLS_KEY", "/certs/radius/radsec-client.key"),
		RADIUSTLSCa:   getEnv("RADIUS_TLS_CA", "/certs/ca/ca.crt"),
		// Legacy RADIUS fallback
		RADIUSSecret:  getEnv("RADIUS_SECRET", "GoAppRadiusSecret2024!"),
		SessionSecret: getEnv("SESSION_SECRET", "change-this-in-production-32chars!"),
		SessionMaxAge: 3600, // 1 hour
	}
}

func getEnv(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

// getTLSConfig returns a secure TLS configuration
func getTLSConfig(minVersion string) *tls.Config {
	var minVer uint16 = tls.VersionTLS12
	if minVersion == "1.3" {
		minVer = tls.VersionTLS13
	}

	return &tls.Config{
		MinVersion: minVer,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
}

// ============================================================================
// APPLICATION STATE
// ============================================================================

type App struct {
	config     *Config
	store      *sessions.CookieStore
	radiusAuth *RADIUSAuthenticator
	templates  *template.Template
}

// User represents an authenticated user
type User struct {
	Username  string   `json:"username"`
	Role      string   `json:"role"`
	Groups    []string `json:"groups"`
	LoginTime time.Time
}

// ============================================================================
// MAIN
// ============================================================================

func main() {
	cfg := loadConfig()

	// Initialize session store with secure settings
	store := sessions.NewCookieStore([]byte(cfg.SessionSecret))
	store.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   cfg.SessionMaxAge,
		HttpOnly: true,
		Secure:   cfg.TLSEnabled, // Secure cookies when using HTTPS
		SameSite: http.SameSiteStrictMode,
	}

	// Initialize RADIUS authenticator
	// Use RadSec (RFC 6614) if TLS is enabled, otherwise fall back to UDP
	var radiusAuth *RADIUSAuthenticator
	if cfg.RADIUSUseTLS {
		log.Printf("🔒 Using RadSec (RFC 6614) for RADIUS over TLS")
		radiusAuth = NewRADIUSAuthenticatorWithTLS(
			cfg.RADIUSServer,
			cfg.RADIUSTLSCert,
			cfg.RADIUSTLSKey,
			cfg.RADIUSTLSCa,
		)
	} else {
		log.Printf("⚠️  Using legacy RADIUS over UDP (insecure)")
		radiusAuth = NewRADIUSAuthenticator(cfg.RADIUSServer, cfg.RADIUSSecret)
	}

	// Parse templates
	templates := template.Must(template.ParseGlob("templates/*.html"))

	app := &App{
		config:     cfg,
		store:      store,
		radiusAuth: radiusAuth,
		templates:  templates,
	}

	// Setup routes
	mux := http.NewServeMux()
	mux.HandleFunc("/", app.handleHome)
	mux.HandleFunc("/login", app.handleLogin)
	mux.HandleFunc("/logout", app.handleLogout)
	mux.HandleFunc("/dashboard", app.requireAuth(app.handleDashboard))
	mux.HandleFunc("/health", app.handleHealth)
	mux.HandleFunc("/api/health", app.handleHealth)
	mux.HandleFunc("/api/user", app.requireAuth(app.handleUserAPI))

	// Serve static files
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))

	// Create server with security settings
	server := &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      loggingMiddleware(mux),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Configure TLS if enabled
	if cfg.TLSEnabled {
		server.TLSConfig = getTLSConfig(cfg.TLSMinVersion)
	}

	// Start server
	go func() {
		log.Printf("🚀 Go Application starting on %s", cfg.ListenAddr)
		log.Printf("📡 RADIUS server: %s", cfg.RADIUSServer)
		log.Printf("🔒 TLS enabled: %v", cfg.TLSEnabled)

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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Fatalf("Server forced to shutdown: %v", err)
	}
	log.Println("Server exited gracefully")
}

// ============================================================================
// MIDDLEWARE
// ============================================================================

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		log.Printf("→ %s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)
		next.ServeHTTP(w, r)
		log.Printf("← %s %s completed in %v", r.Method, r.URL.Path, time.Since(start))
	})
}

func (app *App) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, _ := app.store.Get(r, "session")
		if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
			http.Redirect(w, r, "/login?redirect="+r.URL.Path, http.StatusFound)
			return
		}
		next(w, r)
	}
}
