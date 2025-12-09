package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"
)

// ============================================================================
// MIDDLEWARE
// ============================================================================

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		log.Printf("→ %s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)
		next.ServeHTTP(w, r)
		log.Printf("← %s %s completed in %v", r.Method, r.URL.Path, time.Since(start))
	})
}

// ============================================================================
// AUTHENTICATION HANDLER - Core Okta /api/v1/authn simulation
// ============================================================================

func handleAuthn(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "E0000015", "Method not allowed")
		return
	}

	var req AuthnRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "E0000003", "Invalid request body")
		return
	}

	// Normalize username (Okta accepts email or username)
	username := strings.ToLower(strings.TrimSpace(req.Username))
	if username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "E0000004", "Username and password are required")
		return
	}

	db.RLock()
	user, exists := db.Users[username]
	db.RUnlock()

	if !exists {
		// Security: Use constant-time comparison even for non-existent users
		log.Printf("AUTH FAILED: User not found: %s", username)
		time.Sleep(100 * time.Millisecond) // Timing attack mitigation
		writeError(w, http.StatusUnauthorized, "E0000004", "Authentication failed")
		return
	}

	// Check user status
	if user.Status != "ACTIVE" {
		log.Printf("AUTH FAILED: User %s status is %s", username, user.Status)
		writeError(w, http.StatusUnauthorized, "E0000007", "Account is suspended or deactivated")
		return
	}

	// Constant-time password comparison (in production, use bcrypt.CompareHashAndPassword)
	if subtle.ConstantTimeCompare([]byte(user.PasswordHash), []byte(req.Password)) != 1 {
		log.Printf("AUTH FAILED: Invalid password for user: %s", username)
		time.Sleep(100 * time.Millisecond) // Timing attack mitigation
		writeError(w, http.StatusUnauthorized, "E0000004", "Authentication failed")
		return
	}

	// Check if MFA is required
	if user.MFAEnabled {
		log.Printf("AUTH MFA_REQUIRED: User %s requires MFA", username)
		resp := AuthnResponse{
			Status:    "MFA_REQUIRED",
			ExpiresAt: time.Now().Add(5 * time.Minute).Format(time.RFC3339),
			Embedded: map[string]interface{}{
				"user": map[string]interface{}{
					"id":    user.ID,
					"login": user.Login,
				},
				"factors": []map[string]interface{}{
					{"factorType": "sms", "provider": "OKTA"},
					{"factorType": "token:software:totp", "provider": "OKTA"},
				},
			},
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	// Generate session token
	tokenBytes := make([]byte, 32)
	rand.Read(tokenBytes)
	sessionToken := hex.EncodeToString(tokenBytes)

	// Update last login
	db.Lock()
	user.LastLogin = time.Now()
	db.Unlock()

	log.Printf("AUTH SUCCESS: User %s authenticated successfully", username)

	resp := AuthnResponse{
		Status:       "SUCCESS",
		SessionToken: sessionToken,
		ExpiresAt:    time.Now().Add(time.Hour).Format(time.RFC3339),
		Embedded: map[string]interface{}{
			"user": map[string]interface{}{
				"id":        user.ID,
				"login":     user.Login,
				"firstName": user.FirstName,
				"lastName":  user.LastName,
			},
		},
	}
	writeJSON(w, http.StatusOK, resp)
}

// ============================================================================
// USERS API HANDLERS - Okta Management API simulation
// ============================================================================

func handleUsers(w http.ResponseWriter, r *http.Request) {
	// Extract user ID from path: /api/v1/users/{userId}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/users/")
	parts := strings.Split(path, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusBadRequest, "E0000021", "User ID required")
		return
	}

	userID := parts[0]

	// Find user by ID
	db.RLock()
	var foundUser *User
	for _, u := range db.Users {
		if u.ID == userID || u.Login == userID {
			foundUser = u
			break
		}
	}
	db.RUnlock()

	if foundUser == nil {
		writeError(w, http.StatusNotFound, "E0000007", "User not found")
		return
	}

	// Check if requesting groups: /api/v1/users/{userId}/groups
	if len(parts) > 1 && parts[1] == "groups" {
		handleUserGroups(w, r, foundUser)
		return
	}

	writeJSON(w, http.StatusOK, foundUser)
}

func handleUserGroups(w http.ResponseWriter, r *http.Request, user *User) {
	groups := make([]map[string]interface{}, 0)
	db.RLock()
	for _, gName := range user.Groups {
		for _, g := range db.Groups {
			if g.Name == gName {
				groups = append(groups, map[string]interface{}{
					"id": g.ID,
					"profile": map[string]string{
						"name":        g.Name,
						"description": g.Description,
					},
				})
			}
		}
	}
	db.RUnlock()
	writeJSON(w, http.StatusOK, groups)
}

func handleUsersList(w http.ResponseWriter, r *http.Request) {
	db.RLock()
	users := make([]*User, 0, len(db.Users))
	for _, u := range db.Users {
		users = append(users, u)
	}
	db.RUnlock()
	writeJSON(w, http.StatusOK, users)
}

