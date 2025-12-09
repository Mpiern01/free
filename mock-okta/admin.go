package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"
)

// ============================================================================
// GROUPS API HANDLERS
// ============================================================================

func handleGroups(w http.ResponseWriter, r *http.Request) {
	// TODO: Implement group-specific operations if needed
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func handleGroupsList(w http.ResponseWriter, r *http.Request) {
	db.RLock()
	groups := make([]*Group, 0, len(db.Groups))
	for _, g := range db.Groups {
		groups = append(groups, g)
	}
	db.RUnlock()
	writeJSON(w, http.StatusOK, groups)
}

// ============================================================================
// HEALTH CHECK HANDLER
// ============================================================================

func handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":    "healthy",
		"service":   "mock-okta",
		"timestamp": time.Now().Format(time.RFC3339),
		"version":   "1.0.0-poc",
	})
}

// ============================================================================
// ADMIN HANDLERS - POC Management
// ============================================================================

// handleAdminUsers allows adding/modifying users during POC testing
func handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		db.RLock()
		users := make([]map[string]interface{}, 0)
		for _, u := range db.Users {
			users = append(users, map[string]interface{}{
				"id":        u.ID,
				"login":     u.Login,
				"email":     u.Email,
				"firstName": u.FirstName,
				"lastName":  u.LastName,
				"status":    u.Status,
				"groups":    u.Groups,
				"mfaEnabled": u.MFAEnabled,
			})
		}
		db.RUnlock()
		writeJSON(w, http.StatusOK, users)

	case http.MethodPost:
		var newUser struct {
			Login     string   `json:"login"`
			Email     string   `json:"email"`
			FirstName string   `json:"firstName"`
			LastName  string   `json:"lastName"`
			Password  string   `json:"password"`
			Groups    []string `json:"groups"`
			MFA       bool     `json:"mfaEnabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&newUser); err != nil {
			writeError(w, http.StatusBadRequest, "E0000003", "Invalid request body")
			return
		}

		if newUser.Login == "" || newUser.Password == "" {
			writeError(w, http.StatusBadRequest, "E0000004", "Login and password are required")
			return
		}

		db.Lock()
		if _, exists := db.Users[newUser.Login]; exists {
			db.Unlock()
			writeError(w, http.StatusConflict, "E0000005", "User already exists")
			return
		}

		user := &User{
			ID:           "usr" + time.Now().Format("20060102150405"),
			Login:        newUser.Login,
			Email:        newUser.Email,
			FirstName:    newUser.FirstName,
			LastName:     newUser.LastName,
			Status:       "ACTIVE",
			PasswordHash: newUser.Password,
			Groups:       newUser.Groups,
			MFAEnabled:   newUser.MFA,
			Created:      time.Now(),
		}
		db.Users[newUser.Login] = user
		db.Unlock()

		log.Printf("ADMIN: Created new user: %s", newUser.Login)
		writeJSON(w, http.StatusCreated, map[string]string{
			"id":      user.ID,
			"login":   user.Login,
			"status":  "created",
		})

	default:
		writeError(w, http.StatusMethodNotAllowed, "E0000015", "Method not allowed")
	}
}

// handleAdminReset resets the mock database to default state
func handleAdminReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "E0000015", "Method not allowed")
		return
	}

	db.Lock()
	db.Users = make(map[string]*User)
	db.Groups = make(map[string]*Group)
	db.Unlock()

	InitializeMockData()

	log.Println("ADMIN: Database reset to default state")
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "reset",
		"message": "Database reset to default state",
	})
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, code, summary string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(AuthnResponse{
		ErrorCode:    code,
		ErrorSummary: summary,
	})
}

