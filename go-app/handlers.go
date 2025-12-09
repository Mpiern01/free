package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"
)

// ============================================================================
// HTTP HANDLERS
// ============================================================================

// handleHome serves the home page
func (app *App) handleHome(w http.ResponseWriter, r *http.Request) {
	session, _ := app.store.Get(r, "session")
	authenticated, _ := session.Values["authenticated"].(bool)
	
	data := map[string]interface{}{
		"Title":         "Okta-RADIUS POC",
		"Authenticated": authenticated,
	}
	
	if authenticated {
		data["Username"] = session.Values["username"]
		data["Role"] = session.Values["role"]
	}
	
	app.templates.ExecuteTemplate(w, "home.html", data)
}

// handleLogin handles login requests
func (app *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	session, _ := app.store.Get(r, "session")
	
	// Check if already authenticated
	if auth, ok := session.Values["authenticated"].(bool); ok && auth {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}

	if r.Method == http.MethodGet {
		data := map[string]interface{}{
			"Title":    "Login",
			"Redirect": r.URL.Query().Get("redirect"),
		}
		app.templates.ExecuteTemplate(w, "login.html", data)
		return
	}

	// POST - Process login
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data", http.StatusBadRequest)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")
	redirect := r.FormValue("redirect")

	if username == "" || password == "" {
		data := map[string]interface{}{
			"Title":    "Login",
			"Error":    "Username and password are required",
			"Username": username,
			"Redirect": redirect,
		}
		app.templates.ExecuteTemplate(w, "login.html", data)
		return
	}

	// Authenticate via RADIUS
	result, err := app.radiusAuth.Authenticate(username, password)
	if err != nil {
		log.Printf("LOGIN ERROR: %v", err)
		data := map[string]interface{}{
			"Title":    "Login",
			"Error":    "Authentication service unavailable. Please try again.",
			"Username": username,
			"Redirect": redirect,
		}
		app.templates.ExecuteTemplate(w, "login.html", data)
		return
	}

	if !result.Success {
		log.Printf("LOGIN FAILED: user=%s reason=%s", username, result.Message)
		data := map[string]interface{}{
			"Title":    "Login",
			"Error":    result.Message,
			"Username": username,
			"Redirect": redirect,
		}
		app.templates.ExecuteTemplate(w, "login.html", data)
		return
	}

	// Login successful - create session
	log.Printf("LOGIN SUCCESS: user=%s role=%s", username, result.FilterID)
	session.Values["authenticated"] = true
	session.Values["username"] = username
	session.Values["role"] = result.FilterID
	session.Values["groups"] = result.Groups
	session.Values["login_time"] = time.Now().Unix()
	
	if err := session.Save(r, w); err != nil {
		log.Printf("SESSION ERROR: %v", err)
		http.Error(w, "Failed to create session", http.StatusInternalServerError)
		return
	}

	// Redirect to original destination or dashboard
	if redirect != "" && redirect[0] == '/' {
		http.Redirect(w, r, redirect, http.StatusFound)
	} else {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
	}
}

// handleLogout handles logout requests
func (app *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	session, _ := app.store.Get(r, "session")
	
	username, _ := session.Values["username"].(string)
	log.Printf("LOGOUT: user=%s", username)
	
	// Clear session
	session.Values["authenticated"] = false
	session.Values["username"] = ""
	session.Values["role"] = ""
	session.Options.MaxAge = -1
	session.Save(r, w)
	
	http.Redirect(w, r, "/?logout=success", http.StatusFound)
}

// handleDashboard serves the protected dashboard
func (app *App) handleDashboard(w http.ResponseWriter, r *http.Request) {
	session, _ := app.store.Get(r, "session")
	
	data := map[string]interface{}{
		"Title":     "Dashboard",
		"Username":  session.Values["username"],
		"Role":      session.Values["role"],
		"Groups":    session.Values["groups"],
		"LoginTime": time.Unix(session.Values["login_time"].(int64), 0).Format(time.RFC3339),
	}
	
	app.templates.ExecuteTemplate(w, "dashboard.html", data)
}

// handleHealth returns health status
func (app *App) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":    "healthy",
		"service":   "go-app",
		"timestamp": time.Now().Format(time.RFC3339),
	})
}

// handleUserAPI returns current user info as JSON
func (app *App) handleUserAPI(w http.ResponseWriter, r *http.Request) {
	session, _ := app.store.Get(r, "session")
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"username": session.Values["username"],
		"role":     session.Values["role"],
		"groups":   session.Values["groups"],
	})
}

