package main

import (
	"encoding/json"
	"log"
	"net/http"
)

// ============================================================================
// RADIUS AUTH HANDLER - Called by FreeRADIUS via rlm_rest
// ============================================================================

// RadiusAuthRequest is the request from FreeRADIUS rlm_rest module
type RadiusAuthRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	NASIP    string `json:"nas_ip,omitempty"`
	ClientIP string `json:"client_ip,omitempty"`
	// Additional RADIUS attributes can be added here
	CalledStationID  string `json:"called_station_id,omitempty"`
	CallingStationID string `json:"calling_station_id,omitempty"`
	NASPortType      string `json:"nas_port_type,omitempty"`
}

// RadiusAuthResponse is returned to FreeRADIUS for attribute mapping
type RadiusAuthResponse struct {
	Result  string                 `json:"result"`            // "ok" or "reject"
	Reply   map[string]interface{} `json:"reply,omitempty"`   // RADIUS reply attributes
	Control map[string]interface{} `json:"control,omitempty"` // RADIUS control attributes
	Message string                 `json:"message,omitempty"` // Human-readable message
}

// AuthHandler handles RADIUS authentication requests
type AuthHandler struct {
	oktaClient *OktaClient
}

// NewAuthHandler creates a new authentication handler
func NewAuthHandler(oktaClient *OktaClient) *AuthHandler {
	return &AuthHandler{oktaClient: oktaClient}
}

// HandleRadiusAuth processes RADIUS authentication requests from FreeRADIUS
func (h *AuthHandler) HandleRadiusAuth(w http.ResponseWriter, r *http.Request) {
	requestID := w.Header().Get("X-Request-ID")
	if requestID == "" {
		requestID = GenerateRequestID()
		w.Header().Set("X-Request-ID", requestID)
	}

	if r.Method != http.MethodPost {
		writeJSONResponse(w, http.StatusMethodNotAllowed, RadiusAuthResponse{
			Result:  "reject",
			Message: "Method not allowed",
		})
		return
	}

	// Limit request body size to prevent DoS
	r.Body = http.MaxBytesReader(w, r.Body, 4096)

	var req RadiusAuthRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		log.Printf("ERROR: [%s] Failed to decode request: %v", requestID, err)
		writeJSONResponse(w, http.StatusBadRequest, RadiusAuthResponse{
			Result:  "reject",
			Message: "Invalid request format",
		})
		return
	}

	// Validate and sanitize username
	username, err := ValidateUsername(req.Username)
	if err != nil {
		log.Printf("WARN: [%s] Invalid username format", requestID)
		writeJSONResponse(w, http.StatusOK, RadiusAuthResponse{
			Result:  "reject",
			Message: "Invalid username format",
		})
		return
	}
	req.Username = username

	// Validate password (don't log it!)
	if err := ValidatePassword(req.Password); err != nil {
		log.Printf("WARN: [%s] Invalid password for user=%s", requestID, req.Username)
		writeJSONResponse(w, http.StatusOK, RadiusAuthResponse{
			Result:  "reject",
			Message: "Invalid credentials",
		})
		return
	}

	// Validate NAS IP if provided
	if nasIP, err := ValidateIPAddress(req.NASIP); err != nil {
		log.Printf("WARN: [%s] Invalid NAS IP format", requestID)
	} else {
		req.NASIP = nasIP
	}

	// Check brute force protection
	if bruteForce.CheckLocked(req.Username) {
		log.Printf("SECURITY: [%s] Blocked locked account: %s", requestID, req.Username)
		LogAuditEvent(AuditEvent{
			RequestID: requestID,
			EventType: "AUTH_BLOCKED",
			Username:  req.Username,
			SourceIP:  r.RemoteAddr,
			NASIP:     req.NASIP,
			Result:    "LOCKED_OUT",
			Details:   "Account temporarily locked due to failed attempts",
		})
		writeJSONResponse(w, http.StatusOK, RadiusAuthResponse{
			Result:  "reject",
			Message: "Account temporarily locked",
		})
		return
	}

	// Log authentication attempt (without password!)
	log.Printf("AUTH: [%s] Attempt for user=%s from NAS=%s client=%s",
		requestID, req.Username, req.NASIP, req.ClientIP)

	// Authenticate with Okta
	authnResp, err := h.oktaClient.Authenticate(req.Username, req.Password)
	if err != nil {
		log.Printf("ERROR: [%s] Okta authentication failed for user=%s: %v", requestID, req.Username, err)
		LogAuditEvent(AuditEvent{
			RequestID: requestID,
			EventType: "AUTH_ERROR",
			Username:  req.Username,
			SourceIP:  r.RemoteAddr,
			NASIP:     req.NASIP,
			Result:    "ERROR",
			Details:   "Authentication service unavailable",
		})
		writeJSONResponse(w, http.StatusOK, RadiusAuthResponse{
			Result:  "reject",
			Message: "Authentication service unavailable",
		})
		return
	}

	// Process Okta response
	switch authnResp.Status {
	case "SUCCESS":
		log.Printf("AUTH SUCCESS: [%s] user=%s", requestID, req.Username)
		bruteForce.RecordSuccess(req.Username)
		LogAuditEvent(AuditEvent{
			RequestID: requestID,
			EventType: "AUTH_SUCCESS",
			Username:  req.Username,
			SourceIP:  r.RemoteAddr,
			NASIP:     req.NASIP,
			Result:    "SUCCESS",
		})

		// Get user groups for role mapping (if management token is configured)
		groups := h.getUserGroups(authnResp)

		// Build reply attributes
		reply := h.buildReplyAttributes(req.Username, groups)

		writeJSONResponse(w, http.StatusOK, RadiusAuthResponse{
			Result:  "ok",
			Reply:   reply,
			Message: "Authentication successful",
		})

	case "MFA_REQUIRED":
		// For POC, we reject MFA required (in production, you might handle this differently)
		log.Printf("AUTH MFA_REQUIRED: [%s] user=%s - rejecting", requestID, req.Username)
		LogAuditEvent(AuditEvent{
			RequestID: requestID,
			EventType: "AUTH_MFA_REQUIRED",
			Username:  req.Username,
			SourceIP:  r.RemoteAddr,
			NASIP:     req.NASIP,
			Result:    "REJECT",
			Details:   "MFA required but not supported in POC",
		})
		writeJSONResponse(w, http.StatusOK, RadiusAuthResponse{
			Result:  "reject",
			Message: "MFA required but not supported",
			Reply: map[string]interface{}{
				"Reply-Message": "MFA verification required. Please use web portal.",
			},
		})

	case "PASSWORD_EXPIRED":
		log.Printf("AUTH PASSWORD_EXPIRED: [%s] user=%s", requestID, req.Username)
		LogAuditEvent(AuditEvent{
			RequestID: requestID,
			EventType: "AUTH_PASSWORD_EXPIRED",
			Username:  req.Username,
			SourceIP:  r.RemoteAddr,
			NASIP:     req.NASIP,
			Result:    "REJECT",
		})
		writeJSONResponse(w, http.StatusOK, RadiusAuthResponse{
			Result:  "reject",
			Message: "Password has expired",
			Reply: map[string]interface{}{
				"Reply-Message": "Your password has expired. Please reset via web portal.",
			},
		})

	case "LOCKED_OUT":
		log.Printf("AUTH LOCKED_OUT: [%s] user=%s", requestID, req.Username)
		LogAuditEvent(AuditEvent{
			RequestID: requestID,
			EventType: "AUTH_LOCKED_OUT",
			Username:  req.Username,
			SourceIP:  r.RemoteAddr,
			NASIP:     req.NASIP,
			Result:    "REJECT",
		})
		writeJSONResponse(w, http.StatusOK, RadiusAuthResponse{
			Result:  "reject",
			Message: "Account is locked",
			Reply: map[string]interface{}{
				"Reply-Message": "Account is locked. Contact administrator.",
			},
		})

	default:
		log.Printf("AUTH REJECTED: [%s] user=%s status=%s error=%s",
			requestID, req.Username, authnResp.Status, authnResp.ErrorSummary)
		bruteForce.RecordFailure(req.Username)
		LogAuditEvent(AuditEvent{
			RequestID: requestID,
			EventType: "AUTH_FAILED",
			Username:  req.Username,
			SourceIP:  r.RemoteAddr,
			NASIP:     req.NASIP,
			Result:    "REJECT",
			Details:   authnResp.ErrorSummary,
		})
		writeJSONResponse(w, http.StatusOK, RadiusAuthResponse{
			Result:  "reject",
			Message: "Authentication failed",
		})
	}
}

// getUserGroups extracts user ID and fetches groups from Okta
func (h *AuthHandler) getUserGroups(authnResp *OktaAuthnResponse) []string {
	var groups []string

	// Try to get user ID from embedded response
	if authnResp.Embedded != nil {
		if userMap, ok := authnResp.Embedded["user"].(map[string]interface{}); ok {
			if userID, ok := userMap["id"].(string); ok && userID != "" {
				oktaGroups, err := h.oktaClient.GetUserGroups(userID)
				if err != nil {
					log.Printf("WARN: Failed to fetch groups: %v", err)
				} else {
					for _, g := range oktaGroups {
						groups = append(groups, g.Profile.Name)
					}
				}
			}
		}
	}

	return groups
}
