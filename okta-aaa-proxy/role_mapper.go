package main

import (
	"strings"
)

// ============================================================================
// ROLE MAPPING - Maps Okta Groups to RADIUS Attributes
// ============================================================================

// RoleMapping defines how Okta groups map to network roles
type RoleMapping struct {
	OktaGroup     string
	FilterID      string // RADIUS Filter-Id attribute
	PrivilegeLevel int   // Cisco privilege level (1-15)
	VendorAttrs   map[string]string
}

// Default role mappings - customize these for your environment
var defaultRoleMappings = []RoleMapping{
	{
		OktaGroup:      "NetAdmins",
		FilterID:       "netadmin",
		PrivilegeLevel: 15, // Full access
		VendorAttrs: map[string]string{
			"Cisco-AVPair": "shell:priv-lvl=15",
		},
	},
	{
		OktaGroup:      "SecurityTeam",
		FilterID:       "security",
		PrivilegeLevel: 15,
		VendorAttrs: map[string]string{
			"Cisco-AVPair": "shell:priv-lvl=15",
		},
	},
	{
		OktaGroup:      "NOC",
		FilterID:       "noc",
		PrivilegeLevel: 7, // Limited access
		VendorAttrs: map[string]string{
			"Cisco-AVPair": "shell:priv-lvl=7",
		},
	},
	{
		OktaGroup:      "ReadOnlyOps",
		FilterID:       "readonly",
		PrivilegeLevel: 1, // View only
		VendorAttrs: map[string]string{
			"Cisco-AVPair": "shell:priv-lvl=1",
		},
	},
	{
		OktaGroup:      "Developers",
		FilterID:       "developer",
		PrivilegeLevel: 5, // Dev access
		VendorAttrs: map[string]string{
			"Cisco-AVPair": "shell:priv-lvl=5",
		},
	},
}

// buildReplyAttributes creates RADIUS reply attributes based on user groups
func (h *AuthHandler) buildReplyAttributes(username string, groups []string) map[string]interface{} {
	reply := make(map[string]interface{})

	// Find the highest privilege mapping for the user
	var bestMapping *RoleMapping
	for _, group := range groups {
		for i := range defaultRoleMappings {
			mapping := &defaultRoleMappings[i]
			if strings.EqualFold(mapping.OktaGroup, group) {
				if bestMapping == nil || mapping.PrivilegeLevel > bestMapping.PrivilegeLevel {
					bestMapping = mapping
				}
			}
		}
	}

	// Apply the best matching role
	if bestMapping != nil {
		reply["Filter-Id"] = bestMapping.FilterID
		reply["Class"] = buildClassAttribute(username, bestMapping.FilterID, groups)

		// Add vendor-specific attributes
		for k, v := range bestMapping.VendorAttrs {
			reply[k] = v
		}

		// Add Service-Type for different access levels
		if bestMapping.PrivilegeLevel >= 15 {
			reply["Service-Type"] = "Administrative-User"
		} else if bestMapping.PrivilegeLevel >= 7 {
			reply["Service-Type"] = "NAS-Prompt-User"
		} else {
			reply["Service-Type"] = "Login-User"
		}
	} else {
		// Default role for users without group mappings
		reply["Filter-Id"] = "default"
		reply["Class"] = buildClassAttribute(username, "default", groups)
		reply["Service-Type"] = "Login-User"
		reply["Cisco-AVPair"] = "shell:priv-lvl=1"
	}

	// Always include a reply message
	reply["Reply-Message"] = "Welcome " + username

	return reply
}

// buildClassAttribute creates the Class attribute for accounting/tracking
func buildClassAttribute(username, role string, groups []string) string {
	groupStr := strings.Join(groups, ",")
	return "user=" + username + ";role=" + role + ";groups=" + groupStr + ";source=okta"
}

// GetRoleForGroups returns the role name for a set of groups
func GetRoleForGroups(groups []string) string {
	for _, group := range groups {
		for _, mapping := range defaultRoleMappings {
			if strings.EqualFold(mapping.OktaGroup, group) {
				return mapping.FilterID
			}
		}
	}
	return "default"
}

