package auth

import "slices"

// Permission is a single capability. Roles are named sets of permissions and
// users hold one or more roles.
type Permission string

const (
	PermAll             Permission = "*"
	PermInventoryRead   Permission = "inventory:read"
	PermInventoryWrite  Permission = "inventory:write"
	PermInventoryDelete Permission = "inventory:delete"
	PermMetamodel       Permission = "metamodel:manage"
	PermUsers           Permission = "users:manage"
	PermAudit           Permission = "audit:read"
	PermExport          Permission = "export:run"
	PermImport          Permission = "import:run"
	PermSettings        Permission = "settings:manage"
	PermFindings        Permission = "findings:read"
	PermIngest          Permission = "ingest:write"
	PermReview          Permission = "ingest:review"
	PermTokens          Permission = "tokens:manage"
	PermCollectors      Permission = "collectors:manage"
	PermSensitive       Permission = "sensitive:read"
	// PermCollectorSelf is held only by collector agents, never by roles.
	PermCollectorSelf Permission = "collector:self"
)

// PermissionInfo documents a permission for the role editor.
type PermissionInfo struct {
	Key         Permission `json:"key"`
	Description string     `json:"description"`
}

// AllPermissions lists every grantable permission.
func AllPermissions() []PermissionInfo {
	return []PermissionInfo{
		{PermAll, "Everything, including future permissions"},
		{PermInventoryRead, "View fact sheets, relations and the dependency graph"},
		{PermInventoryWrite, "Create and edit fact sheets and relations"},
		{PermInventoryDelete, "Delete fact sheets and relations"},
		{PermMetamodel, "Change fact sheet types and relation types"},
		{PermUsers, "Manage users and roles"},
		{PermAudit, "Read the audit log"},
		{PermExport, "Export data"},
		{PermImport, "Bulk import data"},
		{PermSettings, "Change system settings"},
		{PermFindings, "View hygiene and security findings"},
		{PermIngest, "Submit discovered items through the ingest API (for collectors)"},
		{PermReview, "Review and approve discovered items, and configure discovery sources"},
		{PermTokens, "Manage service accounts and API tokens"},
		{PermCollectors, "Add, re-join and remove discovery collectors"},
		{PermSensitive, "See attributes marked sensitive in the metamodel (otherwise shown as [restricted])"},
	}
}

// RoleDef is a built-in role created during setup.
type RoleDef struct {
	Key         string       `json:"key"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Permissions []Permission `json:"permissions"`
}

// BuiltInRoles are seeded at setup. Administrators can edit or add roles.
func BuiltInRoles() []RoleDef {
	return []RoleDef{
		{"admin", "Administrator", "Full access, including users, roles and settings",
			[]Permission{PermAll}},
		{"architect", "Architect", "Maintains the inventory and the metamodel",
			[]Permission{PermInventoryRead, PermInventoryWrite, PermInventoryDelete, PermMetamodel, PermExport, PermImport, PermFindings, PermReview}},
		{"editor", "Editor", "Creates and edits fact sheets",
			[]Permission{PermInventoryRead, PermInventoryWrite, PermExport, PermFindings}},
		{"auditor", "Auditor", "Read-only access plus the audit log",
			[]Permission{PermInventoryRead, PermAudit, PermFindings, PermExport}},
		{"viewer", "Viewer", "Read-only access to the inventory",
			[]Permission{PermInventoryRead, PermFindings}},
		{"collector", "Discovery collector", "For service accounts: submit discovered items, nothing else",
			[]Permission{PermIngest}},
	}
}

// PermissionSet is the effective permissions of a signed-in user.
type PermissionSet []Permission

// Has reports whether the set grants p.
func (ps PermissionSet) Has(p Permission) bool {
	return slices.Contains(ps, PermAll) || slices.Contains(ps, p)
}

// ValidPermission reports whether p is a known permission.
func ValidPermission(p Permission) bool {
	for _, info := range AllPermissions() {
		if info.Key == p {
			return true
		}
	}
	return false
}
