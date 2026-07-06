package cerberus.permissions

import future.keywords.if
import future.keywords.in

# role_can(role, action) is true when the role's permission set contains the
# action, or the wildcard "*".
role_can(role, action) if {
	perms := data.roles.role_permissions[role]
	"*" in perms
}

role_can(role, action) if {
	perms := data.roles.role_permissions[role]
	action in perms
}

# resolve_role maps a known user/service id to its role, defaulting to readonly.
resolve_role(user_id) := role if {
	role := data.roles.user_roles[user_id]
}

resolve_role(user_id) := "readonly" if {
	not data.roles.user_roles[user_id]
}
