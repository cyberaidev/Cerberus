package cerberus.authz

# Cerberus authorization policy.
#
# Decision surface consumed by the gateway:
#   result.allow            -> boolean
#   result.deny             -> array of reason strings (non-empty => DENY)
#   result.require_approval -> boolean
#   result.obligations      -> object
#
# Precedence (most restrictive wins) is enforced on the gateway side:
#   DENY > REQUIRE_APPROVAL > ALLOW

import future.keywords.if
import future.keywords.in

import data.cerberus.permissions

default allow := false
default require_approval := false

# ---------------------------------------------------------------------------
# DENY: forbidden actions or actions outside the role's permission set.
# ---------------------------------------------------------------------------
deny contains msg if {
	some forbidden in data.roles.forbidden_actions
	input.action == forbidden
	msg := sprintf("action '%s' is explicitly forbidden", [input.action])
}

deny contains msg if {
	not permissions.role_can(input.actor.role, input.action)
	not input.action in data.roles.forbidden_actions
	msg := sprintf("role '%s' is not permitted to perform '%s'", [input.actor.role, input.action])
}

# ---------------------------------------------------------------------------
# REQUIRE_APPROVAL: sensitive actions that are otherwise permitted and not
# already approved via context.
# ---------------------------------------------------------------------------
require_approval if {
	count(deny) == 0
	some sensitive in data.roles.sensitive_actions
	input.action == sensitive
	not input.context.approved
}

# ---------------------------------------------------------------------------
# ALLOW: permitted, not forbidden, and not pending approval.
# ---------------------------------------------------------------------------
allow if {
	count(deny) == 0
	not require_approval
	permissions.role_can(input.actor.role, input.action)
}

# ---------------------------------------------------------------------------
# Obligations attached to the decision.
# ---------------------------------------------------------------------------
obligations := obj if {
	input.action in data.roles.sensitive_actions
	obj := {"require_reason": true, "log_level": "high"}
}

obligations := {} if {
	not input.action in data.roles.sensitive_actions
}

# Convenience aggregate matching the gateway's PolicyResult shape.
reasons := deny
