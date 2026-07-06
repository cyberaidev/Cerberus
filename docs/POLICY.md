# Policy model

Cerberus supports two policy engines behind a common interface
(`cerberus.policy.base.PolicyEngine`). OPA is the default; Cedar is an alternative.

The engine consumes a `PolicyInput` document:

```json
{
  "actor":    {"actor_id": "svc-cloud-ops", "role": "operator", "attributes": {}},
  "action":   "data:export",
  "tool":     "data:export",
  "arguments": {"dataset": "customers", "format": "csv", "limit": 500},
  "resource": null,
  "context":  {"approved": false}
}
```

and returns a `PolicyResult` (`allow`, `deny`, `require_approval`, `reasons`,
`obligations`). The gateway reduces this to a `Decision` with
**DENY > REQUIRE_APPROVAL > ALLOW**.

## Roles & actions (`policies/rego/data/roles.json`)

| Role | Permitted actions |
|------|-------------------|
| `readonly` | `ec2:list_instances`, `s3:describe_bucket` |
| `operator` | readonly + `ec2:start_instances`, `data:export` |
| `admin` | `*` |

- **forbidden_actions** (deny for everyone, even admin): `ec2:terminate_instances`,
  `secretsmanager:get_secret`, `ssm:get_parameter`.
- **sensitive_actions** (require approval): `data:export`.

## OPA (Rego)

`policies/rego/cerberus.rego` (package `cerberus.authz`):

- `default allow = false`.
- `deny[msg]` fires for forbidden actions and for actions outside the role's set.
- `require_approval` when the action is sensitive and `input.context.approved` is
  false and it is not already denied.
- `allow` when permitted, not forbidden, and not pending approval.
- `obligations` carries e.g. `{require_reason: true}` for sensitive actions.

`policies/rego/permissions.rego` (package `cerberus.permissions`) provides the
`role_can(role, action)` helper (honoring the `"*"` wildcard) and `resolve_role`.

### Local fallback

When OPA is unreachable, `OPAEngine` falls back to `LocalRoleEngine`, a pure-Python
mirror of the Rego rules driven by the same `roles.json`. This keeps enforcement
identical in tests and during OPA outages.

## Cedar (alternative)

`policies/cedar/policies.cedar` expresses the same model with Cedar semantics
(an explicit `forbid` overrides any `permit`):

- `permit` reads for all roles; `permit` `ec2:start_instances` for operators;
  `permit` anything for admin.
- `permit` `data:export` only `when { context.approved == true }`.
- `forbid` terminate / secrets / ssm for everyone.

`CedarEngine` prefers the `cedarpy` binding, falls back to the `cedar` CLI, and is
guarded so its absence never breaks the default OPA path — the factory silently
falls back to OPA if Cedar can't load.

## Changing policy

- Edit `roles.json` / `*.rego` (or `*.cedar`), then
  `POST /v1/admin/policies/reload` (clears cached roles + rebuilds the engine).
- With Docker, `scripts/seed_policies.sh` pushes Rego + data into a running OPA.
