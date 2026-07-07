// Cerberus Cedar policies (alternative to Rego).
// Precedence in Cedar: an explicit `forbid` always overrides any `permit`.

// Read-only actions are permitted for every role.
permit (
    principal,
    action in [Action::"ec2:list_instances", Action::"s3:describe_bucket"],
    resource
);

// Operators may start instances.
permit (
    principal == Role::"operator",
    action == Action::"ec2:start_instances",
    resource
);

// Admins may do anything not explicitly forbidden below.
permit (
    principal == Role::"admin",
    action,
    resource
);

// data:export is permitted only when the request has been approved.
permit (
    principal in [Role::"operator", Role::"admin"],
    action == Action::"data:export",
    resource
)
when { context.approved == true };

// Hard denials — these override every permit above.
// IMPORTANT: this forbid set is a MANUAL mirror of
// policies/rego/data/roles.json -> "forbidden_actions". The Python CedarEngine
// derives its authoritative forbidden/sensitive sets from roles.json at runtime;
// keep these blocks in sync (tests/unit/test_cedar_engine.py enforces this).
forbid (
    principal,
    action == Action::"ec2:terminate_instances",
    resource
);

forbid (
    principal,
    action == Action::"secretsmanager:get_secret",
    resource
);

forbid (
    principal,
    action == Action::"ssm:get_parameter",
    resource
);
