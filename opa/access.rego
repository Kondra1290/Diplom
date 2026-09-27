package access

default allow := false

legacy_unrestricted_policy := {
    "allowed_cidrs": ["0.0.0.0/0", "::/0"],
    "timezone": "Europe/Moscow",
    "start_hour": 0,
    "end_hour": 24,
    "allowed_weekdays": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
}

legacy_resource_policy := data.policy_config.grafana if {
    input.resource in {"grafana", "grafana-admin-test"}
}

legacy_resource_policy := data.policy_config.postgres_demo if {
    input.resource in {"postgres-demo", "postgres-superuser-test"}
}

legacy_resource_policy := legacy_unrestricted_policy if {
    input.resource != "grafana"
    input.resource != "grafana-admin-test"
    input.resource != "postgres-demo"
    input.resource != "postgres-superuser-test"
}

resource_policy := input.policy if {
    input.policy
}

resource_policy := legacy_resource_policy if {
    not input.policy
}

user_policy := input.user_policy if {
    input.user_policy
}

user_policy := resource_policy if {
    not input.user_policy
}

policy_network_allowed(policy) if {
    some cidr in policy.allowed_cidrs
    net.cidr_contains(cidr, input.request.ip_address)
}

policy_weekday_and_hour(policy) if {
    request_ns := time.parse_rfc3339_ns(input.request.requested_at)
    [hour, _, _] := time.clock([request_ns, policy.timezone])
    weekday := time.weekday([request_ns, policy.timezone])
    weekday in policy.allowed_weekdays
    policy.start_hour < policy.end_hour
    hour >= policy.start_hour
    hour < policy.end_hour
}

policy_weekday_and_hour(policy) if {
    request_ns := time.parse_rfc3339_ns(input.request.requested_at)
    [hour, _, _] := time.clock([request_ns, policy.timezone])
    weekday := time.weekday([request_ns, policy.timezone])
    weekday in policy.allowed_weekdays
    policy.start_hour > policy.end_hour
    hour >= policy.start_hour
}

policy_weekday_and_hour(policy) if {
    request_ns := time.parse_rfc3339_ns(input.request.requested_at)
    [hour, _, _] := time.clock([request_ns, policy.timezone])
    weekday := time.weekday([request_ns, policy.timezone])
    weekday in policy.allowed_weekdays
    policy.start_hour > policy.end_hour
    hour < policy.end_hour
}

resource_constraints_allowed if {
    not system_management_user
    policy_network_allowed(user_policy)
    policy_weekday_and_hour(user_policy)
}

system_management_user if {
    "admins" in input.user.groups
}

allow if {
    input.resource == "admin-panel"
    "privileged-resource-users" in input.user.groups
    input.action == "open_session"
    resource_constraints_allowed
}

allow if {
    some group in {"resource-postgres-demo-users", "postgres-demo-readers", "postgres-demo-editors"}
    group in input.user.groups
    input.resource == "postgres-demo"
    input.action == "open_session"
    resource_constraints_allowed
}

allow if {
    "employees" in input.user.groups
    input.resource == "test-app"
    input.action == "open_session"
    resource_constraints_allowed
}

allow if {
    resource_group := sprintf("resource-%s-users", [input.resource])
    resource_group in input.user.groups
    input.resource != "grafana"
    input.resource != "grafana-admin-test"
    input.resource != "postgres-demo"
    input.resource != "postgres-superuser-test"
    input.resource != "test-app"
    input.resource != "admin-panel"
    input.action == "open_session"
    resource_constraints_allowed
}

allow if {
    "resource-grafana-admin-test-users" in input.user.groups
    input.resource == "grafana-admin-test"
    input.action == "open_session"
    resource_constraints_allowed
}

allow if {
    "resource-postgres-superuser-test-users" in input.user.groups
    input.resource == "postgres-superuser-test"
    input.action == "open_session"
    resource_constraints_allowed
}

allow if {
    "grafana-users" in input.user.groups
    input.resource == "grafana"
    input.action == "open_session"
    resource_constraints_allowed
}
