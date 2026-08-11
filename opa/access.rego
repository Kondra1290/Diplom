package access

default allow := false

allow if {
    input.user.role == "admin"
    input.resource != "grafana"
    input.resource != "postgres-demo"
    input.action == "open_session"
}

postgres_demo_network_allowed if {
    some cidr in data.policy_config.postgres_demo.allowed_cidrs
    net.cidr_contains(cidr, input.request.ip_address)
}

postgres_demo_time_allowed if {
    request_ns := time.parse_rfc3339_ns(input.request.requested_at)
    [hour, _, _] := time.clock([request_ns, data.policy_config.postgres_demo.timezone])
    weekday := time.weekday([request_ns, data.policy_config.postgres_demo.timezone])
    hour >= data.policy_config.postgres_demo.start_hour
    hour < data.policy_config.postgres_demo.end_hour
    weekday in data.policy_config.postgres_demo.allowed_weekdays
}

allow if {
    input.user.username in {"petrov", "ivanov"}
    input.resource == "postgres-demo"
    input.action == "open_session"
    postgres_demo_network_allowed
    postgres_demo_time_allowed
}

allow if {
    input.user.role == "user"
    "employees" in input.user.groups
    input.resource == "test-app"
    input.action == "open_session"
}

grafana_network_allowed if {
    some cidr in data.policy_config.grafana.allowed_cidrs
    net.cidr_contains(cidr, input.request.ip_address)
}

grafana_time_allowed if {
    request_ns := time.parse_rfc3339_ns(input.request.requested_at)
    [hour, _, _] := time.clock([request_ns, data.policy_config.grafana.timezone])
    weekday := time.weekday([request_ns, data.policy_config.grafana.timezone])
    hour >= data.policy_config.grafana.start_hour
    hour < data.policy_config.grafana.end_hour
    weekday in data.policy_config.grafana.allowed_weekdays
}

allow if {
    "grafana-users" in input.user.groups
    input.resource == "grafana"
    input.action == "open_session"
    grafana_network_allowed
    grafana_time_allowed
}
