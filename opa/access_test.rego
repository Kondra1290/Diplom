package access

unrestricted_policy := {
    "allowed_cidrs": ["0.0.0.0/0", "::/0"],
    "timezone": "Europe/Moscow",
    "start_hour": 0,
    "end_hour": 24,
    "allowed_weekdays": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
}

business_hours_policy := {
    "allowed_cidrs": ["127.0.0.0/8", "::1/128", "192.168.56.0/24"],
    "timezone": "Europe/Moscow",
    "start_hour": 8,
    "end_hour": 23,
    "allowed_weekdays": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"],
}

ivanov_grafana_policy := {
    "allowed_cidrs": ["192.168.56.1/32"],
    "timezone": "Europe/Moscow",
    "start_hour": 8,
    "end_hour": 20,
    "allowed_weekdays": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
}

petrov_grafana_policy := {
    "allowed_cidrs": ["192.168.56.1/32"],
    "timezone": "Europe/Moscow",
    "start_hour": 8,
    "end_hour": 16,
    "allowed_weekdays": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"],
}

test_ivanov_can_use_grafana_on_weekend_under_individual_policy if {
    allow with input as {
        "user": {"username": "ivanov", "role": "user", "groups": ["grafana-users"]},
        "resource": "grafana",
        "action": "open_session",
        "request": {"ip_address": "192.168.56.1", "requested_at": "2026-08-15T07:00:00Z"},
        "policy": unrestricted_policy,
        "user_policy": ivanov_grafana_policy,
    }
}

test_petrov_cannot_use_grafana_on_weekend_under_individual_policy if {
    not allow with input as {
        "user": {"username": "petrov", "role": "user", "groups": ["grafana-users"]},
        "resource": "grafana",
        "action": "open_session",
        "request": {"ip_address": "192.168.56.1", "requested_at": "2026-08-15T07:00:00Z"},
        "policy": unrestricted_policy,
        "user_policy": petrov_grafana_policy,
    }
}

test_petrov_cannot_use_grafana_after_individual_end_hour if {
    not allow with input as {
        "user": {"username": "petrov", "role": "user", "groups": ["grafana-users"]},
        "resource": "grafana",
        "action": "open_session",
        "request": {"ip_address": "192.168.56.1", "requested_at": "2026-08-14T14:00:00Z"},
        "policy": unrestricted_policy,
        "user_policy": petrov_grafana_policy,
    }
}

test_single_host_cidr_does_not_allow_adjacent_ip if {
    not allow with input as {
        "user": {"username": "ivanov", "role": "user", "groups": ["grafana-users"]},
        "resource": "grafana",
        "action": "open_session",
        "request": {"ip_address": "192.168.56.2", "requested_at": "2026-08-14T07:00:00Z"},
        "policy": unrestricted_policy,
        "user_policy": ivanov_grafana_policy,
    }
}

test_individual_policy_is_authoritative_for_assigned_user if {
    allow with input as {
        "user": {"username": "ivanov", "role": "user", "groups": ["grafana-users"]},
        "resource": "grafana",
        "action": "open_session",
        "request": {"ip_address": "192.168.56.1", "requested_at": "2026-08-15T07:00:00Z"},
        "policy": business_hours_policy,
        "user_policy": ivanov_grafana_policy,
    }
}

test_admin_can_open_admin_panel_session if {
    allow with input as {
        "user": {
            "username": "ivanov",
            "role": "admin",
            "groups": ["employees", "privileged-resource-users"],
        },
        "resource": "admin-panel",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-14T10:00:00Z"},
        "policy": unrestricted_policy,
    }
}

test_user_with_resource_group_can_open_registered_resource_session if {
    allow with input as {
        "user": {
            "username": "ivanov",
            "role": "user",
            "groups": ["resource-new-resource-users"],
        },
        "resource": "new-resource",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-14T10:00:00Z"},
        "policy": unrestricted_policy,
    }
}

test_user_without_resource_group_cannot_open_registered_resource_session if {
    not allow with input as {
        "user": {
            "username": "petrov",
            "role": "user",
            "groups": ["employees"],
        },
        "resource": "new-resource",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-14T10:00:00Z"},
        "policy": unrestricted_policy,
    }
}

test_user_cannot_open_admin_panel_session if {
    not allow with input as {
        "user": {
            "username": "petrov",
            "role": "user",
            "groups": ["employees"],
        },
        "resource": "admin-panel",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-14T10:00:00Z"},
        "policy": unrestricted_policy,
    }
}

test_employee_can_open_test_app_session if {
    allow with input as {
        "user": {
            "username": "petrov",
            "role": "user",
            "groups": ["employees"],
        },
        "resource": "test-app",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-14T10:00:00Z"},
        "policy": unrestricted_policy,
    }
}

test_user_without_employee_group_cannot_open_test_app_session if {
    not allow with input as {
        "user": {
            "username": "guest",
            "role": "user",
            "groups": [],
        },
        "resource": "test-app",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-14T10:00:00Z"},
        "policy": unrestricted_policy,
    }
}

test_grafana_user_allowed_from_trusted_network_during_business_hours if {
    allow with input as {
        "user": {
            "username": "petrov",
            "role": "user",
            "groups": ["employees", "grafana-users"],
        },
        "resource": "grafana",
        "action": "open_session",
        "request": {
            "ip_address": "192.168.56.1",
            "requested_at": "2026-07-31T09:00:00Z",
        },
        "policy": business_hours_policy,
    }
}

test_grafana_user_denied_from_untrusted_network if {
    not allow with input as {
        "user": {
            "username": "petrov",
            "role": "user",
            "groups": ["grafana-users"],
        },
        "resource": "grafana",
        "action": "open_session",
        "request": {
            "ip_address": "203.0.113.10",
            "requested_at": "2026-07-31T09:00:00Z",
        },
        "policy": business_hours_policy,
    }
}

test_grafana_user_denied_outside_business_hours if {
    not allow with input as {
        "user": {
            "username": "petrov",
            "role": "user",
            "groups": ["grafana-users"],
        },
        "resource": "grafana",
        "action": "open_session",
        "request": {
            "ip_address": "127.0.0.1",
            "requested_at": "2026-07-31T20:30:00Z",
        },
        "policy": business_hours_policy,
    }
}

test_grafana_user_denied_on_weekend if {
    not allow with input as {
        "user": {
            "username": "petrov",
            "role": "user",
            "groups": ["grafana-users"],
        },
        "resource": "grafana",
        "action": "open_session",
        "request": {
            "ip_address": "127.0.0.1",
            "requested_at": "2026-08-01T09:00:00Z",
        },
        "policy": business_hours_policy,
    }
}

test_admin_without_grafana_group_is_denied if {
    not allow with input as {
        "user": {
            "username": "ivanov",
            "role": "admin",
            "groups": ["privileged-resource-users"],
        },
        "resource": "grafana",
        "action": "open_session",
        "request": {
            "ip_address": "127.0.0.1",
            "requested_at": "2026-07-31T09:00:00Z",
        },
        "policy": business_hours_policy,
    }
}

test_system_management_user_cannot_open_assigned_resource if {
    not allow with input as {
        "user": {
            "username": "admin1",
            "role": "user",
            "groups": ["admins", "employees", "grafana-users"],
        },
        "resource": "grafana",
        "action": "open_session",
        "request": {
            "ip_address": "127.0.0.1",
            "requested_at": "2026-07-31T09:00:00Z",
        },
        "policy": business_hours_policy,
    }
}

test_postgres_editor_can_open_postgres_demo_during_allowed_time if {
    allow with input as {
        "user": {"username": "petrov", "role": "user", "groups": ["postgres-demo-editors"]},
        "resource": "postgres-demo",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-11T10:00:00Z"},
        "policy": business_hours_policy,
    }
}

test_postgres_reader_can_open_postgres_demo_during_allowed_time if {
    allow with input as {
        "user": {"username": "ivanov", "role": "admin", "groups": ["postgres-demo-readers"]},
        "resource": "postgres-demo",
        "action": "open_session",
        "request": {"ip_address": "192.168.56.1", "requested_at": "2026-08-11T10:00:00Z"},
        "policy": business_hours_policy,
    }
}

test_other_user_cannot_open_postgres_demo if {
    not allow with input as {
        "user": {"username": "guest", "role": "user", "groups": ["employees"]},
        "resource": "postgres-demo",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-11T10:00:00Z"},
        "policy": business_hours_policy,
    }
}

test_postgres_demo_is_denied_outside_allowed_time if {
    not allow with input as {
        "user": {"username": "petrov", "role": "user", "groups": ["postgres-demo-editors"]},
        "resource": "postgres-demo",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-11T21:30:00Z"},
        "policy": business_hours_policy,
    }
}

test_dedicated_tester_can_open_grafana_admin_profile if {
    allow with input as {
        "user": {
            "username": "target-admin-tester",
            "role": "user",
            "groups": ["resource-grafana-admin-test-users"],
        },
        "resource": "grafana-admin-test",
        "action": "open_session",
        "request": {
            "ip_address": "192.168.56.1",
            "requested_at": "2026-08-14T10:00:00Z",
        },
        "policy": business_hours_policy,
    }
}

test_ordinary_grafana_user_cannot_open_grafana_admin_profile if {
    not allow with input as {
        "user": {
            "username": "petrov",
            "role": "user",
            "groups": ["grafana-users"],
        },
        "resource": "grafana-admin-test",
        "action": "open_session",
        "request": {
            "ip_address": "192.168.56.1",
            "requested_at": "2026-08-14T10:00:00Z",
        },
        "policy": business_hours_policy,
    }
}

test_dedicated_tester_can_open_postgres_superuser_profile if {
    allow with input as {
        "user": {
            "username": "target-admin-tester",
            "role": "user",
            "groups": ["resource-postgres-superuser-test-users"],
        },
        "resource": "postgres-superuser-test",
        "action": "open_session",
        "request": {
            "ip_address": "127.0.0.1",
            "requested_at": "2026-08-14T10:00:00Z",
        },
        "policy": business_hours_policy,
    }
}

test_postgres_editor_cannot_open_postgres_superuser_profile if {
    not allow with input as {
        "user": {
            "username": "petrov",
            "role": "user",
            "groups": ["postgres-demo-editors"],
        },
        "resource": "postgres-superuser-test",
        "action": "open_session",
        "request": {
            "ip_address": "127.0.0.1",
            "requested_at": "2026-08-14T10:00:00Z",
        },
        "policy": business_hours_policy,
    }
}
