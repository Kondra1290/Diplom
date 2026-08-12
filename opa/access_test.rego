package access

test_admin_can_open_admin_panel_session if {
    allow with input as {
        "user": {
            "username": "ivanov",
            "role": "admin",
            "groups": ["employees", "privileged-resource-users"],
        },
        "resource": "admin-panel",
        "action": "open_session",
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
    }
}

test_postgres_editor_can_open_postgres_demo_during_allowed_time if {
    allow with input as {
        "user": {"username": "petrov", "role": "user", "groups": ["postgres-demo-editors"]},
        "resource": "postgres-demo",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-11T10:00:00Z"},
    }
}

test_postgres_reader_can_open_postgres_demo_during_allowed_time if {
    allow with input as {
        "user": {"username": "ivanov", "role": "admin", "groups": ["postgres-demo-readers"]},
        "resource": "postgres-demo",
        "action": "open_session",
        "request": {"ip_address": "192.168.56.1", "requested_at": "2026-08-11T10:00:00Z"},
    }
}

test_other_user_cannot_open_postgres_demo if {
    not allow with input as {
        "user": {"username": "guest", "role": "user", "groups": ["employees"]},
        "resource": "postgres-demo",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-11T10:00:00Z"},
    }
}

test_postgres_demo_is_denied_outside_allowed_time if {
    not allow with input as {
        "user": {"username": "petrov", "role": "user", "groups": ["postgres-demo-editors"]},
        "resource": "postgres-demo",
        "action": "open_session",
        "request": {"ip_address": "127.0.0.1", "requested_at": "2026-08-11T21:30:00Z"},
    }
}
