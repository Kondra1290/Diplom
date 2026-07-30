package access

test_admin_can_read_admin_panel if {
    allow with input as {
        "user": {
            "username": "ivanov",
            "role": "admin",
            "groups": ["employees", "password-manager-admins"],
        },
        "resource": "admin-panel",
        "action": "read_secret",
    }
}

test_admin_can_read_registered_resource if {
    allow with input as {
        "user": {
            "username": "ivanov",
            "role": "admin",
            "groups": ["employees", "password-manager-admins"],
        },
        "resource": "new-resource",
        "action": "read_secret",
    }
}

test_user_cannot_read_admin_panel if {
    not allow with input as {
        "user": {
            "username": "petrov",
            "role": "user",
            "groups": ["employees"],
        },
        "resource": "admin-panel",
        "action": "read_secret",
    }
}

test_employee_can_read_test_app if {
    allow with input as {
        "user": {
            "username": "petrov",
            "role": "user",
            "groups": ["employees"],
        },
        "resource": "test-app",
        "action": "read_secret",
    }
}

test_user_without_employee_group_cannot_read_test_app if {
    not allow with input as {
        "user": {
            "username": "guest",
            "role": "user",
            "groups": [],
        },
        "resource": "test-app",
        "action": "read_secret",
    }
}
