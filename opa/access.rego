package access

default allow := false

allow if {
    input.user.role == "admin"
    input.action == "read_secret"
}

allow if {
    input.user.role == "user"
    "employees" in input.user.groups
    input.resource == "test-app"
    input.action == "read_secret"
}
