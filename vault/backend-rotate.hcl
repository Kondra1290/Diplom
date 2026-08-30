path "secret/data/test-app" {
  capabilities = ["read", "update"]
}

path "secret/data/admin-panel" {
  capabilities = ["read", "update"]
}

path "secret/data/grafana" {
  capabilities = ["read", "update"]
}

path "secret/data/postgres-demo/*" {
  capabilities = ["read", "update"]
}

path "secret/data/resources/*" {
  capabilities = ["read", "update"]
}

path "secret/data/rotation-pending/*" {
  capabilities = ["create", "read", "update", "delete"]
}

path "secret/data/ldap-service-account" {
  capabilities = ["read", "update"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}
