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

path "secret/data/ldap-service-account" {
  capabilities = ["read", "update"]
}
