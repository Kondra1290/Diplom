path "secret/data/test-app" {
  capabilities = ["read"]
}

path "secret/data/admin-panel" {
  capabilities = ["read"]
}

path "secret/data/grafana" {
  capabilities = ["read"]
}

path "secret/data/ldap-service-account" {
  capabilities = ["read"]
}

path "secret/data/postgres-demo/petrov" {
  capabilities = ["read"]
}

path "secret/data/postgres-demo/ivanov" {
  capabilities = ["read"]
}

# Accounts created through the privileged PostgreSQL broker are selected per
# PAM user. The policy exposes values only to the backend, never to browsers.
path "secret/data/postgres-demo/managed/*" {
  capabilities = ["read"]
}

path "secret/data/resources/706fcaf8-7faa-426d-aa74-f39c8720084f" {
  capabilities = ["read"]
}

path "secret/data/resources/efc0b987-d737-470c-82c0-0252509194bd" {
  capabilities = ["read"]
}

path "transit/sign/pam-audit-checkpoint" {
  capabilities = ["update"]
}

# Backend may sign only validated client CSRs through the constrained role.
# The intermediate CA private key is never exportable through this policy.
path "pki_int/sign/pam-client" {
  capabilities = ["update"]
}

path "pki_int/sign/pam-device" {
  capabilities = ["update"]
}

path "pki_int/sign/pam-local-agent" {
  capabilities = ["update"]
}

path "pki_int/sign/pam-enrollment-station" {
  capabilities = ["update"]
}

# The backend receives a single-use AppRole SecretID at process start and
# keeps only a renewable periodic service token in memory afterwards.
path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "secret/data/resources/84ba0da8-02ab-4a7f-8acd-b6c0e9ede926" {
  capabilities = ["read"]
}

path "secret/data/resources/ceb307d4-4964-479e-a225-96cbaa800daa" {
  capabilities = ["read"]
}

path "secret/data/resources/04268d24-c220-409f-bf04-2316ea104928" {
  capabilities = ["read"]
}
