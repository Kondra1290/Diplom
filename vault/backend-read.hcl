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

path "secret/data/postgres-demo/jit-manager" {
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

# The backend can submit only pre-validated CSR requests to the constrained
# client-certificate role. It cannot read or export the intermediate CA key.
path "pki_int/sign/pam-client" {
  capabilities = ["update"]
}

# The AppRole SecretID is intentionally single-use. The running backend keeps
# its narrowly scoped periodic service token alive without requesting another
# SecretID or persisting a token on disk.
path "auth/token/renew-self" {
  capabilities = ["update"]
}
