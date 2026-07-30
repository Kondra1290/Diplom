ui = false
disable_mlock = true
api_addr = "https://localhost:8300"

storage "file" {
  path = "./vault/data"
}

listener "tcp" {
  address = "127.0.0.1:8300"
  tls_disable = false
  tls_cert_file = "./backend/certs/server-cert.pem"
  tls_key_file = "./backend/certs/server-key.pem"
  tls_min_version = "tls13"
}
