#!/usr/bin/env bash
set -euo pipefail

pfx_dir="${PFX_DIR:-/opt/lightweight-pam-loadtest/pfx}"
cert_dir="${CERT_DIR:-/opt/lightweight-pam-loadtest/certs}"
pfx_password="${PFX_PASSWORD:-12345678}"

mkdir -p "$cert_dir"
chmod 700 "$cert_dir"
usernames=(admin1 approver1 petrov)
for number in $(seq 1 10); do
  usernames+=("testuser${number}")
done
for username in "${usernames[@]}"; do
  pfx="$pfx_dir/${username}-testing.pfx"
  cert="$cert_dir/${username}-cert.pem"
  key="$cert_dir/${username}-key.pem"
  if [[ ! -s "$pfx" ]]; then
    printf 'Missing PFX: %s\n' "$pfx" >&2
    exit 2
  fi
  openssl pkcs12 -in "$pfx" -clcerts -nokeys -passin "pass:$pfx_password" -out "$cert"
  openssl pkcs12 -in "$pfx" -nocerts -nodes -passin "pass:$pfx_password" -out "$key"
  chmod 600 "$cert" "$key"
  printf 'Prepared certificate pair for %s.\n' "$username"
done
