#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
project_root=$(cd -- "${script_dir}/.." && pwd)
cert_root="${project_root}/backend/certs"
timestamp=$(date -u +%Y%m%dT%H%M%SZ)
backup_root="${project_root}/.backups/certificate-renewal/${timestamp}"
staging_root=$(mktemp -d)
committed=false

required_files=(
  server-key.pem server-cert.pem ca-cert.pem ca-key.pem ca-cert.srl
  opa-server-key.pem opa-server-cert.pem opa-ca-cert.pem opa-ca-key.pem opa-ca-cert.srl
  audit-receiver-server-key.pem audit-receiver-server-cert.pem
  audit-receiver-ca-cert.pem audit-receiver-ca-key.pem audit-receiver-ca-cert.srl
)
for name in "${required_files[@]}"; do
  if [[ ! -f "${cert_root}/${name}" ]]; then
    echo "Required certificate file is missing: ${cert_root}/${name}" >&2
    exit 1
  fi
done

mkdir -p -- "${backup_root}"
for name in \
  server-cert.pem ca-cert.srl \
  opa-server-cert.pem opa-ca-cert.srl \
  audit-receiver-server-cert.pem audit-receiver-ca-cert.srl; do
  cp -p -- "${cert_root}/${name}" "${backup_root}/${name}"
done

cleanup() {
  if [[ ${committed} != true ]]; then
    for name in ca-cert.srl opa-ca-cert.srl audit-receiver-ca-cert.srl; do
      cp -p -- "${backup_root}/${name}" "${cert_root}/${name}"
    done
  fi
  rm -rf -- "${staging_root}"
}
trap cleanup EXIT

issue_server_certificate() {
  local label=$1
  local common_name=$2
  local san=$3
  local key_name=$4
  local ca_name=$5
  local ca_key_name=$6
  local serial_name=$7
  local csr="${staging_root}/${label}.csr"
  local certificate="${staging_root}/${label}-cert.pem"

  openssl req -new -sha256 \
    -key "${cert_root}/${key_name}" \
    -subj "/CN=${common_name}" \
    -addext 'basicConstraints=critical,CA:FALSE' \
    -addext 'keyUsage=critical,digitalSignature,keyEncipherment' \
    -addext 'extendedKeyUsage=serverAuth' \
    -addext "subjectAltName=${san}" \
    -out "${csr}"
  openssl x509 -req -sha256 -days 397 \
    -in "${csr}" \
    -CA "${cert_root}/${ca_name}" \
    -CAkey "${cert_root}/${ca_key_name}" \
    -CAserial "${cert_root}/${serial_name}" \
    -copy_extensions copy \
    -out "${certificate}"
  openssl verify -CAfile "${cert_root}/${ca_name}" "${certificate}"
  openssl x509 -in "${certificate}" -noout -checkhost "${common_name}"
}

issue_server_certificate \
  main-server diplom.demo.test \
  'DNS:localhost,DNS:diplom.demo.test,IP:127.0.0.1,IP:192.168.1.11,IP:192.168.56.1' \
  server-key.pem ca-cert.pem ca-key.pem ca-cert.srl
issue_server_certificate \
  opa-server localhost \
  'DNS:localhost,IP:127.0.0.1' \
  opa-server-key.pem opa-ca-cert.pem opa-ca-key.pem opa-ca-cert.srl
issue_server_certificate \
  audit-receiver-server audit-receiver.corp.test \
  'DNS:audit-receiver.corp.test,IP:192.168.56.13' \
  audit-receiver-server-key.pem audit-receiver-ca-cert.pem \
  audit-receiver-ca-key.pem audit-receiver-ca-cert.srl

cp -- "${staging_root}/main-server-cert.pem" "${cert_root}/server-cert.pem"
cp -- "${staging_root}/opa-server-cert.pem" "${cert_root}/opa-server-cert.pem"
cp -- "${staging_root}/audit-receiver-server-cert.pem" \
  "${cert_root}/audit-receiver-server-cert.pem"
committed=true

for name in server-cert.pem opa-server-cert.pem audit-receiver-server-cert.pem; do
  openssl x509 -in "${cert_root}/${name}" -noout -subject -issuer -dates -serial
done
echo "Previous certificates and serial files: ${backup_root}"
