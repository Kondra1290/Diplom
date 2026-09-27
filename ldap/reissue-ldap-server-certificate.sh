#!/usr/bin/env bash
set -euo pipefail

TLS_DIR=${LDAP_TLS_DIR:-/etc/ldap/tls}
CA_KEY_PATH=${LDAP_CA_KEY_PATH:-${TLS_DIR}/ca.key}
LDAP_HOST=${LDAP_HOST:-ldap.corp.test}
LDAP_IP=${LDAP_IP:-192.168.56.11}
BACKUP_ROOT=${LDAP_CERT_BACKUP_ROOT:-/root/ldap-cert-backups}
BACKUP_DIRECTORY="${BACKUP_ROOT}/before-reissue-$(date -u +%Y%m%d-%H%M%S)"
temporary_directory=$(mktemp -d /tmp/ldap-cert-reissue.XXXXXX)
certificate_installed=false
completed=false

cleanup() {
  if [[ ${certificate_installed} == true && ${completed} != true ]]; then
    install -m 0644 -o openldap -g openldap "${BACKUP_DIRECTORY}/slapd.crt" "${TLS_DIR}/slapd.crt"
    systemctl restart slapd || true
  fi
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo on the LDAP server.' >&2
  exit 1
fi

if ! ip -4 address show | grep -Fqw "${LDAP_IP}"; then
  echo "Safety check failed: this host does not own ${LDAP_IP}." >&2
  exit 1
fi

for required_file in ca.crt slapd.crt slapd.key; do
  if [[ ! -r ${TLS_DIR}/${required_file} ]]; then
    echo "Required TLS file is missing: ${TLS_DIR}/${required_file}" >&2
    exit 1
  fi
done

if [[ ! -r ${CA_KEY_PATH} ]]; then
  echo "Required offline CA key is missing: ${CA_KEY_PATH}" >&2
  exit 1
fi

ca_certificate_public_key=$(openssl x509 -in "${TLS_DIR}/ca.crt" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
ca_private_public_key=$(openssl pkey -in "${CA_KEY_PATH}" -pubout -outform DER | sha256sum | cut -d' ' -f1)
if [[ ${ca_certificate_public_key} != "${ca_private_public_key}" ]]; then
  echo 'The supplied offline CA key does not match the installed CA certificate.' >&2
  exit 1
fi

install -d -m 0700 "${BACKUP_DIRECTORY}"
cp -a "${TLS_DIR}/slapd.crt" "${BACKUP_DIRECTORY}/slapd.crt"

cat >"${temporary_directory}/slapd.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:${LDAP_HOST},IP:${LDAP_IP}
EOF

openssl req -new -sha256 \
  -key "${TLS_DIR}/slapd.key" \
  -subj "/CN=${LDAP_HOST}" \
  -out "${temporary_directory}/slapd.csr"

openssl x509 -req -sha256 \
  -in "${temporary_directory}/slapd.csr" \
  -CA "${TLS_DIR}/ca.crt" \
  -CAkey "${CA_KEY_PATH}" \
  -CAserial "${TLS_DIR}/ca.srl" \
  -CAcreateserial \
  -days 825 \
  -extfile "${temporary_directory}/slapd.ext" \
  -out "${temporary_directory}/slapd.crt"

openssl verify -CAfile "${TLS_DIR}/ca.crt" "${temporary_directory}/slapd.crt"

certificate_public_key=$(openssl x509 -in "${temporary_directory}/slapd.crt" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
private_public_key=$(openssl pkey -in "${TLS_DIR}/slapd.key" -pubout -outform DER | sha256sum | cut -d' ' -f1)
if [[ ${certificate_public_key} != "${private_public_key}" ]]; then
  echo 'The new certificate does not match the installed private key.' >&2
  exit 1
fi

install -m 0644 -o openldap -g openldap "${temporary_directory}/slapd.crt" "${TLS_DIR}/slapd.crt"
certificate_installed=true
slaptest -u >/dev/null
systemctl restart slapd
systemctl is-active --quiet slapd

openssl s_client \
  -connect "127.0.0.1:636" \
  -servername "${LDAP_HOST}" \
  -CAfile "${TLS_DIR}/ca.crt" \
  -verify_return_error </dev/null 2>/dev/null | grep -Fq 'Verify return code: 0 (ok)'

completed=true
openssl x509 -in "${TLS_DIR}/slapd.crt" -noout -subject -issuer -dates -ext subjectAltName
echo "LDAP server certificate reissued for DNS:${LDAP_HOST} and IP:${LDAP_IP}."
