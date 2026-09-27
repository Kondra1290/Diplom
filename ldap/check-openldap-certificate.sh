#!/usr/bin/env bash
set -euo pipefail

TLS_DIR=${LDAP_TLS_DIR:-/etc/ldap/tls}
LDAP_HOST=${LDAP_HOST:-ldap.corp.test}
LDAP_IP=${LDAP_IP:-192.168.56.11}
VERIFY_IP_SAN=${LDAP_VERIFY_IP_SAN:-false}
WARNING_DAYS=${LDAP_CERTIFICATE_WARNING_DAYS:-30}

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo on the LDAP server.' >&2
  exit 1
fi

if [[ ! ${WARNING_DAYS} =~ ^[1-9][0-9]*$ ]]; then
  echo "LDAP_CERTIFICATE_WARNING_DAYS must be a positive integer: ${WARNING_DAYS}" >&2
  exit 1
fi

for required_file in ca.crt slapd.crt slapd.key; do
  if [[ ! -r ${TLS_DIR}/${required_file} ]]; then
    echo "Required LDAP TLS file is missing: ${TLS_DIR}/${required_file}" >&2
    exit 1
  fi
done

openssl verify -CAfile "${TLS_DIR}/ca.crt" "${TLS_DIR}/slapd.crt" >/dev/null
certificate_public_key=$(openssl x509 -in "${TLS_DIR}/slapd.crt" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
private_public_key=$(openssl pkey -in "${TLS_DIR}/slapd.key" -pubout -outform DER | sha256sum | cut -d' ' -f1)
if [[ ${certificate_public_key} != "${private_public_key}" ]]; then
  echo 'The LDAP certificate does not match the installed private key.' >&2
  exit 1
fi

if ! openssl x509 -checkend "$((WARNING_DAYS * 86400))" -noout -in "${TLS_DIR}/slapd.crt"; then
  echo "LDAP server certificate expires within ${WARNING_DAYS} days." >&2
  exit 1
fi

if [[ ${VERIFY_IP_SAN} == true ]]; then
  openssl s_client -connect "${LDAP_IP}:636" -verify_ip "${LDAP_IP}" -CAfile "${TLS_DIR}/ca.crt" -verify_return_error </dev/null 2>/dev/null | grep -Fq 'Verify return code: 0 (ok)'
fi
openssl s_client -connect "${LDAP_IP}:636" -servername "${LDAP_HOST}" -verify_hostname "${LDAP_HOST}" -CAfile "${TLS_DIR}/ca.crt" -verify_return_error </dev/null 2>/dev/null | grep -Fq 'Verify return code: 0 (ok)'

openssl x509 -in "${TLS_DIR}/slapd.crt" -noout -subject -issuer -dates -ext subjectAltName
echo "LDAP certificate is valid for more than ${WARNING_DAYS} days and passes DNS TLS verification."
