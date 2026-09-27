#!/usr/bin/env bash
set -euo pipefail

OLD_LDAP_IP=${OLD_LDAP_IP:-192.168.56.12}
NEW_LDAP_IP=${NEW_LDAP_IP:-192.168.56.11}
LDAP_HOST=${LDAP_HOST:-ldap.corp.test}
LDAP_CA_PATH=${LDAP_CA_PATH:-/etc/ldap/tls/ca.crt}

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo on the old LDAP server.' >&2
  exit 1
fi

if ! ip -4 address show | grep -Fqw "${OLD_LDAP_IP}"; then
  echo "Safety check failed: this host does not own ${OLD_LDAP_IP}." >&2
  exit 1
fi

if [[ ! -r ${LDAP_CA_PATH} ]]; then
  echo "LDAP CA certificate not found: ${LDAP_CA_PATH}" >&2
  exit 1
fi

openssl s_client \
  -connect "${NEW_LDAP_IP}:636" \
  -servername "${LDAP_HOST}" \
  -verify_hostname "${LDAP_HOST}" \
  -CAfile "${LDAP_CA_PATH}" \
  -verify_return_error </dev/null 2>/dev/null |
  grep -Fq 'Verify return code: 0 (ok)'

if command -v password-manager-openldap-backup >/dev/null; then
  password-manager-openldap-backup
fi

systemctl disable --now password-manager-openldap-maintenance.timer 2>/dev/null || true
systemctl disable --now slapd

if systemctl is-active --quiet slapd; then
  echo 'Old slapd service is still active.' >&2
  exit 1
fi
if ss -lnt | grep -Eq ':(389|636)\b'; then
  echo 'An LDAP listener is still present on the old server.' >&2
  exit 1
fi

echo "Old OpenLDAP is stopped and disabled. The active directory is ${LDAP_HOST} at ${NEW_LDAP_IP}."
