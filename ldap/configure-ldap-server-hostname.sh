#!/usr/bin/env bash
set -euo pipefail

LDAP_HOST=${LDAP_HOST:-ldap.corp.test}
LDAP_ALIAS=${LDAP_ALIAS:-ldap-server}
LDAP_IP=${LDAP_IP:-192.168.56.11}

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo on the LDAP server.' >&2
  exit 1
fi

if ! ip -4 address show | grep -Fqw "${LDAP_IP}"; then
  echo "Safety check failed: this host does not own ${LDAP_IP}." >&2
  exit 1
fi

hosts_temporary=$(mktemp /etc/hosts.password-manager.XXXXXX)
cleanup() {
  rm -f -- "${hosts_temporary}"
}
trap cleanup EXIT

awk -v ldap_host="${LDAP_HOST}" -v ldap_alias="${LDAP_ALIAS}" '
  $1 == "127.0.1.1" { next }
  index(" " $0 " ", " " ldap_host " ") { next }
  index(" " $0 " ", " " ldap_alias " ") { next }
  { print }
' /etc/hosts >"${hosts_temporary}"
printf '127.0.1.1 %s\n' "${LDAP_ALIAS}" >>"${hosts_temporary}"
printf '%s %s %s\n' "${LDAP_IP}" "${LDAP_HOST}" "${LDAP_ALIAS}" >>"${hosts_temporary}"
install -m 0644 "${hosts_temporary}" /etc/hosts
hostnamectl set-hostname "${LDAP_HOST}"

test "$(hostname)" = "${LDAP_HOST}"
getent hosts "${LDAP_HOST}"
echo "LDAP server hostname configured: ${LDAP_HOST} (${LDAP_IP})."
