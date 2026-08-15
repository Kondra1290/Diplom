#!/usr/bin/env bash
set -euo pipefail

OLD_HOST_IP=${OLD_HOST_IP:-192.168.56.11}
NEW_LDAP_IP=${NEW_LDAP_IP:-192.168.56.12}
NEW_LDAP_HOST=${NEW_LDAP_HOST:-ldap.corp.test}
GATEWAY_HOST=${GATEWAY_HOST:-gateway.corp.test}
LDAP_CA_PATH=${LDAP_CA_PATH:-/etc/ldap/tls/ca.crt}
SCRIPT_DIRECTORY=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo on the old Ubuntu Desktop host.' >&2
  exit 1
fi

if ! ip -4 address show | grep -Fqw "${OLD_HOST_IP}"; then
  echo "Safety check failed: this host does not own ${OLD_HOST_IP}." >&2
  exit 1
fi

if [[ ! -r ${LDAP_CA_PATH} ]]; then
  echo "LDAP CA certificate not found: ${LDAP_CA_PATH}" >&2
  exit 1
fi

if dpkg-query -W -f='${Status}' slapd 2>/dev/null | grep -Fq 'install ok installed'; then
  bash "${SCRIPT_DIRECTORY}/backup-openldap.sh"
fi

# Preserve the public LDAP CA for future ldap-utils diagnostics after the old
# server key and /etc/ldap/tls are removed.
install -m 0644 "${LDAP_CA_PATH}" /usr/local/share/ca-certificates/password-manager-ldap-ca.crt
update-ca-certificates >/dev/null

hosts_temporary=$(mktemp /etc/hosts.password-manager.XXXXXX)
cleanup() {
  rm -f -- "${hosts_temporary}"
}
trap cleanup EXIT

awk -v ldap_host="${NEW_LDAP_HOST}" -v gateway_host="${GATEWAY_HOST}" '
  $1 == "127.0.1.1" { next }
  index(" " $0 " ", " " ldap_host " ") { next }
  index(" " $0 " ", " " gateway_host " ") { next }
  { print }
' /etc/hosts >"${hosts_temporary}"
printf '127.0.1.1 %s gateway\n' "${GATEWAY_HOST}" >>"${hosts_temporary}"
printf '%s %s ldap-server\n' "${NEW_LDAP_IP}" "${NEW_LDAP_HOST}" >>"${hosts_temporary}"
install -m 0644 "${hosts_temporary}" /etc/hosts

LDAPTLS_CACERT=/etc/ssl/certs/ca-certificates.crt ldapsearch \
  -x \
  -LLL \
  -H "ldaps://${NEW_LDAP_HOST}:636" \
  -b 'dc=corp,dc=test' \
  -s base \
  '(objectClass=*)' \
  dn >/dev/null

DEBIAN_FRONTEND=noninteractive apt-get purge -y slapd

for retired_path in /etc/ldap/slapd.d /etc/ldap/tls /var/lib/ldap; do
  if [[ -e ${retired_path} ]]; then
    rm -rf -- "${retired_path}"
  fi
done

hostnamectl set-hostname "${GATEWAY_HOST}"

if dpkg-query -W -f='${Status}' slapd 2>/dev/null | grep -Fq 'install ok installed'; then
  echo 'slapd is still installed after purge.' >&2
  exit 1
fi

if ss -lnt | grep -Eq ':(389|636)\b'; then
  echo 'An LDAP listener is still present on the retired host.' >&2
  exit 1
fi

systemctl is-active --quiet nginx
systemctl is-active --quiet grafana-server

echo "Old OpenLDAP retired. ${GATEWAY_HOST} remains the mTLS gateway; ${NEW_LDAP_HOST} resolves to ${NEW_LDAP_IP}."
