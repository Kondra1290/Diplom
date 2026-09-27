#!/usr/bin/env bash
set -euo pipefail

TARGET_IP=${TARGET_IP:-192.168.56.11}
LDAP_HOST=${LDAP_HOST:-ldap.corp.test}
ARCHIVE_PATH=${1:-/home/kas/openldap-migration.tar.gz}
EXPECTED_SHA256=${EXPECTED_SHA256:-}
PROJECT_ROOT=${PROJECT_ROOT:-/media/sf_Diplom}
TARGET_BACKUP_ROOT=${TARGET_BACKUP_ROOT:-/root/ldap-target-pre-restore}

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo on the target Ubuntu server.' >&2
  exit 1
fi

if ! ip -4 address show | grep -Fqw "${TARGET_IP}"; then
  echo "Safety check failed: this host does not own ${TARGET_IP}." >&2
  exit 1
fi

if [[ ! -s ${ARCHIVE_PATH} ]]; then
  echo "OpenLDAP migration archive is missing or empty: ${ARCHIVE_PATH}" >&2
  exit 1
fi

if [[ -n ${EXPECTED_SHA256} ]]; then
  printf '%s  %s\n' "${EXPECTED_SHA256}" "${ARCHIVE_PATH}" | sha256sum --check -
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y slapd ldap-utils
systemctl stop slapd

restore_root=$(mktemp -d /root/openldap-migration.XXXXXX)
cleanup() {
  rm -rf -- "${restore_root}"
}
trap cleanup EXIT

tar -xzf "${ARCHIVE_PATH}" -C "${restore_root}"
backup_directory=$(find "${restore_root}" -mindepth 1 -maxdepth 1 -type d -name 'openldap-*' -print -quit)
if [[ -z ${backup_directory} ]]; then
  echo 'The archive does not contain a recognized OpenLDAP backup directory.' >&2
  exit 1
fi

(
  cd "${backup_directory}"
  sha256sum --check SHA256SUMS
)

for required_file in config.ldif data.ldif tls/ca.crt tls/slapd.crt tls/slapd.key; do
  if [[ ! -s ${backup_directory}/${required_file} ]]; then
    echo "Required backup artifact is missing: ${required_file}" >&2
    exit 1
  fi
done

if [[ $(readlink -f /etc/ldap/slapd.d) != /etc/ldap/slapd.d ]] ||
   [[ $(readlink -f /var/lib/ldap) != /var/lib/ldap ]]; then
  echo 'Unexpected OpenLDAP target paths; refusing destructive restore.' >&2
  exit 1
fi

target_backup="${TARGET_BACKUP_ROOT}/before-restore-$(date -u +%Y%m%d-%H%M%S)"
install -d -m 0700 "${target_backup}"
cp -a /etc/ldap/slapd.d "${target_backup}/slapd.d"
cp -a /var/lib/ldap "${target_backup}/data"

rm -rf -- /etc/ldap/slapd.d/* /var/lib/ldap/*
install -d -m 0750 -o openldap -g openldap /etc/ldap/tls
rm -rf -- /etc/ldap/tls/*
cp -a "${backup_directory}/tls/." /etc/ldap/tls/

slapadd -n 0 -F /etc/ldap/slapd.d -l "${backup_directory}/config.ldif"
slapadd -n 1 -F /etc/ldap/slapd.d -l "${backup_directory}/data.ldif"
chown -R openldap:openldap /etc/ldap/slapd.d /var/lib/ldap /etc/ldap/tls
chmod 0750 /etc/ldap/tls
chmod 0640 /etc/ldap/tls/slapd.key
if [[ -f /etc/ldap/tls/ca.key ]]; then
  chmod 0600 /etc/ldap/tls/ca.key
fi

if grep -q '^SLAPD_SERVICES=' /etc/default/slapd; then
  sed -i 's|^SLAPD_SERVICES=.*|SLAPD_SERVICES="ldapi:/// ldaps:///"|' /etc/default/slapd
else
  printf '%s\n' 'SLAPD_SERVICES="ldapi:/// ldaps:///"' >>/etc/default/slapd
fi

hosts_temporary=$(mktemp /etc/hosts.password-manager.XXXXXX)
awk -v ldap_host="${LDAP_HOST}" '
  index(" " $0 " ", " " ldap_host " ") { next }
  { print }
' /etc/hosts >"${hosts_temporary}"
printf '%s %s ldap-server\n' "${TARGET_IP}" "${LDAP_HOST}" >>"${hosts_temporary}"
install -m 0644 "${hosts_temporary}" /etc/hosts
rm -f -- "${hosts_temporary}"

slaptest -u
systemctl enable slapd
systemctl start slapd
systemctl is-active --quiet slapd

if [[ -r /etc/ldap/tls/ca.key ]]; then
  LDAP_IP="${TARGET_IP}" LDAP_HOST="${LDAP_HOST}" \
    bash "${PROJECT_ROOT}/ldap/reissue-ldap-server-certificate.sh"
else
  echo 'LDAP CA private key is offline; preserving the certificate and validating its DNS identity.'
  openssl s_client \
    -connect "${LDAP_HOST}:636" \
    -servername "${LDAP_HOST}" \
    -verify_hostname "${LDAP_HOST}" \
    -CAfile /etc/ldap/tls/ca.crt \
    -verify_return_error </dev/null 2>/dev/null |
    grep -Fq 'Verify return code: 0 (ok)'
fi

LDAPTLS_CACERT=/etc/ldap/tls/ca.crt ldapsearch \
  -x -LLL -H "ldaps://${LDAP_HOST}:636" \
  -b 'dc=corp,dc=test' -s base '(objectClass=*)' dn >/dev/null

if ss -lnt | grep -Eq ':389\b'; then
  echo 'Plain LDAP port 389 is unexpectedly listening.' >&2
  exit 1
fi
ss -lnt | grep -Eq ':636\b'

echo "OpenLDAP was restored on ${TARGET_IP}. Pre-restore target backup: ${target_backup}"
