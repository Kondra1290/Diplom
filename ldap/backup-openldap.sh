#!/usr/bin/env bash
set -euo pipefail

BASE_DN=${LDAP_BASE_DN:-dc=corp,dc=test}
BACKUP_ROOT=${LDAP_BACKUP_ROOT:-/root/ldap-backups}
TLS_DIR=${LDAP_TLS_DIR:-/etc/ldap/tls}
RETENTION_COUNT=${LDAP_BACKUP_RETENTION_COUNT:-14}
BACKUP_NAME="openldap-$(date -u +%Y%m%d-%H%M%S)"
BACKUP_DIRECTORY="${BACKUP_ROOT}/${BACKUP_NAME}"
ARCHIVE_PATH="${BACKUP_ROOT}/${BACKUP_NAME}.tar.gz"
backup_completed=false

cleanup_incomplete_backup() {
  if [[ ${backup_completed} != true ]]; then
    rm -rf -- "${BACKUP_DIRECTORY}"
    rm -f -- "${ARCHIVE_PATH}"
  fi
}

trap cleanup_incomplete_backup EXIT

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo.' >&2
  exit 1
fi

if [[ ! ${RETENTION_COUNT} =~ ^[1-9][0-9]*$ ]]; then
  echo "LDAP_BACKUP_RETENTION_COUNT must be a positive integer: ${RETENTION_COUNT}" >&2
  exit 1
fi

for command in slapcat tar sha256sum gzip; do
  command -v "${command}" >/dev/null || {
    echo "Required command is missing: ${command}" >&2
    exit 1
  }
done

if [[ ! -d ${TLS_DIR} ]]; then
  echo "LDAP TLS directory not found: ${TLS_DIR}" >&2
  exit 1
fi

install -d -m 0700 "${BACKUP_ROOT}" "${BACKUP_DIRECTORY}"
slapcat -n 0 >"${BACKUP_DIRECTORY}/config.ldif"
slapcat -b "${BASE_DN}" >"${BACKUP_DIRECTORY}/data.ldif"
cp -a "${TLS_DIR}" "${BACKUP_DIRECTORY}/tls"

test -s "${BACKUP_DIRECTORY}/config.ldif"
test -s "${BACKUP_DIRECTORY}/data.ldif"

(
  cd "${BACKUP_DIRECTORY}"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS
  sha256sum --check SHA256SUMS >/dev/null
)

chmod -R go-rwx "${BACKUP_DIRECTORY}"
tar -C "${BACKUP_ROOT}" -czf "${ARCHIVE_PATH}" "${BACKUP_NAME}"
chmod 0600 "${ARCHIVE_PATH}"
gzip -t "${ARCHIVE_PATH}"
rm -rf -- "${BACKUP_DIRECTORY}"
backup_completed=true

mapfile -t obsolete_archives < <(
  find "${BACKUP_ROOT}" -maxdepth 1 -type f -name 'openldap-*.tar.gz' -printf '%T@ %p\n' |
    sort -rn |
    tail -n "+$((RETENTION_COUNT + 1))" |
    cut -d' ' -f2-
)

for obsolete_archive in "${obsolete_archives[@]}"; do
  if [[ $(dirname -- "${obsolete_archive}") != "${BACKUP_ROOT}" ]]; then
    echo "Refusing to remove an archive outside ${BACKUP_ROOT}: ${obsolete_archive}" >&2
    exit 1
  fi
  rm -f -- "${obsolete_archive}"
done

echo "OpenLDAP backup verified: ${ARCHIVE_PATH}"
sha256sum "${ARCHIVE_PATH}"
