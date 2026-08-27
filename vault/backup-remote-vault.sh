#!/usr/bin/env bash
set -euo pipefail

OUTPUT_ROOT="${1:-/var/backups/password-manager-vault}"
TIMESTAMP="$(date -u +%Y%m%d-%H%M%S)"
BACKUP_DIR="${OUTPUT_ROOT}/${TIMESTAMP}"
ARCHIVE_PATH="${BACKUP_DIR}/vault-cold-backup.tar.gz"
MANIFEST_PATH="${BACKUP_DIR}/SHA256SUMS"
VAULT_WAS_ACTIVE=false

if [[ "${EUID}" -ne 0 ]]; then
  echo 'Run this script as root.' >&2
  exit 1
fi

for required_path in /var/lib/vault/data /etc/vault.d/vault.hcl /etc/vault.d/tls /etc/systemd/system/vault.service; do
  if [[ ! -e "${required_path}" ]]; then
    echo "Required Vault backup source is missing: ${required_path}" >&2
    exit 1
  fi
done

install -d -o root -g root -m 0700 "${BACKUP_DIR}"

restore_service() {
  if [[ "${VAULT_WAS_ACTIVE}" == 'true' ]]; then
    systemctl start vault.service
  fi
}
trap restore_service EXIT

if systemctl is-active --quiet vault.service; then
  VAULT_WAS_ACTIVE=true
  systemctl stop vault.service
fi

tar --create --gzip --numeric-owner --file "${ARCHIVE_PATH}" \
  /var/lib/vault/data \
  /etc/vault.d/vault.hcl \
  /etc/vault.d/tls \
  /etc/systemd/system/vault.service \
  /etc/rsyslog.d/10-vault-audit.conf \
  /etc/logrotate.d/vault-audit
chmod 0600 "${ARCHIVE_PATH}"
(cd "${BACKUP_DIR}" && sha256sum "$(basename "${ARCHIVE_PATH}")" >"$(basename "${MANIFEST_PATH}")")
chmod 0600 "${MANIFEST_PATH}"

restore_service
VAULT_WAS_ACTIVE=false
trap - EXIT

systemctl is-active --quiet vault.service
echo "Remote Vault cold backup created: ${BACKUP_DIR}"
echo 'The archive contains encrypted Vault storage and the TLS private key. Keep it offline with restricted access.'
