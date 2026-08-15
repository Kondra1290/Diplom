#!/usr/bin/env bash
set -euo pipefail

BASE_DN=${LDAP_BASE_DN:-dc=corp,dc=test}
BACKUP_ROOT=${LDAP_BACKUP_ROOT:-/root/ldap-backups}
ARCHIVE_PATH=${1:-}
temporary_directory=$(mktemp -d /tmp/openldap-restore-test.XXXXXX)

cleanup() {
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo on the LDAP server.' >&2
  exit 1
fi

if [[ -z ${ARCHIVE_PATH} ]]; then
  ARCHIVE_PATH=$(find "${BACKUP_ROOT}" -maxdepth 1 -type f -name 'openldap-*.tar.gz' -printf '%T@ %p\n' | sort -rn | head -n 1 | cut -d' ' -f2-)
fi

if [[ -z ${ARCHIVE_PATH} || ! -f ${ARCHIVE_PATH} ]]; then
  echo "OpenLDAP backup archive was not found: ${ARCHIVE_PATH}" >&2
  exit 1
fi

archive_real_path=$(realpath "${ARCHIVE_PATH}")
backup_root_real_path=$(realpath "${BACKUP_ROOT}")
if [[ $(dirname -- "${archive_real_path}") != "${backup_root_real_path}" ]]; then
  echo "Backup archive must be located directly in ${backup_root_real_path}." >&2
  exit 1
fi

while IFS= read -r archive_entry; do
  if [[ ${archive_entry} = /* || ${archive_entry} == *'../'* || ${archive_entry} == '..' ]]; then
    echo "Unsafe path in backup archive: ${archive_entry}" >&2
    exit 1
  fi
done < <(tar -tzf "${archive_real_path}")

tar -xzf "${archive_real_path}" -C "${temporary_directory}"
mapfile -t extracted_roots < <(find "${temporary_directory}" -mindepth 1 -maxdepth 1 -type d)
if [[ ${#extracted_roots[@]} -ne 1 ]]; then
  echo 'The backup archive must contain exactly one root directory.' >&2
  exit 1
fi

backup_directory=${extracted_roots[0]}
(
  cd "${backup_directory}"
  sha256sum --check SHA256SUMS
)

for required_file in config.ldif data.ldif tls/ca.crt tls/slapd.crt tls/slapd.key; do
  if [[ ! -s ${backup_directory}/${required_file} ]]; then
    echo "Required backup file is missing or empty: ${required_file}" >&2
    exit 1
  fi
done

restore_config=${temporary_directory}/restore-config.ldif
restore_config_directory=${temporary_directory}/slapd.d
restore_data_directory=${temporary_directory}/data
mkdir -m 0700 "${restore_config_directory}" "${restore_data_directory}"
sed -E "s|^olcDbDirectory:.*$|olcDbDirectory: ${restore_data_directory}|" "${backup_directory}/config.ldif" >"${restore_config}"

if ! grep -Fq "olcDbDirectory: ${restore_data_directory}" "${restore_config}"; then
  echo 'The restored cn=config does not contain an isolated database directory.' >&2
  exit 1
fi

slapadd -F "${restore_config_directory}" -n 0 -l "${restore_config}"
slapadd -F "${restore_config_directory}" -b "${BASE_DN}" -l "${backup_directory}/data.ldif"

source_entry_count=$(grep -c '^dn:' "${backup_directory}/data.ldif")
restored_entry_count=$(slapcat -F "${restore_config_directory}" -b "${BASE_DN}" | grep -c '^dn:')
if [[ ${source_entry_count} -ne ${restored_entry_count} ]]; then
  echo "Restored LDAP entry count mismatch: source=${source_entry_count}, restored=${restored_entry_count}" >&2
  exit 1
fi

openssl verify -CAfile "${backup_directory}/tls/ca.crt" "${backup_directory}/tls/slapd.crt" >/dev/null
certificate_public_key=$(openssl x509 -in "${backup_directory}/tls/slapd.crt" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
private_public_key=$(openssl pkey -in "${backup_directory}/tls/slapd.key" -pubout -outform DER | sha256sum | cut -d' ' -f1)
if [[ ${certificate_public_key} != "${private_public_key}" ]]; then
  echo 'The backed-up LDAP certificate does not match the private key.' >&2
  exit 1
fi

echo "OpenLDAP restore test passed in an isolated directory: ${restored_entry_count} entries restored."
echo 'The running slapd instance and /var/lib/ldap were not modified.'
