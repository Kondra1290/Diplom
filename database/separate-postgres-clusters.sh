#!/usr/bin/env bash
set -euo pipefail

# Run on the Ubuntu resource VM while the PAM backend is stopped.
# The script creates a second Debian PostgreSQL cluster, migrates the protected
# database with role password hashes, and narrows pg_hba.conf on both clusters.

POSTGRES_VERSION="${POSTGRES_VERSION:-16}"
PAM_CLUSTER="${PAM_CLUSTER:-main}"
TARGET_CLUSTER="${TARGET_CLUSTER:-target}"
PAM_PORT="${PAM_PORT:-5432}"
TARGET_PORT="${TARGET_PORT:-5433}"
PAM_DATABASE="${PAM_DATABASE:-password_manager}"
TARGET_DATABASE="${TARGET_DATABASE:-protected_resource_demo}"
TARGET_DATA_DIRECTORY="${TARGET_DATA_DIRECTORY:-/var/lib/postgresql/${POSTGRES_VERSION}/${TARGET_CLUSTER}}"
LISTEN_ADDRESS="${LISTEN_ADDRESS:-192.168.56.11}"
PAM_BACKEND_CIDR="${PAM_BACKEND_CIDR:-192.168.56.1/32}"
DROP_SOURCE_DATABASE="${DROP_SOURCE_DATABASE:-no}"
BACKUP_ROOT="${BACKUP_ROOT:-/var/backups/password-manager-postgres-separation-$(date -u +%Y%m%d-%H%M%S)}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this script with sudo." >&2
  exit 1
fi

for command_name in pg_createcluster pg_ctlcluster pg_lsclusters pg_conftool psql pg_dump pg_dumpall pg_restore install runuser sed; do
  if ! command -v "${command_name}" >/dev/null 2>&1; then
    echo "Required command is missing: ${command_name}" >&2
    exit 1
  fi
done

if [[ ! "${PAM_PORT}" =~ ^[0-9]+$ || ! "${TARGET_PORT}" =~ ^[0-9]+$ ]] ||
   (( PAM_PORT < 1 || PAM_PORT > 65535 || TARGET_PORT < 1 || TARGET_PORT > 65535 )); then
  echo "PAM_PORT and TARGET_PORT must be valid TCP ports." >&2
  exit 1
fi

if [[ "${PAM_PORT}" == "${TARGET_PORT}" ]]; then
  echo "PAM_PORT and TARGET_PORT must be different." >&2
  exit 1
fi

if [[ "${DROP_SOURCE_DATABASE}" != "yes" && "${DROP_SOURCE_DATABASE}" != "no" ]]; then
  echo "DROP_SOURCE_DATABASE must be yes or no." >&2
  exit 1
fi

for identifier in "${PAM_CLUSTER}" "${TARGET_CLUSTER}" "${PAM_DATABASE}" "${TARGET_DATABASE}"; do
  if [[ ! "${identifier}" =~ ^[a-z][a-z0-9_]{0,62}$ ]]; then
    echo "Unsafe PostgreSQL identifier: ${identifier}" >&2
    exit 1
  fi
done

if [[ ! "${PAM_BACKEND_CIDR}" =~ ^[0-9A-Fa-f:.]+/[0-9]{1,3}$ ]]; then
  echo "PAM_BACKEND_CIDR must be a single IPv4 or IPv6 CIDR." >&2
  exit 1
fi

if [[ ! "${LISTEN_ADDRESS}" =~ ^[0-9A-Fa-f:.]+$ ]]; then
  echo "LISTEN_ADDRESS must be a single IPv4 or IPv6 address." >&2
  exit 1
fi

if ! pg_lsclusters --no-header | awk -v version="${POSTGRES_VERSION}" -v cluster="${PAM_CLUSTER}" '$1 == version && $2 == cluster { found=1 } END { exit !found }'; then
  echo "PAM PostgreSQL cluster does not exist: ${POSTGRES_VERSION}/${PAM_CLUSTER}" >&2
  exit 1
fi

pam_psql() {
  runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -p "${PAM_PORT}" "$@"
}

target_psql() {
  runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -p "${TARGET_PORT}" "$@"
}

database_exists() {
  local port="$1"
  local database_name="$2"
  local result
  # psql does not expand :variables in SQL supplied with -c. Feed the query
  # through stdin so the database name is escaped by psql as a SQL literal.
  result="$(printf '%s\n' "SELECT 1 FROM pg_database WHERE datname = :'database_name';" |
    runuser -u postgres -- psql -X -At -p "${port}" -d postgres \
      -v ON_ERROR_STOP=1 -v database_name="${database_name}" -f -)"
  [[ "${result}" == "1" ]]
}

resolve_postgres_path() {
  local data_directory="$1"
  local configured_path="$2"
  if [[ "${configured_path}" = /* ]]; then
    printf '%s\n' "${configured_path}"
  else
    printf '%s\n' "${data_directory}/${configured_path}"
  fi
}

copy_tls_file() {
  local source_path="$1"
  local destination_path="$2"
  local mode="$3"
  if [[ ! -f "${source_path}" ]]; then
    echo "PostgreSQL TLS file is missing: ${source_path}" >&2
    exit 1
  fi
  install -o postgres -g postgres -m "${mode}" "${source_path}" "${destination_path}"
}

if ! database_exists "${PAM_PORT}" "${PAM_DATABASE}"; then
  echo "PAM database is missing on port ${PAM_PORT}: ${PAM_DATABASE}" >&2
  exit 1
fi

if ! database_exists "${PAM_PORT}" "${TARGET_DATABASE}"; then
  echo "Source protected database is missing on port ${PAM_PORT}: ${TARGET_DATABASE}" >&2
  echo "If separation was already completed, do not rerun this migration script." >&2
  exit 1
fi

active_target_sessions="$(printf '%s\n' "SELECT count(*) FROM pg_stat_activity WHERE datname = :'target_database' AND pid <> pg_backend_pid();" |
  pam_psql -At -d postgres -v target_database="${TARGET_DATABASE}" -f -)"
if [[ "${active_target_sessions}" != "0" ]]; then
  echo "Protected database has ${active_target_sessions} active session(s). Stop the PAM backend before migration." >&2
  exit 1
fi

actual_pam_data_directory="$(pam_psql -At -d postgres -c 'SHOW data_directory;')"
source_ssl_cert="$(pam_psql -At -d postgres -c 'SHOW ssl_cert_file;')"
source_ssl_key="$(pam_psql -At -d postgres -c 'SHOW ssl_key_file;')"
source_ssl_ca="$(pam_psql -At -d postgres -c 'SHOW ssl_ca_file;')"
if [[ -z "${source_ssl_ca}" ]]; then
  echo "The PAM cluster has no ssl_ca_file; client-certificate verification cannot be copied safely." >&2
  exit 1
fi
for source_tls_file in \
  "$(resolve_postgres_path "${actual_pam_data_directory}" "${source_ssl_cert}")" \
  "$(resolve_postgres_path "${actual_pam_data_directory}" "${source_ssl_key}")" \
  "$(resolve_postgres_path "${actual_pam_data_directory}" "${source_ssl_ca}")"; do
  if [[ ! -f "${source_tls_file}" ]]; then
    echo "PostgreSQL TLS file is missing: ${source_tls_file}" >&2
    exit 1
  fi
done

install -d -o root -g postgres -m 0750 "${BACKUP_ROOT}"
roles_dump="${BACKUP_ROOT}/roles.sql"
database_dump="${BACKUP_ROOT}/${TARGET_DATABASE}.dump"
install -o postgres -g postgres -m 0600 /dev/null "${roles_dump}"
install -o postgres -g postgres -m 0600 /dev/null "${database_dump}"
if ! runuser -u postgres -- test -w "${roles_dump}" ||
   ! runuser -u postgres -- test -w "${database_dump}"; then
  echo "PostgreSQL cannot write migration backups under ${BACKUP_ROOT}." >&2
  echo "Choose a BACKUP_ROOT whose parent directories are traversable by the postgres user." >&2
  exit 1
fi
runuser -u postgres -- pg_dumpall -p "${PAM_PORT}" --roles-only --file="${roles_dump}"
runuser -u postgres -- pg_dump -p "${PAM_PORT}" -d "${TARGET_DATABASE}" --format=custom --create --file="${database_dump}"
chown root:root "${roles_dump}" "${database_dump}"
chmod 0600 "${roles_dump}" "${database_dump}"

if ! pg_lsclusters --no-header | awk -v version="${POSTGRES_VERSION}" -v cluster="${TARGET_CLUSTER}" '$1 == version && $2 == cluster { found=1 } END { exit !found }'; then
  pg_createcluster "${POSTGRES_VERSION}" "${TARGET_CLUSTER}" \
    --port "${TARGET_PORT}" \
    --datadir "${TARGET_DATA_DIRECTORY}" \
    --start-conf auto
else
  existing_target_port="$(pg_lsclusters --no-header | awk -v version="${POSTGRES_VERSION}" -v cluster="${TARGET_CLUSTER}" '$1 == version && $2 == cluster { print $3 }')"
  if [[ "${existing_target_port}" != "${TARGET_PORT}" ]]; then
    echo "Existing cluster ${POSTGRES_VERSION}/${TARGET_CLUSTER} uses port ${existing_target_port}, expected ${TARGET_PORT}." >&2
    exit 1
  fi
fi

target_cluster_status="$(pg_lsclusters --no-header | awk -v version="${POSTGRES_VERSION}" -v cluster="${TARGET_CLUSTER}" '$1 == version && $2 == cluster { print $4 }')"
if [[ "${target_cluster_status}" != "online" ]]; then
  pg_ctlcluster "${POSTGRES_VERSION}" "${TARGET_CLUSTER}" start
fi

actual_target_data_directory="$(target_psql -At -d postgres -c 'SHOW data_directory;')"
if [[ "$(realpath "${actual_pam_data_directory}")" == "$(realpath "${actual_target_data_directory}")" ]]; then
  echo "PAM and target clusters unexpectedly share one data directory." >&2
  exit 1
fi

if database_exists "${TARGET_PORT}" "${TARGET_DATABASE}"; then
  echo "Target database already exists on port ${TARGET_PORT}; refusing to overwrite it." >&2
  exit 1
fi

# A fresh Debian cluster already contains the postgres role. Keep its CREATE
# statement out of the roles dump, but retain ALTER ROLE so the existing SCRAM
# verifier used by the protected-resource administrator is preserved.
sed -i -E '/^CREATE ROLE postgres;$/d' "${roles_dump}"
chown postgres:postgres "${roles_dump}" "${database_dump}"
runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -p "${TARGET_PORT}" -d postgres -f "${roles_dump}"
runuser -u postgres -- pg_restore -p "${TARGET_PORT}" -d postgres --create --exit-on-error "${database_dump}"
chown root:root "${roles_dump}" "${database_dump}"

target_tls_directory="${actual_target_data_directory}/tls"
install -d -o postgres -g postgres -m 0700 "${target_tls_directory}"
copy_tls_file "$(resolve_postgres_path "${actual_pam_data_directory}" "${source_ssl_cert}")" "${target_tls_directory}/server.crt" 0644
copy_tls_file "$(resolve_postgres_path "${actual_pam_data_directory}" "${source_ssl_key}")" "${target_tls_directory}/server.key" 0600
copy_tls_file "$(resolve_postgres_path "${actual_pam_data_directory}" "${source_ssl_ca}")" "${target_tls_directory}/ca.crt" 0644

pg_conftool "${POSTGRES_VERSION}" "${TARGET_CLUSTER}" set port "${TARGET_PORT}"
# pg_conftool does not consistently quote dotted IP literals and escapes
# caller-supplied quotes a second time. Replace this validated setting directly
# so PostgreSQL receives exactly one pair of quotes.
target_postgresql_conf="/etc/postgresql/${POSTGRES_VERSION}/${TARGET_CLUSTER}/postgresql.conf"
sed -i -E \
  "s|^[[:space:]]*#?[[:space:]]*listen_addresses[[:space:]]*=.*$|listen_addresses = '${LISTEN_ADDRESS}'|" \
  "${target_postgresql_conf}"
pg_conftool "${POSTGRES_VERSION}" "${TARGET_CLUSTER}" set ssl on
pg_conftool "${POSTGRES_VERSION}" "${TARGET_CLUSTER}" set ssl_cert_file "${target_tls_directory}/server.crt"
pg_conftool "${POSTGRES_VERSION}" "${TARGET_CLUSTER}" set ssl_key_file "${target_tls_directory}/server.key"
pg_conftool "${POSTGRES_VERSION}" "${TARGET_CLUSTER}" set ssl_ca_file "${target_tls_directory}/ca.crt"
pg_conftool "${POSTGRES_VERSION}" "${TARGET_CLUSTER}" set password_encryption scram-sha-256

pam_hba="$(pam_psql -At -d postgres -c 'SHOW hba_file;')"
target_hba="$(target_psql -At -d postgres -c 'SHOW hba_file;')"
cp -a "${pam_hba}" "${BACKUP_ROOT}/pam-pg_hba.conf.before"
cp -a "${target_hba}" "${BACKUP_ROOT}/target-pg_hba.conf.before"

install -o postgres -g postgres -m 0640 /dev/null "${pam_hba}"
printf '%s\n' \
  '# Managed by separate-postgres-clusters.sh' \
  'local all postgres peer' \
  'local all all peer' \
  "hostssl ${PAM_DATABASE} password_manager_app ${PAM_BACKEND_CIDR} scram-sha-256 clientcert=verify-ca" \
  "hostssl postgres postgres ${PAM_BACKEND_CIDR} scram-sha-256 clientcert=verify-ca" \
  'host all all 0.0.0.0/0 reject' \
  'host all all ::0/0 reject' >"${pam_hba}"
chown postgres:postgres "${pam_hba}"
chmod 0640 "${pam_hba}"

install -o postgres -g postgres -m 0640 /dev/null "${target_hba}"
printf '%s\n' \
  '# Managed by separate-postgres-clusters.sh' \
  'local all postgres peer' \
  'local all all peer' \
  "hostssl ${TARGET_DATABASE} all ${PAM_BACKEND_CIDR} scram-sha-256 clientcert=verify-ca" \
  "hostssl postgres postgres ${PAM_BACKEND_CIDR} scram-sha-256 clientcert=verify-ca" \
  'host all all 0.0.0.0/0 reject' \
  'host all all ::0/0 reject' >"${target_hba}"
chown postgres:postgres "${target_hba}"
chmod 0640 "${target_hba}"

pg_ctlcluster "${POSTGRES_VERSION}" "${PAM_CLUSTER}" reload
pg_ctlcluster "${POSTGRES_VERSION}" "${TARGET_CLUSTER}" restart

target_table="$(target_psql -At -d "${TARGET_DATABASE}" -c "SELECT to_regclass('demo.assets');")"
if [[ "${target_table}" != "demo.assets" ]]; then
  echo "Target database verification failed: demo.assets is missing." >&2
  exit 1
fi
target_ssl="$(target_psql -At -d "${TARGET_DATABASE}" -c 'SHOW ssl;')"
if [[ "${target_ssl}" != "on" ]]; then
  echo "Target database verification failed: TLS is not enabled." >&2
  exit 1
fi

if [[ "${DROP_SOURCE_DATABASE}" == "yes" ]]; then
  printf '%s\n' "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'target_database' AND pid <> pg_backend_pid();" |
    pam_psql -d postgres -v target_database="${TARGET_DATABASE}" -f -
  runuser -u postgres -- dropdb -p "${PAM_PORT}" "${TARGET_DATABASE}"
fi

echo "PostgreSQL separation completed."
echo "PAM: port ${PAM_PORT}, data ${actual_pam_data_directory}, database ${PAM_DATABASE}."
echo "Target: port ${TARGET_PORT}, data ${actual_target_data_directory}, database ${TARGET_DATABASE}."
echo "Migration backup: ${BACKUP_ROOT}"
if [[ "${DROP_SOURCE_DATABASE}" == "no" ]]; then
  echo "The source copy remains on port ${PAM_PORT}. After validation, rerun the drop manually or execute the migration initially with DROP_SOURCE_DATABASE=yes."
fi
