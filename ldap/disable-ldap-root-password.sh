#!/usr/bin/env bash
set -euo pipefail

LDAP_URI=${LDAP_URI:-ldaps://ldap.corp.test:636}
LDAP_CA_PATH=${LDAPTLS_CACERT:-/etc/ldap/tls/ca.crt}
BASE_DN=${LDAP_BASE_DN:-dc=corp,dc=test}
ADMIN_DN=${LDAP_ADMIN_DN:-cn=admin,dc=corp,dc=test}
MANAGER_DN=${LDAP_MANAGEMENT_BIND_DN:-uid=pm-ldap-manager,ou=ServiceAccounts,dc=corp,dc=test}

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo.' >&2
  exit 1
fi

if [[ ! -r ${LDAP_CA_PATH} ]]; then
  echo "LDAP CA certificate not found: ${LDAP_CA_PATH}" >&2
  exit 1
fi

backup_directory="/root/ldap-backups/before-root-disable-$(date -u +%Y%m%d-%H%M%S)"
install -d -m 0700 "${backup_directory}"
slapcat -n 0 >"${backup_directory}/config.ldif"
slapcat -b "${BASE_DN}" >"${backup_directory}/data.ldif"
chmod 0600 "${backup_directory}/config.ldif" "${backup_directory}/data.ldif"
echo "OpenLDAP backup created: ${backup_directory}"

temporary_directory=$(mktemp -d /tmp/disable-ldap-root.XXXXXX)
admin_password_file=${temporary_directory}/admin-password
cleanup() {
  chmod -R u+rwX "${temporary_directory}" 2>/dev/null || true
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT
chmod 0700 "${temporary_directory}"

export LDAPTLS_CACERT=${LDAP_CA_PATH}

read -r -p 'Type DISABLE-ROOT-PASSWORD to make the remote cn=admin password unusable: ' confirmation
if [[ ${confirmation} != 'DISABLE-ROOT-PASSWORD' ]]; then
  echo 'Cancelled.'
  exit 1
fi

read -r -s -p "Current password for ${ADMIN_DN}: " admin_password
echo
printf '%s' "${admin_password}" >"${admin_password_file}"
chmod 0600 "${admin_password_file}"
admin_password=''
ldapwhoami -x -H "${LDAP_URI}" -D "${ADMIN_DN}" -y "${admin_password_file}" >/dev/null

if ldapsearch -x -LLL -H "${LDAP_URI}" -D "${ADMIN_DN}" -y "${admin_password_file}" -b "${ADMIN_DN}" -s base '(objectClass=*)' userPassword 2>/dev/null | grep -q '^userPassword:'; then
  cat >"${temporary_directory}/remove-entry-password.ldif" <<EOF
dn: ${ADMIN_DN}
changetype: modify
delete: userPassword
EOF
  ldapmodify -x -H "${LDAP_URI}" -D "${ADMIN_DN}" -y "${admin_password_file}" -f "${temporary_directory}/remove-entry-password.ldif"
fi

database_dn=$(ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b cn=config "(olcSuffix=${BASE_DN})" dn | sed -n 's/^dn: //p' | head -n 1)
if [[ -z ${database_dn} ]]; then
  echo "Could not locate the cn=config database for ${BASE_DN}." >&2
  exit 1
fi

if ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b "${database_dn}" -s base olcRootPW | grep -q '^olcRootPW:'; then
  cat >"${temporary_directory}/remove-root-password.ldif" <<EOF
dn: ${database_dn}
changetype: modify
delete: olcRootPW
EOF
  ldapmodify -Y EXTERNAL -H ldapi:/// -f "${temporary_directory}/remove-root-password.ldif"
fi

if ldapwhoami -x -H "${LDAP_URI}" -D "${ADMIN_DN}" -y "${admin_password_file}" >/dev/null 2>&1; then
  echo 'Safety check failed: cn=admin can still authenticate remotely.' >&2
  exit 1
fi

echo 'Remote password authentication for cn=admin is disabled.'
echo 'Run the backend live LDAP management test again to confirm pm-ldap-manager remains operational.'
