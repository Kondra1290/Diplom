#!/usr/bin/env bash
set -euo pipefail

LDAP_URI=${LDAP_URI:-ldaps://ldap.corp.test:636}
LDAP_CA_PATH=${LDAPTLS_CACERT:-/etc/ldap/tls/ca.crt}
BASE_DN=${LDAP_BASE_DN:-dc=corp,dc=test}
ADMIN_DN=${LDAP_ADMIN_DN:-cn=admin,dc=corp,dc=test}
USERS_DN=${LDAP_USERS_DN:-ou=People,dc=corp,dc=test}
GROUPS_DN=${LDAP_GROUPS_DN:-ou=Groups,dc=corp,dc=test}
SERVICE_ACCOUNTS_DN=${LDAP_SERVICE_ACCOUNTS_DN:-ou=ServiceAccounts,dc=corp,dc=test}
MANAGER_DN=${LDAP_MANAGEMENT_BIND_DN:-uid=pm-ldap-manager,ou=ServiceAccounts,dc=corp,dc=test}

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo.' >&2
  exit 1
fi

for command in ldapadd ldapmodify ldapsearch ldapwhoami slapcat slappasswd openssl; do
  command -v "${command}" >/dev/null || {
    echo "Required command is missing: ${command}" >&2
    exit 1
  }
done

if [[ ! -r ${LDAP_CA_PATH} ]]; then
  echo "LDAP CA certificate not found: ${LDAP_CA_PATH}" >&2
  exit 1
fi

backup_directory="/root/ldap-backups/pm-manager-$(date -u +%Y%m%d-%H%M%S)"
install -d -m 0700 "${backup_directory}"
slapcat -n 0 >"${backup_directory}/config.ldif"
slapcat -b "${BASE_DN}" >"${backup_directory}/data.ldif"
chmod 0600 "${backup_directory}/config.ldif" "${backup_directory}/data.ldif"
echo "OpenLDAP backup created: ${backup_directory}"

temporary_directory=$(mktemp -d /tmp/pm-ldap-manager.XXXXXX)
admin_password_file=${temporary_directory}/admin-password
manager_password_file=${temporary_directory}/manager-password
cleanup() {
  chmod -R u+rwX "${temporary_directory}" 2>/dev/null || true
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT
chmod 0700 "${temporary_directory}"

read -r -s -p "Current password for ${ADMIN_DN}: " admin_password
echo
if [[ -z ${admin_password} ]]; then
  echo 'The current LDAP administrator password is required for this one-time migration.' >&2
  exit 1
fi
printf '%s' "${admin_password}" >"${admin_password_file}"
chmod 0600 "${admin_password_file}"
admin_password=''

export LDAPTLS_CACERT=${LDAP_CA_PATH}
ldapwhoami -x -H "${LDAP_URI}" -D "${ADMIN_DN}" -y "${admin_password_file}" >/dev/null

database_dn=$(ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b cn=config "(olcSuffix=${BASE_DN})" dn | sed -n 's/^dn: //p' | head -n 1)
if [[ -z ${database_dn} ]]; then
  echo "Could not locate the cn=config database for ${BASE_DN}." >&2
  exit 1
fi

if ! ldapsearch -x -LLL -H "${LDAP_URI}" -D "${ADMIN_DN}" -y "${admin_password_file}" -b "${SERVICE_ACCOUNTS_DN}" -s base '(objectClass=*)' dn >/dev/null 2>&1; then
  cat >"${temporary_directory}/service-accounts.ldif" <<EOF
dn: ${SERVICE_ACCOUNTS_DN}
objectClass: top
objectClass: organizationalUnit
ou: ServiceAccounts
EOF
  ldapadd -x -H "${LDAP_URI}" -D "${ADMIN_DN}" -y "${admin_password_file}" -f "${temporary_directory}/service-accounts.ldif"
fi

manager_account_existed=false
if ldapsearch -x -LLL -H "${LDAP_URI}" -D "${ADMIN_DN}" -y "${admin_password_file}" -b "${MANAGER_DN}" -s base '(objectClass=*)' dn >/dev/null 2>&1; then
  manager_account_existed=true
  echo "Service account already exists: ${MANAGER_DN}"
  read -r -s -p 'Enter its current password so it can be verified and imported into Vault: ' manager_password
  echo
else
  manager_password="$(openssl rand -base64 36 | tr -d '\r\n')aA1!"
  printf '%s' "${manager_password}" >"${manager_password_file}"
  chmod 0600 "${manager_password_file}"
  manager_hash=$(slappasswd -T "${manager_password_file}")
  cat >"${temporary_directory}/manager.ldif" <<EOF
dn: ${MANAGER_DN}
objectClass: top
objectClass: account
objectClass: simpleSecurityObject
uid: pm-ldap-manager
description: Password Manager restricted LDAP service account
userPassword: ${manager_hash}
EOF
  ldapadd -x -H "${LDAP_URI}" -D "${ADMIN_DN}" -y "${admin_password_file}" -f "${temporary_directory}/manager.ldif"
  manager_hash=''
fi

if [[ -z ${manager_password} ]]; then
  echo 'The service-account password cannot be empty.' >&2
  exit 1
fi
printf '%s' "${manager_password}" >"${manager_password_file}"
chmod 0600 "${manager_password_file}"

if [[ ${manager_account_existed} == true ]]; then
  ldapwhoami -x -H "${LDAP_URI}" -D "${MANAGER_DN}" -y "${manager_password_file}" >/dev/null
fi

manager_acl_file=${temporary_directory}/manager-acl.ldif
cat >"${manager_acl_file}" <<EOF
dn: ${database_dn}
changetype: modify
add: olcAccess
olcAccess: {0}to dn.exact="${MANAGER_DN}" attrs=userPassword by self =xw by anonymous auth by * none
olcAccess: {1}to dn.exact="cn=admins,${GROUPS_DN}" attrs=member,uniqueMember,memberUid by dn.exact="${MANAGER_DN}" write by * break
olcAccess: {2}to dn.exact="${USERS_DN}" by dn.exact="${MANAGER_DN}" write by * break
olcAccess: {3}to dn.subtree="${USERS_DN}" by dn.exact="${MANAGER_DN}" manage by * break
olcAccess: {4}to dn.exact="${GROUPS_DN}" by dn.exact="${MANAGER_DN}" write by * break
olcAccess: {5}to dn.regex="^cn=(employees|grafana-users|privileged-resource-users|postgres-demo-readers|postgres-demo-editors|resource-[a-z0-9._-]+-users),ou=Groups,dc=corp,dc=test$" by dn.exact="${MANAGER_DN}" manage by * break
olcAccess: {6}to dn.subtree="${GROUPS_DN}" by dn.exact="${MANAGER_DN}" read by * break
EOF

# OpenLDAP wraps long LDIF values by default. Disable wrapping and remove only
# the server-assigned ordering prefix before comparing the complete ACL value.
current_access=$(ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H ldapi:/// -b "${database_dn}" -s base olcAccess | sed -E 's/^olcAccess: \{[0-9]+\}/olcAccess: /')
mapfile -t expected_access < <(grep '^olcAccess:' "${manager_acl_file}" | sed -E 's/^olcAccess: \{[0-9]+\}/olcAccess: /')
present_access_count=0

for access_rule in "${expected_access[@]}"; do
  if grep -Fqx -- "${access_rule}" <<<"${current_access}"; then
    present_access_count=$((present_access_count + 1))
  fi
done

if [[ ${present_access_count} -eq 0 ]]; then
  ldapmodify -Y EXTERNAL -H ldapi:/// -f "${manager_acl_file}"
elif [[ ${present_access_count} -eq ${#expected_access[@]} ]]; then
  echo 'Service-account ACL entries already exist; no duplicate ACLs were added.'
else
  echo "Incomplete service-account ACL configuration detected (${present_access_count}/${#expected_access[@]} rules)." >&2
  echo 'No ACL changes were made. Restore the configuration backup or review olcAccess locally before continuing.' >&2
  exit 1
fi

ldapwhoami -x -H "${LDAP_URI}" -D "${MANAGER_DN}" -y "${manager_password_file}" >/dev/null
ldapsearch -x -LLL -H "${LDAP_URI}" -D "${MANAGER_DN}" -y "${manager_password_file}" -b "${USERS_DN}" '(uid=*)' uid >/dev/null
ldapsearch -x -LLL -H "${LDAP_URI}" -D "${MANAGER_DN}" -y "${manager_password_file}" -b "${GROUPS_DN}" '(cn=*)' cn >/dev/null

echo
echo 'The restricted LDAP service account and ACLs are ready.'
echo 'Copy the following one-time password into the Windows Vault configuration prompt:'
printf '%s\n' "${manager_password}"
echo 'Do not disable cn=admin yet. Configure Vault, restart backend, and run the live verification first.'
manager_password=''
