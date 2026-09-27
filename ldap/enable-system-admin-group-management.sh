#!/usr/bin/env bash
set -euo pipefail

BASE_DN=${LDAP_BASE_DN:-dc=corp,dc=test}
GROUPS_DN=${LDAP_GROUPS_DN:-ou=Groups,dc=corp,dc=test}
MANAGER_DN=${LDAP_MANAGEMENT_BIND_DN:-uid=pm-ldap-manager,ou=ServiceAccounts,dc=corp,dc=test}
ADMIN_GROUP_DN="cn=admins,${GROUPS_DN}"

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo.' >&2
  exit 1
fi

for required_command in ldapmodify ldapsearch slapcat; do
  command -v "${required_command}" >/dev/null || {
    echo "Required command is missing: ${required_command}" >&2
    exit 1
  }
done

database_dn=$(ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b cn=config "(olcSuffix=${BASE_DN})" dn | sed -n 's/^dn: //p' | head -n 1)
if [[ -z ${database_dn} ]]; then
  echo "Could not locate the cn=config database for ${BASE_DN}." >&2
  exit 1
fi

backup_directory="/root/ldap-backups/before-admin-group-management-$(date -u +%Y%m%d-%H%M%S)"
install -d -m 0700 "${backup_directory}"
slapcat -n 0 >"${backup_directory}/config.ldif"
slapcat -b "${BASE_DN}" >"${backup_directory}/data.ldif"
chmod 0600 "${backup_directory}/config.ldif" "${backup_directory}/data.ldif"
echo "OpenLDAP backup created: ${backup_directory}"

current_access=$(ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H ldapi:/// -b "${database_dn}" -s base olcAccess)
admin_rule=$(grep -F "to dn.exact=\"${ADMIN_GROUP_DN}\"" <<<"${current_access}" | head -n 1 || true)

if [[ -z ${admin_rule} ]]; then
  echo "The existing ACL for ${ADMIN_GROUP_DN} was not found. No changes were made." >&2
  exit 1
fi

if grep -Fq 'attrs=member,uniqueMember,memberUid' <<<"${admin_rule}" && grep -Fq "by dn.exact=\"${MANAGER_DN}\" write" <<<"${admin_rule}"; then
  echo 'System-administrator group membership management is already enabled.'
  exit 0
fi

if ! grep -Fq "by dn.exact=\"${MANAGER_DN}\" read" <<<"${admin_rule}"; then
  echo 'The current administrator-group ACL is not the expected read-only rule. No changes were made.' >&2
  echo 'Review olcAccess locally before retrying.' >&2
  exit 1
fi

old_value=${admin_rule#olcAccess: }
ordering_prefix=${old_value%%to *}
if [[ ! ${ordering_prefix} =~ ^\{[0-9]+\}$ ]]; then
  echo 'Could not determine the OpenLDAP ACL ordering prefix. No changes were made.' >&2
  exit 1
fi

new_value="${ordering_prefix}to dn.exact=\"${ADMIN_GROUP_DN}\" attrs=member,uniqueMember,memberUid by dn.exact=\"${MANAGER_DN}\" write by * break"
temporary_directory=$(mktemp -d /tmp/pm-admin-group-acl.XXXXXX)
cleanup() {
  chmod -R u+rwX "${temporary_directory}" 2>/dev/null || true
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT

cat >"${temporary_directory}/replace-admin-group-acl.ldif" <<EOF
dn: ${database_dn}
changetype: modify
delete: olcAccess
olcAccess: ${old_value}
-
add: olcAccess
olcAccess: ${new_value}
EOF

ldapmodify -Y EXTERNAL -H ldapi:/// -f "${temporary_directory}/replace-admin-group-acl.ldif"

updated_access=$(ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H ldapi:/// -b "${database_dn}" -s base olcAccess)
if ! grep -Fq "to dn.exact=\"${ADMIN_GROUP_DN}\" attrs=member,uniqueMember,memberUid by dn.exact=\"${MANAGER_DN}\" write" <<<"${updated_access}"; then
  echo 'The administrator-group ACL verification failed. Restore the backup before retrying.' >&2
  exit 1
fi

echo "The restricted LDAP service account can now change only membership attributes of ${ADMIN_GROUP_DN}."
echo 'It cannot change group metadata, cn=config, or other protected LDAP entries.'
