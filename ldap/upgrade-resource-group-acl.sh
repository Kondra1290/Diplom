#!/usr/bin/env bash
set -euo pipefail

BASE_DN=${LDAP_BASE_DN:-dc=corp,dc=test}
GROUPS_DN=${LDAP_GROUPS_DN:-ou=Groups,dc=corp,dc=test}
MANAGER_DN=${LDAP_MANAGEMENT_BIND_DN:-uid=pm-ldap-manager,ou=ServiceAccounts,dc=corp,dc=test}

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

current_access=$(ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H ldapi:/// -b "${database_dn}" -s base olcAccess)
updated_fragment='resource-[a-z0-9._-]+-users'
legacy_fragment='resource-[a-z0-9-]+-users'

if grep -Fq "${updated_fragment}" <<<"${current_access}"; then
  echo 'Resource-group ACL already accepts every valid resource-code character.'
  exit 0
fi

resource_rule=$(grep -F "${legacy_fragment}" <<<"${current_access}" | head -n 1 || true)
if [[ -z ${resource_rule} ]]; then
  echo 'The legacy resource-group ACL was not found. No changes were made.' >&2
  exit 1
fi

if ! grep -Fq "by dn.exact=\"${MANAGER_DN}\" manage" <<<"${resource_rule}"; then
  echo 'The current resource-group ACL does not grant the expected restricted manager access. No changes were made.' >&2
  exit 1
fi

old_value=${resource_rule#olcAccess: }
ordering_prefix=${old_value%%to *}
if [[ ! ${ordering_prefix} =~ ^\{[0-9]+\}$ ]]; then
  echo 'Could not determine the OpenLDAP ACL ordering prefix. No changes were made.' >&2
  exit 1
fi

expected_legacy="${ordering_prefix}to dn.regex=\"^cn=(employees|grafana-users|privileged-resource-users|postgres-demo-readers|postgres-demo-editors|${legacy_fragment}),${GROUPS_DN}$\" by dn.exact=\"${MANAGER_DN}\" manage by * break"
if [[ ${old_value} != "${expected_legacy}" ]]; then
  echo 'The legacy resource-group ACL differs from the expected restricted rule. No changes were made.' >&2
  exit 1
fi

new_value="${ordering_prefix}to dn.regex=\"^cn=(employees|grafana-users|privileged-resource-users|postgres-demo-readers|postgres-demo-editors|${updated_fragment}),${GROUPS_DN}$\" by dn.exact=\"${MANAGER_DN}\" manage by * break"
backup_directory="/root/ldap-backups/before-resource-group-acl-$(date -u +%Y%m%d-%H%M%S)"
install -d -m 0700 "${backup_directory}"
slapcat -n 0 >"${backup_directory}/config.ldif"
slapcat -b "${BASE_DN}" >"${backup_directory}/data.ldif"
chmod 0600 "${backup_directory}/config.ldif" "${backup_directory}/data.ldif"
echo "OpenLDAP backup created: ${backup_directory}"

temporary_directory=$(mktemp -d /tmp/pm-resource-group-acl.XXXXXX)
cleanup() {
  chmod -R u+rwX "${temporary_directory}" 2>/dev/null || true
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT

cat >"${temporary_directory}/replace-resource-group-acl.ldif" <<EOF
dn: ${database_dn}
changetype: modify
delete: olcAccess
olcAccess: ${old_value}
-
add: olcAccess
olcAccess: ${new_value}
EOF

ldapmodify -Y EXTERNAL -H ldapi:/// -f "${temporary_directory}/replace-resource-group-acl.ldif"

updated_access=$(ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H ldapi:/// -b "${database_dn}" -s base olcAccess)
if ! grep -Fq "${updated_fragment}" <<<"${updated_access}"; then
  echo "Resource-group ACL verification failed. Restore ${backup_directory}/config.ldif before retrying." >&2
  exit 1
fi
if grep -Fq "${legacy_fragment}" <<<"${updated_access}"; then
  echo "Legacy resource-group ACL is still present. Restore ${backup_directory}/config.ldif before retrying." >&2
  exit 1
fi

echo 'The restricted LDAP manager can now manage groups for resource codes containing dots, underscores, and hyphens.'
