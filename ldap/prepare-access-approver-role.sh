#!/usr/bin/env bash
set -euo pipefail

BASE_DN=${LDAP_BASE_DN:-dc=corp,dc=test}
USERS_DN=${LDAP_USERS_DN:-ou=People,dc=corp,dc=test}
GROUPS_DN=${LDAP_GROUPS_DN:-ou=Groups,dc=corp,dc=test}
APPROVER_USERNAME=${1:-approver1}
APPROVER_COMMON_NAME=${2:-Access Approver}
APPROVER_SURNAME=${3:-Approver}
APPROVER_DN="uid=${APPROVER_USERNAME},${USERS_DN}"
APPROVER_GROUP_DN="cn=access-approvers,${GROUPS_DN}"

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo on the OpenLDAP server.' >&2
  exit 1
fi
if [[ ! ${APPROVER_USERNAME} =~ ^[A-Za-z0-9]+$ ]]; then
  echo 'Approver username must contain only Latin letters and digits.' >&2
  exit 1
fi

backup_directory="/root/ldap-backups/access-approver-$(date -u +%Y%m%d-%H%M%S)"
install -d -m 0700 "${backup_directory}"
slapcat -n 0 >"${backup_directory}/config.ldif"
slapcat -b "${BASE_DN}" >"${backup_directory}/data.ldif"
chmod 0600 "${backup_directory}"/*.ldif

temporary_directory=$(mktemp -d /tmp/access-approver.XXXXXX)
chmod 0700 "${temporary_directory}"
authz_mapping_added=false
remove_temporary_mapping() {
  if [[ ${authz_mapping_added} == true ]]; then
    mapping_line=$(slapcat -n 0 -o ldif-wrap=no | sed -n "/^olcAuthzRegexp: .*cn=admin,${BASE_DN}$/p" | tail -n 1)
    mapping_value=${mapping_line#olcAuthzRegexp: }
    if [[ -n ${mapping_value} ]]; then
      cat >"${temporary_directory}/remove-authz.ldif" <<EOF
dn: cn=config
changetype: modify
delete: olcAuthzRegexp
olcAuthzRegexp: ${mapping_value}
EOF
      systemctl stop slapd
      if ! slapmodify -n 0 -l "${temporary_directory}/remove-authz.ldif"; then
        chown -R openldap:openldap /etc/ldap/slapd.d
        find /etc/ldap/slapd.d -type d -exec chmod 0750 {} \;
        find /etc/ldap/slapd.d -type f -exec chmod 0640 {} \;
        systemctl start slapd
        echo 'Could not remove the temporary SASL mapping. slapd was restarted; run remove-temporary-root-authz.sh.' >&2
        return 1
      fi
      chown -R openldap:openldap /etc/ldap/slapd.d
      find /etc/ldap/slapd.d -type d -exec chmod 0750 {} \;
      find /etc/ldap/slapd.d -type f -exec chmod 0640 {} \;
      systemctl start slapd
    fi
    authz_mapping_added=false
  fi
}
cleanup() {
  remove_temporary_mapping
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT

# Remote RootDN password authentication stays disabled. For this one local
# provisioning transaction only, map the Unix root peer credential to RootDN,
# then remove the mapping in the EXIT trap.
cat >"${temporary_directory}/add-authz.ldif" <<EOF
dn: cn=config
changetype: modify
add: olcAuthzRegexp
olcAuthzRegexp: {99}^gidNumber=0\\+uidNumber=0,cn=peercred,cn=external,cn=auth$ cn=admin,${BASE_DN}
EOF
ldapmodify -Y EXTERNAL -H ldapi:/// -f "${temporary_directory}/add-authz.ldif" >/dev/null
authz_mapping_added=true

if ! ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b "${APPROVER_DN}" -s base '(objectClass=*)' dn >/dev/null 2>&1; then
  cat >"${temporary_directory}/user.ldif" <<EOF
dn: ${APPROVER_DN}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: ${APPROVER_USERNAME}
cn: ${APPROVER_COMMON_NAME}
sn: ${APPROVER_SURNAME}
displayName: ${APPROVER_COMMON_NAME}
EOF
  ldapadd -Y EXTERNAL -H ldapi:/// -f "${temporary_directory}/user.ldif"
else
  echo "User already exists: ${APPROVER_DN}"
fi

if ! ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b "${APPROVER_GROUP_DN}" -s base '(objectClass=*)' dn >/dev/null 2>&1; then
  cat >"${temporary_directory}/group.ldif" <<EOF
dn: ${APPROVER_GROUP_DN}
objectClass: top
objectClass: groupOfNames
cn: access-approvers
member: ${APPROVER_DN}
description: Dedicated access approval role; no system administration rights
EOF
  ldapadd -Y EXTERNAL -H ldapi:/// -f "${temporary_directory}/group.ldif"
else
  if ! ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b "${APPROVER_GROUP_DN}" -s base "(member=${APPROVER_DN})" dn | grep -q '^dn:'; then
    cat >"${temporary_directory}/membership.ldif" <<EOF
dn: ${APPROVER_GROUP_DN}
changetype: modify
add: member
member: ${APPROVER_DN}
EOF
    ldapmodify -Y EXTERNAL -H ldapi:/// -f "${temporary_directory}/membership.ldif"
  fi
fi

if ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b "cn=admins,${GROUPS_DN}" -s base "(member=${APPROVER_DN})" dn | grep -q '^dn:'; then
  echo 'The approver unexpectedly belongs to admins. Membership was not changed.' >&2
  exit 1
fi

ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b "${APPROVER_DN}" -s base '(objectClass=*)' dn uid cn displayName
ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b "${APPROVER_GROUP_DN}" -s base '(objectClass=*)' dn cn member
echo "Dedicated approver ${APPROVER_USERNAME} is ready. Create a client certificate with CN=${APPROVER_USERNAME}."
echo "Open the approval interface at https://localhost:5173/approver after restarting backend and frontend."
