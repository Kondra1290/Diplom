#!/usr/bin/env bash
set -euo pipefail

echo 'This legacy direct RootDN group script is disabled. Assign Grafana access in the administrative console.' >&2
exit 1

LDAP_URI=${LDAP_URI:-ldaps://ldap.corp.test:636}
LDAP_CA_PATH=${LDAPTLS_CACERT:-/etc/ldap/tls/ca.crt}
LDAP_ADMIN_DN=${LDAP_ADMIN_DN:-cn=admin,dc=corp,dc=test}
LDAP_USERS_DN=${LDAP_USERS_DN:-ou=People,dc=corp,dc=test}
LDAP_GROUPS_DN=${LDAP_GROUPS_DN:-ou=Groups,dc=corp,dc=test}
GRAFANA_GROUP=${GRAFANA_GROUP:-grafana-users}
GRAFANA_USERS=${GRAFANA_USERS:-ivanov,petrov}
GRAFANA_GROUP_DN="cn=${GRAFANA_GROUP},${LDAP_GROUPS_DN}"

if [[ ! -f "${LDAP_CA_PATH}" ]]; then
  echo "LDAP CA certificate not found: ${LDAP_CA_PATH}" >&2
  exit 1
fi

credential_file=$(mktemp)
group_ldif=$(mktemp)
membership_ldif=$(mktemp)

cleanup() {
  if command -v shred >/dev/null 2>&1; then
    shred -u "${credential_file}" 2>/dev/null || rm -f "${credential_file}"
  else
    rm -f "${credential_file}"
  fi

  rm -f "${group_ldif}" "${membership_ldif}"
}

trap cleanup EXIT

read -r -s -p "Enter LDAP administrator password: " ldap_admin_password
echo
printf '%s' "${ldap_admin_password}" >"${credential_file}"
unset ldap_admin_password
chmod 0600 "${credential_file}"
export LDAPTLS_CACERT="${LDAP_CA_PATH}"

ldap_arguments=(
  -x
  -H "${LDAP_URI}"
  -D "${LDAP_ADMIN_DN}"
  -y "${credential_file}"
)

IFS=',' read -r -a usernames <<<"${GRAFANA_USERS}"

if [[ ${#usernames[@]} -eq 0 ]]; then
  echo 'At least one Grafana LDAP user is required.' >&2
  exit 1
fi

user_dns=()

for username in "${usernames[@]}"; do
  username=${username//[[:space:]]/}

  if [[ ! ${username} =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "Unsafe LDAP username: ${username}" >&2
    exit 1
  fi

  user_dn="uid=${username},${LDAP_USERS_DN}"
  found_dn=$(ldapsearch "${ldap_arguments[@]}" -LLL -b "${LDAP_USERS_DN}" "(uid=${username})" dn | awk -F': ' 'tolower($1) == "dn" { print $2; exit }')

  if [[ ${found_dn,,} != ${user_dn,,} ]]; then
    echo "LDAP user was not found: ${username}" >&2
    exit 1
  fi

  user_dns+=("${user_dn}")
done

group=$(ldapsearch "${ldap_arguments[@]}" -LLL -b "${LDAP_GROUPS_DN}" "(cn=${GRAFANA_GROUP})" dn objectClass member uniqueMember memberUid)

if ! grep -Fqi "dn: ${GRAFANA_GROUP_DN}" <<<"${group}"; then
  {
    echo "dn: ${GRAFANA_GROUP_DN}"
    echo 'objectClass: top'
    echo 'objectClass: groupOfNames'
    echo "cn: ${GRAFANA_GROUP}"

    for user_dn in "${user_dns[@]}"; do
      echo "member: ${user_dn}"
    done
  } >"${group_ldif}"

  ldapadd "${ldap_arguments[@]}" -f "${group_ldif}"
else
  if grep -qi '^objectClass: groupOfNames$' <<<"${group}"; then
    membership_attribute=member
  elif grep -qi '^objectClass: groupOfUniqueNames$' <<<"${group}"; then
    membership_attribute=uniqueMember
  elif grep -qi '^objectClass: posixGroup$' <<<"${group}"; then
    membership_attribute=memberUid
  else
    echo "Unsupported LDAP objectClass for ${GRAFANA_GROUP}." >&2
    exit 1
  fi

  for index in "${!usernames[@]}"; do
    username=${usernames[$index]//[[:space:]]/}
    membership_value=${user_dns[$index]}

    if [[ ${membership_attribute} == 'memberUid' ]]; then
      membership_value=${username}
    fi

    if grep -Fqi "${membership_attribute}: ${membership_value}" <<<"${group}"; then
      echo "LDAP user ${username} is already a member of ${GRAFANA_GROUP}."
      continue
    fi

    cat >"${membership_ldif}" <<EOF
dn: ${GRAFANA_GROUP_DN}
changetype: modify
add: ${membership_attribute}
${membership_attribute}: ${membership_value}
EOF

    ldapmodify "${ldap_arguments[@]}" -f "${membership_ldif}"
    : >"${membership_ldif}"
  done
fi

ldapsearch "${ldap_arguments[@]}" -LLL -b "${LDAP_GROUPS_DN}" "(cn=${GRAFANA_GROUP})" dn cn objectClass member uniqueMember memberUid
echo "LDAP group ${GRAFANA_GROUP} is ready for: ${GRAFANA_USERS}."
