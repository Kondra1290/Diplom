#!/usr/bin/env bash
set -euo pipefail

echo 'This legacy direct RootDN provisioning script is disabled. Create users in the administrative console.' >&2
exit 1

LDAP_URI=${LDAP_URI:-ldaps://ldap.corp.test:636}
LDAP_CA_PATH=${LDAPTLS_CACERT:-/etc/ldap/tls/ca.crt}
LDAP_ADMIN_DN=${LDAP_ADMIN_DN:-cn=admin,dc=corp,dc=test}
LDAP_USERS_DN=${LDAP_USERS_DN:-ou=People,dc=corp,dc=test}
LDAP_GROUPS_DN=${LDAP_GROUPS_DN:-ou=Groups,dc=corp,dc=test}
LDAP_EMPLOYEE_GROUP=${LDAP_EMPLOYEE_GROUP:-employees}
TEST_USERNAME=${TEST_USERNAME:-petrov}
TEST_COMMON_NAME=${TEST_COMMON_NAME:-Petr Petrov}
TEST_SURNAME=${TEST_SURNAME:-Petrov}
TEST_USER_DN="uid=${TEST_USERNAME},${LDAP_USERS_DN}"

if [[ ! -f "${LDAP_CA_PATH}" ]]; then
  echo "LDAP CA certificate not found: ${LDAP_CA_PATH}" >&2
  exit 1
fi

credential_file=$(mktemp)
user_ldif=$(mktemp)
membership_ldif=$(mktemp)

cleanup() {
  if command -v shred >/dev/null 2>&1; then
    shred -u "${credential_file}" 2>/dev/null || rm -f "${credential_file}"
  else
    rm -f "${credential_file}"
  fi

  rm -f "${user_ldif}" "${membership_ldif}"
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

existing_user=$(
  ldapsearch \
    "${ldap_arguments[@]}" \
    -LLL \
    -b "${LDAP_USERS_DN}" \
    "(uid=${TEST_USERNAME})" \
    dn
)

if grep -qi "^dn: ${TEST_USER_DN}$" <<<"${existing_user}"; then
  echo "LDAP user ${TEST_USERNAME} already exists and was preserved."
else
  cat >"${user_ldif}" <<EOF
dn: ${TEST_USER_DN}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: ${TEST_USERNAME}
cn: ${TEST_COMMON_NAME}
sn: ${TEST_SURNAME}
displayName: ${TEST_COMMON_NAME}
EOF

  ldapadd "${ldap_arguments[@]}" -f "${user_ldif}"
fi

employee_group=$(
  ldapsearch \
    "${ldap_arguments[@]}" \
    -LLL \
    -b "${LDAP_GROUPS_DN}" \
    "(cn=${LDAP_EMPLOYEE_GROUP})" \
    dn objectClass member uniqueMember memberUid
)
employee_group_dn=$(
  awk -F': ' 'tolower($1) == "dn" { print $2; exit }' <<<"${employee_group}"
)

if [[ -z "${employee_group_dn}" ]]; then
  echo "LDAP group ${LDAP_EMPLOYEE_GROUP} was not found." >&2
  exit 1
fi

membership_attribute=
membership_value=

if grep -qi '^objectClass: groupOfNames$' <<<"${employee_group}"; then
  membership_attribute=member
  membership_value=${TEST_USER_DN}
elif grep -qi '^objectClass: groupOfUniqueNames$' <<<"${employee_group}"; then
  membership_attribute=uniqueMember
  membership_value=${TEST_USER_DN}
elif grep -qi '^objectClass: posixGroup$' <<<"${employee_group}"; then
  membership_attribute=memberUid
  membership_value=${TEST_USERNAME}
else
  echo "Unsupported LDAP employee group objectClass." >&2
  exit 1
fi

if grep -Fqi "${membership_attribute}: ${membership_value}" <<<"${employee_group}"; then
  echo "LDAP user ${TEST_USERNAME} is already a member of ${LDAP_EMPLOYEE_GROUP}."
else
  cat >"${membership_ldif}" <<EOF
dn: ${employee_group_dn}
changetype: modify
add: ${membership_attribute}
${membership_attribute}: ${membership_value}
EOF

  ldapmodify "${ldap_arguments[@]}" -f "${membership_ldif}"
fi

admin_membership=$(
  ldapsearch \
    "${ldap_arguments[@]}" \
    -LLL \
    -b "${LDAP_GROUPS_DN}" \
    "(&(cn=privileged-resource-users)(|(member=${TEST_USER_DN})(uniqueMember=${TEST_USER_DN})(memberUid=${TEST_USERNAME})))" \
    dn
)

if [[ -n "${admin_membership}" ]]; then
  echo "Test user unexpectedly belongs to privileged-resource-users." >&2
  exit 1
fi

ldapsearch \
  "${ldap_arguments[@]}" \
  -LLL \
  -b "${LDAP_USERS_DN}" \
  "(uid=${TEST_USERNAME})" \
  dn uid cn displayName

ldapsearch \
  "${ldap_arguments[@]}" \
  -LLL \
  -b "${LDAP_GROUPS_DN}" \
  "(&(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))(|(member=${TEST_USER_DN})(uniqueMember=${TEST_USER_DN})(memberUid=${TEST_USERNAME})))" \
  cn

echo "LDAP test user ${TEST_USERNAME} is ready as a non-administrator."
