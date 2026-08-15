#!/usr/bin/env bash
set -euo pipefail

echo 'This legacy direct RootDN test is disabled. Use backend npm run test:admin-users.' >&2
exit 1

LDAP_URI=${LDAP_URI:-ldaps://ldap.corp.test:636}
LDAP_ADMIN_DN=${LDAP_ADMIN_DN:-cn=admin,dc=corp,dc=test}
LDAP_USERS_DN=${LDAP_USERS_DN:-ou=People,dc=corp,dc=test}
VERIFY_USERNAME="pmverify$(date +%s)"
VERIFY_USER_DN="uid=${VERIFY_USERNAME},${LDAP_USERS_DN}"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

if [[ -n "${LDAPTLS_CACERT:-}" ]]; then
  LDAP_CA_PATH=${LDAPTLS_CACERT}
else
  LDAP_CA_PATH=''

  for candidate in /etc/ldap/tls/ca.crt "${SCRIPT_DIR}/../backend/certs/ldap-ca-cert.pem"; do
    if [[ -r "${candidate}" ]]; then
      LDAP_CA_PATH=${candidate}
      break
    fi
  done
fi

if [[ -z "${LDAP_CA_PATH}" || ! -r "${LDAP_CA_PATH}" ]]; then
  echo "A readable LDAP CA certificate was not found." >&2
  echo "Checked /etc/ldap/tls/ca.crt and ${SCRIPT_DIR}/../backend/certs/ldap-ca-cert.pem." >&2
  echo "Set LDAPTLS_CACERT to a readable CA certificate and run the script again." >&2
  exit 1
fi

echo "Using LDAP CA certificate: ${LDAP_CA_PATH}"

credential_file=$(mktemp)
user_ldif=$(mktemp)
entry_created=false

cleanup() {
  if [[ "${entry_created}" == true && -f "${credential_file}" ]]; then
    LDAPTLS_CACERT="${LDAP_CA_PATH}" ldapdelete -x -H "${LDAP_URI}" -D "${LDAP_ADMIN_DN}" -y "${credential_file}" "${VERIFY_USER_DN}" >/dev/null 2>&1 || true
  fi

  if command -v shred >/dev/null 2>&1; then
    shred -u "${credential_file}" "${user_ldif}" 2>/dev/null || rm -f "${credential_file}" "${user_ldif}"
  else
    rm -f "${credential_file}" "${user_ldif}"
  fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

read -r -s -p "Enter LDAP administrator password: " ldap_admin_password
echo
printf '%s' "${ldap_admin_password}" >"${credential_file}"
unset ldap_admin_password
chmod 0600 "${credential_file}"
export LDAPTLS_CACERT="${LDAP_CA_PATH}"

ldap_arguments=(-x -H "${LDAP_URI}" -D "${LDAP_ADMIN_DN}" -y "${credential_file}")

identity=$(ldapwhoami "${ldap_arguments[@]}")
echo "Bind succeeded: ${identity}"

cat >"${user_ldif}" <<EOF
dn: ${VERIFY_USER_DN}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: ${VERIFY_USERNAME}
cn: Temporary LDAP Write Verification
sn: Verification
displayName: Temporary LDAP Write Verification
EOF

ldapadd "${ldap_arguments[@]}" -f "${user_ldif}"
entry_created=true

created_entry=$(ldapsearch "${ldap_arguments[@]}" -LLL -b "${LDAP_USERS_DN}" "(uid=${VERIFY_USERNAME})" dn uid)

if ! grep -Fqi "dn: ${VERIFY_USER_DN}" <<<"${created_entry}"; then
  echo "The temporary LDAP entry could not be read after creation." >&2
  exit 1
fi

echo "Temporary entry was created and read successfully: ${VERIFY_USER_DN}"
ldapdelete "${ldap_arguments[@]}" "${VERIFY_USER_DN}"
entry_created=false

deleted_entry=$(ldapsearch "${ldap_arguments[@]}" -LLL -b "${LDAP_USERS_DN}" "(uid=${VERIFY_USERNAME})" dn)

if grep -qi '^dn:' <<<"${deleted_entry}"; then
  echo "The temporary LDAP entry still exists after deletion." >&2
  exit 1
fi

echo "LDAP write verification passed: bind, create, read and delete succeeded."
