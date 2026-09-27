#!/usr/bin/env bash
set -euo pipefail

BASE_DN=${LDAP_BASE_DN:-dc=corp,dc=test}
MANAGER_DN=${LDAP_MANAGEMENT_BIND_DN:-uid=pm-ldap-manager,ou=ServiceAccounts,dc=corp,dc=test}
LDAP_URI=${LDAP_URI:-ldaps://ldap.corp.test:636}
LDAP_CA_PATH=${LDAPTLS_CACERT:-/etc/ldap/tls/ca.crt}
PROJECT_ROOT=${PROJECT_ROOT:-/media/sf_Diplom}
PUBLIC_CERT_PATH=${PUBLIC_CERT_PATH:-${PROJECT_ROOT}/backend/certs/server-cert.pem}
ENVELOPE_PATH=${ENVELOPE_PATH:-${PROJECT_ROOT}/vault/runtime/ldap-service-account-recovery.bin}
EXTERNAL_DN='gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth'

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo.' >&2
  exit 1
fi

for command in ldapmodify ldapsearch ldapwhoami slapcat slappasswd openssl; do
  command -v "${command}" >/dev/null || {
    echo "Required command is missing: ${command}" >&2
    exit 1
  }
done

if [[ ! -r ${LDAP_CA_PATH} ]]; then
  echo "LDAP CA certificate not found: ${LDAP_CA_PATH}" >&2
  exit 1
fi

if [[ ! -r ${PUBLIC_CERT_PATH} ]]; then
  echo "Backend public certificate not found: ${PUBLIC_CERT_PATH}" >&2
  exit 1
fi

temporary_directory=$(mktemp -d /tmp/pm-ldap-manager-recovery.XXXXXX)
password_file=${temporary_directory}/password
password_ldif=${temporary_directory}/password.ldif
acl_add_ldif=${temporary_directory}/acl-add.ldif
acl_delete_ldif=${temporary_directory}/acl-delete.ldif
credential_json=${temporary_directory}/credential.json
public_key=${temporary_directory}/backend-public.pem
encrypted_envelope=${temporary_directory}/recovery.bin
temporary_acl_added=false

remove_temporary_acl() {
  if [[ ${temporary_acl_added} != true ]]; then
    return
  fi

  temporary_rule=$(ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H ldapi:/// \
    -b "${database_dn}" -s base olcAccess \
    | grep -F "by dn.exact=\"${EXTERNAL_DN}\" write by * break" \
    | head -n 1 \
    | sed 's/^olcAccess: //')

  if [[ -z ${temporary_rule} ]]; then
    echo 'Temporary LDAP recovery ACL could not be located for removal.' >&2
    return 1
  fi

  cat >"${acl_delete_ldif}" <<EOF
dn: ${database_dn}
changetype: modify
delete: olcAccess
olcAccess: ${temporary_rule}
EOF
  ldapmodify -Y EXTERNAL -H ldapi:/// -f "${acl_delete_ldif}" >/dev/null
  temporary_acl_added=false
}

cleanup() {
  remove_temporary_acl || true
  chmod -R u+rwX "${temporary_directory}" 2>/dev/null || true
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT
chmod 0700 "${temporary_directory}"

database_dn=$(ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b cn=config \
  "(olcSuffix=${BASE_DN})" dn | sed -n 's/^dn: //p' | head -n 1)
if [[ -z ${database_dn} ]]; then
  echo "Could not locate the cn=config database for ${BASE_DN}." >&2
  exit 1
fi

backup_directory="/root/ldap-backups/before-pm-manager-recovery-$(date -u +%Y%m%d-%H%M%S)"
install -d -m 0700 "${backup_directory}"
slapcat -n 0 >"${backup_directory}/config.ldif"
slapcat -b "${BASE_DN}" >"${backup_directory}/data.ldif"
chmod 0600 "${backup_directory}/config.ldif" "${backup_directory}/data.ldif"
echo "OpenLDAP backup created: ${backup_directory}"

new_password="$(openssl rand -base64 36 | tr '/+' '_-' | tr -d '=\r\n')aA1!"
printf '%s' "${new_password}" >"${password_file}"
chmod 0600 "${password_file}"
password_hash=$(slappasswd -T "${password_file}")

printf '{"username":"%s","password":"%s"}' "${MANAGER_DN}" "${new_password}" >"${credential_json}"
chmod 0600 "${credential_json}"
openssl x509 -in "${PUBLIC_CERT_PATH}" -pubkey -noout >"${public_key}"
openssl pkeyutl -encrypt -pubin -inkey "${public_key}" \
  -pkeyopt rsa_padding_mode:oaep \
  -pkeyopt rsa_oaep_md:sha256 \
  -in "${credential_json}" \
  -out "${encrypted_envelope}"
chmod 0600 "${encrypted_envelope}"

cat >"${acl_add_ldif}" <<EOF
dn: ${database_dn}
changetype: modify
add: olcAccess
olcAccess: {0}to dn.exact="${MANAGER_DN}" attrs=userPassword by dn.exact="${EXTERNAL_DN}" write by * break
EOF
ldapmodify -Y EXTERNAL -H ldapi:/// -f "${acl_add_ldif}" >/dev/null
temporary_acl_added=true

cat >"${password_ldif}" <<EOF
dn: ${MANAGER_DN}
changetype: modify
replace: userPassword
userPassword: ${password_hash}
EOF
ldapmodify -Y EXTERNAL -H ldapi:/// -f "${password_ldif}" >/dev/null

export LDAPTLS_CACERT=${LDAP_CA_PATH}
ldapwhoami -x -H "${LDAP_URI}" -D "${MANAGER_DN}" -y "${password_file}" >/dev/null

mkdir -p "$(dirname "${ENVELOPE_PATH}")"
install -m 0600 "${encrypted_envelope}" "${ENVELOPE_PATH}"
remove_temporary_acl

new_password=''
password_hash=''
echo 'The pm-ldap-manager password was reset locally and verified over LDAPS.'
echo "Encrypted recovery envelope created: ${ENVELOPE_PATH}"
echo 'No plaintext password was printed or written to the shared project directory.'
