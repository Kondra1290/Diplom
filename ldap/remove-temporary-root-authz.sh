#!/usr/bin/env bash
set -euo pipefail

BASE_DN=${LDAP_BASE_DN:-dc=corp,dc=test}
if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo on the OpenLDAP server.' >&2
  exit 1
fi

mapping_line=$(slapcat -n 0 -o ldif-wrap=no | sed -n "/^olcAuthzRegexp: .*cn=admin,${BASE_DN}$/p" | tail -n 1)
if [[ -z ${mapping_line} ]]; then
  echo 'Temporary root-to-RootDN mapping is not present.'
  exit 0
fi
mapping_value=${mapping_line#olcAuthzRegexp: }

backup_directory="/root/ldap-backups/before-authz-cleanup-$(date -u +%Y%m%d-%H%M%S)"
install -d -m 0700 "${backup_directory}"
slapcat -n 0 >"${backup_directory}/config.ldif"
slapcat -b "${BASE_DN}" >"${backup_directory}/data.ldif"
chmod 0600 "${backup_directory}"/*.ldif

temporary_directory=$(mktemp -d /tmp/authz-cleanup.XXXXXX)
trap 'rm -rf -- "${temporary_directory}"' EXIT
cat >"${temporary_directory}/remove.ldif" <<EOF
dn: cn=config
changetype: modify
delete: olcAuthzRegexp
olcAuthzRegexp: ${mapping_value}
EOF

systemctl stop slapd
restore_service() {
  chown -R openldap:openldap /etc/ldap/slapd.d >/dev/null 2>&1 || true
  find /etc/ldap/slapd.d -type d -exec chmod 0750 {} \; >/dev/null 2>&1 || true
  find /etc/ldap/slapd.d -type f -exec chmod 0640 {} \; >/dev/null 2>&1 || true
  systemctl start slapd >/dev/null 2>&1 || true
}
trap 'restore_service; rm -rf -- "${temporary_directory}"' EXIT
slapmodify -n 0 -l "${temporary_directory}/remove.ldif"
chown -R openldap:openldap /etc/ldap/slapd.d
find /etc/ldap/slapd.d -type d -exec chmod 0750 {} \;
find /etc/ldap/slapd.d -type f -exec chmod 0640 {} \;
systemctl start slapd
trap 'rm -rf -- "${temporary_directory}"' EXIT

if slapcat -n 0 -o ldif-wrap=no | grep '^olcAuthzRegexp:' | grep -Fq "cn=admin,${BASE_DN}"; then
  echo 'Temporary mapping is still present.' >&2
  exit 1
fi
ldapsearch -LLL -Y EXTERNAL -H ldapi:/// -b cn=config -s base dn >/dev/null
echo "Temporary SASL mapping removed. Backup: ${backup_directory}"
