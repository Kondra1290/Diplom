#!/usr/bin/env bash
set -euo pipefail

TLS_DIR=${TLS_DIR:-/etc/ldap/tls}
HOST_NAME=${HOST_NAME:-ldap.corp.test}
HOST_IP=${HOST_IP:-192.168.56.11}

if [[ ${EUID} -ne 0 ]]; then
  echo "Run this script as root." >&2
  exit 1
fi

install -d -m 0750 -o openldap -g openldap "${TLS_DIR}"

openssl genrsa -out "${TLS_DIR}/ca.key" 4096
openssl req -x509 -new -sha256 \
  -key "${TLS_DIR}/ca.key" \
  -days 3650 \
  -subj "/CN=Password Manager LDAP CA" \
  -out "${TLS_DIR}/ca.crt"

openssl genrsa -out "${TLS_DIR}/slapd.key" 3072
openssl req -new -sha256 \
  -key "${TLS_DIR}/slapd.key" \
  -subj "/CN=${HOST_NAME}" \
  -out "${TLS_DIR}/slapd.csr"

cat >"${TLS_DIR}/slapd.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:${HOST_NAME},IP:${HOST_IP}
EOF

openssl x509 -req -sha256 \
  -in "${TLS_DIR}/slapd.csr" \
  -CA "${TLS_DIR}/ca.crt" \
  -CAkey "${TLS_DIR}/ca.key" \
  -CAcreateserial \
  -days 825 \
  -extfile "${TLS_DIR}/slapd.ext" \
  -out "${TLS_DIR}/slapd.crt"

chown openldap:openldap \
  "${TLS_DIR}/ca.crt" \
  "${TLS_DIR}/slapd.crt" \
  "${TLS_DIR}/slapd.key"
chmod 0644 "${TLS_DIR}/ca.crt" "${TLS_DIR}/slapd.crt"
chmod 0640 "${TLS_DIR}/slapd.key"

cat >/tmp/slapd-tls.ldif <<EOF
dn: cn=config
changetype: modify
replace: olcTLSCertificateFile
olcTLSCertificateFile: ${TLS_DIR}/slapd.crt
-
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: ${TLS_DIR}/slapd.key
-
replace: olcTLSCACertificateFile
olcTLSCACertificateFile: ${TLS_DIR}/ca.crt
EOF

ldapmodify -Y EXTERNAL -H ldapi:/// -f /tmp/slapd-tls.ldif

if grep -q '^SLAPD_SERVICES=' /etc/default/slapd; then
  sed -i 's|^SLAPD_SERVICES=.*|SLAPD_SERVICES="ldapi:/// ldaps:///"|' \
    /etc/default/slapd
else
  printf '%s\n' 'SLAPD_SERVICES="ldapi:/// ldaps:///"' \
    >>/etc/default/slapd
fi

systemctl restart slapd
systemctl --no-pager --full status slapd
ss -lntp | grep -E ':636\b'
LDAPTLS_CACERT="${TLS_DIR}/ca.crt" ldapsearch \
  -x \
  -H "ldaps://${HOST_NAME}:636" \
  -b "dc=corp,dc=test" \
  "(uid=ivanov)" \
  uid cn

echo
echo "LDAPS configured. Copy this CA certificate to the Windows project:"
echo "${TLS_DIR}/ca.crt -> backend/certs/ldap-ca-cert.pem"
