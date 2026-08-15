#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIRECTORY=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
LDAP_IP=${LDAP_IP:-192.168.56.12}

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script with sudo on the LDAP server.' >&2
  exit 1
fi

if ! ip -4 address show | grep -Fqw "${LDAP_IP}"; then
  echo "Safety check failed: this host does not own ${LDAP_IP}." >&2
  exit 1
fi

install -m 0700 "${SCRIPT_DIRECTORY}/backup-openldap.sh" /usr/local/sbin/password-manager-openldap-backup
install -m 0700 "${SCRIPT_DIRECTORY}/check-openldap-certificate.sh" /usr/local/sbin/password-manager-openldap-certificate-check
install -m 0700 "${SCRIPT_DIRECTORY}/test-openldap-restore.sh" /usr/local/sbin/password-manager-openldap-restore-test

cat >/etc/systemd/system/password-manager-openldap-maintenance.service <<'EOF'
[Unit]
Description=Password Manager OpenLDAP backup and certificate verification
Requires=slapd.service
After=slapd.service

[Service]
Type=oneshot
Environment=LDAP_BACKUP_RETENTION_COUNT=14
Environment=LDAP_CERTIFICATE_WARNING_DAYS=30
ExecStart=/usr/local/sbin/password-manager-openldap-backup
ExecStart=/usr/local/sbin/password-manager-openldap-certificate-check
ExecStart=/usr/local/sbin/password-manager-openldap-restore-test
EOF

cat >/etc/systemd/system/password-manager-openldap-maintenance.timer <<'EOF'
[Unit]
Description=Daily Password Manager OpenLDAP maintenance

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=15m
Unit=password-manager-openldap-maintenance.service

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now password-manager-openldap-maintenance.timer
systemctl start password-manager-openldap-maintenance.service
systemctl is-active --quiet password-manager-openldap-maintenance.timer
systemctl is-enabled --quiet password-manager-openldap-maintenance.timer

systemctl --no-pager --full status password-manager-openldap-maintenance.timer
echo 'Daily OpenLDAP backup, certificate verification and isolated restore test are configured.'
