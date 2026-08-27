#!/usr/bin/env bash
set -euo pipefail

STAGING_DIR="${1:-/tmp/password-manager-vault-migration}"
VAULT_VERSION="${VAULT_VERSION:-2.0.3}"
VAULT_ADDRESS="${VAULT_ADDRESS:-192.168.56.13}"
BACKUP_ROOT="/root/password-manager-vault-migration-$(date -u +%Y%m%d-%H%M%S)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this script with sudo." >&2
  exit 1
fi

for required_file in data vault-server-cert.pem vault-server-key.pem ca-cert.pem; do
  if [[ ! -e "${STAGING_DIR}/${required_file}" ]]; then
    echo "Migration input is missing: ${STAGING_DIR}/${required_file}" >&2
    exit 1
  fi
done

mkdir -p "${BACKUP_ROOT}"
if systemctl list-unit-files slapd.service >/dev/null 2>&1; then
  tar -C / -czf "${BACKUP_ROOT}/disabled-openldap-clone.tar.gz" etc/ldap var/lib/ldap 2>/dev/null || true
  systemctl disable --now slapd.service
  systemctl mask slapd.service
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl unzip rsyslog

DOWNLOAD_DIR="$(mktemp -d)"
trap 'rm -rf "${DOWNLOAD_DIR}"' EXIT
curl --fail --silent --show-error --location "https://releases.hashicorp.com/vault/${VAULT_VERSION}/vault_${VAULT_VERSION}_linux_amd64.zip" --output "${DOWNLOAD_DIR}/vault.zip"
curl --fail --silent --show-error --location "https://releases.hashicorp.com/vault/${VAULT_VERSION}/vault_${VAULT_VERSION}_SHA256SUMS" --output "${DOWNLOAD_DIR}/SHA256SUMS"
(cd "${DOWNLOAD_DIR}" && grep " vault_${VAULT_VERSION}_linux_amd64.zip$" SHA256SUMS | sed "s/vault_${VAULT_VERSION}_linux_amd64.zip/vault.zip/" | sha256sum --check --strict)
unzip -q "${DOWNLOAD_DIR}/vault.zip" -d "${DOWNLOAD_DIR}"
install -o root -g root -m 0755 "${DOWNLOAD_DIR}/vault" /usr/local/bin/vault
setcap cap_ipc_lock=+ep /usr/local/bin/vault

if ! getent group vault >/dev/null; then
  groupadd --system vault
fi
if ! id vault >/dev/null 2>&1; then
  useradd --system --gid vault --home-dir /var/lib/vault --shell /usr/sbin/nologin vault
fi

systemctl stop vault.service 2>/dev/null || true
for existing_path in /etc/vault.d /var/lib/vault /var/log/vault; do
  if [[ -e "${existing_path}" ]]; then
    tar -C / -czf "${BACKUP_ROOT}/$(echo "${existing_path}" | tr '/' '_').tar.gz" "${existing_path#/}" 2>/dev/null || true
  fi
done

install -d -o root -g vault -m 0750 /etc/vault.d /etc/vault.d/tls
install -d -o vault -g vault -m 0750 /var/lib/vault /var/lib/vault/data /var/log/vault
find /var/lib/vault/data -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
cp -a "${STAGING_DIR}/data/." /var/lib/vault/data/
chown -R vault:vault /var/lib/vault/data
chmod -R u=rwX,g=rX,o= /var/lib/vault/data

install -o root -g vault -m 0640 "${STAGING_DIR}/vault-server-cert.pem" /etc/vault.d/tls/vault-server-cert.pem
install -o root -g vault -m 0640 "${STAGING_DIR}/vault-server-key.pem" /etc/vault.d/tls/vault-server-key.pem
install -o root -g vault -m 0640 "${STAGING_DIR}/ca-cert.pem" /etc/vault.d/tls/ca-cert.pem

cat >/etc/vault.d/vault.hcl <<EOF
ui = false
disable_mlock = false
api_addr = "https://${VAULT_ADDRESS}:8300"
cluster_addr = "https://${VAULT_ADDRESS}:8301"

storage "file" {
  path = "/var/lib/vault/data"
}

listener "tcp" {
  address = "0.0.0.0:8300"
  cluster_address = "0.0.0.0:8301"
  tls_disable = false
  tls_cert_file = "/etc/vault.d/tls/vault-server-cert.pem"
  tls_key_file = "/etc/vault.d/tls/vault-server-key.pem"
  tls_min_version = "tls13"
}
EOF
chown root:vault /etc/vault.d/vault.hcl
chmod 0640 /etc/vault.d/vault.hcl

install -d -o syslog -g adm -m 0750 /var/log/vault-secondary

cat >/etc/rsyslog.d/10-vault-audit.conf <<'EOF'
module(load="imjournal" StateFile="imjournal-vault-audit.state")

if $programname == 'vault-audit-secondary' then {
  action(type="omfile" file="/var/log/vault-secondary/audit.log" fileOwner="syslog" fileGroup="adm" fileCreateMode="0640")
  stop
}
EOF

cat >/etc/logrotate.d/vault-audit <<'EOF'
/var/log/vault/vault-audit.log /var/log/vault-secondary/audit.log {
  daily
  rotate 14
  compress
  delaycompress
  missingok
  notifempty
  copytruncate
  create 0640 vault vault
}
EOF

cat >/etc/systemd/system/vault.service <<'EOF'
[Unit]
Description=HashiCorp Vault
Documentation=https://developer.hashicorp.com/vault/docs
After=network-online.target rsyslog.service
Wants=network-online.target

[Service]
User=vault
Group=vault
ExecStart=/usr/local/bin/vault server -config=/etc/vault.d/vault.hcl
ExecReload=/bin/kill --signal HUP $MAINPID
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
LimitMEMLOCK=infinity
CapabilityBoundingSet=CAP_IPC_LOCK
AmbientCapabilities=CAP_IPC_LOCK
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=/var/lib/vault /var/log/vault

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl restart rsyslog.service
systemctl enable --now vault.service

for _ in $(seq 1 30); do
  if ss -lnt | grep -q ':8300 '; then
    break
  fi
  sleep 1
done

systemctl is-active --quiet vault.service
systemctl is-enabled --quiet vault.service
if systemctl is-active --quiet slapd.service; then
  echo "OpenLDAP is still active on the Vault VM." >&2
  exit 1
fi

echo "Vault ${VAULT_VERSION} is running sealed on https://${VAULT_ADDRESS}:8300."
echo "OpenLDAP is stopped, disabled, and masked. Reversible backup: ${BACKUP_ROOT}"
