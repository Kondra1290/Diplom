#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run this installer as root" >&2
  exit 1
fi

staging_dir=${1:-}
if [[ -z ${staging_dir} || ! -d ${staging_dir} ]]; then
  echo "Usage: install.sh <staging-directory>" >&2
  exit 1
fi

required_files=(
  "app/remote-audit-checkpoint-receiver.mjs"
  "app/verify-audit-checkpoint-archive.mjs"
  "app/audit-receiver/checkpoint-protocol.mjs"
  "app/audit-receiver/file-checkpoint-store.mjs"
  "app/audit-receiver/server.mjs"
  "config/receiver.env"
  "config/server-cert.pem"
  "config/server-key.pem"
  "config/client-ca-cert.pem"
  "config/audit-checkpoint-public-keyring.json"
  "pam-audit-receiver.service"
  "pam-audit-receiver-verify.service"
  "pam-audit-receiver-verify.timer"
)

for required_file in "${required_files[@]}"; do
  if [[ ! -f "${staging_dir}/${required_file}" ]]; then
    echo "Missing deployment file: ${required_file}" >&2
    exit 1
  fi
done

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js is required" >&2
  exit 1
fi

if ! getent group pam-audit-receiver >/dev/null; then
  groupadd --system pam-audit-receiver
fi
if ! id pam-audit-receiver >/dev/null 2>&1; then
  useradd \
    --system \
    --gid pam-audit-receiver \
    --home-dir /var/lib/pam-audit-receiver \
    --shell /usr/sbin/nologin \
    --no-create-home \
    pam-audit-receiver
fi
passwd --lock pam-audit-receiver >/dev/null 2>&1 || true

install -d -o root -g root -m 0755 /opt/pam-audit-receiver
install -d -o root -g root -m 0755 /opt/pam-audit-receiver/audit-receiver
install -d -o root -g pam-audit-receiver -m 0750 /etc/pam-audit-receiver
install -d -o pam-audit-receiver -g pam-audit-receiver -m 0700 /var/lib/pam-audit-receiver

install -o root -g root -m 0444 \
  "${staging_dir}/app/remote-audit-checkpoint-receiver.mjs" \
  /opt/pam-audit-receiver/remote-audit-checkpoint-receiver.mjs
install -o root -g root -m 0444 \
  "${staging_dir}/app/verify-audit-checkpoint-archive.mjs" \
  /opt/pam-audit-receiver/verify-audit-checkpoint-archive.mjs
for module in checkpoint-protocol.mjs file-checkpoint-store.mjs server.mjs; do
  install -o root -g root -m 0444 \
    "${staging_dir}/app/audit-receiver/${module}" \
    "/opt/pam-audit-receiver/audit-receiver/${module}"
done

install -o root -g pam-audit-receiver -m 0640 \
  "${staging_dir}/config/receiver.env" \
  /etc/pam-audit-receiver/receiver.env
install -o root -g pam-audit-receiver -m 0640 \
  "${staging_dir}/config/server-cert.pem" \
  /etc/pam-audit-receiver/server-cert.pem
install -o root -g pam-audit-receiver -m 0640 \
  "${staging_dir}/config/server-key.pem" \
  /etc/pam-audit-receiver/server-key.pem
install -o root -g pam-audit-receiver -m 0640 \
  "${staging_dir}/config/client-ca-cert.pem" \
  /etc/pam-audit-receiver/client-ca-cert.pem
install -o root -g pam-audit-receiver -m 0640 \
  "${staging_dir}/config/audit-checkpoint-public-keyring.json" \
  /etc/pam-audit-receiver/audit-checkpoint-public-keyring.json

install -o root -g root -m 0644 \
  "${staging_dir}/pam-audit-receiver.service" \
  /etc/systemd/system/pam-audit-receiver.service
install -o root -g root -m 0644 \
  "${staging_dir}/pam-audit-receiver-verify.service" \
  /etc/systemd/system/pam-audit-receiver-verify.service
install -o root -g root -m 0644 \
  "${staging_dir}/pam-audit-receiver-verify.timer" \
  /etc/systemd/system/pam-audit-receiver-verify.timer

systemd-analyze verify /etc/systemd/system/pam-audit-receiver.service
systemd-analyze verify /etc/systemd/system/pam-audit-receiver-verify.service
systemd-analyze verify /etc/systemd/system/pam-audit-receiver-verify.timer
systemctl daemon-reload
systemctl enable pam-audit-receiver.service
systemctl restart pam-audit-receiver.service
systemctl enable --now pam-audit-receiver-verify.timer
systemctl --no-pager --full status pam-audit-receiver.service
