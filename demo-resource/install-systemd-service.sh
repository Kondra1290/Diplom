#!/usr/bin/env bash
set -euo pipefail

SOURCE_UNIT="/media/sf_Diplom/demo-resource/password-manager-demo.service"
TARGET_UNIT="/etc/systemd/system/password-manager-demo.service"
STATE_DIRECTORY="/home/kas/.local/state/password-manager-demo"
STATE_FILE="${STATE_DIRECTORY}/credentials.json"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this script with sudo." >&2
  exit 1
fi

if [[ ! -f "${SOURCE_UNIT}" ]]; then
  echo "Systemd unit not found: ${SOURCE_UNIT}" >&2
  exit 1
fi

if [[ ! -f "/media/sf_Diplom/demo-resource/server.py" ]]; then
  echo "Demo resource server not found." >&2
  exit 1
fi

if [[ ! -f "${STATE_FILE}" ]]; then
  echo "Credential state file not found: ${STATE_FILE}" >&2
  exit 1
fi

install -d -m 0700 -o kas -g kas "${STATE_DIRECTORY}"
chown kas:kas "${STATE_FILE}"
chmod 0600 "${STATE_FILE}"
install -m 0644 -o root -g root "${SOURCE_UNIT}" "${TARGET_UNIT}"
systemctl daemon-reload
systemctl disable password-manager-demo.service >/dev/null 2>&1 || true
systemctl restart password-manager-demo.service
systemctl --no-pager --full status password-manager-demo.service

echo "Demo resource service installed and started. Automatic startup remains disabled."
