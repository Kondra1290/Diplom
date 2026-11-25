#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run this script as root.' >&2
  exit 1
fi

source_address=${1:-}
shift || true

if [[ ! ${source_address} =~ ^[0-9a-fA-F:.]+$ ]] || [[ $# -eq 0 ]]; then
  echo 'Usage: install-personal-ssh-public-keys.sh <source-address> <username=public-key-file> [...]' >&2
  exit 1
fi

for mapping in "$@"; do
  username=${mapping%%=*}
  public_key_file=${mapping#*=}

  if [[ ${username} == "${public_key_file}" ]] ||
     [[ ! ${username} =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] ||
     [[ ! -f ${public_key_file} ]]; then
    echo "Invalid user/key mapping: ${mapping}" >&2
    exit 1
  fi

  public_key=$(tr -d '\r\n' < "${public_key_file}")
  if [[ ! ${public_key} =~ ^ssh-ed25519[[:space:]][A-Za-z0-9+/]+={0,2}([[:space:]].*)?$ ]]; then
    echo "Only a valid Ed25519 OpenSSH public key is accepted for ${username}." >&2
    exit 1
  fi

  if ! id -u "${username}" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "${username}"
  fi

  passwd --lock "${username}" >/dev/null
  home_directory=$(getent passwd "${username}" | cut -d: -f6)
  group_name=$(id -gn "${username}")
  ssh_directory="${home_directory}/.ssh"
  authorized_keys="${ssh_directory}/authorized_keys"
  marker="pam:${username}@"
  temporary_file=$(mktemp)

  install -d -m 0700 -o "${username}" -g "${group_name}" "${ssh_directory}"
  touch "${authorized_keys}"
  awk -v marker="${marker}" 'index($0, marker) == 0' "${authorized_keys}" > "${temporary_file}"
  printf 'from="%s",no-agent-forwarding,no-port-forwarding,no-X11-forwarding %s\n' \
    "${source_address}" "${public_key}" >> "${temporary_file}"
  install -m 0600 -o "${username}" -g "${group_name}" \
    "${temporary_file}" "${authorized_keys}"
  rm -f "${temporary_file}"

  echo "Installed a managed SSH key for ${username}."
done

sshd -t
echo 'OpenSSH configuration validation passed.'
