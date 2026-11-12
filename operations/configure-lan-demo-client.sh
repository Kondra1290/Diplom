#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "Usage: sudo $0 <domain> <server-ipv4> <ca-certificate> <expected-ca-sha256>" >&2
  exit 2
fi

domain=$1
server_address=$2
ca_certificate=$3
expected_fingerprint=${4//[^0-9A-Fa-f]/}
expected_fingerprint=${expected_fingerprint,,}

if [[ $EUID -ne 0 ]]; then
  echo 'Run this script with sudo so it can update /etc/hosts and the system trust store.' >&2
  exit 1
fi
if [[ ! $domain =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]]; then
  echo 'Invalid demonstration domain.' >&2
  exit 1
fi
if [[ ! $server_address =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo 'Server address must be an IPv4 address.' >&2
  exit 1
fi
if [[ ! -f $ca_certificate ]]; then
  echo "CA certificate was not found: $ca_certificate" >&2
  exit 1
fi

actual_fingerprint=$(openssl x509 -in "$ca_certificate" -outform der | sha256sum | awk '{print tolower($1)}')
if [[ $actual_fingerprint != "$expected_fingerprint" ]]; then
  echo "CA fingerprint mismatch. Expected $expected_fingerprint, received $actual_fingerprint." >&2
  exit 1
fi
if ! openssl x509 -in "$ca_certificate" -noout -text | grep -q 'CA:TRUE'; then
  echo 'The supplied certificate is not a CA certificate.' >&2
  exit 1
fi

backup_root=/var/backups/password-manager
mkdir -p "$backup_root"
hosts_backup="$backup_root/hosts-before-lan-demo-$(date +%Y%m%d-%H%M%S).bak"
cp --preserve=mode,ownership,timestamps /etc/hosts "$hosts_backup"
temporary_hosts=$(mktemp)
trap 'rm -f "$temporary_hosts"' EXIT
awk -v domain="$domain" '
  /# Password Manager LAN demo$/ { next }
  {
    content=$0
    sub(/#.*/, "", content)
    count=split(content, fields, /[[:space:]]+/)
    for (index=2; index<=count; index++) if (fields[index] == domain) next
    print $0
  }
' /etc/hosts >"$temporary_hosts"
printf '%s\t%s\t# Password Manager LAN demo\n' "$server_address" "$domain" >>"$temporary_hosts"
cat "$temporary_hosts" >/etc/hosts

if command -v update-ca-certificates >/dev/null 2>&1; then
  install -m 0644 "$ca_certificate" /usr/local/share/ca-certificates/password-manager-lan-demo.crt
  update-ca-certificates
elif command -v update-ca-trust >/dev/null 2>&1; then
  install -m 0644 "$ca_certificate" /etc/pki/ca-trust/source/anchors/password-manager-lan-demo.crt
  update-ca-trust extract
else
  echo 'Neither update-ca-certificates nor update-ca-trust is available.' >&2
  exit 1
fi

if ! getent ahostsv4 "$domain" | awk '{print $1}' | grep -Fxq "$server_address"; then
  echo "$domain does not resolve to $server_address after configuration." >&2
  exit 1
fi

echo "Hosts backup created: $hosts_backup"
echo "LAN demonstration client configured: $domain -> $server_address"
echo "Trusted CA SHA-256: $actual_fingerprint"
echo "Open https://$domain:5173 in the browser."
