#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo 'Run this script with sudo.' >&2
  exit 1
fi

RESOURCE_CODE="${1:-}"
UPSTREAM_PORT="${2:-}"
CONNECTOR_DIRECTORY='/etc/password-manager-gateway/connectors.d'

if [[ ! "$RESOURCE_CODE" =~ ^[a-z0-9][a-z0-9._-]{1,63}$ ]]; then
  echo 'Resource code must match [a-z0-9][a-z0-9._-]{1,63}.' >&2
  exit 1
fi

if [[ ! "$UPSTREAM_PORT" =~ ^[0-9]{1,5}$ ]] ||
   (( UPSTREAM_PORT < 1 || UPSTREAM_PORT > 65535 )); then
  echo 'Upstream port must be between 1 and 65535.' >&2
  exit 1
fi

install -d -m 0750 -o root -g root "$CONNECTOR_DIRECTORY"
TARGET_FILE="$CONNECTOR_DIRECTORY/$RESOURCE_CODE.conf"
TEMPORARY_FILE="$(mktemp "$CONNECTOR_DIRECTORY/.${RESOURCE_CODE}.XXXXXX")"
trap 'rm -f -- "$TEMPORARY_FILE"' EXIT

{
  printf 'location /connectors/%s/ {\n' "$RESOURCE_CODE"
  printf '    proxy_set_header Authorization "";\n'
  printf '    proxy_set_header Cookie $http_cookie;\n'
  printf '    proxy_set_header X-Forwarded-Prefix /connectors/%s;\n' "$RESOURCE_CODE"
  printf '    proxy_pass http://127.0.0.1:%s/;\n' "$UPSTREAM_PORT"
  printf '}\n'
} > "$TEMPORARY_FILE"

chmod 0644 "$TEMPORARY_FILE"
chown root:root "$TEMPORARY_FILE"
mv -f -- "$TEMPORARY_FILE" "$TARGET_FILE"
trap - EXIT

nginx -t
systemctl reload nginx

printf 'Connector route installed: https://192.168.56.11:8443/connectors/%s/ -> http://127.0.0.1:%s/\n' \
  "$RESOURCE_CODE" "$UPSTREAM_PORT"
