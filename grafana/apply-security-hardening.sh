#!/usr/bin/env bash
set -euo pipefail

upgrade_package=false
if [[ ${1:-} == --upgrade-package ]]; then
  upgrade_package=true
  shift
fi
if [[ $# -ne 0 ]]; then
  echo "Usage: sudo $0 [--upgrade-package]" >&2
  exit 2
fi

if [[ ${EUID} -ne 0 ]]; then
  echo "Run this script with sudo." >&2
  exit 1
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source_drop_in="${script_dir}/grafana-server-password-manager.conf"
drop_in_dir=/etc/systemd/system/grafana-server.service.d
target_drop_in="${drop_in_dir}/password-manager.conf"

if [[ ! -f ${source_drop_in} ]]; then
  echo "Grafana systemd drop-in was not found: ${source_drop_in}" >&2
  exit 1
fi

if ! command -v grafana-server >/dev/null 2>&1; then
  echo "grafana-server is not installed." >&2
  exit 1
fi

if [[ ${upgrade_package} == true ]]; then
  if ! command -v apt-get >/dev/null 2>&1 || ! command -v dpkg-query >/dev/null 2>&1; then
    echo "Automatic Grafana upgrade is supported only for Debian/Ubuntu packages." >&2
    exit 1
  fi
  grafana_package=
  for candidate in grafana grafana-enterprise; do
    if dpkg-query -W -f='${Status}' "${candidate}" 2>/dev/null | grep -q 'install ok installed'; then
      grafana_package=${candidate}
      break
    fi
  done
  if [[ -z ${grafana_package} ]]; then
    echo "An installed Grafana package was not found." >&2
    exit 1
  fi
  apt-get update
  apt-get install --only-upgrade --yes "${grafana_package}"
fi

timestamp=$(date -u +%Y%m%dT%H%M%SZ)
install -d -m 0755 "${drop_in_dir}"
if [[ -f ${target_drop_in} ]]; then
  cp --preserve=mode,ownership,timestamps -- "${target_drop_in}" "${target_drop_in}.${timestamp}.bak"
fi
install -m 0644 -o root -g root -- "${source_drop_in}" "${target_drop_in}"

systemctl daemon-reload
systemctl restart grafana-server
systemctl is-active --quiet grafana-server

echo "Grafana security hardening applied."
grafana-server -v
systemctl show grafana-server -p Environment --no-pager |
  sed -E "s/(GF_SECURITY_CONTENT_SECURITY_POLICY_TEMPLATE=).*/\1[configured]/"

headers=$(mktemp)
trap 'rm -f -- "${headers}"' EXIT
grafana_ready=false
for _attempt in $(seq 1 30); do
  if curl --fail --silent --dump-header "${headers}" --output /dev/null \
    http://127.0.0.1:3000/grafana/login; then
    grafana_ready=true
    break
  fi
  sleep 1
done
if [[ ${grafana_ready} != true ]]; then
  echo "Grafana did not become ready within 30 seconds." >&2
  exit 1
fi

if ! grep -qi '^Content-Security-Policy:' "${headers}"; then
  echo "Grafana is active, but its response did not contain Content-Security-Policy." >&2
  exit 1
fi

if grep -qi "unsafe-eval" "${headers}"; then
  echo "Grafana CSP still allows unsafe-eval." >&2
  exit 1
fi

grafana_assets=/usr/share/grafana/public/build
if [[ -d ${grafana_assets} ]]; then
  if grep -RIl --include='*.js' -E 'DOMPurify 3\.4\.0|version[=:](["'"'"'])3\.4\.0\1' "${grafana_assets}" | grep -q .; then
    echo "Grafana still contains vulnerable DOMPurify 3.4.0 assets. Upgrade Grafana." >&2
    exit 1
  fi
  if grep -RIl --include='*.js' -F '//! version : 2.30.1' "${grafana_assets}" | grep -q .; then
    echo "Grafana still contains vulnerable Moment.js 2.30.1 assets. Upgrade Grafana." >&2
    exit 1
  fi
else
  echo "Warning: Grafana asset directory was not found; bundled library versions were not checked." >&2
fi

echo "Grafana CSP and bundled-library checks passed."
