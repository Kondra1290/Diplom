#!/usr/bin/env bash
set -euo pipefail

base_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target_url="${TARGET_URL:-https://diplom.demo.test:3000}"
marker="${APPROVAL_MARKER:-$(date -u +%Y%m%dT%H%M%SZ)-$RANDOM}"
user_cert="${USER_CERT:-/opt/lightweight-pam-loadtest/certs/petrov-cert.pem}"
user_key="${USER_KEY:-/opt/lightweight-pam-loadtest/certs/petrov-key.pem}"
approver_cert="${APPROVER_CERT:-/opt/lightweight-pam-loadtest/certs/approver1-cert.pem}"
approver_key="${APPROVER_KEY:-/opt/lightweight-pam-loadtest/certs/approver1-key.pem}"
report_dir="${REPORT_DIR:-/opt/lightweight-pam-loadtest/reports}"

mkdir -p "$report_dir"

for dependency in k6 curl; do
  if ! command -v "$dependency" >/dev/null 2>&1; then
    printf 'Required approval-test dependency was not found: %s\n' "$dependency" >&2
    exit 2
  fi
done
for credential in "$user_cert" "$user_key" "$approver_cert" "$approver_key"; do
  if [[ ! -s "$credential" ]]; then
    printf 'Approval-test credential is missing: %s\n' "$credential" >&2
    exit 2
  fi
done
for role in user approver; do
  if [[ "$role" == "user" ]]; then
    cert="$user_cert"
    key="$user_key"
  else
    cert="$approver_cert"
    key="$approver_key"
  fi
  if ! curl --fail --silent --show-error --max-time 10 \
    --cert "$cert" --key "$key" --tls-max 1.2 \
    "${target_url%/}/health/live" >/dev/null; then
    printf 'mTLS preflight failed for the %s certificate. Refresh the testing PFX files.\n' "$role" >&2
    exit 3
  fi
done

run_stage() {
  local stage="$1"
  local script="$2"
  local cert="$3"
  local key="$4"
  local report="$report_dir/approval-${marker}-${stage}-summary.json"
  local html="$report_dir/approval-${marker}-${stage}.html"
  local -a k6_args=(run --summary-export "$report")
  if curl --fail --silent --max-time 2 http://127.0.0.1:9090/-/ready >/dev/null 2>&1; then
    export K6_PROMETHEUS_RW_SERVER_URL="http://127.0.0.1:9090/api/v1/write"
    export K6_PROMETHEUS_RW_TREND_STATS="p(95),p(99),avg,max"
    export K6_PROMETHEUS_RW_LABELS="environment=demo,test_profile=approval-${stage},test_run=${marker}"
    export K6_PROMETHEUS_RW_STALE_MARKERS=true
    k6_args+=(--out experimental-prometheus-rw)
  fi
  TARGET_URL="$target_url" \
    APPROVAL_MARKER="$marker" \
    RESOURCE_CODE="${RESOURCE_CODE:-}" \
    CLIENT_CERT="$cert" \
    CLIENT_KEY="$key" \
    K6_WEB_DASHBOARD=true \
    K6_WEB_DASHBOARD_PORT=-1 \
    K6_WEB_DASHBOARD_EXPORT="$html" \
    k6 "${k6_args[@]}" "$base_dir/$script"
}

printf 'Approval workflow marker: %s\n' "$marker"
run_stage request approval-request.js "$user_cert" "$user_key"
run_stage decision approval-decide.js "$approver_cert" "$approver_key"
run_stage consume approval-consume.js "$user_cert" "$user_key"
printf 'Approval workflow completed. Reports: %s\n' "$report_dir/approval-${marker}-*-summary.json"
