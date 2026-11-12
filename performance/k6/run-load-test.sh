#!/usr/bin/env bash
set -euo pipefail

profile="${1:-smoke}"
base_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
report_dir="${REPORT_DIR:-/opt/lightweight-pam-loadtest/reports}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
test_username="${TEST_USERNAME:-single}"
report_name="${REPORT_NAME:-${profile}-${timestamp}}"
test_run_id="${TEST_RUN_ID:-${report_name}-$$}"

mkdir -p "$report_dir"

case "$profile" in
  smoke)
    script="$base_dir/mtls-health.js"
    : "${VUS:=1}"
    : "${STAGE_UP:=3s}"
    : "${STAGE_HOLD:=5s}"
    : "${STAGE_DOWN:=2s}"
    ;;
  health)
    script="$base_dir/mtls-health.js"
    : "${VUS:=3}"
    : "${STAGE_UP:=10s}"
    : "${STAGE_HOLD:=20s}"
    : "${STAGE_DOWN:=10s}"
    ;;
  authenticated)
    script="$base_dir/authenticated-read.js"
    : "${VUS:=1}"
    : "${DURATION:=20s}"
    ;;
  access-session)
    script="$base_dir/access-session.js"
    : "${VUS:=1}"
    : "${ITERATIONS:=1}"
    ;;
  diagnostics)
    script="$base_dir/diagnostics.js"
    : "${VUS:=1}"
    : "${ITERATIONS:=1}"
    : "${CLIENT_CERT:=/opt/lightweight-pam-loadtest/certs/admin1-cert.pem}"
    : "${CLIENT_KEY:=/opt/lightweight-pam-loadtest/certs/admin1-key.pem}"
    ;;
  server-read)
    script="$base_dir/server-read-load.js"
    : "${READ_PROFILE:=identity}"
    : "${VUS:=1}"
    : "${DURATION:=30s}"
    case "$READ_PROFILE" in
      audit|admin-lists)
        : "${CLIENT_CERT:=/opt/lightweight-pam-loadtest/certs/admin1-cert.pem}"
        : "${CLIENT_KEY:=/opt/lightweight-pam-loadtest/certs/admin1-key.pem}"
        ;;
      approver-lists)
        : "${CLIENT_CERT:=/opt/lightweight-pam-loadtest/certs/approver1-cert.pem}"
        : "${CLIENT_KEY:=/opt/lightweight-pam-loadtest/certs/approver1-key.pem}"
        ;;
      identity|catalog|combined)
        : "${CLIENT_CERT:=/opt/lightweight-pam-loadtest/certs/petrov-cert.pem}"
        : "${CLIENT_KEY:=/opt/lightweight-pam-loadtest/certs/petrov-key.pem}"
        ;;
      *)
        printf 'Unknown READ_PROFILE: %s\n' "$READ_PROFILE" >&2
        exit 2
        ;;
    esac
    ;;
  resilience)
    script="$base_dir/resilience-observer.js"
    : "${VUS:=1}"
    : "${DURATION:=3m}"
    : "${CLIENT_CERT:=/opt/lightweight-pam-loadtest/certs/admin1-cert.pem}"
    : "${CLIENT_KEY:=/opt/lightweight-pam-loadtest/certs/admin1-key.pem}"
    ;;
  *)
    printf 'Unknown profile: %s (expected smoke, health, authenticated, access-session, diagnostics, server-read, or resilience)\n' "$profile" >&2
    exit 2
    ;;
esac

export VUS STAGE_UP STAGE_HOLD STAGE_DOWN DURATION ITERATIONS
export READ_PROFILE
export TARGET_URL="${TARGET_URL:-https://diplom.demo.test:3000}"
export CLIENT_CERT="${CLIENT_CERT:-/opt/lightweight-pam-loadtest/certs/petrov-cert.pem}"
export CLIENT_KEY="${CLIENT_KEY:-/opt/lightweight-pam-loadtest/certs/petrov-key.pem}"

for dependency in k6 curl vmstat; do
  if ! command -v "$dependency" >/dev/null 2>&1; then
    printf 'Required load-test dependency was not found: %s\n' "$dependency" >&2
    exit 2
  fi
done
if [[ ! -s "$CLIENT_CERT" || ! -s "$CLIENT_KEY" ]]; then
  printf 'The client certificate pair is missing: %s and %s\n' "$CLIENT_CERT" "$CLIENT_KEY" >&2
  printf 'Copy the current testing PFX files and run prepare-testuser-certificates.sh.\n' >&2
  exit 2
fi
preflight_url="${TARGET_URL%/}/health/live"
if ! curl --fail --silent --show-error --max-time 10 \
  --cert "$CLIENT_CERT" --key "$CLIENT_KEY" --tls-max 1.2 \
  "$preflight_url" >/dev/null; then
  printf 'mTLS preflight failed for %s. The testing certificate may belong to an obsolete Testing CA.\n' "$preflight_url" >&2
  printf 'Copy the current testing PFX files and run prepare-testuser-certificates.sh before k6.\n' >&2
  exit 3
fi

export K6_WEB_DASHBOARD=true
export K6_WEB_DASHBOARD_PORT=-1
export K6_WEB_DASHBOARD_PERIOD="${K6_WEB_DASHBOARD_PERIOD:-1s}"
export K6_WEB_DASHBOARD_EXPORT="$report_dir/${report_name}.html"

metrics_file="$report_dir/${report_name}-vmstat.txt"
vmstat_pid=""
if [[ "${COLLECT_VMSTAT:-true}" == "true" ]]; then
  vmstat 1 >"$metrics_file" &
  vmstat_pid=$!
fi
cleanup() {
  if [[ -n "$vmstat_pid" ]]; then
    kill "$vmstat_pid" 2>/dev/null || true
    wait "$vmstat_pid" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

k6_args=(run --summary-export "$report_dir/${report_name}-summary.json")
if curl --fail --silent --max-time 2 http://127.0.0.1:9090/-/ready >/dev/null 2>&1; then
  metrics_profile="$profile"
  if [[ "$profile" == "server-read" ]]; then
    metrics_profile="server-read-${READ_PROFILE}"
  fi
  export K6_PROMETHEUS_RW_SERVER_URL="http://127.0.0.1:9090/api/v1/write"
  export K6_PROMETHEUS_RW_TREND_STATS="p(95),p(99),avg,max"
  export K6_PROMETHEUS_RW_LABELS="environment=demo,test_profile=${metrics_profile},test_run=${test_run_id},test_user=${test_username}"
  export K6_PROMETHEUS_RW_STALE_MARKERS=true
  k6_args+=(--out experimental-prometheus-rw)
fi

k6 "${k6_args[@]}" "$script"

if [[ -f "$report_dir/${report_name}.html" ]]; then
  printf 'HTML report: %s\n' "$report_dir/${report_name}.html"
else
  printf 'HTML report was skipped because the run was too short.\n'
fi
printf 'JSON summary: %s\n' "$report_dir/${report_name}-summary.json"
if [[ -n "$vmstat_pid" ]]; then
  printf 'Generator metrics: %s\n' "$metrics_file"
fi
