#!/usr/bin/env bash
set -uo pipefail

base_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
report_dir="${REPORT_DIR:-/opt/lightweight-pam-loadtest/reports}"
cert_dir="${CERT_DIR:-/opt/lightweight-pam-loadtest/certs}"
user_count="${USER_COUNT:-10}"
iterations_per_user="${ITERATIONS_PER_USER:-1}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
test_run_id="${TEST_RUN_ID:-multi-access-${timestamp}}"
resource_code="${RESOURCE_CODE:-grafana}"
start_delay="${START_DELAY_SECONDS:-2}"
iteration_label="iter${iterations_per_user}"
report_prefix="access-session-${timestamp}-${iteration_label}"
aggregate_file="$report_dir/${report_prefix}-users.csv"
vmstat_file="$report_dir/${report_prefix}-vmstat.txt"

if ! [[ "$user_count" =~ ^[1-9][0-9]*$ ]] || (( user_count > 10 )); then
  printf 'USER_COUNT must be an integer from 1 to 10.\n' >&2
  exit 2
fi
if ! [[ "$iterations_per_user" =~ ^[1-9][0-9]*$ ]] || (( iterations_per_user > 10 )); then
  printf 'ITERATIONS_PER_USER must be an integer from 1 to 10.\n' >&2
  printf 'The limit prevents accidental violation of the per-certificate request rate.\n' >&2
  exit 2
fi

mkdir -p "$report_dir"
for number in $(seq 1 "$user_count"); do
  username="testuser${number}"
  cert="$cert_dir/${username}-cert.pem"
  key="$cert_dir/${username}-key.pem"
  if [[ ! -s "$cert" || ! -s "$key" ]]; then
    printf 'Missing certificate pair for %s: %s and %s\n' "$username" "$cert" "$key" >&2
    exit 2
  fi
done

vmstat 1 >"$vmstat_file" &
vmstat_pid=$!
pids=()
users=()
cleanup() {
  kill "$vmstat_pid" 2>/dev/null || true
  wait "$vmstat_pid" 2>/dev/null || true
  for pid in "${pids[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT INT TERM

printf 'Starting %s independent users; resource=%s; iterations per user=%s.\n' \
  "$user_count" "$resource_code" "$iterations_per_user"
for number in $(seq 1 "$user_count"); do
  username="testuser${number}"
  users+=("$username")
  CLIENT_CERT="$cert_dir/${username}-cert.pem" \
  CLIENT_KEY="$cert_dir/${username}-key.pem" \
  VUS=1 \
  ITERATIONS="$iterations_per_user" \
  RESOURCE_CODE="$resource_code" \
  PROBE_CONNECTOR="${PROBE_CONNECTOR:-true}" \
  START_DELAY_SECONDS="$start_delay" \
  TEST_USERNAME="$username" \
  TEST_RUN_ID="$test_run_id" \
  REPORT_NAME="${report_prefix}-${username}" \
  REPORT_DIR="$report_dir" \
  COLLECT_VMSTAT=false \
    "$base_dir/run-load-test.sh" access-session \
    >"$report_dir/${report_prefix}-${username}.log" 2>&1 &
  pids+=("$!")
done

failed=0
for index in "${!pids[@]}"; do
  if wait "${pids[$index]}"; then
    printf '%s: completed.\n' "${users[$index]}"
  else
    printf '%s: failed; inspect its log and JSON summary.\n' "${users[$index]}" >&2
    failed=$((failed + 1))
  fi
done

kill "$vmstat_pid" 2>/dev/null || true
wait "$vmstat_pid" 2>/dev/null || true
vmstat_pid=""

printf 'user,iterations,http_requests,http_failure_rate,session_success_rate,p95_access_ms,p95_connector_ms\n' >"$aggregate_file"
for username in "${users[@]}"; do
  summary="$report_dir/${report_prefix}-${username}-summary.json"
  if [[ -s "$summary" ]] && command -v jq >/dev/null 2>&1; then
    jq -r --arg user "$username" '[
      $user,
      (.metrics.iterations.count // 0),
      (.metrics.http_reqs.count // 0),
      (.metrics.http_req_failed.value // 1),
      (.metrics.pam_session_success.value // 0),
      (.metrics.pam_access_request_duration["p(95)"] // 0),
      (.metrics.pam_connector_open_duration["p(95)"] // 0)
    ] | @csv' "$summary" >>"$aggregate_file"
  else
    printf '%s,0,0,1,0,0,0\n' "$username" >>"$aggregate_file"
  fi
done

printf 'Combined table: %s\n' "$aggregate_file"
printf 'Generator metrics: %s\n' "$vmstat_file"
printf 'Per-user logs and reports: %s/%s-testuser*\n' "$report_dir" "$report_prefix"
if (( failed > 0 )); then
  exit 1
fi
