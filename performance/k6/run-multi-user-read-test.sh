#!/usr/bin/env bash
set -uo pipefail

base_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
report_dir="${REPORT_DIR:-/opt/lightweight-pam-loadtest/reports}"
cert_dir="${CERT_DIR:-/opt/lightweight-pam-loadtest/certs}"
read_profile="${READ_PROFILE:-combined}"
user_count="${USER_COUNT:-10}"
iterations_per_user="${ITERATIONS_PER_USER:-10}"
start_interval_seconds="${START_INTERVAL_SECONDS:-1}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
test_run_id="${TEST_RUN_ID:-multi-read-${read_profile}-${timestamp}}"
report_prefix="server-read-${read_profile}-${timestamp}-iter${iterations_per_user}"
aggregate_file="$report_dir/${report_prefix}-users.csv"
vmstat_file="$report_dir/${report_prefix}-vmstat.txt"

case "$read_profile" in
  identity|catalog|combined) ;;
  *) printf 'READ_PROFILE must be identity, catalog, or combined.\n' >&2; exit 2 ;;
esac
if ! [[ "$user_count" =~ ^[1-9][0-9]*$ ]] || (( user_count > 10 )); then
  printf 'USER_COUNT must be an integer from 1 to 10.\n' >&2
  exit 2
fi
if ! [[ "$iterations_per_user" =~ ^[1-9][0-9]*$ ]]; then
  printf 'ITERATIONS_PER_USER must be a positive integer.\n' >&2
  exit 2
fi
if ! [[ "$start_interval_seconds" =~ ^([0-9]+([.][0-9]+)?|[.][0-9]+)$ ]]; then
  printf 'START_INTERVAL_SECONDS must be a non-negative number.\n' >&2
  exit 2
fi

mkdir -p "$report_dir"
for number in $(seq 1 "$user_count"); do
  username="testuser${number}"
  if [[ ! -s "$cert_dir/${username}-cert.pem" || ! -s "$cert_dir/${username}-key.pem" ]]; then
    printf 'Missing certificate pair for %s.\n' "$username" >&2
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
  for pid in "${pids[@]:-}"; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM

printf 'Starting profile=%s with %s independent users and %s iterations per user.\n' \
  "$read_profile" "$user_count" "$iterations_per_user"
for number in $(seq 1 "$user_count"); do
  username="testuser${number}"
  users+=("$username")
  READ_PROFILE="$read_profile" \
  CLIENT_CERT="$cert_dir/${username}-cert.pem" \
  CLIENT_KEY="$cert_dir/${username}-key.pem" \
  VUS=1 \
  ITERATIONS="$iterations_per_user" \
  TEST_USERNAME="$username" \
  TEST_RUN_ID="$test_run_id" \
  REPORT_NAME="${report_prefix}-${username}" \
  REPORT_DIR="$report_dir" \
  COLLECT_VMSTAT=false \
    "$base_dir/run-load-test.sh" server-read \
    >"$report_dir/${report_prefix}-${username}.log" 2>&1 &
  pids+=("$!")
  printf '%s: started (PID %s); output is written to %s.\n' \
    "$username" "$!" "$report_dir/${report_prefix}-${username}.log"
  if (( number < user_count )); then
    sleep "$start_interval_seconds"
  fi
done

started_at="$(date +%s)"
while true; do
  running=0
  for pid in "${pids[@]}"; do
    if kill -0 "$pid" 2>/dev/null; then
      running=$((running + 1))
    fi
  done
  elapsed=$(( $(date +%s) - started_at ))
  printf 'Progress: %s of %s user processes are still running; elapsed=%ss.\n' \
    "$running" "$user_count" "$elapsed"
  if (( running == 0 )); then
    break
  fi
  sleep "${PROGRESS_INTERVAL_SECONDS:-10}"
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

printf 'user,iterations,http_requests,http_failure_rate,read_success_rate,p95_read_ms\n' >"$aggregate_file"
for username in "${users[@]}"; do
  summary="$report_dir/${report_prefix}-${username}-summary.json"
  if [[ -s "$summary" ]] && command -v jq >/dev/null 2>&1; then
    jq -r --arg user "$username" '[
      $user,
      (.metrics.iterations.count // 0),
      (.metrics.http_reqs.count // 0),
      (.metrics.http_req_failed.value // 1),
      (.metrics.pam_server_read_success.value // 0),
      (.metrics.pam_server_read_duration["p(95)"] // 0)
    ] | @csv' "$summary" >>"$aggregate_file"
  else
    printf '%s,0,0,1,0,0\n' "$username" >>"$aggregate_file"
  fi
done

printf 'Combined table: %s\n' "$aggregate_file"
printf 'Generator metrics: %s\n' "$vmstat_file"
printf 'Per-user logs and reports: %s/%s-testuser*\n' "$report_dir" "$report_prefix"
if (( failed > 0 )); then exit 1; fi
