#!/usr/bin/env bash
# __PAM_SOFTWARE_CERTIFICATE_CONFIGURATION__

set -euo pipefail
umask 077

diagnostic_log="${TMPDIR:-/tmp}/PAM-software-certificate-enrollment-last.log"
exec 3>&1
: > "$diagnostic_log"
exec >"$diagnostic_log" 2>&1

temporary_directory=""
session_secret="$EnrollmentSecret"
completed=0
final_directory="${XDG_DATA_HOME:-$HOME/.local/share}/password-manager/user-certificates/$Username"
staging_directory="$final_directory.pending-$RequestId"
device_config="${PAM_TRUSTED_WORKSTATION_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/password-manager/trusted-workstation.json}"

cleanup() {
  if [[ -n "$temporary_directory" ]]; then
    rm -rf -- "$temporary_directory"
  fi
  if [[ "$completed" != "1" ]]; then
    rm -rf -- "$staging_directory"
  fi
}

finish() {
  local status="$?"
  local error_text
  trap - EXIT
  cleanup
  if [[ "$status" == "0" ]]; then
    rm -f -- "$diagnostic_log"
    printf 'Регистрация программного сертификата успешно завершена.\n' >&3
  else
    error_text="$(grep -v '^[[:space:]]*$' "$diagnostic_log" | tail -n 1 || true)"
    error_text="$(printf '%s' "${error_text:-Неизвестная ошибка}" | tr '\r\n\t' '   ' | sed 's/[[:space:]][[:space:]]*/ /g')"
    printf 'Регистрация программного сертификата не выполнена: %s Журнал: %s\n' "$error_text" "$diagnostic_log" >&3
  fi
  exit "$status"
}
trap finish EXIT

temporary_directory="$(mktemp -d "${TMPDIR:-/tmp}/pam-user-certificate.XXXXXXXX")"

require_command() {
  command -v "$1" >/dev/null 2>&1 || { printf 'Не найдена обязательная команда: %s\n' "$1" >&2; exit 1; }
}

json_value() {
  python3 -c 'import json,sys; value=json.load(open(sys.argv[1],encoding="utf-8"));
for part in sys.argv[2].split("."):
    value=value[part]
print(value)' "$1" "$2"
}

write_json() {
  python3 - "$@"
}

post_json() {
  local operation="$1"
  local secret="$2"
  local body_path="$3"
  local response_path="$4"
  local curl_config="$temporary_directory/curl-$operation.conf"
  printf 'silent\nshow-error\nfail-with-body\nrequest = "POST"\nurl = "%s/software-certificate/jobs/%s/%s"\nheader = "Authorization: Bearer %s"\nheader = "Accept: application/json"\nheader = "Content-Type: application/json"\ncacert = "%s"\ndata-binary = "@%s"\noutput = "%s"\n' "$ApiUrl" "$RequestId" "$operation" "$secret" "$temporary_directory/server-ca.pem" "$body_path" "$response_path" > "$curl_config"
  chmod 600 "$curl_config"
  curl --config "$curl_config"
  rm -f -- "$curl_config"
}

require_command openssl
require_command curl
require_command python3
require_command base64

if [[ ! -r "$device_config" ]]; then
  printf 'Не найден конфигурационный файл доверенного Linux-устройства: %s\n' "$device_config" >&2
  exit 1
fi

if ! openssl list -providers -provider tpm2 2>/dev/null | grep -q 'tpm2'; then
  printf 'OpenSSL 3 TPM2 provider не установлен или недоступен.\n' >&2
  exit 1
fi

device_id="$(json_value "$device_config" deviceId)"
device_certificate="$(json_value "$device_config" certificatePath)"
device_private_key="$(json_value "$device_config" privateKeyPath)"
if [[ "$device_id" != "$DeviceId" ]]; then
  printf 'Пакет выпущен для другого доверенного рабочего места.\n' >&2
  exit 1
fi
if [[ ! -r "$device_certificate" || ! -r "$device_private_key" ]]; then
  printf 'Сертификат или TPM-ключ доверенного рабочего места недоступен.\n' >&2
  exit 1
fi

actual_device_serial="$(openssl x509 -in "$device_certificate" -noout -serial | sed 's/^serial=//' | tr -cd '[:xdigit:]' | tr '[:lower:]' '[:upper:]')"
expected_device_serial="$(printf '%s' "$DeviceCertificateSerial" | tr -cd '[:xdigit:]' | tr '[:lower:]' '[:upper:]')"
if [[ -z "$actual_device_serial" || "$actual_device_serial" != "$expected_device_serial" ]]; then
  printf 'Серийный номер сертификата доверенного рабочего места не совпадает с заявкой.\n' >&2
  exit 1
fi

printf '%s' "$ServerCaBase64" | base64 --decode > "$temporary_directory/server-ca.pem"
printf '%s' "$DeviceChallenge" | base64 --decode > "$temporary_directory/device-challenge.bin"
openssl dgst -provider default -provider tpm2 -sha256 -sign "$device_private_key" -out "$temporary_directory/device-signature.bin" "$temporary_directory/device-challenge.bin"
device_signature="$(base64 -w 0 "$temporary_directory/device-signature.bin")"

write_json "$temporary_directory/claim.json" "$DeviceChallenge" "$device_signature" <<'PY'
import json,sys
path,challenge,signature=sys.argv[1:]
with open(path,'w',encoding='utf-8') as stream:
    json.dump({'challenge': challenge, 'signature': signature},stream,separators=(',',':'))
PY
post_json claim "$EnrollmentSecret" "$temporary_directory/claim.json" "$temporary_directory/claim-response.json"
session_secret="$(json_value "$temporary_directory/claim-response.json" runSecret)"

mkdir -p -- "$(dirname "$final_directory")"
rm -rf -- "$staging_directory"
mkdir -m 700 -- "$staging_directory"
user_private_key="$staging_directory/private-key.tss"
user_csr="$temporary_directory/user.csr"
openssl req -provider tpm2 -provider default -propquery '?provider=tpm2' -new -newkey RSA -pkeyopt rsa_keygen_bits:2048 -nodes -subj "/CN=$Username" -keyout "$user_private_key" -out "$user_csr"
chmod 600 "$user_private_key"

write_json "$temporary_directory/csr.json" "$user_csr" "$staging_directory/private-key.tss" <<'PY'
import json,sys
path,csr_path,key_reference=sys.argv[1:]
with open(csr_path,encoding='utf-8') as stream:
    csr=stream.read()
payload={
    'csrPem': csr,
    'keyProtection': {
        'format': 'PAM_TPM_DECLARATION_V1',
        'platform': 'LINUX',
        'provider': 'tpm2-openssl',
        'hardwareBacked': True,
        'exportable': False,
        'keyReference': key_reference,
    },
}
with open(path,'w',encoding='utf-8') as stream:
    json.dump(payload,stream,separators=(',',':'))
PY
post_json csr "$session_secret" "$temporary_directory/csr.json" "$temporary_directory/csr-response.json"

json_value "$temporary_directory/csr-response.json" certificate > "$staging_directory/certificate.pem"
json_value "$temporary_directory/csr-response.json" certificateChain > "$staging_directory/chain.pem"
proof_challenge="$(json_value "$temporary_directory/csr-response.json" challenge)"
serial_number="$(json_value "$temporary_directory/csr-response.json" serialNumber)"
printf '%s' "$proof_challenge" | base64 --decode > "$temporary_directory/proof-challenge.bin"
openssl dgst -provider default -provider tpm2 -sha256 -sign "$user_private_key" -out "$temporary_directory/proof-signature.bin" "$temporary_directory/proof-challenge.bin"
proof_signature="$(base64 -w 0 "$temporary_directory/proof-signature.bin")"

write_json "$temporary_directory/complete.json" "$proof_challenge" "$proof_signature" <<'PY'
import json,sys
path,challenge,signature=sys.argv[1:]
with open(path,'w',encoding='utf-8') as stream:
    json.dump({'challenge': challenge, 'signature': signature},stream,separators=(',',':'))
PY
post_json complete "$session_secret" "$temporary_directory/complete.json" "$temporary_directory/complete-response.json"

python3 - "$staging_directory/metadata.json" "$Username" "$serial_number" "$DeviceId" <<'PY'
import datetime,json,sys
path,username,serial,device_id=sys.argv[1:]
with open(path,'w',encoding='utf-8') as stream:
    json.dump({'version':1,'username':username,'serialNumber':serial,'issuedViaDeviceId':device_id,'keyProvider':'tpm2-openssl','keyProtection':'TPM_DECLARED','installedAt':datetime.datetime.now(datetime.timezone.utc).isoformat()},stream,indent=2)
PY

if [[ -e "$final_directory" ]]; then
  mv -- "$final_directory" "$final_directory.replaced-$(date -u +%Y%m%dT%H%M%SZ)"
fi
mv -- "$staging_directory" "$final_directory"
completed=1

installer_path="$(readlink -f -- "$0" 2>/dev/null || true)"
if [[ -n "$installer_path" && -f "$installer_path" ]]; then
  (sleep 1; rm -f -- "$installer_path") >/dev/null 2>&1 &
fi
