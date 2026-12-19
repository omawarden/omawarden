#!/usr/bin/env bash
# Verifies that Omawarden's Vault export/import is interoperable with the
# official Bitwarden client, using a throwaway self-hosted Vaultwarden as the
# shared server.
#
# This is the acceptance gate for the Bitwarden-compatible export/import
# feature: it is not a mock. It runs the real `bw` CLI against a real server
# and checks every item field that Omawarden claims to preserve.
#
# Coverage:
#   PBKDF2-SHA256 accounts (kdf=0, 600,000 iterations):
#     Omawarden -> bw : encrypted_json, account_encrypted_json, json, csv
#     bw -> Omawarden : encrypted_json, json, csv
#   Argon2id accounts (kdf=1, 3 iterations / 64 MiB / parallelism 4):
#     Omawarden -> bw : encrypted_json, account_encrypted_json
#     bw -> Omawarden : encrypted_json
#     KDF bounds      : out-of-bounds iterations, memory, and parallelism
#                       rejected fail-closed by `omawarden vault import`
#   (bw 2024.12 has no account_encrypted_json export; the format is newer than
#    that CLI, so that direction is verified by Omawarden's own round-trip
#    tests instead.)
#
# Requirements: docker, node (>= 24.7 for built-in crypto.argon2Sync), openssl,
# curl, ssh-keygen, util-linux `script`, and a Bitwarden CLI binary.
#
# Known-good bw version: 2024.12.0. Newer bw releases (e.g. 2026.2.0) require
# server endpoints that Vaultwarden 1.34 does not implement yet and fail to
# log in with "Cannot read properties of null (reading
# 'toWrappedAccountCryptographicState')". Point BW_BIN at a pinned 2024.12.0
# install when your system CLI is newer.
#
# Usage:
#   scripts/verify-bitwarden-interop.sh [--keep] [--argon2 | --pbkdf2 | --kdf <all|pbkdf2|argon2>]
#
# Environment:
#   OMA_BIN            omawarden binary (default: target/debug, then target/release)
#   BW_BIN             Bitwarden CLI binary (default: bw)
#   INTEROP_KDF        KDF matrix mode: all, pbkdf2, or argon2 (default: all)
#   INTEROP_PORT       loopback port for Vaultwarden (default: 18087)
#   INTEROP_IMAGE      Vaultwarden image (default: vaultwarden/server:latest)
#   INTEROP_DIR        working directory (default: mktemp -d)
#   ARGON2_ITERATIONS  Argon2id iterations (default: 3)
#   ARGON2_MEMORY_MB   Argon2id memory in MiB (default: 64)
#   ARGON2_PARALLELISM Argon2id parallelism (default: 4)
#   KEEP=1             keep the working directory and the container on exit
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
INTEROP_JS="${SCRIPT_DIR}/interop/interop.mjs"

PORT="${INTEROP_PORT:-18087}"
IMAGE="${INTEROP_IMAGE:-vaultwarden/server:latest}"
BW_BIN="${BW_BIN:-bw}"
KEEP="${KEEP:-0}"
KDF_MODE="${INTEROP_KDF:-all}"
CONTAINER="omawarden-interop-$$"

SERVER="https://127.0.0.1:${PORT}"
PASSWORD_ITERATIONS=600000
ARGON2_ITERATIONS="${ARGON2_ITERATIONS:-3}"
ARGON2_MEMORY_MB="${ARGON2_MEMORY_MB:-64}"
ARGON2_PARALLELISM="${ARGON2_PARALLELISM:-4}"
OMA_PASSWORD="Oma-Interop-Pa55-0001"
BW_PASSWORD="Bw-Interop-Pa55-0002"
ROUNDTRIP_PASSWORD="Round-Trip-Pa55-0003"
EXPORT_PASSWORD="Oma-Export-Pa55-77"
BW_EXPORT_PASSWORD="Bw-Export-Pa55-88"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep) KEEP=1; shift ;;
    --argon2) KDF_MODE="argon2"; shift ;;
    --pbkdf2) KDF_MODE="pbkdf2"; shift ;;
    --kdf)
      [[ $# -ge 2 ]] || { echo "Missing value for --kdf (expected: all, pbkdf2, or argon2)" >&2; exit 2; }
      KDF_MODE="$2"
      shift 2
      ;;
    --kdf=*)
      KDF_MODE="${1#--kdf=}"
      shift
      ;;
    -h|--help)
      awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "${KDF_MODE}" in
  all|pbkdf2|argon2) ;;
  *) echo "Invalid --kdf value: ${KDF_MODE} (expected: all, pbkdf2, or argon2)" >&2; exit 2 ;;
esac

WORKDIR="${INTEROP_DIR:-$(mktemp -d)}"
mkdir -p "${WORKDIR}"
TLS_DIR="${WORKDIR}/tls"
OUT_DIR="${WORKDIR}/out"

step() { printf '\n==> %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

cleanup() {
  local status=$?
  if [[ -n "${OMA_ENV_READY:-}" ]]; then
    "${OMA_BIN}" daemon --stop >/dev/null 2>&1 || true
  fi
  docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true
  if [[ "${KEEP}" != "1" ]]; then
    rm -rf "${WORKDIR}"
  else
    printf 'Kept working directory: %s\n' "${WORKDIR}"
  fi
  exit "${status}"
}
trap cleanup EXIT

for cmd in docker node openssl curl ssh-keygen script; do
  command -v "${cmd}" >/dev/null 2>&1 || fail "required command not found: ${cmd}"
done
command -v "${BW_BIN}" >/dev/null 2>&1 || fail "Bitwarden CLI not found: ${BW_BIN} (set BW_BIN)"

if [[ -z "${OMA_BIN:-}" ]]; then
  if [[ -x "${ROOT_DIR}/target/debug/omawarden" ]]; then
    OMA_BIN="${ROOT_DIR}/target/debug/omawarden"
  elif [[ -x "${ROOT_DIR}/target/release/omawarden" ]]; then
    OMA_BIN="${ROOT_DIR}/target/release/omawarden"
  else
    fail "omawarden binary not found; run 'cargo build' or set OMA_BIN"
  fi
fi

mkdir -p "${TLS_DIR}" "${OUT_DIR}" "${WORKDIR}/oma/config" "${WORKDIR}/oma/data" \
  "${WORKDIR}/oma/run" "${WORKDIR}/oma/secret" "${WORKDIR}/bin"
chmod 700 "${WORKDIR}/oma/run"

# ---------------------------------------------------------------------------
# TLS: a throwaway CA plus a server certificate signed by it. Both clients
# trust the CA explicitly (SSL_CERT_FILE / NODE_EXTRA_CA_CERTS) instead of
# disabling verification.
# ---------------------------------------------------------------------------
step "Generating a throwaway TLS CA and server certificate"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "${TLS_DIR}/ca.key" \
  -out "${TLS_DIR}/ca.pem" -days 2 -subj "/CN=Omawarden Interop CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "${TLS_DIR}/server.key" \
  -out "${TLS_DIR}/server.csr" -subj "/CN=localhost" >/dev/null 2>&1
cat >"${TLS_DIR}/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
openssl x509 -req -in "${TLS_DIR}/server.csr" -CA "${TLS_DIR}/ca.pem" \
  -CAkey "${TLS_DIR}/ca.key" -CAcreateserial -out "${TLS_DIR}/server.pem" \
  -days 2 -extfile "${TLS_DIR}/server.ext" >/dev/null 2>&1
chmod 644 "${TLS_DIR}/ca.pem" "${TLS_DIR}/server.pem" "${TLS_DIR}/server.key"

# ---------------------------------------------------------------------------
# Vaultwarden
# ---------------------------------------------------------------------------
step "Starting Vaultwarden on ${SERVER}"
docker image inspect "${IMAGE}" >/dev/null 2>&1 || docker pull "${IMAGE}" >/dev/null
docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true
docker run -d --name "${CONTAINER}" -p "127.0.0.1:${PORT}:8087" \
  --tmpfs /data:mode=700 \
  -v "${TLS_DIR}:/tls:ro" \
  -e SIGNUPS_ALLOWED=true \
  -e WEB_VAULT_ENABLED=false \
  -e DOMAIN="${SERVER}" \
  -e ROCKET_PORT=8087 \
  -e ROCKET_TLS='{certs="/tls/server.pem",key="/tls/server.key"}' \
  -e LOGIN_RATELIMIT_MAX_BURST=100 \
  -e LOGIN_RATELIMIT_SECONDS=1 \
  "${IMAGE}" >/dev/null

alive=false
for _ in $(seq 1 60); do
  if curl -fsS --cacert "${TLS_DIR}/ca.pem" "${SERVER}/alive" >/dev/null 2>&1; then
    alive=true
    break
  fi
  sleep 1
done
[[ "${alive}" == "true" ]] || {
  docker logs "${CONTAINER}" 2>&1 | tail -20 >&2
  fail "Vaultwarden did not become ready"
}

# ---------------------------------------------------------------------------
# Isolated Omawarden runtime: private HOME, config/data dirs, keyring stub and
# clipboard stub so nothing touches the developer's real vault or keyring.
# ---------------------------------------------------------------------------
cat >"${WORKDIR}/bin/secret-tool" <<'EOF'
#!/bin/sh
# Minimal secret-tool stand-in. Real secret-tool matches entries by key/value
# attributes only; options such as --label are store-only.
cmd="$1"; shift
attrs=""
for arg in "$@"; do
  case "$arg" in
    --*) continue ;;
  esac
  attrs="$attrs $arg"
done
key=$(printf '%s' "$attrs" | tr -c 'A-Za-z0-9._-' '_')
dir="${SECRET_TOOL_STUB_DIR:?}"
mkdir -p "$dir"
case "$cmd" in
  store) cat > "$dir/$key" ;;
  lookup) [ -f "$dir/$key" ] && cat "$dir/$key" || exit 1 ;;
  clear) rm -f "$dir/$key" ;;
  search) ls "$dir" >/dev/null 2>&1 || exit 1 ;;
  *) exit 1 ;;
esac
EOF
chmod +x "${WORKDIR}/bin/secret-tool"

export HOME="${WORKDIR}/oma"
export OMAWARDEN_CONFIG_DIR="${WORKDIR}/oma/config"
export OMAWARDEN_DATA_DIR="${WORKDIR}/oma/data"
export XDG_RUNTIME_DIR="${WORKDIR}/oma/run"
export OMA_KEYRING_PROVIDER=secret-tool
export OMA_SECRET_TOOL_PATH="${WORKDIR}/bin/secret-tool"
export SECRET_TOOL_STUB_DIR="${WORKDIR}/oma/secret"
export OMA_CLIPBOARD_PROVIDER=mock
export SSL_CERT_FILE="${TLS_DIR}/ca.pem"
export NODE_EXTRA_CA_CERTS="${TLS_DIR}/ca.pem"
OMA_ENV_READY=1

BW_APPDATA="${WORKDIR}/bw-a"
BW_APPDATA_SAME_ACCOUNT="${WORKDIR}/bw-oma"
BW_SESSION=""
export BITWARDENCLI_APPDATA_DIR="${BW_APPDATA}"

oma() { "${OMA_BIN}" "$@"; }

# bw commands whose output matters are run through this wrapper, which keeps
# stderr out of the captured JSON and disables interactive prompts so failures
# surface immediately instead of hanging.
bw_json() { BW_SESSION="${BW_SESSION}" "${BW_BIN}" "$@" --nointeraction </dev/null 2>/dev/null; }

bw_login() {
  local email=$1 password=$2 appdata=$3 log="${WORKDIR}/bw-login.log"
  BW_APPDATA="${appdata}"
  export BITWARDENCLI_APPDATA_DIR="${BW_APPDATA}"
  mkdir -p "${BW_APPDATA}"
  bw_json config server "${SERVER}" >/dev/null
  # `bw login --raw` can exit non-zero while still printing a valid session, so
  # validate the captured value instead of the exit status. bw 2024.12.0 also
  # occasionally hits an internal RxJS race ("Account does not exist") in
  # AccountService.switchAccount on a fresh appdata directory; retry cleanly.
  local attempt
  for attempt in 1 2 3; do
    BW_SESSION="$(BW_SESSION="" "${BW_BIN}" login "${email}" "${password}" --raw --nointeraction </dev/null 2>"${log}" | tail -1 | tr -d '\r' || true)"
    if [[ "${BW_SESSION}" =~ ^[A-Za-z0-9+/=]{32,}$ ]]; then
      echo "bw session established for ${email}"
      return 0
    fi
    if grep -q "Account does not exist" "${log}" && [[ "${attempt}" -lt 3 ]]; then
      rm -f "${BW_APPDATA}/data.json"
      bw_json config server "${SERVER}" >/dev/null
      continue
    fi
    break
  done
  grep -v -e 'Warning: Setting' -e 'trace-warnings' "${log}" | tail -10 >&2
  fail "bw login failed for ${email}; see the Bitwarden CLI version note in this script's header"
}

bw_import() {
  local format=$1 file=$2 log="${WORKDIR}/bw-import.log"
  if ! BW_SESSION="${BW_SESSION}" "${BW_BIN}" import "${format}" "${file}" >"${log}" 2>&1; then
    grep -v -e 'Warning: Setting' -e 'trace-warnings' "${log}" | tail -10 >&2
    fail "bw import ${format} ${file} failed"
  fi
}

bw_export() {
  local log="${WORKDIR}/bw-export.log"
  if ! BW_SESSION="${BW_SESSION}" "${BW_BIN}" export "$@" >"${log}" 2>&1; then
    grep -v -e 'Warning: Setting' -e 'trace-warnings' "${log}" | tail -10 >&2
    fail "bw export $* failed"
  fi
}

bw_logout() {
  BW_SESSION="" bw_json logout >/dev/null 2>&1 || true
  BW_SESSION=""
}

bw_reset_vault() {
  bw_json list items | node -e '
    let s = "";
    process.stdin.on("data", (d) => (s += d)).on("end", () => {
      for (const item of JSON.parse(s || "[]")) console.log(item.id);
    });
  ' | while read -r id; do
    [[ -n "${id}" ]] && bw_json delete item "${id}" >/dev/null 2>&1 || true
  done
  bw_json list folders | node -e '
    let s = "";
    process.stdin.on("data", (d) => (s += d)).on("end", () => {
      for (const folder of JSON.parse(s || "[]")) console.log(folder.id);
    });
  ' | while read -r id; do
    [[ -n "${id}" ]] && bw_json delete folder "${id}" >/dev/null 2>&1 || true
  done
}

snapshot_bw() {
  local out=$1
  bw_json list items >"${WORKDIR}/bw-items.json"
  bw_json list folders >"${WORKDIR}/bw-folders.json"
  node -e '
    const fs = require("node:fs");
    const items = JSON.parse(fs.readFileSync(process.argv[1], "utf8") || "[]");
    const folders = JSON.parse(fs.readFileSync(process.argv[2], "utf8") || "[]");
    fs.writeFileSync(process.argv[3], JSON.stringify({ items, folders }));
  ' "${WORKDIR}/bw-items.json" "${WORKDIR}/bw-folders.json" "${out}"
}

snapshot_oma() {
  local out=$1
  local ids
  ids="$(oma vault list | node -e '
    let s = "";
    process.stdin.on("data", (d) => (s += d)).on("end", () => {
      for (const item of JSON.parse(s || "[]")) console.log(item.id);
    });
  ')"
  {
    printf '{"items":['
    local first=1
    while read -r id; do
      [[ -z "${id}" ]] && continue
      [[ ${first} -eq 1 ]] || printf ','
      first=0
      oma vault get "${id}" --json | node -e '
        let s = "";
        process.stdin.on("data", (d) => (s += d)).on("end", () => {
          process.stdout.write(JSON.stringify(JSON.parse(s).item));
        });
      '
    done <<<"${ids}"
    printf ']}'
  } >"${out}"
}

expect_snapshot() {
  local format=$1 source=$2 snapshot=$3
  node "${INTEROP_JS}" expect "${format}" "${source}" "${WORKDIR}/fixture.json" <"${snapshot}"
}

assert_ok() {
  local label=$1 json=$2
  printf '%s' "${json}" | node -e '
    let s = "";
    process.stdin.on("data", (d) => (s += d)).on("end", () => {
      const parsed = JSON.parse(s);
      if (parsed.ok !== true) {
        console.error(`FAIL: ${process.argv[1]} returned an error: ${parsed.error ?? s}`);
        process.exit(1);
      }
    });
  ' "${label}"
}

register_account() {
  local email=$1 password=$2
  node "${INTEROP_JS}" register "${SERVER}" "${email}" "${password}" "${PASSWORD_ITERATIONS}" >/dev/null
  echo "registered ${email} (PBKDF2 ${PASSWORD_ITERATIONS})"
}

register_argon2_account() {
  local email=$1 password=$2
  node "${INTEROP_JS}" register-argon2 "${SERVER}" "${email}" "${password}" \
    "${ARGON2_ITERATIONS}" "${ARGON2_MEMORY_MB}" "${ARGON2_PARALLELISM}" >/dev/null
  echo "registered ${email} (Argon2id iter=${ARGON2_ITERATIONS} mem=${ARGON2_MEMORY_MB}MiB par=${ARGON2_PARALLELISM})"
}

bw_import_encrypted() {
  local file=$1 password=$2 script_path="${WORKDIR}/bw-import-encrypted.sh"
  cat >"${script_path}" <<EOF
#!/bin/sh
exec "${BW_BIN}" import bitwardenjson "${file}"
EOF
  chmod +x "${script_path}"
  printf '%s\n' "${password}" |
    BW_SESSION="${BW_SESSION}" script -qec "${script_path}" /dev/null >"${WORKDIR}/bw-import-encrypted.log" 2>&1 ||
    { tail -20 "${WORKDIR}/bw-import-encrypted.log" >&2; fail "bw failed to import ${file}"; }
}

assert_kdf_rejected() {
  local label=$1 file=$2 password=$3
  local json
  json="$(oma vault import "${file}" --yes --json --password-stdin <<<"${password}" || true)"
  printf '%s' "${json}" | node -e '
    let s = "";
    process.stdin.on("data", (d) => (s += d)).on("end", () => {
      let parsed;
      try {
        parsed = JSON.parse(s);
      } catch {
        console.error(`FAIL: ${process.argv[1]} did not return JSON error envelope: ${s}`);
        process.exit(1);
      }
      if (parsed.ok !== false) {
        console.error(`FAIL: ${process.argv[1]} unexpectedly succeeded: ${s}`);
        process.exit(1);
      }
      const err = String(parsed.error ?? "");
      if (!/Argon2id|kdf|KDF/i.test(err)) {
        console.error(`FAIL: ${process.argv[1]} failed for a non-KDF reason: ${err}`);
        process.exit(1);
      }
    });
  ' "${label}"
}

import_roundtrip() {
  local format=$1 file=$2 account=$3 label=${4:-"Phase B"}
  shift 3
  if [[ $# -gt 0 && "$1" != --* ]]; then
    shift
  fi
  step "${label}: Omawarden imports bw's ${format}"
  oma auth logout >/dev/null 2>&1 || true
  printf '%s\n' "${ROUNDTRIP_PASSWORD}" | oma auth login-password --email "${account}" >/dev/null
  assert_ok "vault import bw ${format}" "$(oma vault import "${file}" --yes --json "$@")"
  snapshot_oma "${WORKDIR}/snap.json"
  expect_snapshot "${format}" oma "${WORKDIR}/snap.json"
}

# ---------------------------------------------------------------------------
# Fixture
# ---------------------------------------------------------------------------
step "Preparing the ground-truth fixture (mode: ${KDF_MODE})"
ssh-keygen -t ed25519 -N '' -C 'interop@example.com' -f "${WORKDIR}/id_ed25519" -q
SSH_FINGERPRINT="$(ssh-keygen -lf "${WORKDIR}/id_ed25519.pub" | awk '{print $2}')"
node "${INTEROP_JS}" fixture "${WORKDIR}/fixture.json" \
  "${WORKDIR}/id_ed25519" "${WORKDIR}/id_ed25519.pub" "${SSH_FINGERPRINT}" >/dev/null

oma config set --server-url "${SERVER}" >/dev/null
printf '%s\n' "${EXPORT_PASSWORD}" >"${WORKDIR}/export-password.txt"
chmod 600 "${WORKDIR}/export-password.txt"

if [[ "${KDF_MODE}" == "all" || "${KDF_MODE}" == "pbkdf2" ]]; then
  register_account "oma@example.com" "${OMA_PASSWORD}"
  register_account "bw@example.com" "${BW_PASSWORD}"
  register_account "roundtrip1@example.com" "${ROUNDTRIP_PASSWORD}"
  register_account "roundtrip2@example.com" "${ROUNDTRIP_PASSWORD}"
  register_account "roundtrip3@example.com" "${ROUNDTRIP_PASSWORD}"

  # -------------------------------------------------------------------------
  # Phase A (PBKDF2): Omawarden exports -> official Bitwarden client imports
  # -------------------------------------------------------------------------
  step "Phase A (PBKDF2): seeding Omawarden and exporting every format"
  oma auth logout >/dev/null 2>&1 || true
  printf '%s\n' "${OMA_PASSWORD}" | oma auth login-password --email oma@example.com >/dev/null
  assert_ok "vault import fixture" "$(oma vault import "${WORKDIR}/fixture.json" --yes --json)"

  oma vault export --format json --output "${OUT_DIR}/oma.json" --allow-plaintext --force >/dev/null
  oma vault export --format csv --output "${OUT_DIR}/oma.csv" --allow-plaintext --force >/dev/null
  oma vault export --format encrypted_json --password-file "${WORKDIR}/export-password.txt" \
    --output "${OUT_DIR}/oma-encrypted.json" --force >/dev/null
  oma vault export --format account_encrypted_json \
    --output "${OUT_DIR}/oma-account.json" --force >/dev/null

  for file in oma.json oma.csv oma-encrypted.json oma-account.json; do
    mode="$(stat -c '%a' "${OUT_DIR}/${file}")"
    [[ "${mode}" == "600" ]] || fail "${file} was written with mode ${mode}, expected 600"
  done
  node -e '
    const fs = require("node:fs");
    const plain = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    if (plain.encrypted !== false) throw new Error("plaintext JSON is marked encrypted");
    const encrypted = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
    if (encrypted.encrypted !== true || encrypted.passwordProtected !== true || encrypted.kdfType !== 0) {
      throw new Error("PBKDF2 encrypted JSON must be password protected with kdfType=0");
    }
    const account = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
    if (account.encrypted !== true || "passwordProtected" in account || "salt" in account) {
      throw new Error("account-restricted JSON must be account-key encrypted without a salt");
    }
  ' "${OUT_DIR}/oma.json" "${OUT_DIR}/oma-encrypted.json" "${OUT_DIR}/oma-account.json"
  echo "PBKDF2 export files are 0600 and carry the expected envelope"

  step "Phase A (PBKDF2): official client imports Omawarden's plaintext JSON"
  bw_login "bw@example.com" "${BW_PASSWORD}" "${BW_APPDATA}"
  bw_reset_vault
  bw_import bitwardenjson "${OUT_DIR}/oma.json"
  snapshot_bw "${WORKDIR}/snap.json"
  expect_snapshot json bw "${WORKDIR}/snap.json"

  step "Phase A (PBKDF2): official client imports Omawarden's CSV"
  bw_reset_vault
  bw_import bitwardencsv "${OUT_DIR}/oma.csv"
  snapshot_bw "${WORKDIR}/snap.json"
  expect_snapshot csv bw "${WORKDIR}/snap.json"

  step "Phase A (PBKDF2): official client imports Omawarden's password-protected JSON"
  bw_reset_vault
  bw_import_encrypted "${OUT_DIR}/oma-encrypted.json" "${EXPORT_PASSWORD}"
  snapshot_bw "${WORKDIR}/snap.json"
  expect_snapshot encrypted_json bw "${WORKDIR}/snap.json"

  step "Phase A (PBKDF2): official client imports Omawarden's account-restricted JSON"
  # The account-restricted format is decryptable only by the exporting account, so
  # the client must be signed in as that account.
  bw_logout
  bw_login "oma@example.com" "${OMA_PASSWORD}" "${BW_APPDATA_SAME_ACCOUNT}"
  bw_reset_vault
  bw_import bitwardenjson "${OUT_DIR}/oma-account.json"
  snapshot_bw "${WORKDIR}/snap.json"
  expect_snapshot account_encrypted_json bw "${WORKDIR}/snap.json"

  # -------------------------------------------------------------------------
  # Phase B (PBKDF2): official Bitwarden client exports -> Omawarden imports
  # -------------------------------------------------------------------------
  step "Phase B (PBKDF2): official client exports every format it supports"
  bw_logout
  bw_login "bw@example.com" "${BW_PASSWORD}" "${BW_APPDATA}"
  bw_reset_vault
  bw_import bitwardenjson "${WORKDIR}/fixture.json"
  bw_export --format json --output "${OUT_DIR}/bw.json"
  bw_export --format csv --output "${OUT_DIR}/bw.csv"
  bw_export --format encrypted_json --password "${BW_EXPORT_PASSWORD}" \
    --output "${OUT_DIR}/bw-encrypted.json"
  for file in bw.json bw.csv bw-encrypted.json; do
    [[ -s "${OUT_DIR}/${file}" ]] || fail "bw did not write ${file}"
  done

  import_roundtrip json "${OUT_DIR}/bw.json" roundtrip1@example.com "Phase B (PBKDF2)"
  import_roundtrip csv "${OUT_DIR}/bw.csv" roundtrip2@example.com "Phase B (PBKDF2)"
  import_roundtrip encrypted_json "${OUT_DIR}/bw-encrypted.json" roundtrip3@example.com "Phase B (PBKDF2)" \
    --password-stdin <<<"${BW_EXPORT_PASSWORD}"
fi

if [[ "${KDF_MODE}" == "all" || "${KDF_MODE}" == "argon2" ]]; then
  register_argon2_account "oma-argon2@example.com" "${OMA_PASSWORD}"
  register_argon2_account "bw-argon2@example.com" "${BW_PASSWORD}"
  register_argon2_account "roundtrip-argon2@example.com" "${ROUNDTRIP_PASSWORD}"

  # -------------------------------------------------------------------------
  # Phase C (Argon2id): Omawarden exports -> official Bitwarden client imports
  # -------------------------------------------------------------------------
  step "Phase C (Argon2id): seeding Omawarden and exporting encrypted formats"
  oma auth logout >/dev/null 2>&1 || true
  printf '%s\n' "${OMA_PASSWORD}" | oma auth login-password --email oma-argon2@example.com >/dev/null
  assert_ok "vault import fixture (Argon2id)" "$(oma vault import "${WORKDIR}/fixture.json" --yes --json)"

  oma vault export --format encrypted_json --password-file "${WORKDIR}/export-password.txt" \
    --output "${OUT_DIR}/oma-argon2-encrypted.json" --force >/dev/null
  oma vault export --format account_encrypted_json \
    --output "${OUT_DIR}/oma-argon2-account.json" --force >/dev/null

  for file in oma-argon2-encrypted.json oma-argon2-account.json; do
    mode="$(stat -c '%a' "${OUT_DIR}/${file}")"
    [[ "${mode}" == "600" ]] || fail "${file} was written with mode ${mode}, expected 600"
  done
  node -e '
    const fs = require("node:fs");
    const encrypted = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const expectedIter = Number(process.argv[3]);
    const expectedMem = Number(process.argv[4]);
    const expectedPar = Number(process.argv[5]);
    if (
      encrypted.encrypted !== true ||
      encrypted.passwordProtected !== true ||
      encrypted.kdfType !== 1 ||
      encrypted.kdfIterations !== expectedIter ||
      encrypted.kdfMemory !== expectedMem ||
      encrypted.kdfParallelism !== expectedPar
    ) {
      throw new Error(`Argon2id encrypted JSON envelope mismatch: ${JSON.stringify(encrypted)}`);
    }
    const account = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
    if (account.encrypted !== true || "passwordProtected" in account || "salt" in account) {
      throw new Error("Argon2id account-restricted JSON must be account-key encrypted without a salt");
    }
  ' "${OUT_DIR}/oma-argon2-encrypted.json" "${OUT_DIR}/oma-argon2-account.json" \
    "${ARGON2_ITERATIONS}" "${ARGON2_MEMORY_MB}" "${ARGON2_PARALLELISM}"
  echo "Argon2id export files are 0600 and carry kdfType=1 (${ARGON2_ITERATIONS}/${ARGON2_MEMORY_MB}MiB/${ARGON2_PARALLELISM})"

  step "Phase C (Argon2id): official client imports Omawarden's Argon2id encrypted_json"
  bw_logout
  bw_login "bw-argon2@example.com" "${BW_PASSWORD}" "${WORKDIR}/bw-argon2"
  bw_reset_vault
  bw_import_encrypted "${OUT_DIR}/oma-argon2-encrypted.json" "${EXPORT_PASSWORD}"
  snapshot_bw "${WORKDIR}/snap.json"
  expect_snapshot encrypted_json bw "${WORKDIR}/snap.json"

  step "Phase C (Argon2id): official client imports Omawarden's Argon2id account_encrypted_json"
  bw_logout
  bw_login "oma-argon2@example.com" "${OMA_PASSWORD}" "${WORKDIR}/bw-oma-argon2"
  bw_reset_vault
  bw_import bitwardenjson "${OUT_DIR}/oma-argon2-account.json"
  snapshot_bw "${WORKDIR}/snap.json"
  expect_snapshot account_encrypted_json bw "${WORKDIR}/snap.json"

  # -------------------------------------------------------------------------
  # Phase D (Argon2id): official Bitwarden client exports -> Omawarden imports
  # -------------------------------------------------------------------------
  step "Phase D (Argon2id): official client exports Argon2id encrypted_json"
  bw_logout
  bw_login "bw-argon2@example.com" "${BW_PASSWORD}" "${WORKDIR}/bw-argon2"
  bw_reset_vault
  bw_import bitwardenjson "${WORKDIR}/fixture.json"
  bw_export --format encrypted_json --password "${BW_EXPORT_PASSWORD}" \
    --output "${OUT_DIR}/bw-argon2-encrypted.json"
  [[ -s "${OUT_DIR}/bw-argon2-encrypted.json" ]] || fail "bw did not write bw-argon2-encrypted.json"
  node -e '
    const fs = require("node:fs");
    const doc = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    if (
      doc.encrypted !== true ||
      doc.passwordProtected !== true ||
      doc.kdfType !== 1 ||
      typeof doc.kdfIterations !== "number" ||
      typeof doc.kdfMemory !== "number" ||
      typeof doc.kdfParallelism !== "number"
    ) {
      throw new Error(`bw Argon2id export did not carry kdfType=1 parameters: ${JSON.stringify(doc)}`);
    }
  ' "${OUT_DIR}/bw-argon2-encrypted.json"

  import_roundtrip encrypted_json "${OUT_DIR}/bw-argon2-encrypted.json" roundtrip-argon2@example.com "Phase D (Argon2id)" \
    --password-stdin <<<"${BW_EXPORT_PASSWORD}"

  # -------------------------------------------------------------------------
  # Phase E (Argon2id KDF bounds): vault_import rejects out-of-bounds params
  # -------------------------------------------------------------------------
  step "Phase E (Argon2id): exercising vault_import KDF bounds fail-closed"
  bounds_dir="${WORKDIR}/kdf-bounds"
  bounds_count=0
  while IFS= read -r bad_file; do
    [[ -z "${bad_file}" ]] && continue
    assert_kdf_rejected "$(basename "${bad_file}")" "${bad_file}" "${EXPORT_PASSWORD}"
    bounds_count=$((bounds_count + 1))
  done < <(node "${INTEROP_JS}" kdf-bounds-fixtures "${bounds_dir}" "${OUT_DIR}/oma-argon2-encrypted.json")
  [[ "${bounds_count}" -eq 8 ]] || fail "expected 8 KDF bounds fixtures, checked ${bounds_count}"
  echo "OK: oma rejected all ${bounds_count} out-of-bounds Argon2id KDF fixtures fail-closed"
fi

printf '\nAll Bitwarden interoperability checks passed (mode: %s).\n' "${KDF_MODE}"
