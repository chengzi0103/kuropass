#!/usr/bin/env bash
set -euo pipefail

# Bare-metal full restore & automated empty-directory restore drill for kuropass-cloud / kuropass-relay.
# Restores ALL 4 production artifacts:
#   - relay.db          (all user accounts, vaults, encrypted items, devices, shares)
#   - cloud-m0.db       (billing customers, subscriptions, founder seats, redeem codes, events)
#   - cloud-m0.ed25519  (offline entitlement signing seed)
#   - relay.env         (mail & Creem webhook/product config, never printed to logs)
#
# Modes:
#   --simulate-empty [--stamp STAMP]
#       Simulates total data loss using an empty scratch root, verifies SHA-256 checksums,
#       decrypts secrets bundle, verifies PRAGMA integrity_check & all table row counts,
#       boots an isolated relay on 127.0.0.1:18787 (no prod env / no outbound emails),
#       probes health + founder-status, cleans up temp data, and updates last-restore-drill.json.
#
#   --apply --stamp STAMP --yes-overwrite-live [--restore-env]
#       Validates checksums & integrity in staging BEFORE touching live files, stops
#       kuropass-relay.service, saves any existing live files into pre-restore-<NOW>/,
#       installs restored relay.db, cloud-m0.db, cloud-m0.ed25519 (and relay.env if missing
#       or --restore-env), starts kuropass-relay.service, and probes :8787 health.

DATA_DIR="${KUROPASS_DATA_DIR:-/var/lib/kuropass}"
ETC_DIR="${KUROPASS_ETC_DIR:-/etc/kuropass}"
BACKUP_DIR="${KUROPASS_BACKUP_DIR:-/var/backups/kuropass}"
LOG_DIR="${KUROPASS_LOG_DIR:-/var/log/kuropass}"
RELAY_BIN="${KUROPASS_RELAY_BIN:-/usr/local/bin/kuropass-relay}"
SERVICE_NAME="${KUROPASS_SERVICE_NAME:-kuropass-relay.service}"
DRILL_PORT="${KUROPASS_DRILL_PORT:-18787}"
PASS_FILE="${KUROPASS_BACKUP_PASSPHRASE_FILE:-/etc/kuropass/backup_passphrase}"

MODE="simulate"
STAMP=""
YES_OVERWRITE=0
RESTORE_ENV=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --simulate-empty) MODE="simulate"; shift ;;
    --apply) MODE="apply"; shift ;;
    --stamp) STAMP="${2:-}"; shift 2 ;;
    --yes-overwrite-live) YES_OVERWRITE=1; shift ;;
    --restore-env) RESTORE_ENV=1; shift ;;
    -h|--help)
      sed -n '4,24p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

mkdir -p "$LOG_DIR"
LOG_FILE="${LOG_DIR}/restore-drill.log"
STATUS_FILE="${LOG_DIR}/last-restore-drill.json"
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
WORK_DIR="$(mktemp -d /tmp/kuropass-baremetal-restore.XXXXXX)"
chmod 700 "$WORK_DIR"
RELAY_PID=""
HEALTH_JSON=""
FOUNDER_JSON=""
DB_CHECK_JSON="{}"
SECRETS_RESTORED_JSON="[]"

log_msg() {
  local line="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] [${MODE}] $*"
  echo "$line"
  echo "$line" >> "$LOG_FILE"
}

cleanup() {
  if [[ -n "$RELAY_PID" ]] && kill -0 "$RELAY_PID" 2>/dev/null; then
    kill "$RELAY_PID" 2>/dev/null || true
    for _ in 1 2 3 4 5; do
      kill -0 "$RELAY_PID" 2>/dev/null || break
      sleep 0.2
    done
    kill -9 "$RELAY_PID" 2>/dev/null || true
    wait "$RELAY_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}

write_drill_status() {
  local ok="$1"
  local detail="$2"
  python3 - "$STATUS_FILE" "$ok" "$MODE" "$STAMP" "$STARTED_AT" "$DRILL_PORT" "$detail" "$DB_CHECK_JSON" "$SECRETS_RESTORED_JSON" "$HEALTH_JSON" "$FOUNDER_JSON" <<'PY'
import json, os, sys
from datetime import datetime, timezone
status_file, ok, mode, stamp, started_at, port, detail, db_json, sec_json, health_raw, founder_raw = sys.argv[1:]
def maybe_json(s):
    try:
        return json.loads(s) if s else None
    except Exception:
        return s
payload = {
    "ok": ok == "true",
    "mode": mode,
    "stamp": stamp,
    "started_at": started_at,
    "finished_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "drill_port": int(port),
    "restored_from_empty": mode == "simulate",
    "restored_secrets": maybe_json(sec_json),
    "databases": maybe_json(db_json),
    "health_probe": maybe_json(health_raw),
    "founder_probe": maybe_json(founder_raw),
    "detail": detail,
}
tmp = status_file + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2, sort_keys=True)
    f.write("\n")
os.chmod(tmp, 0o640)
os.replace(tmp, status_file)
PY
}

on_error() {
  local rc=$?
  log_msg "ERROR: restore failed (exit=${rc})"
  if [[ "$MODE" == "simulate" ]]; then
    write_drill_status "false" "bare-metal restore simulation failed (exit=${rc})" || true
  fi
  cleanup
  exit "$rc"
}
trap on_error ERR
trap cleanup EXIT

verify_sha256() {
  local file="$1"
  local sumfile="${file}.sha256"
  if [[ ! -f "$sumfile" ]]; then
    log_msg "ERROR: missing checksum file ${sumfile}"
    return 1
  fi
  local expected actual
  expected="$(awk '{print $1}' "$sumfile" | head -n 1)"
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [[ "$expected" != "$actual" ]]; then
    log_msg "ERROR: checksum mismatch for ${file}"
    return 1
  fi
}

inspect_db() {
  local path="$1"
  python3 - "$path" <<'PY'
import json, sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro&immutable=1", uri=True)
try:
    cur = con.cursor()
    res = cur.execute("PRAGMA integrity_check").fetchall()
    if res != [("ok",)]:
        print(f"integrity_check failed: {res}", file=sys.stderr)
        sys.exit(2)
    tables = [
        r[0]
        for r in cur.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
    ]
    counts = {t: cur.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for t in tables}
    print(json.dumps({"integrity_check": "ok", "tables": counts}, sort_keys=True))
finally:
    con.close()
PY
}

if [[ -z "$STAMP" ]]; then
  latest_relay="$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'relay-*.db.gz' 2>/dev/null | sort | tail -n 1 || true)"
  if [[ -z "$latest_relay" ]]; then
    log_msg "ERROR: no relay-*.db.gz backup found under ${BACKUP_DIR}"
    exit 1
  fi
  STAMP="$(basename "$latest_relay")"
  STAMP="${STAMP#relay-}"
  STAMP="${STAMP%.db.gz}"
fi

if [[ "$MODE" == "apply" && "$YES_OVERWRITE" -ne 1 ]]; then
  log_msg "ERROR: --apply requires explicit --yes-overwrite-live flag"
  exit 1
fi

# Prepare completely empty target staging directories
STAGE_DATA="${WORK_DIR}/data"
STAGE_ETC="${WORK_DIR}/etc"
STAGE_EXTRACT="${WORK_DIR}/extract"
mkdir -p "$STAGE_DATA" "$STAGE_ETC" "$STAGE_EXTRACT"
chmod 700 "$STAGE_DATA" "$STAGE_ETC" "$STAGE_EXTRACT"

# 1. Verify & restore databases into empty staging dir
TMP_CHECKS="$(mktemp)"
echo "{}" > "$TMP_CHECKS"
for base in relay cloud-m0; do
  gz="${BACKUP_DIR}/${base}-${STAMP}.db.gz"
  if [[ ! -f "$gz" ]]; then
    if [[ "$base" == "relay" ]]; then
      log_msg "ERROR: missing backup archive ${gz}"
      exit 1
    fi
    continue
  fi
  verify_sha256 "$gz"
  gzip -dc "$gz" > "${STAGE_DATA}/${base}.db"
  chmod 600 "${STAGE_DATA}/${base}.db"
  info_json="$(inspect_db "${STAGE_DATA}/${base}.db")"
  log_msg "Verified ${base}-${STAMP}.db.gz -> ${base}.db (integrity_check=ok)"
  python3 - "$TMP_CHECKS" "$base" "$info_json" <<'PY'
import json, sys
p, base, info = sys.argv[1:]
with open(p, "r", encoding="utf-8") as f:
    d = json.load(f)
d[f"{base}.db"] = json.loads(info)
with open(p, "w", encoding="utf-8") as f:
    json.dump(d, f, sort_keys=True)
PY
done
DB_CHECK_JSON="$(cat "$TMP_CHECKS")"
rm -f "$TMP_CHECKS"

# 2. Verify, decrypt & restore secrets bundle (ed25519 signing seed + relay.env / cloud-m0.env)
secrets_enc="${BACKUP_DIR}/secrets-${STAMP}.tar.gz.enc"
if [[ -f "$secrets_enc" ]]; then
  if [[ ! -f "$PASS_FILE" ]]; then
    log_msg "ERROR: ${PASS_FILE} is required to decrypt ${secrets_enc}"
    exit 1
  fi
  verify_sha256 "$secrets_enc"
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -in "$secrets_enc" -pass "file:${PASS_FILE}" | \
    tar -xzf - -C "$STAGE_EXTRACT"
  restored_list=()
  if [[ -f "${STAGE_EXTRACT}/var/lib/kuropass/cloud-m0.ed25519" ]]; then
    cp -p "${STAGE_EXTRACT}/var/lib/kuropass/cloud-m0.ed25519" "${STAGE_DATA}/cloud-m0.ed25519"
    chmod 600 "${STAGE_DATA}/cloud-m0.ed25519"
    restored_list+=("cloud-m0.ed25519")
  fi
  for env_name in relay.env cloud-m0.env; do
    if [[ -f "${STAGE_EXTRACT}/etc/kuropass/${env_name}" ]]; then
      cp -p "${STAGE_EXTRACT}/etc/kuropass/${env_name}" "${STAGE_ETC}/${env_name}"
      chmod 600 "${STAGE_ETC}/${env_name}"
      restored_list+=("${env_name}")
    fi
  done
  SECRETS_RESTORED_JSON="$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${restored_list[@]}")"
  log_msg "Decrypted secrets-${STAMP}.tar.gz.enc into empty staging (${#restored_list[@]} file(s))"
fi

if [[ "$MODE" == "simulate" ]]; then
  # Boot isolated relay against the freshly restored empty-origin staging directory
  env -i PATH="$PATH" HOME="$WORK_DIR" KUROPASS_MAIL_PROVIDER=none KUROPASS_REQUIRE_EMAIL_VERIFICATION=false \
    "$RELAY_BIN" --bind "127.0.0.1:${DRILL_PORT}" --db "${STAGE_DATA}/relay.db" > "${WORK_DIR}/relay.log" 2>&1 &
  RELAY_PID=$!

  ready=0
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 2 "http://127.0.0.1:${DRILL_PORT}/_veyl/sync/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.2
  done
  if [[ "$ready" -ne 1 ]]; then
    log_msg "ERROR: isolated drill relay failed to start on 127.0.0.1:${DRILL_PORT}"
    cat "${WORK_DIR}/relay.log" >> "$LOG_FILE" || true
    exit 1
  fi

  HEALTH_JSON="$(curl -fsS --max-time 5 "http://127.0.0.1:${DRILL_PORT}/_veyl/sync/health")"
  FOUNDER_JSON="$(curl -fsS --max-time 5 "http://127.0.0.1:${DRILL_PORT}/_cloud/v1/billing/founder-status")"

  python3 - "$HEALTH_JSON" "$FOUNDER_JSON" <<'PY'
import json, sys
h = json.loads(sys.argv[1])
f = json.loads(sys.argv[2])
assert h.get("ok") is True, h
assert h.get("zero_knowledge") is True, h
assert h.get("cloud_edition") is True, h
assert f.get("ok") is True and isinstance(f.get("remaining"), int), f
PY

  write_drill_status "true" "Bare-metal zero-data restore simulation passed (stamp=${STAMP}, isolated instance healthy)"
  log_msg "PASS: Bare-metal zero-data restore simulation succeeded for stamp=${STAMP} on 127.0.0.1:${DRILL_PORT}"
else
  # Real disaster recovery overwrite (staging already verified above)
  RESCUE_DIR="${BACKUP_DIR}/pre-restore-$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$RESCUE_DIR" "$DATA_DIR" "$ETC_DIR"
  chmod 700 "$RESCUE_DIR" "$DATA_DIR" "$ETC_DIR"

  systemctl stop "$SERVICE_NAME" || true
  for f in "${DATA_DIR}/relay.db" "${DATA_DIR}/relay.db-wal" "${DATA_DIR}/relay.db-shm" \
           "${DATA_DIR}/cloud-m0.db" "${DATA_DIR}/cloud-m0.db-wal" "${DATA_DIR}/cloud-m0.db-shm" \
           "${DATA_DIR}/cloud-m0.ed25519"; do
    if [[ -e "$f" ]]; then
      mv "$f" "$RESCUE_DIR/"
    fi
  done

  install -m 600 "${STAGE_DATA}/relay.db" "${DATA_DIR}/relay.db"
  if [[ -f "${STAGE_DATA}/cloud-m0.db" ]]; then
    install -m 600 "${STAGE_DATA}/cloud-m0.db" "${DATA_DIR}/cloud-m0.db"
  fi
  if [[ -f "${STAGE_DATA}/cloud-m0.ed25519" ]]; then
    install -m 600 "${STAGE_DATA}/cloud-m0.ed25519" "${DATA_DIR}/cloud-m0.ed25519"
  fi
  for env_name in relay.env cloud-m0.env; do
    if [[ -f "${STAGE_ETC}/${env_name}" ]]; then
      if [[ ! -f "${ETC_DIR}/${env_name}" || "$RESTORE_ENV" -eq 1 ]]; then
        if [[ -f "${ETC_DIR}/${env_name}" ]]; then
          cp -p "${ETC_DIR}/${env_name}" "${RESCUE_DIR}/${env_name}"
        fi
        install -m 600 "${STAGE_ETC}/${env_name}" "${ETC_DIR}/${env_name}"
      fi
    fi
  done

  systemctl start "$SERVICE_NAME"
  ready=0
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 2 "http://127.0.0.1:8787/_veyl/sync/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.2
  done
  if [[ "$ready" -ne 1 ]]; then
    log_msg "ERROR: live service failed health check after restore; rescue files saved at ${RESCUE_DIR}"
    exit 1
  fi
  log_msg "PASS: Live restore applied from stamp=${STAMP}; rescue copy saved at ${RESCUE_DIR}"
fi
