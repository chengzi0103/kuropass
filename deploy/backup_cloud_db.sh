#!/usr/bin/env bash
set -euo pipefail

# WAL-safe online SQLite backup for kuropass-cloud / kuropass-relay
# Features:
#   - Uses sqlite3 `.backup` (with Python sqlite3.Connection.backup fallback)
#   - Runs PRAGMA integrity_check and records row counts before compression
#   - Optionally AES-256-CBC (PBKDF2) encrypts secrets (ed25519 key + relay.env)
#   - Optionally mirrors AES-256 encrypted copies offsite via restricted rsync/SSH
#   - Emits machine-readable JSON status + append-only log

DATA_DIR="${KUROPASS_DATA_DIR:-/var/lib/kuropass}"
BACKUP_DIR="${KUROPASS_BACKUP_DIR:-/var/backups/kuropass}"
RETENTION_DAYS="${KUROPASS_BACKUP_RETENTION_DAYS:-14}"
LOG_DIR="${KUROPASS_LOG_DIR:-/var/log/kuropass}"
INCLUDE_SECRETS="${KUROPASS_INCLUDE_SECRETS:-0}"
PASS_FILE="${KUROPASS_BACKUP_PASSPHRASE_FILE:-/etc/kuropass/backup_passphrase}"
OFFSITE_TARGET="${KUROPASS_OFFSITE_TARGET:-}"
OFFSITE_SSH_KEY="${KUROPASS_OFFSITE_SSH_KEY:-}"
OFFSITE_KNOWN_HOSTS="${KUROPASS_OFFSITE_KNOWN_HOSTS:-/etc/kuropass/backup_known_hosts}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

mkdir -p "$BACKUP_DIR" "$LOG_DIR"
chmod 700 "$BACKUP_DIR"
LOG_FILE="${LOG_DIR}/backup.log"
STATUS_FILE="${LOG_DIR}/last-backup.json"

log_msg() {
  local line="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"
  echo "$line"
  echo "$line" >> "$LOG_FILE"
}

write_status() {
  local ok="$1"
  local detail="$2"
  local offsite_status="$3"
  local secrets_archived="$4"
  python3 - "$STATUS_FILE" "$ok" "$STAMP" "$STARTED_AT" "$RETENTION_DAYS" "$offsite_status" "$secrets_archived" "$detail" "${DB_SUMMARY_JSON:-{\}}" <<'PY'
import json, os, sys
from datetime import datetime, timezone
status_file, ok, stamp, started_at, retention, offsite, secrets, detail, db_json = sys.argv[1:]
payload = {
    "ok": ok == "true",
    "stamp": stamp,
    "started_at": started_at,
    "finished_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "retention_days": int(retention),
    "secrets_encrypted_archived": secrets == "true",
    "offsite_sync": offsite,
    "databases": json.loads(db_json),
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
  log_msg "ERROR: backup failed (exit=${rc})"
  write_status "false" "backup failed (exit=${rc})" "${OFFSITE_STATE:-failed}" "${SECRETS_ARCHIVED:-false}" || true
  exit "$rc"
}
trap on_error ERR

sha256_file() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" > "${target}.sha256"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" > "${target}.sha256"
  else
    log_msg "ERROR: sha256sum/shasum not available"
    return 1
  fi
  chmod 600 "${target}.sha256"
}

encrypt_file() {
  local src="$1"
  local dst="$2"
  openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -in "$src" -out "$dst" -pass "file:${PASS_FILE}"
  chmod 600 "$dst"
  sha256_file "$dst"
}

backup_sqlite() {
  local src="$1"
  local dst="$2"
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$src" ".timeout 5000" ".backup '${dst}'"
  else
    python3 - "$src" "$dst" <<'PY'
import sqlite3, sys
src, dst = sys.argv[1], sys.argv[2]
s = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=5.0)
d = sqlite3.connect(dst)
try:
    s.backup(d)
finally:
    d.close()
    s.close()
PY
  fi
}

check_sqlite_and_counts() {
  local db_file="$1"
  python3 - "$db_file" <<'PY'
import json, sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro&immutable=1", uri=True)
try:
    cur = con.cursor()
    check = cur.execute("PRAGMA integrity_check").fetchall()
    if check != [("ok",)]:
        print(f"integrity_check failed: {check}", file=sys.stderr)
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

USE_OFFSITE=0
OFFSITE_DIR="${BACKUP_DIR}/offsite"
OFFSITE_STATE="disabled"
SECRETS_ARCHIVED="false"
DB_SUMMARY_JSON="{}"

if [[ -n "$OFFSITE_TARGET" ]]; then
  if [[ -z "$OFFSITE_SSH_KEY" || ! -f "$OFFSITE_SSH_KEY" ]]; then
    log_msg "ERROR: KUROPASS_OFFSITE_TARGET is set but KUROPASS_OFFSITE_SSH_KEY is missing"
    exit 1
  fi
  if [[ ! -f "$PASS_FILE" ]]; then
    log_msg "ERROR: KUROPASS_BACKUP_PASSPHRASE_FILE (${PASS_FILE}) is required for encrypted offsite backup"
    exit 1
  fi
  mkdir -p "$OFFSITE_DIR"
  chmod 700 "$OFFSITE_DIR"
  USE_OFFSITE=1
fi

backed_up=0
TMP_SUMMARY="$(mktemp)"
echo "{}" > "$TMP_SUMMARY"
cleanup_tmp() { rm -f "$TMP_SUMMARY" "${SECRETS_TMP_TAR:-}"; }
trap cleanup_tmp EXIT

for name in relay.db cloud-m0.db; do
  src="${DATA_DIR}/${name}"
  if [[ ! -f "$src" ]]; then
    continue
  fi
  base="${name%.db}"
  tmp_db="${BACKUP_DIR}/${base}-${STAMP}.db"
  archive="${tmp_db}.gz"

  backup_sqlite "$src" "$tmp_db"
  meta_json="$(check_sqlite_and_counts "$tmp_db")"
  gzip -f "$tmp_db"
  chmod 600 "$archive"
  sha256_file "$archive"
  rm -f "${tmp_db}-shm" "${tmp_db}-wal"
  archive_bytes="$(stat -c%s "$archive" 2>/dev/null || stat -f%z "$archive")"

  python3 - "$TMP_SUMMARY" "$name" "$archive" "$archive_bytes" "$meta_json" <<'PY'
import json, sys
p, name, arc, size, meta = sys.argv[1:]
with open(p, "r", encoding="utf-8") as f:
    data = json.load(f)
obj = json.loads(meta)
obj["archive"] = arc
obj["archive_bytes"] = int(size)
data[name] = obj
with open(p, "w", encoding="utf-8") as f:
    json.dump(data, f, sort_keys=True)
PY

  log_msg "Backed up ${src} -> ${archive} (${archive_bytes} B, integrity_check=ok)"
  if [[ "$USE_OFFSITE" -eq 1 ]]; then
    enc_dst="${OFFSITE_DIR}/${base}-${STAMP}.db.gz.enc"
    encrypt_file "$archive" "$enc_dst"
    log_msg "Encrypted offsite copy ready: ${enc_dst}"
  fi
  backed_up=$((backed_up + 1))
done

DB_SUMMARY_JSON="$(cat "$TMP_SUMMARY")"

if [[ "$backed_up" -eq 0 ]]; then
  log_msg "ERROR: No SQLite databases found under ${DATA_DIR}"
  exit 1
fi

if [[ "$INCLUDE_SECRETS" == "1" ]]; then
  if [[ ! -f "$PASS_FILE" ]]; then
    log_msg "ERROR: KUROPASS_INCLUDE_SECRETS=1 requires ${PASS_FILE}"
    exit 1
  fi
  SECRET_PATHS=()
  for sp in "${DATA_DIR}/cloud-m0.ed25519" "/etc/kuropass/relay.env" "/etc/kuropass/cloud-m0.env"; do
    if [[ -f "$sp" ]]; then
      SECRET_PATHS+=("$sp")
    fi
  done
  if [[ "${#SECRET_PATHS[@]}" -gt 0 ]]; then
    enc_secrets="${BACKUP_DIR}/secrets-${STAMP}.tar.gz.enc"
    tar -czf - "${SECRET_PATHS[@]}" 2>/dev/null | \
      openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -out "$enc_secrets" -pass "file:${PASS_FILE}"
    chmod 600 "$enc_secrets"
    sha256_file "$enc_secrets"
    SECRETS_ARCHIVED="true"
    log_msg "Encrypted secrets bundle ready: ${enc_secrets} (${#SECRET_PATHS[@]} file(s))"
    if [[ "$USE_OFFSITE" -eq 1 ]]; then
      cp -p "$enc_secrets" "${OFFSITE_DIR}/secrets-${STAMP}.tar.gz.enc"
      cp -p "${enc_secrets}.sha256" "${OFFSITE_DIR}/secrets-${STAMP}.tar.gz.enc.sha256"
    fi
  fi
fi

# Prune local & encrypted staging archives older than retention window
find "$BACKUP_DIR" -maxdepth 1 -type f \( -name '*.db.gz' -o -name '*.db.gz.sha256' -o -name 'secrets-*.tar.gz.enc' -o -name 'secrets-*.tar.gz.enc.sha256' \) -mtime "+${RETENTION_DAYS}" -delete
if [[ -d "$OFFSITE_DIR" ]]; then
  find "$OFFSITE_DIR" -maxdepth 1 -type f \( -name '*.enc' -o -name '*.enc.sha256' \) -mtime "+${RETENTION_DAYS}" -delete
fi

if [[ "$USE_OFFSITE" -eq 1 ]]; then
  SSH_CMD="ssh -i ${OFFSITE_SSH_KEY} -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=${OFFSITE_KNOWN_HOSTS}"
  rsync -az --delete -e "$SSH_CMD" "${OFFSITE_DIR}/" "${OFFSITE_TARGET}"
  OFFSITE_STATE="ok"
  log_msg "Offsite encrypted mirror synced to ${OFFSITE_TARGET}"
fi

write_status "true" "Backup complete (${backed_up} DB(s), retention=${RETENTION_DAYS}d)" "$OFFSITE_STATE" "$SECRETS_ARCHIVED"
log_msg "Backup complete (${backed_up} DB(s), retention=${RETENTION_DAYS}d, secrets=${SECRETS_ARCHIVED}, offsite=${OFFSITE_STATE})"
