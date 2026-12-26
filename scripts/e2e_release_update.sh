#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kuropass-release-e2e.XXXXXX")"
STAGE_PID=""
REAL_PID=""

cleanup() {
  local rc=$?
  set +e
  for pid in "$STAGE_PID" "$REAL_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_DIR"
  exit "$rc"
}
trap cleanup EXIT

pick_free_port() {
  python3 -c '
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
'
}

wait_health() {
  local url="$1"
  for _ in $(seq 1 60); do
    if curl -fsS --max-time 2 "${url}/_veyl/sync/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "Timed out waiting for relay health at ${url}" >&2
  return 1
}

CURRENT_VERSION="$(python3 -c 'import pathlib, re; t = pathlib.Path("Cargo.toml").read_text(); m = re.search(r"\[workspace\.package\][^\[]*version\s*=\s*\"([^\"]+)\"", t, re.S); print(m.group(1))')"
echo "==> Building release binaries (kuropass, kuropassd, kuropass-native-host, kuropass-relay) v${CURRENT_VERSION}"
cd "$ROOT_DIR"
cargo build --release -p veyl-cli -p veyl-daemon -p veyl-relay

CLI_BIN="$ROOT_DIR/target/release/kuropass"
RELAY_BIN="$ROOT_DIR/target/release/kuropass-relay"

STAGE_WEB="$TMP_DIR/web"
STAGE_DL="$STAGE_WEB/downloads"
mkdir -p "$STAGE_DL"

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if [[ "$OS_NAME" == "Darwin" ]]; then
  OUT_DIR="$STAGE_DL" bash "$ROOT_DIR/scripts/build_macos_cli.sh"
  PLATFORM_KEY="macos-cli-${ARCH_NAME}"
elif [[ "$OS_NAME" == "Linux" ]]; then
  OUT_DIR="$STAGE_DL" bash "$ROOT_DIR/scripts/build_linux_cli.sh"
  PLATFORM_KEY="linux-cli-${ARCH_NAME}"
else
  echo "Unsupported OS for e2e_release_update.sh: $OS_NAME" >&2
  exit 1
fi

OUT_DIR="$STAGE_DL" bash "$ROOT_DIR/scripts/build_chrome_mv3.sh"

PORT_STAGE="$(pick_free_port)"
PORT_REAL="$(pick_free_port)"
STAGE_URL="http://127.0.0.1:${PORT_STAGE}"
REAL_URL="http://127.0.0.1:${PORT_REAL}"

python3 "$ROOT_DIR/scripts/generate_release_manifest.py" \
  --downloads-dir "$STAGE_DL" \
  --version "9.9.9" \
  --tag "v9.9.9" \
  --base-url "${STAGE_URL}/downloads" \
  --notes "E2E staged release v9.9.9" \
  --out "$STAGE_DL/latest.json"

if command -v shasum >/dev/null 2>&1; then
  (cd "$STAGE_DL" && shasum -a 256 -c checksums.txt)
else
  (cd "$STAGE_DL" && sha256sum -c checksums.txt)
fi

python3 "$ROOT_DIR/scripts/generate_release_manifest.py" \
  --downloads-dir "$STAGE_DL" \
  --version "$CURRENT_VERSION" \
  --tag "v${CURRENT_VERSION}" \
  --base-url "${STAGE_URL}/downloads" \
  --no-write-checksums \
  --out "$STAGE_DL/latest-current.json"

python3 - "$STAGE_DL/latest.json" "$STAGE_DL/latest-tampered.json" "$PLATFORM_KEY" <<'PY'
import json, pathlib, sys

src, dst, key = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
data = json.loads(src.read_text(encoding="utf-8"))
orig = data["platforms"][key]["sha256"]
mutated = ("1" if orig[0] != "1" else "0") + orig[1:]
data["platforms"][key]["sha256"] = mutated
dst.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY

"$RELAY_BIN" \
  --db "$TMP_DIR/stage-relay.db" \
  --bind "127.0.0.1:${PORT_STAGE}" \
  --web-dir "$STAGE_WEB" \
  >"$TMP_DIR/stage-relay.log" 2>&1 &
STAGE_PID=$!

"$RELAY_BIN" \
  --db "$TMP_DIR/real-relay.db" \
  --bind "127.0.0.1:${PORT_REAL}" \
  --web-dir "$ROOT_DIR/apps/kuropass_web" \
  >"$TMP_DIR/real-relay.log" 2>&1 &
REAL_PID=$!

wait_health "$STAGE_URL"
wait_health "$REAL_URL"

echo "==> [1/6] Checking update detection (${CURRENT_VERSION} -> 9.9.9)"
CHECK_NEW="$("$CLI_BIN" update --check --manifest-url "${STAGE_URL}/downloads/latest.json" --json)"
python3 - "$CHECK_NEW" "$CURRENT_VERSION" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
cur = sys.argv[2]
assert d["update_available"] is True, d
assert d["updated"] is False, d
assert d["current_version"] == cur, d
assert d["latest_version"] == "9.9.9", d
PY
echo "PASS [1/6]: kuropass update --check detected v9.9.9"

echo "==> [2/6] Checking up-to-date behavior (${CURRENT_VERSION} == ${CURRENT_VERSION})"
CHECK_CUR="$("$CLI_BIN" update --check --manifest-url "${STAGE_URL}/downloads/latest-current.json" --json)"
python3 - "$CHECK_CUR" "$CURRENT_VERSION" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
cur = sys.argv[2]
assert d["update_available"] is False, d
assert d["latest_version"] == cur, d
PY
echo "PASS [2/6]: kuropass update --check reported up-to-date for v${CURRENT_VERSION}"

echo "==> [3/6] Checking SHA-256 tamper rejection leaves installed binaries untouched"
BIN_DIR="$TMP_DIR/install-bin"
mkdir -p "$BIN_DIR"
printf '#!/bin/sh\necho sentinel-unmodified\n' > "$BIN_DIR/kuropass"
chmod 755 "$BIN_DIR/kuropass"

set +e
TAMPER_OUT="$("$CLI_BIN" update --manifest-url "${STAGE_URL}/downloads/latest-tampered.json" --install-dir "$BIN_DIR" 2>&1)"
TAMPER_RC=$?
set -e
if [[ "$TAMPER_RC" -eq 0 ]]; then
  echo "FAIL: expected non-zero exit for tampered SHA-256" >&2
  exit 1
fi
if [[ "$TAMPER_OUT" != *"SHA-256"* ]]; then
  echo "FAIL: expected SHA-256 error message, got: $TAMPER_OUT" >&2
  exit 1
fi
SENTINEL_CHECK="$("$BIN_DIR/kuropass")"
if [[ "$SENTINEL_CHECK" != "sentinel-unmodified" ]]; then
  echo "FAIL: sentinel binary was modified after failed SHA-256 check!" >&2
  exit 1
fi
echo "PASS [3/6]: Tampered SHA-256 rejected cleanly and sentinel binary untouched"

echo "==> [4/6] Executing verified atomic update into $BIN_DIR"
UPDATE_OUT="$("$CLI_BIN" update --manifest-url "${STAGE_URL}/downloads/latest.json" --install-dir "$BIN_DIR" --json)"
python3 - "$UPDATE_OUT" "$BIN_DIR" <<'PY'
import json, pathlib, sys
d = json.loads(sys.argv[1])
bin_dir = pathlib.Path(sys.argv[2])
assert d["updated"] is True, d
assert d["update_available"] is True, d
expected = ["kuropass", "kuropassd", "kuropass-native-host", "kuropass-relay"]
for name in expected:
    assert name in d["installed_binaries"], d
    p = bin_dir / name
    assert p.is_file(), f"missing installed binary {p}"
PY
VER_OUT="$("$BIN_DIR/kuropass" --version)"
if [[ "$VER_OUT" != *"$CURRENT_VERSION"* ]]; then
  echo "FAIL: expected updated binary --version to contain $CURRENT_VERSION, got: $VER_OUT" >&2
  exit 1
fi
echo "PASS [4/6]: Atomic CLI update installed all 4 binaries cleanly ($VER_OUT)"

echo "==> [5/6] Checking real apps/kuropass_web downloads & CSP compliance"
python3 - "$REAL_URL" "$CURRENT_VERSION" <<'PY'
import json, re, sys, urllib.request

base = sys.argv[1]
cur = sys.argv[2]
with urllib.request.urlopen(f"{base}/downloads.html", timeout=10) as r:
    assert r.status == 200
    dl_html = r.read().decode("utf-8")
assert not re.search(r'\bstyle\s*=', dl_html, re.IGNORECASE), "inline style= found in downloads.html"
assert 'id="dlVersionBadge"' in dl_html
assert 'id="checksumTableBody"' in dl_html

with urllib.request.urlopen(f"{base}/downloads/latest.json", timeout=10) as r:
    assert r.status == 200
    manifest = json.loads(r.read().decode("utf-8"))
assert manifest["version"] == cur, manifest
assert len(manifest["platforms"]) >= 5, manifest["platforms"]

with urllib.request.urlopen(f"{base}/downloads/checksums.txt", timeout=10) as r:
    assert r.status == 200
    sums = r.read().decode("utf-8")
for p in manifest["platforms"].values():
    assert p["sha256"] in sums, f"hash missing in checksums.txt: {p}"
PY
echo "PASS [5/6]: downloads.html (strict CSP), latest.json, and checksums.txt HTTP 200 & aligned"

echo "==> [6/6] Validating GitHub Actions release workflows YAML"
ruby -ryaml -e '
  YAML.load_file(".github/workflows/release.yml")
  YAML.load_file(".github/workflows/linux-release.yml")
'
echo "PASS [6/6]: GitHub Actions workflow YAML valid"

echo
echo "ALL RELEASE & UPDATE E2E CHECKS PASSED!"
