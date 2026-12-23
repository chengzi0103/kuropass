#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC_DIR="$REPO_ROOT/apps/veyl_chrome"

usage() {
  cat <<'EOF'
Usage: scripts/build_chrome_store.sh [OPTIONS]

Stage apps/veyl_chrome/, strip the development-only manifest "key", run Chrome
Web Store MV3 preflight checks, and produce an upload-ready zip archive.

Options:
  --out <zip_path>       Output zip path (default: dist/chrome-webstore/KuroPass-chrome-webstore-v<version>.zip)
  --version <x.y.z>      Override manifest.json version in the staged store package
  -h, --help             Show this help message
EOF
}

OUT_ZIP=""
VERSION_OVERRIDE=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --out)
      if [ "$#" -lt 2 ]; then
        echo "Error: --out requires a file path" >&2
        exit 2
      fi
      OUT_ZIP="$2"
      shift 2
      ;;
    --version)
      if [ "$#" -lt 2 ]; then
        echo "Error: --version requires a version string" >&2
        exit 2
      fi
      VERSION_OVERRIDE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ ! -f "$SRC_DIR/manifest.json" ]; then
  echo "Error: missing $SRC_DIR/manifest.json" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

# Copy runtime files while excluding dev artifacts
rsync -a \
  --exclude='.DS_Store' \
  --exclude='__MACOSX' \
  --exclude='*.md' \
  --exclude='*.map' \
  --exclude='*.zip' \
  "$SRC_DIR/" "$STAGE_DIR/"

RESOLVED_VERSION="$(python3 - "$STAGE_DIR" "$VERSION_OVERRIDE" <<'PY'
import json
import re
import struct
import sys
from pathlib import Path

stage_dir = Path(sys.argv[1])
version_override = sys.argv[2].strip()
manifest_path = stage_dir / "manifest.json"

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
manifest.pop("key", None)
if version_override:
    manifest["version"] = version_override

manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

assert manifest.get("manifest_version") == 3, f"Expected manifest_version == 3, got {manifest.get('manifest_version')}"
assert "key" not in manifest, "Chrome Web Store upload must not contain manifest 'key'"

name = manifest.get("name", "")
short_name = manifest.get("short_name", "")
description = manifest.get("description", "")
version = manifest.get("version", "")

assert 1 <= len(name) <= 75, f"manifest name length ({len(name)}) exceeds 75 chars"
if short_name:
    assert len(short_name) <= 12, f"manifest short_name length ({len(short_name)}) exceeds 12 chars"
assert 1 <= len(description) <= 132, f"manifest description length ({len(description)}) exceeds 132 chars"
assert re.fullmatch(r"\d+(?:\.\d+){0,3}", version), f"Invalid Chrome extension version: {version!r}"

referenced_files = []
for icon_path in (manifest.get("icons") or {}).values():
    referenced_files.append(icon_path)

action = manifest.get("action") or {}
default_icon = action.get("default_icon")
if isinstance(default_icon, str):
    referenced_files.append(default_icon)
elif isinstance(default_icon, dict):
    referenced_files.extend(default_icon.values())

if action.get("default_popup"):
    referenced_files.append(action["default_popup"])

sw = (manifest.get("background") or {}).get("service_worker")
if sw:
    referenced_files.append(sw)

for cs in manifest.get("content_scripts") or []:
    referenced_files.extend(cs.get("js") or [])
    referenced_files.extend(cs.get("css") or [])

for rel in referenced_files:
    target = stage_dir / rel
    assert target.is_file(), f"Manifest references missing file: {rel}"

icon128_path = stage_dir / "icons" / "icon128.png"
assert icon128_path.is_file(), "Missing icons/icon128.png required for Chrome Web Store"
png_data = icon128_path.read_bytes()
assert png_data[:8] == b"\x89PNG\r\n\x1a\n" and png_data[12:16] == b"IHDR", "icons/icon128.png is not a valid PNG"
width, height = struct.unpack(">II", png_data[16:24])
assert (width, height) == (128, 128), f"icons/icon128.png must be 128x128, got {width}x{height}"

banned_patterns = [
    ("eval()", re.compile(r"\beval\s*\(")),
    ("new Function()", re.compile(r"\bnew\s+Function\s*\(")),
    ("remote <script>", re.compile(r"<script[^>]+src=[\"']https?://", re.IGNORECASE)),
]

for file_path in sorted(stage_dir.rglob("*")):
    if file_path.suffix.lower() not in {".js", ".html"} or not file_path.is_file():
        continue
    text = file_path.read_text(encoding="utf-8")
    rel = file_path.relative_to(stage_dir)
    for label, pattern in banned_patterns:
        match = pattern.search(text)
        assert not match, f"MV3 remotely-hosted/dynamic code check failed ({label}) in {rel}"

print(version)
PY
)"

if [ -z "$OUT_ZIP" ]; then
  OUT_ZIP="$REPO_ROOT/dist/chrome-webstore/KuroPass-chrome-webstore-v${RESOLVED_VERSION}.zip"
elif [[ "$OUT_ZIP" != /* ]]; then
  OUT_ZIP="$PWD/$OUT_ZIP"
fi

mkdir -p "$(dirname "$OUT_ZIP")"
rm -f "$OUT_ZIP"

(
  cd "$STAGE_DIR"
  zip -r -X -q "$OUT_ZIP" .
)

python3 - "$OUT_ZIP" <<'PY'
import hashlib
import json
import sys
import zipfile
from pathlib import Path

zip_path = Path(sys.argv[1])
raw_bytes = zip_path.read_bytes()
sha256 = hashlib.sha256(raw_bytes).hexdigest()
size_kb = len(raw_bytes) / 1024

with zipfile.ZipFile(zip_path, "r") as zf:
    names = sorted(zf.namelist())
    assert "manifest.json" in names, "manifest.json missing from archive root"
    manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
    assert "key" not in manifest, "Store archive manifest.json must not contain 'key'"
    file_entries = [n for n in names if not n.endswith("/")]

print(f"Store package ready : {zip_path}")
print(f"Version             : {manifest.get('version')}")
print(f"Size                : {size_kb:.1f} KB ({len(raw_bytes)} bytes)")
print(f"SHA-256             : {sha256}")
print(f"Files ({len(file_entries)})         :")
for entry in file_entries:
    print(f"  - {entry}")
print("")
print("Post-upload reminder:")
print("  After uploading to Chrome Web Store Developer Dashboard, copy the assigned")
print("  32-character Store Extension ID and register it locally:")
print("    kuropass install-chrome-host --extension-id <STORE_EXTENSION_ID>")
PY
