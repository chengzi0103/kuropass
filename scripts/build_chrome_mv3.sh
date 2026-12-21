#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHROME_DIR="$REPO_ROOT/apps/veyl_chrome"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/apps/kuropass_web/downloads}"

if [ ! -f "$CHROME_DIR/manifest.json" ]; then
  echo "Error: Chrome extension directory missing manifest.json at $CHROME_DIR" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
OUT_ZIP="$OUT_DIR/KuroPass-chrome-mv3.zip"

python3 - "$CHROME_DIR" "$OUT_ZIP" <<'PY'
import hashlib
import os
import sys
import zipfile
from pathlib import Path

src = Path(sys.argv[1]).resolve()
out_zip = Path(sys.argv[2]).resolve()
tmp_zip = out_zip.with_name(f"{out_zip.name}.new")

excluded_names = {".DS_Store"}

with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for path in sorted(src.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(src)
        if any(part.startswith(".git") for part in rel.parts):
            continue
        if path.name in excluded_names or path.suffix == ".map":
            continue
        info = zipfile.ZipInfo(rel.as_posix())
        info.date_time = (2026, 1, 1, 0, 0, 0)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        zf.writestr(info, path.read_bytes())

os.replace(tmp_zip, out_zip)
digest = hashlib.sha256(out_zip.read_bytes()).hexdigest()
print(f"{digest}  {out_zip}")
PY
