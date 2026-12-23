#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$REPO_ROOT/apps/veyl_app"
DL_DIR="$REPO_ROOT/apps/kuropass_web/downloads"
LOCAL_BIN_DIR="$HOME/.local/bin"

if [ -d "$HOME/.cargo/bin" ] && [[ ":$PATH:" != *":$HOME/.cargo/bin:"* ]]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi
if [ -d "$HOME/Soft/flutter/bin" ] && [[ ":$PATH:" != *":$HOME/Soft/flutter/bin:"* ]]; then
  export PATH="$HOME/Soft/flutter/bin:$PATH"
fi
if [ -d "$HOME/Library/Android/sdk/platform-tools" ] && [[ ":$PATH:" != *":$HOME/Library/Android/sdk/platform-tools:"* ]]; then
  export PATH="$HOME/Library/Android/sdk/platform-tools:$PATH"
fi

usage() {
  cat <<'EOF'
Usage: scripts/sync_apps.sh [OPTIONS]

Detect modified KuroPass source files or accept explicit target flags, then
rebuild and reinstall the corresponding local apps, binaries, mobile builds,
and web download artifacts.

Target selection (combinable; defaults to --changed when none are passed):
  --changed [base_ref]   Detect targets from git status (+ base_ref..HEAD)
  --all                  Rebuild/sync all targets: macos, ios, android, rust, chrome, web-downloads
  --macos                Build macOS release app and reinstall /Applications/KuroPass.app
  --ios                  Build iOS release Runner.app and install to paired physical iPhone
  --android              Build Android arm64 APK and install via adb if a device is attached
  --rust                 Build and atomically install all 4 Rust binaries in ~/.local/bin/
  --rust-bins <csv>      Comma-separated Rust bins: kuropass,kuropass-native-host,kuropassd,kuropass-relay
  --chrome               Package apps/veyl_chrome -> apps/kuropass_web/downloads/KuroPass-chrome-mv3.zip
  --web-downloads        Repackage download artifacts + update checksums.txt, downloads.html, index.html, i18n.js

Behavior options:
  --dry-run              Print planned actions without building or modifying files
  --no-launch            Do not relaunch /Applications/KuroPass.app after macOS install
  -h, --help             Show this help message

Environment:
  KUROPASS_IOS_UDID      Override automatic physical iOS device discovery for devicectl
EOF
}

DO_CHANGED=0
BASE_REF=""
DO_MACOS=0
DO_IOS=0
DO_ANDROID=0
DO_RUST=0
DO_CHROME=0
DO_WEB_DOWNLOADS=0
DRY_RUN=0
NO_LAUNCH=0
RUST_BINS_RAW=""

has_explicit_target=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --changed)
      DO_CHANGED=1
      has_explicit_target=1
      if [ "$#" -gt 1 ] && [[ "$2" != -* ]]; then
        BASE_REF="$2"
        shift
      fi
      ;;
    --all)
      DO_MACOS=1
      DO_IOS=1
      DO_ANDROID=1
      DO_RUST=1
      RUST_BINS_RAW="kuropass,kuropass-native-host,kuropassd,kuropass-relay"
      DO_CHROME=1
      DO_WEB_DOWNLOADS=1
      has_explicit_target=1
      ;;
    --macos)
      DO_MACOS=1
      has_explicit_target=1
      ;;
    --ios)
      DO_IOS=1
      has_explicit_target=1
      ;;
    --android)
      DO_ANDROID=1
      has_explicit_target=1
      ;;
    --rust)
      DO_RUST=1
      RUST_BINS_RAW="${RUST_BINS_RAW:+${RUST_BINS_RAW},}kuropass,kuropass-native-host,kuropassd,kuropass-relay"
      has_explicit_target=1
      ;;
    --rust-bins)
      if [ "$#" -lt 2 ]; then
        echo "Error: --rust-bins requires a comma-separated value" >&2
        exit 2
      fi
      DO_RUST=1
      RUST_BINS_RAW="${RUST_BINS_RAW:+${RUST_BINS_RAW},}$2"
      has_explicit_target=1
      shift
      ;;
    --chrome)
      DO_CHROME=1
      has_explicit_target=1
      ;;
    --web-downloads)
      DO_WEB_DOWNLOADS=1
      has_explicit_target=1
      ;;
    --dry-run)
      DRY_RUN=1
      ;;
    --no-launch)
      NO_LAUNCH=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [ "$has_explicit_target" -eq 0 ]; then
  DO_CHANGED=1
fi

WEB_STATIC_CHANGED=0
CHANGED_FILES_COUNT=0

if [ "$DO_CHANGED" -eq 1 ]; then
  eval "$(
    python3 - "$REPO_ROOT" "$BASE_REF" <<'PY'
import shlex
import subprocess
import sys

repo_root = sys.argv[1]
base_ref = sys.argv[2]

paths = set()

status_out = subprocess.check_output(
    ["git", "-C", repo_root, "-c", "core.quotePath=false", "status", "--porcelain=v1", "-uall"],
    text=True,
)
for raw in status_out.splitlines():
    if not raw or len(raw) < 4:
        continue
    entry = raw[3:]
    if " -> " in entry:
        entry = entry.split(" -> ", 1)[1]
    paths.add(entry.strip())

if base_ref:
    diff_out = subprocess.check_output(
        ["git", "-C", repo_root, "-c", "core.quotePath=false", "diff", "--name-only", f"{base_ref}..HEAD"],
        text=True,
    )
    for raw in diff_out.splitlines():
        raw = raw.strip()
        if raw:
            paths.add(raw)

macos = 0
ios = 0
android = 0
chrome = 0
web_static = 0
rust_bins = set()

for p in sorted(paths):
    if p.startswith("apps/veyl_app/"):
        if p.startswith("apps/veyl_app/ios/"):
            ios = 1
        elif p.startswith("apps/veyl_app/macos/"):
            macos = 1
        elif p.startswith("apps/veyl_app/android/"):
            android = 1
        else:
            macos = ios = android = 1
    elif p.startswith("crates/veyl-ffi/"):
        macos = ios = android = 1
    elif p.startswith(("crates/veyl-crypto/", "crates/veyl-store/")) or p in ("Cargo.toml", "Cargo.lock"):
        macos = ios = android = 1
        rust_bins.update(["kuropass", "kuropass-native-host", "kuropassd", "kuropass-relay"])
    elif p.startswith("crates/veyl-policy/"):
        macos = ios = android = 1
        rust_bins.update(["kuropass", "kuropass-native-host", "kuropassd"])
    elif p.startswith("crates/veyl-proxy/"):
        rust_bins.update(["kuropass", "kuropass-native-host", "kuropassd"])
    elif p.startswith(("crates/veyl-mcp/", "crates/veyl-cli/")):
        rust_bins.update(["kuropass", "kuropass-native-host"])
    elif p.startswith("crates/veyl-daemon/"):
        rust_bins.add("kuropassd")
    elif p.startswith("crates/veyl-relay/"):
        rust_bins.update(["kuropass-relay", "kuropassd"])
    elif p.startswith("apps/veyl_chrome/"):
        chrome = 1
    elif p.startswith("apps/kuropass_web/"):
        web_static = 1

print(f"CHANGED_FILES_COUNT={len(paths)}")
print(f"DET_MACOS={macos}")
print(f"DET_IOS={ios}")
print(f"DET_ANDROID={android}")
print(f"DET_CHROME={chrome}")
print(f"DET_WEB_STATIC={web_static}")
ordered_bins = [b for b in ["kuropass", "kuropass-native-host", "kuropassd", "kuropass-relay"] if b in rust_bins]
print(f"DET_RUST_BINS={shlex.quote(','.join(ordered_bins))}")
PY
  )"

  if [ "$DET_MACOS" -eq 1 ]; then DO_MACOS=1; fi
  if [ "$DET_IOS" -eq 1 ]; then DO_IOS=1; fi
  if [ "$DET_ANDROID" -eq 1 ]; then DO_ANDROID=1; fi
  if [ "$DET_CHROME" -eq 1 ]; then DO_CHROME=1; fi
  if [ "$DET_WEB_STATIC" -eq 1 ]; then WEB_STATIC_CHANGED=1; fi
  if [ -n "$DET_RUST_BINS" ]; then
    DO_RUST=1
    RUST_BINS_RAW="${RUST_BINS_RAW:+${RUST_BINS_RAW},}${DET_RUST_BINS}"
  fi
fi

# Deduplicate & validate requested Rust binaries
RUST_BINS=()
CARGO_PKGS=()
if [ "$DO_RUST" -eq 1 ]; then
  add_pkg() {
    local pkg="$1"
    local existing
    for existing in "${CARGO_PKGS[@]:-}"; do
      if [ "$existing" = "$pkg" ]; then
        return 0
      fi
    done
    CARGO_PKGS+=("$pkg")
  }
  add_bin() {
    local bin="$1"
    local existing
    for existing in "${RUST_BINS[@]:-}"; do
      if [ "$existing" = "$bin" ]; then
        return 0
      fi
    done
    RUST_BINS+=("$bin")
  }

  IFS=',' read -r -a _raw_bins <<< "$RUST_BINS_RAW"
  for b in "${_raw_bins[@]}"; do
    b="${b// /}"
    [ -z "$b" ] && continue
    case "$b" in
      kuropass|kuropass-native-host)
        add_bin "$b"
        add_pkg "veyl-cli"
        ;;
      kuropassd)
        add_bin "$b"
        add_pkg "veyl-daemon"
        ;;
      kuropass-relay)
        add_bin "$b"
        add_pkg "veyl-relay"
        ;;
      *)
        echo "Error: unknown Rust binary '$b' (expected kuropass, kuropass-native-host, kuropassd, kuropass-relay)" >&2
        exit 2
        ;;
    esac
  done
  if [ "${#RUST_BINS[@]}" -eq 0 ]; then
    DO_RUST=0
  fi
fi

echo "==> KuroPass sync plan"
if [ "$DO_CHANGED" -eq 1 ]; then
  echo "    changed files detected : $CHANGED_FILES_COUNT${BASE_REF:+ (vs $BASE_REF)}"
fi
echo "    macos                  : $DO_MACOS"
echo "    ios                    : $DO_IOS"
echo "    android                : $DO_ANDROID"
echo "    rust                   : $DO_RUST (${RUST_BINS[*]:-none})"
echo "    chrome                 : $DO_CHROME"
echo "    web-downloads          : $DO_WEB_DOWNLOADS"
if [ "$WEB_STATIC_CHANGED" -eq 1 ]; then
  echo "    note                   : apps/kuropass_web/ static assets changed (no client rebuild implied on its own)"
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] No builds or installs executed."
  exit 0
fi

STATUS_RUST="SKIPPED"
STATUS_MACOS="SKIPPED"
STATUS_IOS="SKIPPED"
STATUS_ANDROID="SKIPPED"
STATUS_CHROME="SKIPPED"
STATUS_WEB="SKIPPED"

run_rust() {
  if [ "$DO_RUST" -ne 1 ]; then
    return 0
  fi
  echo ""
  echo "==> [rust] Building packages: ${CARGO_PKGS[*]}"
  local pkg_args=()
  local p
  for p in "${CARGO_PKGS[@]}"; do
    pkg_args+=("-p" "$p")
  done
  (cd "$REPO_ROOT" && cargo build --release "${pkg_args[@]}")

  mkdir -p "$LOCAL_BIN_DIR"
  local bin
  for bin in "${RUST_BINS[@]}"; do
    local src="$REPO_ROOT/target/release/$bin"
    local dst="$LOCAL_BIN_DIR/$bin"
    install -m 755 "$src" "${dst}.new"
    mv -f "${dst}.new" "$dst"
    echo "    installed: $dst"
  done
  STATUS_RUST="UPDATED (${RUST_BINS[*]})"
}

run_macos() {
  if [ "$DO_MACOS" -ne 1 ]; then
    return 0
  fi
  echo ""
  echo "==> [macos] Building macOS release bundle..."
  bash "$REPO_ROOT/scripts/build_macos.sh"

  local app_src="$APP_DIR/build/macos/Build/Products/Release/KuroPass.app"
  local app_dst="/Applications/KuroPass.app"
  local app_tmp="/Applications/KuroPass.app.new"

  if pgrep -x KuroPass >/dev/null 2>&1; then
    echo "    quitting running KuroPass..."
    osascript -e 'tell application "KuroPass" to quit' >/dev/null 2>&1 || true
    local i=0
    while pgrep -x KuroPass >/dev/null 2>&1 && [ "$i" -lt 8 ]; do
      sleep 0.5
      i=$((i + 1))
    done
    if pgrep -x KuroPass >/dev/null 2>&1; then
      pkill -x KuroPass >/dev/null 2>&1 || true
      sleep 0.5
    fi
  fi

  rm -rf "$app_tmp"
  ditto "$app_src" "$app_tmp"
  rm -rf "$app_dst"
  mv "$app_tmp" "$app_dst"
  codesign --verify --deep --strict "$app_dst"
  echo "    installed & verified: $app_dst"

  if [ "$NO_LAUNCH" -ne 1 ]; then
    open -a "$app_dst"
    sleep 1
    local pids
    pids="$(pgrep -x KuroPass | tr '\n' ' ' || true)"
    echo "    relaunched KuroPass (PID: ${pids:-pending})"
  fi
  STATUS_MACOS="UPDATED ($app_dst)"
}

run_ios() {
  if [ "$DO_IOS" -ne 1 ]; then
    return 0
  fi
  echo ""
  echo "==> [ios] Building iOS release Runner.app..."
  bash "$REPO_ROOT/scripts/build_ios.sh"

  local runner_app="$APP_DIR/build/ios/iphoneos/Runner.app"
  local udid="${KUROPASS_IOS_UDID:-}"
  local dev_name=""

  if [ -z "$udid" ]; then
    local tmp_json
    tmp_json="$(mktemp)"
    if xcrun devicectl list devices --json-output "$tmp_json" >/dev/null 2>&1; then
      eval "$(
        python3 - "$tmp_json" <<'PY'
import json
import shlex
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)

candidates = []
for dev in data.get("result", {}).get("devices", []):
    hw = dev.get("hardwareProperties", {})
    conn = dev.get("connectionProperties", {})
    props = dev.get("deviceProperties", {})
    if hw.get("platform") != "iOS":
        continue
    if conn.get("pairingState") != "paired":
        continue
    transport = conn.get("transportType", "")
    # Exclude local Xcode simulators masquerading under sameMachine transport
    if transport == "sameMachine":
        continue
    udid = hw.get("udid") or dev.get("identifier") or ""
    if not udid:
        continue
    name = props.get("name") or udid
    rank = 0 if transport == "wired" else 1
    candidates.append((rank, name, udid))

candidates.sort()
if candidates:
    _, name, udid = candidates[0]
    print(f"IOS_FOUND_UDID={shlex.quote(udid)}")
    print(f"IOS_FOUND_NAME={shlex.quote(name)}")
else:
    print("IOS_FOUND_UDID=''")
    print("IOS_FOUND_NAME=''")
PY
      )"
      udid="$IOS_FOUND_UDID"
      dev_name="$IOS_FOUND_NAME"
    fi
    rm -f "$tmp_json"
  fi

  if [ -n "$udid" ]; then
    echo "    installing onto iOS device ${dev_name:-$udid} ($udid)..."
    if xcrun devicectl device install app --device "$udid" "$runner_app"; then
      STATUS_IOS="UPDATED (${dev_name:-$udid})"
    else
      echo "    WARN: devicectl install failed (phone locked or offline). Run manually when unlocked:"
      echo "          xcrun devicectl device install app --device \"$udid\" \"$runner_app\""
      STATUS_IOS="WARN (built at Runner.app; devicectl install failed)"
    fi
  else
    echo "    WARN: No paired physical iOS device found (excluding sameMachine simulators)."
    echo "          Runner.app ready at: $runner_app"
    STATUS_IOS="BUILT_ONLY (no physical iPhone connected)"
  fi
}

run_android() {
  if [ "$DO_ANDROID" -ne 1 ]; then
    return 0
  fi
  echo ""
  echo "==> [android] Building Android release APK..."
  bash "$REPO_ROOT/scripts/build_android.sh"

  local apk_path="$APP_DIR/build/app/outputs/flutter-apk/app-release.apk"
  if command -v adb >/dev/null 2>&1; then
    local serials
    serials="$(adb devices | awk 'NR>1 && $2=="device" {print $1}')"
    if [ -n "$serials" ]; then
      local s
      local installed=0
      for s in $serials; do
        echo "    installing APK onto adb device: $s"
        if adb -s "$s" install -r "$apk_path"; then
          installed=$((installed + 1))
        fi
      done
      if [ "$installed" -gt 0 ]; then
        STATUS_ANDROID="UPDATED ($installed device(s))"
      else
        STATUS_ANDROID="WARN (built APK; adb install failed)"
      fi
      return 0
    fi
  fi

  echo "    No Android device attached via adb; APK ready at: $apk_path"
  STATUS_ANDROID="BUILT_ONLY (no adb device connected)"
}

package_chrome_zip() {
  mkdir -p "$DL_DIR"
  local chrome_zip="$DL_DIR/KuroPass-chrome-mv3.zip"
  rm -f "$chrome_zip"
  (
    cd "$REPO_ROOT/apps/veyl_chrome"
    zip -r -X -q "$chrome_zip" . -x '*.DS_Store' '__MACOSX/*' '*.md'
  )
  echo "    packaged: $chrome_zip"
}

run_chrome() {
  if [ "$DO_CHROME" -ne 1 ]; then
    return 0
  fi
  echo ""
  echo "==> [chrome] Packaging Chrome MV3 extension..."
  package_chrome_zip
  echo "    NOTE: Reload the unpacked extension at chrome://extensions in Chrome to pick up changes."
  STATUS_CHROME="UPDATED (zip packaged; reload chrome://extensions)"
}

run_web_downloads() {
  if [ "$DO_WEB_DOWNLOADS" -ne 1 ]; then
    return 0
  fi
  echo ""
  echo "==> [web-downloads] Packaging installers and syncing checksums & web metadata..."
  mkdir -p "$DL_DIR"

  local mac_app="$APP_DIR/build/macos/Build/Products/Release/KuroPass.app"
  if [ ! -d "$mac_app" ] && [ -d "/Applications/KuroPass.app" ]; then
    mac_app="/Applications/KuroPass.app"
  fi
  if [ -d "$mac_app" ]; then
    local mac_zip="$DL_DIR/KuroPass-macos-arm64.zip"
    rm -f "$mac_zip"
    ditto -c -k --sequesterRsrc --keepParent "$mac_app" "$mac_zip"
    echo "    packaged: $mac_zip (from $mac_app)"
  fi

  local apk_src="$APP_DIR/build/app/outputs/flutter-apk/app-release.apk"
  if [ -f "$apk_src" ]; then
    cp -f "$apk_src" "$DL_DIR/KuroPass-android-arm64.apk"
    echo "    copied: $DL_DIR/KuroPass-android-arm64.apk"
  fi

  if [ "$DO_CHROME" -ne 1 ] && [ ! -f "$DL_DIR/KuroPass-chrome-mv3.zip" ]; then
    package_chrome_zip
  elif [ "$DO_CHROME" -ne 1 ]; then
    package_chrome_zip
  fi

  python3 - "$REPO_ROOT" "$DL_DIR" <<'PY'
import hashlib
import os
import re
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
dl_dir = Path(sys.argv[2])
web_dir = repo_root / "apps" / "kuropass_web"
checksums_path = dl_dir / "checksums.txt"

artifacts = [
    ("KuroPass-macos-arm64.zip", "macos", "dl.mac.meta1", "macOS:", "arm64"),
    ("KuroPass-android-arm64.apk", "android", "dl.and.meta1", "Android:", "arm64-v8a"),
    ("KuroPass-chrome-mv3.zip", "chrome", "dl.chr.meta1", "Chrome:", "MV3"),
]

old_hashes = {}
if checksums_path.exists():
    for line in checksums_path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) == 2:
            old_hashes[parts[1]] = parts[0]

def human_size(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.1f} MB"
    return f"{max(1, round(num_bytes / 1024))} KB"

meta = {}
lines = []
for filename, data_os, i18n_key, index_label, index_arch in artifacts:
    p = dl_dir / filename
    if not p.exists():
        if filename in old_hashes:
            lines.append(f"{old_hashes[filename]}  {filename}")
        continue
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    size_str = human_size(p.stat().st_size)
    meta[filename] = {
        "hash": digest,
        "hash10": digest[:10],
        "size": size_str,
        "old_hash": old_hashes.get(filename, ""),
        "data_os": data_os,
        "i18n_key": i18n_key,
        "index_label": index_label,
        "index_arch": index_arch,
    }
    lines.append(f"{digest}  {filename}")
    print(f"    {filename}: {size_str} | sha256={digest}")

checksums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

# 1. Update downloads.html
dl_html_path = web_dir / "downloads.html"
dl_html = dl_html_path.read_text(encoding="utf-8")

for filename, info in meta.items():
    h = info["hash"]
    sz = info["size"]
    data_os = info["data_os"]
    i18n_key = info["i18n_key"]

    card_re = re.compile(
        rf'(<article class="dl-card[^"]*" data-os="{re.escape(data_os)}">.*?</article>)',
        re.DOTALL,
    )
    def update_card(m: re.Match) -> str:
        block = m.group(1)
        prev_m = re.search(r'data-copy="([0-9a-f]{64})"', block)
        prev_hash = prev_m.group(1) if prev_m else info["old_hash"]

        block = re.sub(
            rf'(<span data-i18n="{re.escape(i18n_key)}">)Size: [^<]+(</span>)',
            rf'\g<1>Size: {sz}\2',
            block,
        )
        block = re.sub(
            r'title="[0-9a-f]{64}"',
            f'title="{h}"',
            block,
        )
        block = re.sub(
            r'SHA256: [0-9a-f]{64}',
            f'SHA256: {h}',
            block,
        )
        block = re.sub(
            r'data-copy="[0-9a-f]{64}"',
            f'data-copy="{h}"',
            block,
        )
        if prev_hash and prev_hash != h:
            href_re = re.compile(rf'(href="downloads/{re.escape(filename)})(?:\?v=(\d+))?(")')
            def bump_ver(hm: re.Match) -> str:
                ver = int(hm.group(2)) + 1 if hm.group(2) else 2
                return f'{hm.group(1)}?v={ver}{hm.group(3)}'
            block = href_re.sub(bump_ver, block, count=1)
        return block

    dl_html, card_count = card_re.subn(update_card, dl_html, count=1)
    if card_count != 1:
        raise RuntimeError(f"Expected 1 dl-card for data-os={data_os}, got {card_count}")

    row_re = re.compile(
        rf'(<tr[^>]*>\s*<td[^>]*><code>{re.escape(filename)}</code></td>\s*'
        rf'<td[^>]*>[^<]+</td>\s*<td[^>]*>)[^<]+(</td>\s*'
        rf'<td[^>]*><code>)[0-9a-f]{{64}}(</code></td>\s*</tr>)',
        re.DOTALL,
    )
    dl_html, row_count = row_re.subn(rf'\g<1>{sz}\g<2>{h}\g<3>', dl_html, count=1)
    if row_count != 1:
        raise RuntimeError(f"Expected 1 checksum row for {filename}, got {row_count}")

dl_html_path.write_text(dl_html, encoding="utf-8")

# 2. Update index.html
index_html_path = web_dir / "index.html"
index_html = index_html_path.read_text(encoding="utf-8")
for filename, info in meta.items():
    label = info["index_label"]
    arch = info["index_arch"]
    line_re = re.compile(rf'({re.escape(label)}\s+)[0-9a-f]{{10}}\.\.\.\s+\([^)]+\)')
    index_html, count = line_re.subn(
        rf'\g<1>{info["hash10"]}... ({info["size"]} {arch})',
        index_html,
        count=1,
    )
    if count != 1:
        raise RuntimeError(f"Expected 1 summary line for {label} in index.html, got {count}")
index_html_path.write_text(index_html, encoding="utf-8")

# 3. Update i18n.js
i18n_path = web_dir / "i18n.js"
i18n_js = i18n_path.read_text(encoding="utf-8")
for filename, info in meta.items():
    key = info["i18n_key"]
    sz = info["size"]
    i18n_js, en_count = re.subn(
        rf'("{re.escape(key)}":\s*")Size:\s*[^"]+(")',
        rf'\g<1>Size: {sz}\2',
        i18n_js,
    )
    i18n_js, zh_count = re.subn(
        rf'("{re.escape(key)}":\s*")体积：[^"]+(")',
        rf'\g<1>体积：{sz}\2',
        i18n_js,
    )
    if en_count != 1 or zh_count != 1:
        raise RuntimeError(f"Expected 1 EN & 1 ZH i18n entry for {key}, got {en_count}/{zh_count}")
i18n_path.write_text(i18n_js, encoding="utf-8")
PY

  STATUS_WEB="UPDATED (checksums.txt + downloads.html + index.html + i18n.js)"
}

run_rust
run_macos
run_ios
run_android
run_chrome
run_web_downloads

echo ""
echo "==> KuroPass sync summary"
echo "    rust         : $STATUS_RUST"
echo "    macos        : $STATUS_MACOS"
echo "    ios          : $STATUS_IOS"
echo "    android      : $STATUS_ANDROID"
echo "    chrome       : $STATUS_CHROME"
echo "    web-downloads: $STATUS_WEB"
