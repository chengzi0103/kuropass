#!/usr/bin/env bash
set -euo pipefail

PACKAGE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --package)
      PACKAGE=1
      shift
      ;;
    *)
      echo "Unknown option: $1" >&2
      echo "Usage: scripts/build_macos.sh [--package]" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$REPO_ROOT/apps/veyl_app"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/apps/kuropass_web/downloads}"

if ! command -v cargo >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/cargo" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi
if ! command -v flutter >/dev/null 2>&1 && [ -x "$HOME/Soft/flutter/bin/flutter" ]; then
  export PATH="$HOME/Soft/flutter/bin:$PATH"
fi

cd "$REPO_ROOT"
cargo build --release -p veyl-ffi
cp -f target/release/libveyl_ffi.dylib "$APP_DIR/macos/veyl_ffi_pod/libveyl_ffi.dylib"

cd "$APP_DIR"
flutter pub get
flutter build macos --release

APP_PATH="$APP_DIR/build/macos/Build/Products/Release/KuroPass.app"
mkdir -p "$APP_PATH/Contents/Frameworks"
cp -f "$REPO_ROOT/target/release/libveyl_ffi.dylib" "$APP_PATH/Contents/Frameworks/libveyl_ffi.dylib"
install_name_tool -id "@rpath/libveyl_ffi.dylib" "$APP_PATH/Contents/Frameworks/libveyl_ffi.dylib"
codesign --force --sign - "$APP_PATH/Contents/Frameworks/libveyl_ffi.dylib"
codesign --force --sign - --entitlements "$APP_DIR/macos/Runner/Release.entitlements" "$APP_PATH"
codesign --verify --deep --strict "$APP_PATH"
echo "macOS app built & signed at: $APP_PATH"

if [ "$PACKAGE" -eq 1 ]; then
  mkdir -p "$OUT_DIR"
  OUT_ZIP="$OUT_DIR/KuroPass-macos-arm64.zip"
  ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$OUT_ZIP.new"
  mv -f "$OUT_ZIP.new" "$OUT_ZIP"
  shasum -a 256 "$OUT_ZIP"
  echo "macOS app zip packaged at: $OUT_ZIP"
fi
