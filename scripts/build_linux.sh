#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" != "Linux" ]; then
  echo "Error: scripts/build_linux.sh must run on Linux (got $(uname -s)). Use docker/Dockerfile.linux-build on macOS." >&2
  exit 1
fi

SKIP_PACKAGE=0
PREBUILT_FFI=""
while [ $# -gt 0 ]; do
  case "$1" in
    --skip-package)
      SKIP_PACKAGE=1
      shift
      ;;
    --prebuilt-ffi)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        echo "Error: --prebuilt-ffi requires a path to libveyl_ffi.so" >&2
        exit 2
      fi
      PREBUILT_FFI="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      echo "Usage: scripts/build_linux.sh [--skip-package] [--prebuilt-ffi <path/to/libveyl_ffi.so>]" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$REPO_ROOT/apps/veyl_app"
DL_DIR="$REPO_ROOT/apps/kuropass_web/downloads"
ARCH="$(uname -m)"

if ! command -v cargo >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/cargo" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi

cd "$REPO_ROOT"
if [ -n "$PREBUILT_FFI" ]; then
  if [ ! -f "$PREBUILT_FFI" ]; then
    echo "Error: prebuilt FFI library not found at $PREBUILT_FFI" >&2
    exit 1
  fi
  FFI_SO="$PREBUILT_FFI"
else
  cargo build --release -p veyl-ffi
  FFI_SO="$REPO_ROOT/target/release/libveyl_ffi.so"
fi
cp -f "$FFI_SO" "$APP_DIR/linux/libveyl_ffi.so"

cd "$APP_DIR"
flutter config --enable-linux-desktop >/dev/null 2>&1 || true
flutter pub get
flutter build linux --release

BUNDLE_DIR=""
for cand in "$APP_DIR"/build/linux/*/release/bundle; do
  if [ -d "$cand" ] && [ -x "$cand/kuropass-gui" ]; then
    BUNDLE_DIR="$cand"
    break
  fi
done
if [ -z "$BUNDLE_DIR" ]; then
  echo "Error: Could not find built Linux Flutter bundle under $APP_DIR/build/linux/*/release/bundle" >&2
  exit 1
fi

mkdir -p "$BUNDLE_DIR/lib"
cp -f "$FFI_SO" "$BUNDLE_DIR/lib/libveyl_ffi.so"
echo "Linux desktop bundle built at: $BUNDLE_DIR"

if [ "$SKIP_PACKAGE" -eq 1 ]; then
  exit 0
fi

PKG_NAME="KuroPass-linux-${ARCH}"
STAGE_PARENT="$(mktemp -d)"
STAGE_DIR="$STAGE_PARENT/$PKG_NAME"
cleanup() {
  rm -rf "$STAGE_PARENT"
}
trap cleanup EXIT

mkdir -p "$STAGE_DIR" "$DL_DIR"
cp -a "$BUNDLE_DIR/." "$STAGE_DIR/"
cp -f "$APP_DIR/linux/packaging/kuropass.desktop" "$STAGE_DIR/kuropass.desktop"
cp -f "$APP_DIR/linux/packaging/install.sh" "$STAGE_DIR/install.sh"
chmod +x "$STAGE_DIR/install.sh" "$STAGE_DIR/kuropass-gui"

ICON_SRC="$APP_DIR/macos/Runner/Assets.xcassets/AppIcon.appiconset/app_icon_256.png"
if [ -f "$ICON_SRC" ]; then
  cp -f "$ICON_SRC" "$STAGE_DIR/kuropass.png"
fi

cat > "$STAGE_DIR/README.txt" <<'EOF'
KuroPass Desktop (Linux)

Quick run (portable):
  ./kuropass-gui

Desktop integration + kuropass:// deep-link install:
  ./install.sh                  # installs to ~/.local/share/kuropass-desktop
  PREFIX=/usr/local ./install.sh

Runtime requirements on Ubuntu/Debian:
  sudo apt-get install -y libgtk-3-0 libsecret-1-0 libjsoncpp25
EOF

OUT_TAR="$DL_DIR/${PKG_NAME}.tar.gz"
tar -C "$STAGE_PARENT" -czf "$OUT_TAR.new" "$PKG_NAME"
mv -f "$OUT_TAR.new" "$OUT_TAR"
sha256sum "$OUT_TAR"
echo "Linux desktop tarball packaged at: $OUT_TAR"
