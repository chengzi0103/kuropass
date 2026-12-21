#!/usr/bin/env bash
set -euo pipefail

BUNDLE_DIR="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"
APP_DIR="$PREFIX/share/kuropass-desktop"
BIN_DIR="$PREFIX/bin"
APPS_DIR="$PREFIX/share/applications"
ICON_DIR="$PREFIX/share/icons/hicolor/256x256/apps"
XDG_DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}"

mkdir -p "$APP_DIR" "$BIN_DIR" "$APPS_DIR" "$ICON_DIR"
rm -rf "$APP_DIR.new"
mkdir -p "$APP_DIR.new"
cp -a "$BUNDLE_DIR/kuropass-gui" "$APP_DIR.new/kuropass-gui"
cp -a "$BUNDLE_DIR/lib" "$APP_DIR.new/lib"
cp -a "$BUNDLE_DIR/data" "$APP_DIR.new/data"
[ -f "$BUNDLE_DIR/kuropass.png" ] && cp -f "$BUNDLE_DIR/kuropass.png" "$APP_DIR.new/kuropass.png"
chmod +x "$APP_DIR.new/kuropass-gui"

rm -rf "$APP_DIR"
mv "$APP_DIR.new" "$APP_DIR"
ln -sfn "$APP_DIR/kuropass-gui" "$BIN_DIR/kuropass-gui"

if [ -f "$BUNDLE_DIR/kuropass.png" ]; then
  cp -f "$BUNDLE_DIR/kuropass.png" "$ICON_DIR/kuropass.png"
fi

if [ -f "$BUNDLE_DIR/kuropass.desktop" ]; then
  EXEC_PATH="$APP_DIR/kuropass-gui"
  DESKTOP_DST="$APPS_DIR/kuropass.desktop"
  sed "s|@EXEC_PATH@|$EXEC_PATH|g" "$BUNDLE_DIR/kuropass.desktop" > "$DESKTOP_DST"
  if [ "$APPS_DIR" != "$XDG_DATA_DIR/applications" ]; then
    mkdir -p "$XDG_DATA_DIR/applications"
    cp -f "$DESKTOP_DST" "$XDG_DATA_DIR/applications/kuropass.desktop"
  fi
  if command -v xdg-mime >/dev/null 2>&1; then
    xdg-mime default kuropass.desktop x-scheme-handler/kuropass || true
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
    [ "$APPS_DIR" != "$XDG_DATA_DIR/applications" ] && \
      update-desktop-database "$XDG_DATA_DIR/applications" >/dev/null 2>&1 || true
  fi
fi

echo "Installed KuroPass Desktop:"
echo "  Binary  : $BIN_DIR/kuropass-gui -> $APP_DIR/kuropass-gui"
echo "  Desktop : $APPS_DIR/kuropass.desktop (kuropass:// handler)"
echo "  Data dir: $XDG_DATA_DIR/kuropass/kuropass.db"
