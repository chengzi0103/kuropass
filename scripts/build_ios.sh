#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$REPO_ROOT/apps/veyl_app"

if ! command -v cargo >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/cargo" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi
if ! command -v flutter >/dev/null 2>&1 && [ -x "$HOME/Soft/flutter/bin/flutter" ]; then
  export PATH="$HOME/Soft/flutter/bin:$PATH"
fi

cd "$REPO_ROOT"
cargo build --release -p veyl-ffi --target aarch64-apple-ios
cargo build --release -p veyl-ffi --target aarch64-apple-ios-sim

mkdir -p "$APP_DIR/ios/veyl_ffi_pod/VeylFfi.xcframework/ios-arm64" \
         "$APP_DIR/ios/veyl_ffi_pod/VeylFfi.xcframework/ios-arm64-simulator"
cp -f target/aarch64-apple-ios/release/libveyl_ffi.a \
  "$APP_DIR/ios/veyl_ffi_pod/VeylFfi.xcframework/ios-arm64/libveyl_ffi.a"
cp -f target/aarch64-apple-ios-sim/release/libveyl_ffi.a \
  "$APP_DIR/ios/veyl_ffi_pod/VeylFfi.xcframework/ios-arm64-simulator/libveyl_ffi.a"

cd "$APP_DIR"
flutter pub get
flutter build ios --release "$@"
echo "iOS app built at: $APP_DIR/build/ios/iphoneos/Runner.app"
