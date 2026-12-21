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

NDK_DIR="${ANDROID_NDK_HOME:-}"
if [ -z "$NDK_DIR" ] && [ -d "$HOME/Library/Android/sdk/ndk" ]; then
  NDK_DIR="$(ls -d "$HOME/Library/Android/sdk/ndk/"* | sort -V | tail -n 1)"
fi
if [ -z "$NDK_DIR" ]; then
  echo "Android NDK not found. Install NDK via Android Studio SDK Manager or set ANDROID_NDK_HOME." >&2
  exit 1
fi

NDK_BIN="$(ls -d "$NDK_DIR/toolchains/llvm/prebuilt/"*"/bin" | head -n 1)"
export CC_aarch64_linux_android="$NDK_BIN/aarch64-linux-android24-clang"
export CXX_aarch64_linux_android="$NDK_BIN/aarch64-linux-android24-clang++"
export AR_aarch64_linux_android="$NDK_BIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK_BIN/aarch64-linux-android24-clang"

cd "$REPO_ROOT"
rustup target add aarch64-linux-android
cargo build --release -p veyl-ffi --target aarch64-linux-android

mkdir -p "$APP_DIR/android/app/src/main/jniLibs/arm64-v8a"
cp -f target/aarch64-linux-android/release/libveyl_ffi.so \
  "$APP_DIR/android/app/src/main/jniLibs/arm64-v8a/libveyl_ffi.so"

cd "$APP_DIR"
flutter pub get
flutter build apk --release --target-platform android-arm64
echo "APK built at: $APP_DIR/build/app/outputs/flutter-apk/app-release.apk"
