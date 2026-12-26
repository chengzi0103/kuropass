#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$REPO_ROOT/apps/veyl_app"
MODE="${1:---verify-build}"
BUILD_NUMBER="${KUROPASS_BUILD_NUMBER:-4}"

if ! command -v cargo >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/cargo" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi
if ! command -v flutter >/dev/null 2>&1 && [ -x "$HOME/Soft/flutter/bin/flutter" ]; then
  export PATH="$HOME/Soft/flutter/bin:$PATH"
fi

build_ios_ffi() {
  echo "==> Building Rust FFI for iOS (arm64 + arm64-sim, --no-default-features)"
  cd "$REPO_ROOT"
  cargo build --release -p veyl-ffi --no-default-features --target aarch64-apple-ios
  cargo build --release -p veyl-ffi --no-default-features --target aarch64-apple-ios-sim
  mkdir -p "$APP_DIR/ios/veyl_ffi_pod/VeylFfi.xcframework/ios-arm64" \
           "$APP_DIR/ios/veyl_ffi_pod/VeylFfi.xcframework/ios-arm64-simulator"
  cp -f target/aarch64-apple-ios/release/libveyl_ffi.a \
    "$APP_DIR/ios/veyl_ffi_pod/VeylFfi.xcframework/ios-arm64/libveyl_ffi.a"
  cp -f target/aarch64-apple-ios-sim/release/libveyl_ffi.a \
    "$APP_DIR/ios/veyl_ffi_pod/VeylFfi.xcframework/ios-arm64-simulator/libveyl_ffi.a"
}

build_macos_ffi() {
  echo "==> Building Rust FFI for macOS (arm64, --no-default-features)"
  cd "$REPO_ROOT"
  cargo build --release -p veyl-ffi --no-default-features
  cp -f target/release/libveyl_ffi.dylib "$APP_DIR/macos/veyl_ffi_pod/libveyl_ffi.dylib"
}

audit_binary_strings() {
  local label="$1"
  shift
  local forbidden=(
    "UpdateService"
    "latest.json"
    "downloads.html"
    "kuropass update"
    "account.html#billing"
    "app_store_updates_note"
    "KUROPASS_APP_STORE"
    "screencapture"
    "preview_local_ssh"
    "import_local_ssh"
  )
  local found=0
  for bin in "$@"; do
    test -f "$bin"
    echo "==> Auditing binary strings ($label): $bin"
    local dump
    dump="$(strings "$bin")"
    for token in "${forbidden[@]}"; do
      if printf '%s\n' "$dump" | grep -F -q -- "$token"; then
        echo "ERROR: Forbidden token '$token' found in $bin" >&2
        found=1
      fi
    done
  done
  if [ "$found" -ne 0 ]; then
    echo "BINARY_COMPLIANCE_GATE_FAILED ($label)" >&2
    exit 1
  fi
  echo "    Binary compliance gate ($label): OK (0 forbidden tokens)"
}

verify_bundle() {
  local ios_app="$APP_DIR/build/ios/iphoneos/Runner.app"
  local mac_app="$APP_DIR/build/macos/Build/Products/Release/KuroPass.app"

  echo "==> Verifying iOS App Store bundle: $ios_app"
  test -d "$ios_app"
  test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$ios_app/Info.plist")" = "com.kuropass.app"
  test "$(/usr/libexec/PlistBuddy -c 'Print :ITSAppUsesNonExemptEncryption' "$ios_app/Info.plist")" = "false"
  test -f "$ios_app/PrivacyInfo.xcprivacy"
  plutil -lint "$ios_app/Info.plist" "$ios_app/PrivacyInfo.xcprivacy"

  echo "==> Verifying macOS App Store sandboxed bundle: $mac_app"
  test -d "$mac_app"
  test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$mac_app/Contents/Info.plist")" = "com.kuropass.app"
  test "$(/usr/libexec/PlistBuddy -c 'Print :ITSAppUsesNonExemptEncryption' "$mac_app/Contents/Info.plist")" = "false"
  test "$(/usr/libexec/PlistBuddy -c 'Print :LSApplicationCategoryType' "$mac_app/Contents/Info.plist")" = "public.app-category.utilities"
  test -f "$mac_app/Contents/Resources/PrivacyInfo.xcprivacy"
  plutil -lint "$mac_app/Contents/Info.plist" "$mac_app/Contents/Resources/PrivacyInfo.xcprivacy"

  local dylib="$mac_app/Contents/Frameworks/libveyl_ffi.dylib"
  test -f "$dylib"
  local dylib_id
  dylib_id="$(otool -D "$dylib" | tail -n 1 | xargs)"
  echo "    macOS libveyl_ffi.dylib install_name: $dylib_id"
  test "$dylib_id" = "@rpath/libveyl_ffi.dylib"

  codesign --verify --deep --strict "$mac_app"
  echo "    macOS codesign --verify --deep --strict: OK"

  local ent_plist
  ent_plist="$(codesign -d --entitlements - --xml "$mac_app" 2>/dev/null)"
  echo "$ent_plist" | grep -q "com.apple.security.app-sandbox"
  python3 -c '
import plistlib, sys
data = plistlib.loads(sys.stdin.buffer.read())
assert data.get("com.apple.security.app-sandbox") is True, f"app-sandbox not true: {data}"
assert data.get("com.apple.security.network.client") is True, f"network.client not true: {data}"
assert data.get("com.apple.security.files.user-selected.read-write") is True, f"user-selected rw not true: {data}"
assert data.get("com.apple.security.device.camera") is True, f"device.camera not true: {data}"
assert "com.apple.security.network.server" not in data, f"unexpected network.server: {data}"
print("    macOS sandbox entitlements verified:", sorted(data.keys()))
' <<< "$ent_plist"

  audit_binary_strings "iOS" \
    "$ios_app/Frameworks/App.framework/App" \
    "$ios_app/Runner"
  audit_binary_strings "macOS" \
    "$mac_app/Contents/Frameworks/App.framework/App" \
    "$dylib"

  echo "APP_STORE_VERIFY_ALL_PASS"
}

case "$MODE" in
  --verify-build)
    build_ios_ffi
    build_macos_ffi
    cd "$APP_DIR"
    flutter pub get
    echo "==> Building unsigned iOS Release .app (KUROPASS_STORE_BUILD=true, Build ${BUILD_NUMBER})"
    flutter build ios --release --no-codesign --build-number="$BUILD_NUMBER" --dart-define=KUROPASS_STORE_BUILD=true
    echo "==> Configuring macOS App Store Release build (KUROPASS_STORE_BUILD=true, Build ${BUILD_NUMBER})"
    flutter build macos --release --config-only --build-number="$BUILD_NUMBER" --dart-define=KUROPASS_STORE_BUILD=true
    echo "==> Building sandboxed macOS Release .app (AppStore.entitlements, ad-hoc verify)"
    xcodebuild \
      -workspace macos/Runner.xcworkspace \
      -scheme Runner \
      -configuration Release \
      -derivedDataPath "$APP_DIR/build/macos" \
      CODE_SIGN_IDENTITY="-" \
      CODE_SIGNING_ALLOWED=YES \
      CODE_SIGN_STYLE=Manual \
      DEVELOPMENT_TEAM="" \
      PROVISIONING_PROFILE_SPECIFIER="" \
      FLUTTER_BUILD_NUMBER="$BUILD_NUMBER" \
      KUROPASS_MACOS_ENTITLEMENTS=Runner/AppStore.entitlements \
      build
    verify_bundle
    ;;
  --archive-ios)
    build_ios_ffi
    cd "$APP_DIR"
    flutter pub get
    echo "==> Building signed iOS IPA for App Store Connect (com.kuropass.app, Build ${BUILD_NUMBER})"
    flutter build ipa --release --build-number="$BUILD_NUMBER" --dart-define=KUROPASS_STORE_BUILD=true
    audit_binary_strings "iOS-archive" \
      "$APP_DIR/build/ios/archive/Runner.xcarchive/Products/Applications/Runner.app/Frameworks/App.framework/App" \
      "$APP_DIR/build/ios/archive/Runner.xcarchive/Products/Applications/Runner.app/Runner"
    echo "iOS IPA & Archive ready under: $APP_DIR/build/ios/archive/Runner.xcarchive"
    ;;
  --archive-macos)
    build_macos_ffi
    cd "$APP_DIR"
    flutter pub get
    echo "==> Preparing macOS App Store Archive (com.kuropass.app, Team J374W8U78M, Build ${BUILD_NUMBER})"
    flutter build macos --release --config-only --build-number="$BUILD_NUMBER" --dart-define=KUROPASS_STORE_BUILD=true
    ARCHIVE_PATH="$APP_DIR/build/macos/archive/KuroPass.xcarchive"
    mkdir -p "$(dirname "$ARCHIVE_PATH")"
    xcodebuild \
      -workspace macos/Runner.xcworkspace \
      -scheme Runner \
      -configuration Release \
      -archivePath "$ARCHIVE_PATH" \
      -allowProvisioningUpdates \
      archive \
      DEVELOPMENT_TEAM=J374W8U78M \
      CODE_SIGN_STYLE=Automatic \
      CODE_SIGN_IDENTITY="Apple Development" \
      FLUTTER_BUILD_NUMBER="$BUILD_NUMBER" \
      KUROPASS_MACOS_ENTITLEMENTS=Runner/AppStore.entitlements
    audit_binary_strings "macOS-archive" \
      "$ARCHIVE_PATH/Products/Applications/KuroPass.app/Contents/Frameworks/App.framework/App" \
      "$ARCHIVE_PATH/Products/Applications/KuroPass.app/Contents/Frameworks/libveyl_ffi.dylib"
    echo "macOS Archive ready at: $ARCHIVE_PATH"
    echo "Open in Xcode Organizer (open \"$ARCHIVE_PATH\") to distribute to Mac App Store."
    ;;
  *)
    echo "Usage: scripts/build_app_store.sh [--verify-build|--archive-ios|--archive-macos]" >&2
    exit 2
    ;;
esac
