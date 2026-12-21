import 'dart:io';

/// Set at build time via `--dart-define=KUROPASS_APP_STORE=true` for iOS App Store
/// and sandboxed Mac App Store submissions.
const bool kAppStoreBuildFlag =
    bool.fromEnvironment('KUROPASS_APP_STORE', defaultValue: false);

/// True on iOS (always distributed via App Store / TestFlight) or any build
/// explicitly compiled with `KUROPASS_APP_STORE=true`.
bool get kIsAppStoreRuntime => kAppStoreBuildFlag || Platform.isIOS;

/// True only for sandboxed Mac App Store builds (direct macOS ZIP builds keep
/// `$HOME/.kuropass`, `~/.ssh` import, and `screencapture` QR snip).
bool get kIsSandboxedMacAppStore => kAppStoreBuildFlag && Platform.isMacOS;

/// Unified Apple App Store Bundle Identifier for both iOS and macOS.
const String kAppBundleId = 'com.kuropass.app';
