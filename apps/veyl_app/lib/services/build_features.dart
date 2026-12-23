const String kCurrentAppVersion = '1.0.0';
const String kAppBundleId = 'com.kuropass.app';

/// Compile-time distribution mode. Store distributions pass
/// `--dart-define=KUROPASS_STORE_BUILD=true` so Dart AOT tree-shaking removes
/// self-updater, external downloads, `~/.ssh` scanning, and `screencapture`
/// completely from the compiled binary.
const bool kStoreDistribution =
    bool.fromEnvironment('KUROPASS_STORE_BUILD', defaultValue: false);

const bool kEnableSelfUpdate = !kStoreDistribution;
const bool kEnableLocalSshImport = !kStoreDistribution;
const bool kEnableScreenSnip = !kStoreDistribution;
const bool kEnableEmbeddedDaemon = !kStoreDistribution;
