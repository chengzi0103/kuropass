import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:http/http.dart' as http;
import 'package:path_provider/path_provider.dart';

import '../ffi/veyl_bridge.dart';
import '../models/vault_models.dart';
import '../services/biometric_auth_service.dart';
import '../services/build_features.dart';
import '../services/deep_link_service.dart';
import '../services/share_link_parser.dart';
import '../services/update_service.dart';

const String kDefaultRelayUrl = 'https://sync.kuropass.com';

class VaultController extends ChangeNotifier {
  static const Duration kDefaultAutoSyncInterval = Duration(seconds: 30);

  VeylBackend? _backend;
  final VeylBackend? _injectedBackend;
  final BiometricAuthService _biometricAuth;
  final DeepLinkService _deepLinkService;
  final bool _ownsDeepLinkService;
  final http.Client _httpClient;
  final bool _ownsHttpClient;
  final Duration _autoSyncInterval;
  final bool _autoManageEmbeddedDaemon;
  final bool _enableAutoSync;
  final Future<PickedLocalFile?> Function()? filePickerOverride;
  final Future<String?> Function(String suggestedName)? savePathOverride;
  late final UpdateService? _updateService;
  final bool _enableAutoUpdateCheck;
  bool _disposed = false;

  VaultStatus status = const VaultStatus(initialized: false, unlocked: false, dbPath: '');
  BiometricCapability biometricCapability = const BiometricCapability(
    supported: false,
    enrolled: false,
    kind: BiometricKind.none,
  );
  bool biometricEnabled = false;
  bool? _prefBiometricEnabled;
  List<ItemSummary> items = [];
  Map<String, dynamic>? selectedItemPayload;
  String? selectedItemId;
  StorageUsage storageUsage = const StorageUsage();

  List<GeneratorDraft> drafts = [];
  List<TotpItemEntry> totpItems = [];
  List<Map<String, dynamic>> directShareInbox = [];
  bool loadingInbox = false;
  SyncStatusInfo syncStatus = const SyncStatusInfo();
  bool syncing = false;
  String? syncError;
  String? _cachedShareLimitsKey;
  Map<String, dynamic>? _cachedShareLimits;

  DaemonHealth daemonHealth = const DaemonHealth(online: false);
  List<ApprovalChallenge> pendingApprovals = [];
  List<RemoteUnlockChallenge> pendingUnlockChallenges = [];
  List<LanDiscoveredDevice> discoveredLanDevices = [];
  bool discoveringLan = false;
  RemoteUnlockChallenge? activeRemoteUnlockChallenge;
  String? activeRemoteUnlockLanUrl;
  String? activeRemoteUnlockQrUri;
  bool requestingRemoteUnlock = false;
  bool enableLanDaemon = true;
  String embeddedDaemonMode = 'stopped';
  String? embeddedDaemonError;

  String daemonUrl = 'http://127.0.0.1:4789';
  String? newlyCreatedRecoveryCode;
  String? lastError;
  String? toastMessage;
  bool busy = false;
  String activeQuery = '';
  String? activeKindFilter;

  Timer? _daemonTimer;
  Timer? _remoteUnlockPollTimer;
  Timer? _lockedLanWatchTimer;
  Timer? _autoSyncTimer;
  Timer? _clipboardTimer;
  StreamSubscription<String>? _deepLinkSub;
  String? pendingShareInput;
  DateTime? _lastTakeoverAttemptAt;
  int _lastSeenReloadSeq = 0;
  String? _lastCopiedValue;
  bool _appInForeground = true;
  bool _hasPublishedPubkeyThisSession = false;
  bool autoSyncEnabled = true;
  DateTime? lastAutoSyncAt;

  UpdateReleaseInfo? updateInfo;
  bool checkingUpdate = false;
  bool updateBannerDismissed = false;
  String? updateError;

  String get currentAppVersion => kEnableSelfUpdate
      ? (_updateService?.currentVersion ?? kCurrentAppVersion)
      : kCurrentAppVersion;
  bool get hasAvailableUpdate =>
      kEnableSelfUpdate &&
      updateInfo?.hasUpdate == true &&
      !updateBannerDismissed;

  Duration get autoSyncInterval => _autoSyncInterval;
  bool get isAutoSyncActive => _autoSyncTimer?.isActive ?? false;

  static bool get _isDesktopPlatform =>
      Platform.isMacOS || Platform.isWindows || Platform.isLinux;

  VaultController({
    VeylBackend? backend,
    BiometricAuthService? biometricAuth,
    DeepLinkService? deepLinkService,
    String? initialDeepLink,
    http.Client? httpClient,
    Duration autoSyncInterval = kDefaultAutoSyncInterval,
    bool? enableEmbeddedDaemon,
    bool? enableAutoSync,
    this.filePickerOverride,
    this.savePathOverride,
    UpdateService? updateService,
    bool? enableAutoUpdateCheck,
  })  : _injectedBackend = backend,
        _biometricAuth = biometricAuth ??
            (backend != null
                ? FakeBiometricAuthService(supported: false)
                : LocalBiometricAuthService()),
        _deepLinkService = deepLinkService ??
            DeepLinkService(
              initialLinkOverride: initialDeepLink,
              disablePlatformChannel: backend != null,
            ),
        _ownsDeepLinkService = deepLinkService == null,
        _httpClient = httpClient ?? http.Client(),
        _ownsHttpClient = httpClient == null,
        _autoSyncInterval = autoSyncInterval,
        _autoManageEmbeddedDaemon = enableEmbeddedDaemon ??
            (kEnableEmbeddedDaemon && backend == null && _isDesktopPlatform),
        _enableAutoSync = enableAutoSync ?? (backend == null),
        _enableAutoUpdateCheck =
            kEnableSelfUpdate && (enableAutoUpdateCheck ?? (backend == null)) {
    _updateService = kEnableSelfUpdate
        ? (updateService ?? UpdateService(httpClient: _httpClient))
        : null;
  }

  bool get canUseBiometricUnlock =>
      biometricCapability.supported && biometricEnabled && status.initialized;

  Future<void> initialize() async {
    busy = true;
    notifyListeners();
    try {
      if (_injectedBackend != null) {
        _backend = _injectedBackend;
        await _loadPrefs();
      } else {
        final dbPath = await _resolveDbPath();
        await _loadPrefs();
        _backend = FfiVeylBackend(dbPath);
      }
      await refreshBiometricState();
      await refreshStatus();
      if (_autoManageEmbeddedDaemon &&
          enableLanDaemon &&
          status.initialized &&
          !status.unlocked) {
        unawaited(_startLockedLanUnlockStandby());
      }
      final initialLink = await _deepLinkService.init();
      if (initialLink != null && initialLink.isNotEmpty) {
        handleIncomingDeepLink(initialLink);
      }
      _deepLinkSub = _deepLinkService.links.listen(handleIncomingDeepLink);
      if (kEnableSelfUpdate && _enableAutoUpdateCheck) {
        unawaited(checkForUpdates(silent: true));
      }
    } catch (e) {
      lastError = e.toString();
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<void> refreshBiometricState() async {
    try {
      biometricCapability = await _biometricAuth.checkCapability();
      if (!biometricCapability.supported) {
        biometricEnabled = false;
        return;
      }
      // On non-Store macOS builds (legacy login keychain), avoid touching Keychain
      // during startup so opening the app never triggers a macOS Keychain password prompt.
      if (Platform.isMacOS && !kStoreDistribution && _injectedBackend == null) {
        biometricEnabled = _prefBiometricEnabled ?? false;
        return;
      }
      if (_prefBiometricEnabled == false) {
        biometricEnabled = false;
        return;
      }
      final bundle = await _biometricAuth.readUnlockBundle();
      biometricEnabled = bundle != null;
    } catch (_) {
      biometricEnabled = false;
    }
  }

  Future<bool> enableBiometricUnlock({bool skipPrompt = false}) async {
    final b = _backend;
    if (b == null || !status.unlocked) return false;
    biometricCapability = await _biometricAuth.checkCapability();
    if (!biometricCapability.supported) {
      lastError = '当前设备未配置 Face ID / Touch ID 生物识别';
      notifyListeners();
      return false;
    }
    if (!skipPrompt) {
      final ok = await _biometricAuth.authenticate(
        reason: '验证${biometricCapability.displayLabel}以开启快速解锁 KuroPass',
      );
      if (!ok) {
        return false;
      }
    }
    try {
      final bundle = await b.call('export_biometric_key');
      await _biometricAuth.writeUnlockBundle(bundle);
      _prefBiometricEnabled = true;
      biometricEnabled = true;
      await _savePrefs();
      showToast('已开启${biometricCapability.displayLabel}快速登录');
      notifyListeners();
      return true;
    } catch (e) {
      lastError = '写入系统 Keychain 失败，无法保存生物识别凭据: ${_friendlyError(e)}';
      notifyListeners();
      return false;
    }
  }

  Future<void> disableBiometricUnlock({bool silent = false}) async {
    await _biometricAuth.deleteUnlockBundle();
    _prefBiometricEnabled = false;
    biometricEnabled = false;
    await _savePrefs();
    if (!silent) {
      showToast('已关闭生物识别快速登录');
    }
    notifyListeners();
  }

  Future<void> _refreshBiometricBundleIfEnabled() async {
    if (!biometricEnabled || _backend == null || !status.unlocked) return;
    try {
      final bundle = await _backend!.call('export_biometric_key');
      await _biometricAuth.writeUnlockBundle(bundle);
    } catch (_) {}
  }

  Future<bool> unlockWithBiometrics() async {
    final b = _backend;
    if (b == null || busy) return false;
    busy = true;
    lastError = null;
    notifyListeners();
    try {
      biometricCapability = await _biometricAuth.checkCapability();
      if (!biometricCapability.supported) {
        throw Exception('当前设备不支持或未录入生物识别');
      }
      // Verify Touch ID / Face ID first before touching Keychain.
      final authed = await _biometricAuth.authenticate(
        reason: '使用${biometricCapability.displayLabel}解锁 KuroPass 密钥库',
      );
      if (!authed) {
        return false;
      }
      final bundle = await _biometricAuth.readUnlockBundle();
      if (bundle == null) {
        _prefBiometricEnabled = false;
        biometricEnabled = false;
        await _savePrefs();
        throw Exception('尚未在本机激活生物识别解锁，请先用主密码解锁一次');
      }
      try {
        await b.call('unlock_biometric', {
          'auk_b64': bundle['auk_b64'],
          'server_auth_key_b64': bundle['server_auth_key_b64'],
          if (bundle['keyset_version'] != null)
            'keyset_version': bundle['keyset_version'],
        });
      } catch (_) {
        await _biometricAuth.deleteUnlockBundle();
        _prefBiometricEnabled = false;
        biometricEnabled = false;
        await _savePrefs();
        throw Exception('主密码或安全模式已变更，请使用主密码重新解锁以刷新生物识别');
      }
      await refreshStatus();
      await _onVaultUnlocked();
      return true;
    } catch (e) {
      lastError = e.toString().replaceFirst('Exception: ', '');
      return false;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<Directory> _resolveStorageDir() async {
    Directory? dir;
    if (Platform.isMacOS && !kStoreDistribution) {
      final home = Platform.environment['HOME'];
      if (home != null && home.isNotEmpty) {
        dir = Directory('$home/.kuropass');
      }
    } else if (Platform.isIOS) {
      final home = Platform.environment['HOME'];
      if (home != null && home.isNotEmpty) {
        dir = Directory('$home/Library/Application Support');
      }
    } else if (Platform.isLinux) {
      final xdg = Platform.environment['XDG_DATA_HOME'];
      if (xdg != null && xdg.trim().isNotEmpty) {
        dir = Directory('${xdg.trim()}/kuropass');
      } else {
        final home = Platform.environment['HOME'];
        if (home != null && home.isNotEmpty) {
          dir = Directory('$home/.local/share/kuropass');
        }
      }
    } else if (Platform.isWindows) {
      final appdata = Platform.environment['APPDATA'];
      if (appdata != null && appdata.isNotEmpty) {
        dir = Directory('$appdata${Platform.pathSeparator}KuroPass');
      }
    }
    dir ??= await getApplicationSupportDirectory();
    if (!dir.existsSync()) {
      dir.createSync(recursive: true);
    }
    return dir;
  }

  Future<String> _resolveDbPath() async {
    final dir = await _resolveStorageDir();
    return '${dir.path}${Platform.pathSeparator}kuropass.db';
  }

  Future<File> _prefsFile() async {
    final dir = await _resolveStorageDir();
    return File('${dir.path}${Platform.pathSeparator}kuropass_prefs.json');
  }

  Future<void> _loadPrefs() async {
    try {
      if (_injectedBackend != null) return;
      final f = await _prefsFile();
      if (!f.existsSync()) return;
      final j = jsonDecode(f.readAsStringSync()) as Map<String, dynamic>;
      if (j['daemon_url'] is String && (j['daemon_url'] as String).isNotEmpty) {
        daemonUrl = j['daemon_url'] as String;
      }
      if (j['biometric_enabled'] is bool) {
        _prefBiometricEnabled = j['biometric_enabled'] as bool;
      }
      if (j['enable_lan_daemon'] is bool) {
        enableLanDaemon = j['enable_lan_daemon'] as bool;
      }
      if (j.containsKey('saved_secret_key')) {
        await _savePrefs();
      }
    } catch (_) {}
  }

  Future<void> _savePrefs() async {
    if (_injectedBackend != null) return;
    try {
      final f = await _prefsFile();
      final payload = <String, dynamic>{
        'daemon_url': daemonUrl,
        'enable_lan_daemon': enableLanDaemon,
      };
      if (_prefBiometricEnabled != null) {
        payload['biometric_enabled'] = _prefBiometricEnabled;
      }
      await f.writeAsString(jsonEncode(payload));
    } catch (_) {}
  }

  Future<void> setEnableLanDaemon(bool enabled) async {
    enableLanDaemon = enabled;
    await _savePrefs();
    notifyListeners();
    if (_autoManageEmbeddedDaemon) {
      if (status.unlocked) {
        await ensureEmbeddedDaemonStarted(silent: false);
      } else if (enabled && status.initialized) {
        await _startLockedLanUnlockStandby();
      } else {
        _stopLockedLanUnlockStandby();
        await _stopEmbeddedDaemon();
      }
    }
  }

  /// Desktop lock-screen standby: starts the LAN listener in locked mode (loopback-guarded:
  /// LAN peers can ONLY see privacy-safe health/discovery + E2EE remote-unlock endpoints)
  /// and watches for a same-account phone to remotely unlock this machine.
  Future<void> _startLockedLanUnlockStandby() async {
    if (_injectedBackend != null ||
        !_autoManageEmbeddedDaemon ||
        !enableLanDaemon ||
        !status.initialized ||
        status.unlocked) {
      return;
    }
    await ensureEmbeddedDaemonStarted(
      silent: true,
      allowLocked: true,
      forceLan: true,
    );
    _lockedLanWatchTimer?.cancel();
    _lockedLanWatchTimer = Timer.periodic(const Duration(milliseconds: 1500), (_) async {
      if (_disposed || status.unlocked || _backend == null) {
        _lockedLanWatchTimer?.cancel();
        _lockedLanWatchTimer = null;
        return;
      }
      try {
        final st = await _backend!.call('status');
        if (st['unlocked'] == true) {
          _lockedLanWatchTimer?.cancel();
          _lockedLanWatchTimer = null;
          _remoteUnlockPollTimer?.cancel();
          _remoteUnlockPollTimer = null;
          activeRemoteUnlockChallenge = null;
          activeRemoteUnlockLanUrl = null;
          activeRemoteUnlockQrUri = null;
          await refreshStatus();
          await _onVaultUnlocked();
          showToast('已通过同局域网手机远程解锁');
          notifyListeners();
        }
      } catch (_) {}
    });
  }

  void _stopLockedLanUnlockStandby() {
    _lockedLanWatchTimer?.cancel();
    _lockedLanWatchTimer = null;
  }

  bool _isLocalDaemonUrl(String url) {
    final uri = Uri.tryParse(url.trim());
    if (uri == null) return false;
    final host = uri.host.toLowerCase();
    return host == '127.0.0.1' || host == 'localhost' || host == '::1';
  }

  String _resolveLocalBindAddr({bool forceLan = false}) {
    final uri = Uri.tryParse(daemonUrl.trim());
    final port = (uri != null && _isLocalDaemonUrl(daemonUrl) && uri.hasPort)
        ? uri.port
        : 4789;
    final host = (forceLan || enableLanDaemon) ? '0.0.0.0' : '127.0.0.1';
    return '$host:$port';
  }

  String _resolveLocalLoopbackUrl() {
    final uri = Uri.tryParse(daemonUrl.trim());
    final port = (uri != null && _isLocalDaemonUrl(daemonUrl) && uri.hasPort)
        ? uri.port
        : 4789;
    return 'http://127.0.0.1:$port';
  }

  Future<String?> _detectLanIpv4() async {
    try {
      final ifaces = await NetworkInterface.list(
        type: InternetAddressType.IPv4,
        includeLoopback: false,
      );
      String? fallback;
      for (final iface in ifaces) {
        for (final addr in iface.addresses) {
          final ip = addr.address;
          if (ip.startsWith('192.168.') || ip.startsWith('10.')) {
            return ip;
          }
          if (ip.startsWith('172.')) {
            fallback ??= ip;
          } else {
            fallback ??= ip;
          }
        }
      }
      return fallback;
    } catch (_) {
      return null;
    }
  }

  Future<void> ensureEmbeddedDaemonStarted({
    bool silent = false,
    bool allowLocked = false,
    bool forceLan = false,
  }) async {
    final b = _backend;
    if (b == null || (!status.unlocked && !allowLocked) || !_autoManageEmbeddedDaemon) {
      return;
    }
    _lastTakeoverAttemptAt = DateTime.now();
    try {
      final res = await b.call('embedded_daemon_start', {
        'bind_addr': _resolveLocalBindAddr(forceLan: forceLan),
        'allow_locked': allowLocked,
      });
      embeddedDaemonMode = res['mode'] as String? ?? 'embedded';
      embeddedDaemonError = null;
      final resUrl = res['url'] as String?;
      if (resUrl != null &&
          resUrl.isNotEmpty &&
          _isLocalDaemonUrl(daemonUrl) &&
          !resUrl.contains('0.0.0.0')) {
        daemonUrl = resUrl;
      }
      if (status.unlocked) {
        await refreshDaemon(allowAutoStart: false);
      }
    } catch (e) {
      embeddedDaemonError = e.toString().replaceFirst('Exception: ', '');
      if (!silent) {
        lastError = embeddedDaemonError;
        showToast('内置 MCP 启动失败: $embeddedDaemonError');
      }
    }
    notifyListeners();
  }

  /// Desktop lock screen: starts LAN listener (locked mode) and opens a 120s E2EE unlock challenge
  /// so an unlocked phone on the same Wi-Fi can unlock this computer with Face ID / Touch ID.
  Future<bool> startDesktopRemoteUnlock() async {
    final b = _backend;
    if (b == null || status.unlocked || requestingRemoteUnlock) return false;
    requestingRemoteUnlock = true;
    lastError = null;
    notifyListeners();
    try {
      await ensureEmbeddedDaemonStarted(
        silent: false,
        allowLocked: true,
        forceLan: true,
      );
      final localBase = _resolveLocalLoopbackUrl();
      final hostName = Platform.localHostname.trim().isNotEmpty
          ? Platform.localHostname.trim()
          : _deviceLabel();
      final resp = await _httpClient
          .post(
            Uri.parse('$localBase/_veyl/unlock/challenge'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'requester_name': hostName,
              'ttl_sec': 120,
            }),
          )
          .timeout(const Duration(seconds: 4));
      final body = jsonDecode(resp.body) as Map<String, dynamic>;
      if (resp.statusCode != 200) {
        throw Exception(body['error']?.toString() ?? '发起局域网解锁挑战失败');
      }
      if (body['already_unlocked'] == true) {
        await refreshStatus();
        await _onVaultUnlocked();
        return true;
      }
      final ch = RemoteUnlockChallenge.fromJson(
        Map<String, dynamic>.from(body['challenge'] as Map),
      );
      final lanIp = await _detectLanIpv4();
      final port = Uri.tryParse(localBase)?.port ?? 4789;
      final lanUrl = lanIp != null ? 'http://$lanIp:$port' : localBase;
      final qrUri = Uri(
        scheme: 'kuropass',
        host: 'lan-unlock',
        queryParameters: {
          'url': lanUrl,
          'cid': ch.challengeId,
          'pk': ch.ephemeralPkB64,
        },
      ).toString();

      activeRemoteUnlockChallenge = ch;
      activeRemoteUnlockLanUrl = lanUrl;
      activeRemoteUnlockQrUri = qrUri;
      _startDesktopRemoteUnlockPolling(localBase, ch.challengeId);
      return true;
    } catch (e) {
      lastError = e.toString().replaceFirst('Exception: ', '');
      return false;
    } finally {
      requestingRemoteUnlock = false;
      notifyListeners();
    }
  }

  void cancelDesktopRemoteUnlock({bool stopLockedDaemon = true}) {
    _remoteUnlockPollTimer?.cancel();
    _remoteUnlockPollTimer = null;
    activeRemoteUnlockChallenge = null;
    activeRemoteUnlockLanUrl = null;
    activeRemoteUnlockQrUri = null;
    if (stopLockedDaemon && !status.unlocked) {
      unawaited(_stopEmbeddedDaemon());
    }
    notifyListeners();
  }

  void _startDesktopRemoteUnlockPolling(String localBase, String challengeId) {
    _remoteUnlockPollTimer?.cancel();
    _remoteUnlockPollTimer = Timer.periodic(const Duration(seconds: 1), (_) async {
      if (_disposed || activeRemoteUnlockChallenge?.challengeId != challengeId) {
        _remoteUnlockPollTimer?.cancel();
        return;
      }
      try {
        final resp = await _httpClient
            .get(Uri.parse('$localBase/_veyl/unlock/challenge/$challengeId'))
            .timeout(const Duration(seconds: 2));
        if (resp.statusCode != 200) return;
        final body = jsonDecode(resp.body) as Map<String, dynamic>;
        final chMap = body['challenge'] as Map?;
        final st = chMap?['status']?.toString() ?? 'pending';
        final approvedBy = chMap?['approved_by']?.toString();
        if (body['unlocked'] == true || st == 'approved') {
          _remoteUnlockPollTimer?.cancel();
          _remoteUnlockPollTimer = null;
          activeRemoteUnlockChallenge = null;
          activeRemoteUnlockLanUrl = null;
          activeRemoteUnlockQrUri = null;
          await refreshStatus();
          await _onVaultUnlocked();
          showToast(
            approvedBy != null && approvedBy.isNotEmpty
                ? '已通过 $approvedBy 远程解锁'
                : '已通过手机远程解锁',
          );
          notifyListeners();
        } else if (st == 'denied') {
          cancelDesktopRemoteUnlock();
          lastError = '手机端拒绝了此次远程解锁请求';
          notifyListeners();
        } else if (st == 'expired') {
          cancelDesktopRemoteUnlock();
          lastError = '远程解锁请求已超时，请重新发起';
          notifyListeners();
        }
      } catch (_) {}
    });
  }

  Future<void> _stopEmbeddedDaemon() async {
    _autoSyncTimer?.cancel();
    _autoSyncTimer = null;
    final b = _backend;
    if (b == null || !_autoManageEmbeddedDaemon) return;
    try {
      await b.call('embedded_daemon_stop');
    } catch (_) {}
    embeddedDaemonMode = 'stopped';
    embeddedDaemonError = null;
  }

  void _notifyExternalDaemonReload() {
    if (embeddedDaemonMode != 'external') return;
    unawaited(
      _httpClient
          .post(Uri.parse('$daemonUrl/_veyl/reload'))
          .timeout(const Duration(seconds: 1))
          .then((_) {}, onError: (_) {}),
    );
  }

  Future<void> _onVaultUnlocked() async {
    _stopLockedLanUnlockStandby();
    await ensureEmbeddedDaemonStarted(silent: true);
    _syncAutoSyncTimer();
    _maybeBackgroundSync();
  }

  Future<void> onAppResumed() async {
    if (!status.unlocked) return;
    final last = lastAutoSyncAt;
    if (last == null || DateTime.now().difference(last) >= const Duration(seconds: 10)) {
      _maybeBackgroundSync();
    }
    await refreshDaemon();
  }
  void _startDaemonPolling() {
    if (_daemonTimer?.isActive ?? false) return;
    _daemonTimer = Timer.periodic(const Duration(seconds: 3), (_) {
      refreshDaemon();
    });
  }

  void _stopDaemonPolling() {
    _daemonTimer?.cancel();
    _daemonTimer = null;
  }

  Future<void> setDaemonUrl(String url) async {
    daemonUrl = url.trim().replaceAll(RegExp(r'/+$'), '');
    await _savePrefs();
    await refreshDaemon();
    if (daemonHealth.online) {
      _startDaemonPolling();
    } else {
      _stopDaemonPolling();
    }
    notifyListeners();
  }

  Future<void> refreshStatus() async {
    final b = _backend;
    if (b == null) return;
    final data = await b.call('status');
    status = VaultStatus.fromJson(data);
    await refreshSyncStatus();
    if (status.unlocked) {
      await refreshItems();
      await refreshTotpItems();
    }
    notifyListeners();
  }

  Future<bool> initAccount({
    required String email,
    required String masterPassword,
    String? passwordHint,
    bool autoSetupRecoveryCode = true,
    bool enableBiometricAfterUnlock = false,
  }) async {
    final b = _backend;
    if (b == null) return false;
    busy = true;
    lastError = null;
    notifyListeners();
    try {
      final cleanHint = passwordHint?.trim() ?? '';
      await b.call('init_account', {
        'email': email.trim(),
        'master_password': masterPassword,
        'device_name': _deviceLabel(),
        'platform': Platform.operatingSystem,
        if (cleanHint.isNotEmpty) 'password_hint': cleanHint,
      });
      if (autoSetupRecoveryCode) {
        await _setupRecoveryCodeInternal(syncToCloud: false);
      }
      await refreshStatus();
      if (enableBiometricAfterUnlock && biometricCapability.supported) {
        await enableBiometricUnlock(skipPrompt: true);
      }
      await _onVaultUnlocked();
      return true;
    } catch (e) {
      lastError = _friendlyError(e);
      return false;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<bool> unlock({
    required String masterPassword,
    bool enableBiometricAfterUnlock = false,
  }) async {
    final b = _backend;
    if (b == null) return false;
    busy = true;
    lastError = null;
    notifyListeners();
    try {
      await b.call('unlock', {
        'master_password': masterPassword,
      });
      await refreshStatus();
      if (enableBiometricAfterUnlock && biometricCapability.supported) {
        await enableBiometricUnlock(skipPrompt: true);
      } else {
        await _refreshBiometricBundleIfEnabled();
      }
      await _onVaultUnlocked();
      return true;
    } catch (e) {
      lastError = _friendlyError(e, action: 'unlock');
      return false;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<void> lock() async {
    final b = _backend;
    if (b == null) return;
    _autoSyncTimer?.cancel();
    _autoSyncTimer = null;
    _hasPublishedPubkeyThisSession = false;
    _cachedShareLimitsKey = null;
    _cachedShareLimits = null;
    activeQuery = '';
    activeKindFilter = null;
    await _stopEmbeddedDaemon();
    await b.call('lock');
    _lastSeenReloadSeq = 0;
    items = [];
    selectedItemId = null;
    selectedItemPayload = null;
    drafts = [];
    totpItems = [];
    storageUsage = const StorageUsage();
    await refreshStatus();
    if (_autoManageEmbeddedDaemon && enableLanDaemon && status.initialized) {
      unawaited(_startLockedLanUnlockStandby());
    } else {
      await refreshDaemon(allowAutoStart: false);
    }
  }

  void dismissNewRecoveryCodeBanner() {
    newlyCreatedRecoveryCode = null;
    notifyListeners();
  }

  Future<void> setItemFilter({
    String? query,
    String? kind,
    bool updateQuery = false,
    bool updateKind = false,
  }) async {
    if (updateQuery) {
      activeQuery = (query ?? '').trim();
    }
    if (updateKind) {
      activeKindFilter = (kind != null && kind.isNotEmpty) ? kind : null;
    }
    await refreshItems();
  }

  Future<void> refreshItems({String? query, String? kind}) async {
    final b = _backend;
    if (b == null || !status.unlocked) return;
    if (query != null) {
      activeQuery = query.trim();
    }
    if (kind != null) {
      activeKindFilter = kind.isEmpty ? null : kind;
    }
    final data = await b.call('list_items', {
      if (activeQuery.isNotEmpty) 'query': activeQuery,
      if (activeKindFilter != null && activeKindFilter!.isNotEmpty)
        'kind': activeKindFilter,
    });
    final list = (data['items'] as List? ?? const [])
        .map((e) => ItemSummary.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
    items = list;
    final unfiltered =
        activeQuery.isEmpty && (activeKindFilter == null || activeKindFilter!.isEmpty);
    status = VaultStatus(
      initialized: status.initialized,
      unlocked: status.unlocked,
      accountId: status.accountId,
      accountTag: status.accountTag,
      email: status.email,
      emailHint: status.emailHint,
      itemCount: unfiltered ? list.length : status.itemCount,
      dbPath: status.dbPath,
      hasRecoveryCode: status.hasRecoveryCode,
      passwordHint: status.passwordHint,
    );
    if (selectedItemId != null) {
      final exists = items.any((it) => it.itemId == selectedItemId);
      if (exists) {
        await selectItem(selectedItemId!);
      } else {
        selectedItemId = null;
        selectedItemPayload = null;
      }
    }
    await refreshStorageUsage();
    notifyListeners();
  }

  Future<void> refreshStorageUsage() async {
    final b = _backend;
    if (b == null || !status.unlocked) return;
    try {
      final res = await b.call('storage_usage');
      storageUsage = StorageUsage.fromJson(res);
    } catch (_) {}
  }

  Future<PickedLocalFile?> pickLocalFile() async {
    if (filePickerOverride != null) {
      return filePickerOverride!();
    }
    final xf = await openFile();
    if (xf == null) return null;
    if (xf.path.isNotEmpty) {
      final f = File(xf.path);
      if (f.existsSync()) {
        final sz = await f.length();
        return PickedLocalFile(
          fileName: xf.name,
          path: xf.path,
          sizeBytes: sz,
        );
      }
    }
    final bytes = await xf.readAsBytes();
    return PickedLocalFile(
      fileName: xf.name,
      bytes: bytes,
      sizeBytes: bytes.length,
    );
  }

  Future<String?> resolveExportPath(String suggestedName) async {
    final cleanName = suggestedName.replaceAll(RegExp(r'[/\\]'), '_').trim();
    final finalName = cleanName.isEmpty ? 'exported.bin' : cleanName;
    if (savePathOverride != null) {
      return savePathOverride!(finalName);
    }
    if (Platform.isMacOS || Platform.isWindows || Platform.isLinux) {
      final loc = await getSaveLocation(suggestedName: finalName);
      return loc?.path;
    }
    final dir = await getApplicationDocumentsDirectory();
    final expDir = Directory('${dir.path}${Platform.pathSeparator}exports');
    if (!expDir.existsSync()) {
      expDir.createSync(recursive: true);
    }
    return '${expDir.path}${Platform.pathSeparator}$finalName';
  }

  Map<String, dynamic> _buildFileUploadArgs(PickedLocalFile file) {
    if (file.path != null && file.path!.isNotEmpty) {
      return {
        'path': file.path,
        'file_name': file.fileName,
        if (file.mimeType != null) 'mime_type': file.mimeType,
      };
    }
    return {
      'file_name': file.fileName,
      'data_b64': base64Encode(file.bytes ?? const []),
      if (file.mimeType != null) 'mime_type': file.mimeType,
    };
  }

  Future<FileAttachmentInfo> storeFileBlob(PickedLocalFile file) async {
    if (file.sizeBytes > storageUsage.maxFileBytes) {
      throw Exception('单个文件大小不能超过 10 MB');
    }
    if (storageUsage.usedBytes + file.sizeBytes > storageUsage.maxTotalBytes) {
      throw Exception('文件总存储空间将超过 50 MB 上限，请先删除不需要的文件或附件');
    }
    final res = await _backend!.call('store_file_blob', _buildFileUploadArgs(file));
    await refreshStorageUsage();
    notifyListeners();
    return FileAttachmentInfo.fromJson(
      Map<String, dynamic>.from(res['attachment'] as Map),
    );
  }

  Future<void> deleteFileBlob(String blobId) async {
    await _backend!.call('delete_file_blob', {'blob_id': blobId});
    await refreshStorageUsage();
    notifyListeners();
  }

  Future<FileAttachmentInfo> attachFileToItem(
    String itemId,
    PickedLocalFile file,
  ) async {
    if (file.sizeBytes > storageUsage.maxFileBytes) {
      throw Exception('单个文件大小不能超过 10 MB');
    }
    if (storageUsage.usedBytes + file.sizeBytes > storageUsage.maxTotalBytes) {
      throw Exception('文件总存储空间将超过 50 MB 上限，请先删除不需要的文件或附件');
    }
    final res = await _backend!.call('attach_file', {
      'item_id': itemId,
      ..._buildFileUploadArgs(file),
    });
    await refreshItems();
    showToast('已加密添加附件 ${file.fileName}');
    _maybeBackgroundSync();
    _notifyExternalDaemonReload();
    return FileAttachmentInfo.fromJson(
      Map<String, dynamic>.from(res['attachment'] as Map),
    );
  }

  Future<void> removeAttachmentFromItem(String itemId, String blobId) async {
    await _backend!.call('remove_attachment', {
      'item_id': itemId,
      'blob_id': blobId,
    });
    await refreshItems();
    showToast('已移除加密附件并释放存储空间');
    _maybeBackgroundSync();
    _notifyExternalDaemonReload();
  }

  Future<({Uint8List bytes, int sizeBytes, bool truncated})> readFileBlobBytes(
    String blobId, {
    int? maxPreviewBytes,
  }) async {
    final res = await _backend!.call('read_file_blob', {
      'blob_id': blobId,
      'max_preview_bytes': ?maxPreviewBytes,
    });
    final bytes = base64Decode(res['data_b64'] as String? ?? '');
    return (
      bytes: bytes,
      sizeBytes: (res['size_bytes'] as num?)?.toInt() ?? bytes.length,
      truncated: res['truncated'] as bool? ?? false,
    );
  }

  Future<String?> exportFileBlob(FileAttachmentInfo attachment) async {
    final dest = await resolveExportPath(attachment.fileName);
    if (dest == null || dest.trim().isEmpty) return null;
    await _backend!.call('export_file_blob', {
      'blob_id': attachment.blobId,
      'dest_path': dest,
    });
    showToast('已解密导出至 $dest');
    return dest;
  }

  List<ProjectGroup> get projectGroups => ProjectGroup.groupItems(items);

  List<String> get projectNames => projectGroups
      .where((g) => !g.isUnassigned)
      .map((g) => g.displayName)
      .toList();

  Map<String, String> get projectPrimaryRepos {
    final map = <String, String>{};
    for (final g in projectGroups) {
      if (!g.isUnassigned && g.primaryRepo != null) {
        map[g.key] = g.primaryRepo!;
      }
    }
    return map;
  }

  Future<void> selectItem(String itemId) async {
    final b = _backend;
    if (b == null) return;
    selectedItemId = itemId;
    final data = await b.call('get_item', {'item_id': itemId});
    selectedItemPayload = Map<String, dynamic>.from(data['payload'] as Map);
    notifyListeners();
  }

  Future<String> putItem(Map<String, dynamic> payload, {String? itemId}) async {
    final b = _backend!;
    final data = await b.call('put_item', {
      'item_id': ?itemId,
      'payload': payload,
    });
    final id = data['item_id'] as String;
    await refreshItems();
    await refreshTotpItems();
    await selectItem(id);
    showToast('已加密保存并写入审计链');
    _maybeBackgroundSync();
    _notifyExternalDaemonReload();
    return id;
  }

  Future<void> deleteSelectedItem() async {
    final id = selectedItemId;
    if (id == null || _backend == null) return;
    await _backend!.call('delete_item', {'item_id': id});
    selectedItemId = null;
    selectedItemPayload = null;
    await refreshItems();
    await refreshTotpItems();
    showToast('已删除条目');
    _maybeBackgroundSync();
    _notifyExternalDaemonReload();
  }

  Future<Map<String, dynamic>> importEnv(
    String content, {
    String? repoId,
    String? project,
    String env = 'dev',
  }) async {
    final res = await _backend!.call('import_env', {
      'content': content,
      'env': env,
      if (repoId != null && repoId.trim().isNotEmpty) 'repo_id': repoId.trim(),
      if (project != null && project.trim().isNotEmpty) 'project': project.trim(),
    });
    await refreshItems();
    showToast('导入 ${res['api_secrets']} 个 API 密钥，${res['bundle_entries']} 个环境变量');
    _maybeBackgroundSync();
    _notifyExternalDaemonReload();
    return res;
  }

  void handleIncomingDeepLink(String rawUri) {
    final clean = rawUri.trim();
    if (clean.isEmpty) return;
    final parsed = Uri.tryParse(clean);
    if (parsed != null &&
        parsed.scheme.toLowerCase() == 'kuropass' &&
        parsed.host.toLowerCase() == 'lan-unlock') {
      if (status.unlocked) {
        unawaited(handleLanUnlockQrUri(clean));
      } else {
        showToast('请先解锁本机 KuroPass，再扫描或确认电脑局域网解锁');
      }
      return;
    }
    if (!ShareLinkParser.parse(clean).isValid) return;
    pendingShareInput = clean;
    notifyListeners();
  }

  String? consumePendingShareInput() {
    final v = pendingShareInput;
    pendingShareInput = null;
    return v;
  }

  Future<String> generateShareKey() async {
    final b = _backend;
    if (b == null) {
      throw Exception('本地引擎未就绪');
    }
    final res = await b.call('generate_share_key');
    return res['share_key'] as String;
  }

  Future<Map<String, dynamic>> exportShareInline({
    String? repoId,
    List<String>? itemIds,
    String? title,
    int? expiresAt,
    String? shareKey,
    bool requireShareKey = true,
  }) async {
    return _backend!.call('export_share_inline', {
      if (repoId != null && repoId.trim().isNotEmpty) 'repo_id': repoId.trim(),
      if (itemIds != null && itemIds.isNotEmpty) 'item_ids': itemIds,
      if (title != null && title.trim().isNotEmpty) 'title': title.trim(),
      'expires_at': ?expiresAt,
      if (shareKey != null && shareKey.trim().isNotEmpty)
        'share_key': shareKey.trim(),
      'require_share_key': requireShareKey,
    });
  }

  Future<Map<String, dynamic>> previewShareInline(
    String sealedB64,
    String fragmentKey, {
    String? shareKey,
  }) async {
    return _backend!.call('preview_share_inline', {
      'sealed_b64': sealedB64,
      'fragment_key': fragmentKey,
      if (shareKey != null && shareKey.trim().isNotEmpty)
        'share_key': shareKey.trim(),
    });
  }

  Future<Map<String, dynamic>> acceptShareInline(
    String sealedB64,
    String fragmentKey, {
    String? shareKey,
  }) async {
    final res = await _backend!.call('accept_share_inline', {
      'sealed_b64': sealedB64,
      'fragment_key': fragmentKey,
      if (shareKey != null && shareKey.trim().isNotEmpty)
        'share_key': shareKey.trim(),
    });
    await refreshItems();
    await refreshTotpItems();
    await refreshDrafts();
    await refreshStorageUsage();
    final importedIds = (res['imported_item_ids'] as List? ?? const [])
        .map((e) => e.toString())
        .toList();
    if (importedIds.isNotEmpty &&
        items.any((it) => it.itemId == importedIds.first)) {
      await selectItem(importedIds.first);
    }
    _maybeBackgroundSync();
    _notifyExternalDaemonReload();
    return res;
  }

  Future<Map<String, dynamic>> createRelayShareDrop({
    List<String>? itemIds,
    String? repoId,
    String? title,
    int ttlSec = 604800,
    int maxClaims = 5,
    String? shareKey,
    bool requireShareKey = true,
  }) async {
    final b = _backend;
    if (b == null || !status.unlocked) {
      throw Exception('请先解锁保险库');
    }
    final nowSec = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final exp = await exportShareInline(
      repoId: repoId,
      itemIds: itemIds,
      title: title,
      expiresAt: nowSec + ttlSec,
      shareKey: shareKey,
      requireShareKey: requireShareKey,
    );
    final sealedB64 = exp['sealed_b64'] as String;
    final fragment = exp['fragment_key'] as String;
    final resolvedKey = exp['share_key'] as String?;
    final relay = _effectiveRelayUrl();

    if (relay.isNotEmpty) {
      final myPubRes = await b.call('account_share_pubkey');
      final myPub = myPubRes['pubkey'] as Map<String, dynamic>;
      final accountId = myPub['account_id'] as String;
      final authToken = myPubRes['auth_token_b64'] as String;

      final dropResp = await _httpClient
          .post(
            Uri.parse('$relay/_veyl/shares/drop'),
            headers: {
              'Content-Type': 'application/json',
              'X-Veyl-Account': accountId,
              'X-Veyl-Auth': authToken,
            },
            body: jsonEncode({
              'sealed_b64': sealedB64,
              'ttl_sec': ttlSec,
              'max_claims': maxClaims,
            }),
          )
          .timeout(const Duration(seconds: 60));
      if (dropResp.statusCode != 200) {
        throw Exception(
          _formatRelayQuotaOrError(
            dropResp.statusCode,
            dropResp.body,
            '创建云端加密分享链接失败',
          ),
        );
      }
      final dj = jsonDecode(dropResp.body) as Map<String, dynamic>;
      final shareId = dj['share_id'] as String;
      final relayQuery = relay != kDefaultRelayUrl
          ? '&relay=${Uri.encodeQueryComponent(relay)}'
          : '';
      final deepRelayQuery = relay != kDefaultRelayUrl
          ? '?relay=${Uri.encodeQueryComponent(relay)}'
          : '';
      return {
        'mode': 'relay',
        'share_id': shareId,
        'web_url': 'https://kuropass.com/share.html?id=$shareId$relayQuery#$fragment',
        'deep_link': 'kuropass://share/$shareId$deepRelayQuery#$fragment',
        'relay_url': relay,
        'share_key': resolvedKey,
        'fragment_key': fragment,
        'sealed_b64': sealedB64,
        'title': exp['title'],
        'count': exp['count'],
        'share_scope': exp['share_scope'],
        'expires_at': dj['expires_at'],
        'max_claims': dj['max_claims'] ?? maxClaims,
      };
    }

    final sealedB64u = base64Url
        .encode(base64.decode(sealedB64))
        .replaceAll('=', '');
    return {
      'mode': 'offline',
      'deep_link': 'kuropass://share-inline#$sealedB64u.$fragment',
      'share_key': resolvedKey,
      'fragment_key': fragment,
      'sealed_b64': sealedB64,
      'title': exp['title'],
      'count': exp['count'],
      'share_scope': exp['share_scope'],
      'expires_at': exp['expires_at'],
      'max_claims': 0,
    };
  }

  Future<Map<String, dynamic>> fetchShareDropMeta(
    String shareId, {
    String? relayUrl,
  }) async {
    final relay = (relayUrl ?? _effectiveRelayUrl())
        .trim()
        .replaceAll(RegExp(r'/+$'), '');
    final targetRelay = relay.isEmpty ? kDefaultRelayUrl : relay;
    final resp = await _httpClient
        .get(
          Uri.parse(
            '$targetRelay/_veyl/shares/drop/${Uri.encodeComponent(shareId)}/meta',
          ),
        )
        .timeout(const Duration(seconds: 8));
    if (resp.statusCode != 200) {
      throw Exception(_formatShareDropError(resp, '该分享已失效或不存在'));
    }
    return jsonDecode(resp.body) as Map<String, dynamic>;
  }

  String _formatShareDropError(http.Response resp, String fallback) {
    final lower = resp.body.toLowerCase();
    if (resp.statusCode == 410) {
      if (lower.contains('claim limit')) return '该分享链接的提取次数已用完';
      return '该分享链接已过期';
    }
    if (resp.statusCode == 404) {
      return '该分享链接不存在或已被提取完';
    }
    return _parseErrorFromResponse(resp, fallback);
  }

  Future<Map<String, dynamic>> claimShareDropCiphertext(
    String shareId, {
    String? relayUrl,
  }) async {
    final relay = (relayUrl ?? _effectiveRelayUrl())
        .trim()
        .replaceAll(RegExp(r'/+$'), '');
    final targetRelay = relay.isEmpty ? kDefaultRelayUrl : relay;
    final resp = await _httpClient
        .post(
          Uri.parse(
            '$targetRelay/_veyl/shares/drop/${Uri.encodeComponent(shareId)}/claim',
          ),
        )
        .timeout(const Duration(seconds: 60));
    if (resp.statusCode != 200) {
      throw Exception(_formatShareDropError(resp, '提取云端分享密文失败'));
    }
    return jsonDecode(resp.body) as Map<String, dynamic>;
  }

  String _effectiveRelayUrl() =>
      (syncStatus.relayUrl ?? '').trim().replaceAll(RegExp(r'/+$'), '');

  Future<bool> publishSharePubkey({bool silent = true}) async {
    final b = _backend;
    final relay = _effectiveRelayUrl();
    if (b == null || !status.unlocked || relay.isEmpty) return false;
    try {
      final res = await b.call('account_share_pubkey');
      final pubkey = res['pubkey'] as Map<String, dynamic>;
      final authToken = res['auth_token_b64'] as String;
      final resp = await _httpClient
          .post(
            Uri.parse('$relay/_veyl/shares/pubkey'),
            headers: {
              'Content-Type': 'application/json',
              'X-Veyl-Account': pubkey['account_id'] as String,
              'X-Veyl-Auth': authToken,
            },
            body: jsonEncode(pubkey),
          )
          .timeout(const Duration(seconds: 8));
      if (resp.statusCode != 200) {
        if (!silent) {
          throw Exception(_parseErrorFromResponse(resp, '发布分享公钥失败'));
        }
        return false;
      }
      return true;
    } catch (_) {
      if (!silent) rethrow;
      return false;
    }
  }

  Future<Map<String, dynamic>> sendDirectShare({
    required String recipientEmail,
    String? repoId,
    List<String>? itemIds,
    String? title,
    int? ttlHours,
    String? shareKey,
    bool requireShareKey = true,
  }) async {
    final b = _backend;
    if (b == null || !status.unlocked) {
      throw Exception('请先解锁保险库');
    }
    final relay = _effectiveRelayUrl();
    if (relay.isEmpty) {
      throw Exception('请先连接 KuroPass 云中继服务器');
    }
    final cleanRecipient = recipientEmail.trim().toLowerCase();
    final cleanRepo = (repoId ?? '').trim().toLowerCase();
    final cleanItems = (itemIds ?? const <String>[])
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    if (cleanRecipient.isEmpty || (cleanRepo.isEmpty && cleanItems.isEmpty)) {
      throw Exception('请填写接收方邮箱和要分享的凭证或 Git 仓库 ID');
    }

    final myPubRes = await b.call('account_share_pubkey');
    final myPub = myPubRes['pubkey'] as Map<String, dynamic>;
    final accountId = myPub['account_id'] as String;
    final authToken = myPubRes['auth_token_b64'] as String;

    final pubResp = await _httpClient
        .post(
          Uri.parse('$relay/_veyl/shares/pubkey'),
          headers: {
            'Content-Type': 'application/json',
            'X-Veyl-Account': accountId,
            'X-Veyl-Auth': authToken,
          },
          body: jsonEncode(myPub),
        )
        .timeout(const Duration(seconds: 8));
    if (pubResp.statusCode != 200) {
      throw Exception(_parseErrorFromResponse(pubResp, '发布本机分享公钥失败'));
    }

    final lookupResp = await _httpClient
        .get(
          Uri.parse(
            '$relay/_veyl/shares/pubkey?email=${Uri.encodeQueryComponent(cleanRecipient)}',
          ),
          headers: {
            'X-Veyl-Account': accountId,
            'X-Veyl-Auth': authToken,
          },
        )
        .timeout(const Duration(seconds: 8));
    if (lookupResp.statusCode != 200) {
      throw Exception(_parseErrorFromResponse(lookupResp, '查询接收方公钥失败'));
    }
    final lookupJson = jsonDecode(lookupResp.body) as Map<String, dynamic>;

    final expiresAt = (ttlHours != null && ttlHours > 0)
        ? DateTime.now().millisecondsSinceEpoch ~/ 1000 + ttlHours * 3600
        : null;
    final sealed = await b.call('seal_direct_share', {
      if (cleanRepo.isNotEmpty) 'repo_id': cleanRepo,
      if (cleanItems.isNotEmpty) 'item_ids': cleanItems,
      if (title != null && title.trim().isNotEmpty) 'title': title.trim(),
      'expires_at': ?expiresAt,
      if (shareKey != null && shareKey.trim().isNotEmpty)
        'share_key': shareKey.trim(),
      'require_share_key': requireShareKey,
      'recipient_pubkey': lookupJson['pubkey'],
    });

    final sendResp = await _httpClient
        .post(
          Uri.parse('$relay/_veyl/shares/send'),
          headers: {
            'Content-Type': 'application/json',
            'X-Veyl-Account': accountId,
            'X-Veyl-Auth': authToken,
          },
          body: jsonEncode({
            'share_id': sealed['share_id'],
            'recipient_email': cleanRecipient,
            'sealed_b64': sealed['sealed_b64'],
            'sender_sig_b64': sealed['sender_sig_b64'],
            if (sealed['expires_at'] != null) 'expires_at': sealed['expires_at'],
          }),
        )
        .timeout(const Duration(seconds: 60));
    if (sendResp.statusCode != 200) {
      if (sendResp.statusCode == 413) {
        throw Exception('分享内容过大，超出直发载荷上限，请缩减分享内容后重试');
      }
      throw Exception(_parseErrorFromResponse(sendResp, '发送端到端加密分享失败'));
    }
    final sendJson = jsonDecode(sendResp.body) as Map<String, dynamic>;
    showToast('已向 $cleanRecipient 发送 E2EE 分享（${sealed['item_count']} 条）');
    return {
      'share_id': sendJson['share_id'] ?? sealed['share_id'],
      'share_scope': sealed['share_scope'],
      'repo_id': sealed['repo_id'],
      'title': sealed['title'],
      'item_count': sealed['item_count'],
      'recipient_email': cleanRecipient,
      'requires_share_key': sealed['requires_share_key'],
      'share_key': sealed['share_key'],
    };
  }

  Future<List<Map<String, dynamic>>> fetchDirectShareInbox() async {
    final b = _backend;
    if (b == null || !status.unlocked) {
      throw Exception('请先解锁保险库');
    }
    final relay = _effectiveRelayUrl();
    if (relay.isEmpty) {
      throw Exception('请先连接 KuroPass 云中继服务器');
    }

    loadingInbox = true;
    notifyListeners();
    try {
      await publishSharePubkey(silent: true);
      final myPubRes = await b.call('account_share_pubkey');
      final myPub = myPubRes['pubkey'] as Map<String, dynamic>;
      final accountId = myPub['account_id'] as String;
      final authToken = myPubRes['auth_token_b64'] as String;

      final resp = await _httpClient
          .get(
            Uri.parse('$relay/_veyl/shares/inbox'),
            headers: {
              'X-Veyl-Account': accountId,
              'X-Veyl-Auth': authToken,
            },
          )
          .timeout(const Duration(seconds: 60));
      if (resp.statusCode != 200) {
        throw Exception(_parseErrorFromResponse(resp, '读取分享收件箱失败'));
      }
      final body = jsonDecode(resp.body) as Map<String, dynamic>;
      final rawList = (body['shares'] as List? ?? const []);
      final verified = <Map<String, dynamic>>[];
      for (final item in rawList) {
        final raw = Map<String, dynamic>.from(item as Map);
        try {
          final preview = await b.call('preview_direct_share', {
            'share_id': raw['share_id'],
            'sender_account_id': raw['sender_account_id'],
            'sender_email': raw['sender_email'],
            'sender_sign_pk_b64': raw['sender_sign_pk_b64'],
            'sealed_b64': raw['sealed_b64'],
            'sender_sig_b64': raw['sender_sig_b64'],
          });
          verified.add({
            ...preview,
            'sender_sign_pk_b64': raw['sender_sign_pk_b64'],
            'sealed_b64': raw['sealed_b64'],
            'sender_sig_b64': raw['sender_sig_b64'],
            'created_at': raw['created_at'],
          });
        } catch (_) {}
      }
      directShareInbox = verified;
      return directShareInbox;
    } finally {
      loadingInbox = false;
      notifyListeners();
    }
  }

  Future<Map<String, dynamic>> previewDirectShareWithKey(
    Map<String, dynamic> inboxItem,
    String shareKey,
  ) async {
    final b = _backend;
    if (b == null || !status.unlocked) {
      throw Exception('请先解锁保险库');
    }
    final preview = await b.call('preview_direct_share', {
      'share_id': inboxItem['share_id'],
      'sender_account_id': inboxItem['sender_account_id'],
      'sender_email': inboxItem['sender_email'],
      'sender_sign_pk_b64': inboxItem['sender_sign_pk_b64'],
      'sealed_b64': inboxItem['sealed_b64'],
      'sender_sig_b64': inboxItem['sender_sig_b64'],
      'share_key': shareKey.trim(),
    });
    final merged = <String, dynamic>{
      ...inboxItem,
      ...preview,
      'share_key': shareKey.trim(),
    };
    directShareInbox = directShareInbox
        .map((e) => e['share_id'] == inboxItem['share_id'] ? merged : e)
        .toList();
    notifyListeners();
    return merged;
  }

  Future<Map<String, dynamic>> acceptDirectShareItem(
    Map<String, dynamic> inboxItem, {
    String? shareKey,
  }) async {
    final b = _backend;
    if (b == null || !status.unlocked) {
      throw Exception('请先解锁保险库');
    }
    final effectiveKey =
        (shareKey ?? inboxItem['share_key'] as String? ?? '').trim();
    final res = await b.call('accept_direct_share', {
      'share_id': inboxItem['share_id'],
      'sender_account_id': inboxItem['sender_account_id'],
      'sender_email': inboxItem['sender_email'],
      'sender_sign_pk_b64': inboxItem['sender_sign_pk_b64'],
      'sealed_b64': inboxItem['sealed_b64'],
      'sender_sig_b64': inboxItem['sender_sig_b64'],
      if (effectiveKey.isNotEmpty) 'share_key': effectiveKey,
    });

    final relay = _effectiveRelayUrl();
    if (relay.isNotEmpty) {
      try {
        final myPubRes = await b.call('account_share_pubkey');
        final myPub = myPubRes['pubkey'] as Map<String, dynamic>;
        final accountId = myPub['account_id'] as String;
        final authToken = myPubRes['auth_token_b64'] as String;
        await _httpClient
            .post(
              Uri.parse('$relay/_veyl/shares/inbox/${inboxItem['share_id']}/ack'),
              headers: {
                'Content-Type': 'application/json',
                'X-Veyl-Account': accountId,
                'X-Veyl-Auth': authToken,
              },
              body: jsonEncode({'action': 'accept'}),
            )
            .timeout(const Duration(seconds: 8));
      } catch (_) {}
    }

    directShareInbox = directShareInbox
        .where((e) => e['share_id'] != inboxItem['share_id'])
        .toList();
    await refreshItems();
    await refreshTotpItems();
    await refreshDrafts();
    await refreshStorageUsage();
    final blobs = (res['imported_blobs'] as num?)?.toInt() ?? 0;
    showToast(
      blobs > 0
          ? '已接收 ${res['imported_count']} 条项目凭证（含 $blobs 个加密文件）到 SharedIn'
          : '已接收 ${res['imported_count']} 条项目凭证到 SharedIn',
    );
    _maybeBackgroundSync();
    _notifyExternalDaemonReload();
    return res;
  }

  Future<void> rejectDirectShareItem(String shareId) async {
    final b = _backend;
    final relay = _effectiveRelayUrl();
    if (b != null && relay.isNotEmpty) {
      final myPubRes = await b.call('account_share_pubkey');
      final myPub = myPubRes['pubkey'] as Map<String, dynamic>;
      final accountId = myPub['account_id'] as String;
      final authToken = myPubRes['auth_token_b64'] as String;
      final resp = await _httpClient
          .post(
            Uri.parse('$relay/_veyl/shares/inbox/$shareId/ack'),
            headers: {
              'Content-Type': 'application/json',
              'X-Veyl-Account': accountId,
              'X-Veyl-Auth': authToken,
            },
            body: jsonEncode({'action': 'reject'}),
          )
          .timeout(const Duration(seconds: 8));
      if (resp.statusCode != 200 && resp.statusCode != 404) {
        throw Exception(_parseErrorFromResponse(resp, '拒绝分享失败'));
      }
    }
    directShareInbox =
        directShareInbox.where((e) => e['share_id'] != shareId).toList();
    notifyListeners();
    showToast('已拒绝并销毁云端密文投递');
  }

  Future<String> generatePassword({int length = 20, bool symbols = true, String domain = 'manual'}) async {
    final res = await _backend!.call('generate_password', {
      'length': length,
      'symbols': symbols,
      'domain': domain,
      'save_draft': true,
      'device': _deviceLabel(),
    });
    await refreshDrafts();
    return res['password'] as String;
  }

  Future<Map<String, dynamic>> computeTotp(
    String secretB32, {
    int digits = 6,
    int period = 30,
    String algorithm = 'SHA1',
  }) async {
    return _backend!.call('compute_totp', {
      'secret_b32': secretB32,
      'digits': digits,
      'period': period,
      'algorithm': algorithm,
    });
  }

  Future<void> refreshTotpItems() async {
    final b = _backend;
    if (b == null || !status.unlocked) return;
    final res = await b.call('list_totp_items');
    totpItems = (res['items'] as List? ?? const [])
        .map((e) => TotpItemEntry.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
    notifyListeners();
  }

  Future<List<Map<String, dynamic>>> parseOtpAuth(String uri) async {
    final res = await _backend!.call('parse_otpauth', {'uri': uri});
    return (res['entries'] as List? ?? const [])
        .map((e) => Map<String, dynamic>.from(e as Map))
        .toList();
  }

  Future<String> buildOtpAuthUri(String itemId) async {
    final res = await _backend!.call('build_otpauth', {'item_id': itemId});
    return res['uri'] as String;
  }

  Future<int> addTotpEntries(List<Map<String, dynamic>> entries) async {
    int added = 0;
    for (final e in entries) {
      await _backend!.call('put_item', {
        'payload': {
          'kind': 'login',
          'title': (e['title'] as String?)?.isNotEmpty == true ? e['title'] : '2FA 验证器',
          'tags': ['2fa'],
          'username': e['account'] as String? ?? '',
          'password': '',
          'uris': const <Map<String, dynamic>>[],
          'totp': {
            'secret_b32': e['secret_b32'],
            'digits': e['digits'] ?? 6,
            'period': e['period'] ?? 30,
            'algorithm': e['algorithm'] ?? 'SHA1',
            if (e['issuer'] != null) 'issuer': e['issuer'],
            if (e['account'] != null) 'account': e['account'],
          },
        },
      });
      added++;
    }
    await refreshItems();
    await refreshTotpItems();
    showToast('已加密导入 $added 条 2FA 验证码');
    _maybeBackgroundSync();
    return added;
  }

  Future<List<String>> decodeQrImageFile(String path) async {
    final res = await _backend!.call('decode_qr_image', {'path': path});
    return List<String>.from(res['codes'] as List? ?? const []);
  }

  Future<List<String>> captureMacScreenAndDecodeQr() async {
    if (!kEnableScreenSnip || !Platform.isMacOS) {
      throw UnsupportedError('当前版本不支持屏幕框选，请使用摄像头扫码或从图片识别二维码');
    }
    final tmpPath =
        '${Directory.systemTemp.path}/kuropass_qr_snip_${DateTime.now().millisecondsSinceEpoch}.png';
    try {
      final result = await Process.run('screencapture', ['-i', '-x', tmpPath]);
      final file = File(tmpPath);
      if (result.exitCode != 0 || !file.existsSync() || file.lengthSync() == 0) {
        return const [];
      }
      return await decodeQrImageFile(tmpPath);
    } finally {
      final f = File(tmpPath);
      if (f.existsSync()) {
        try {
          f.deleteSync();
        } catch (_) {}
      }
    }
  }

  Future<BitwardenPreview> previewBitwarden(String content, {String? password}) async {
    final res = await _backend!.call('preview_bitwarden', {
      'content': content,
      if (password != null && password.isNotEmpty) 'password': password,
    });
    return BitwardenPreview.fromJson(res);
  }

  Future<BitwardenPreview> importBitwarden(String content, {String? password}) async {
    busy = true;
    notifyListeners();
    try {
      final res = await _backend!.call('import_bitwarden', {
        'content': content,
        if (password != null && password.isNotEmpty) 'password': password,
      });
      final preview = BitwardenPreview.fromJson(
        Map<String, dynamic>.from(res['preview'] as Map),
      );
      await refreshItems();
      await refreshTotpItems();
      showToast('已从 Bitwarden 迁移 ${preview.totalItems} 条凭证（含 ${preview.totpCount} 条 2FA）');
      _maybeBackgroundSync();
      _notifyExternalDaemonReload();
      return preview;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<SshScanPreview> previewLocalSsh({String? sshDir}) async {
    if (!kEnableLocalSshImport) {
      throw UnsupportedError('当前版本不支持自动扫描本机 ~/.ssh 目录，请手动添加或导入 SSH 密钥');
    }
    final res = await _backend!.call('preview_local_ssh', {
      if (sshDir != null && sshDir.trim().isNotEmpty) 'ssh_dir': sshDir.trim(),
    });
    return SshScanPreview.fromJson(res);
  }

  Future<SshImportResult> importLocalSsh({
    String? sshDir,
    bool syncAfter = true,
  }) async {
    if (!kEnableLocalSshImport) {
      throw UnsupportedError('当前版本不支持自动扫描本机 ~/.ssh 目录，请手动添加或导入 SSH 密钥');
    }
    busy = true;
    notifyListeners();
    SshImportResult result;
    try {
      final res = await _backend!.call('import_local_ssh', {
        if (sshDir != null && sshDir.trim().isNotEmpty) 'ssh_dir': sshDir.trim(),
      });
      result = SshImportResult.fromJson(res);
      await refreshItems();
      showToast(
        '已加密导入 ${result.importedKeys} 把 SSH 私钥、${result.importedHosts} 个服务器账户（跳过 ${result.skippedKeys + result.skippedHosts} 个已存在条目）',
      );
    } finally {
      busy = false;
      notifyListeners();
    }
    if (syncAfter && (syncStatus.relayUrl?.isNotEmpty ?? false)) {
      await syncNow(silent: false);
    }
    return result;
  }

  Future<void> refreshSyncStatus() async {
    final b = _backend;
    if (b == null) return;
    try {
      final res = await b.call('sync_status');
      syncStatus = SyncStatusInfo.fromJson(res);
    } catch (_) {}
  }

  Future<void> setSyncRelayUrl(String url) async {
    final b = _backend;
    if (b == null) return;
    await b.call('sync_set_relay', {'relay_url': url.trim()});
    await refreshSyncStatus();
    _syncAutoSyncTimer();
    notifyListeners();
  }

  void _syncAutoSyncTimer() {
    final hasRelay =
        syncStatus.relayUrl != null && syncStatus.relayUrl!.isNotEmpty;
    final shouldRun = _enableAutoSync &&
        autoSyncEnabled &&
        status.unlocked &&
        _appInForeground &&
        hasRelay;
    if (!shouldRun) {
      _autoSyncTimer?.cancel();
      _autoSyncTimer = null;
      return;
    }
    if (_autoSyncTimer == null || !_autoSyncTimer!.isActive) {
      _autoSyncTimer = Timer.periodic(_autoSyncInterval, (_) {
        _maybeBackgroundSync();
      });
    }
  }

  void setAppLifecycleState(AppLifecycleState state) {
    switch (state) {
      case AppLifecycleState.resumed:
        _appInForeground = true;
        _syncAutoSyncTimer();
        _maybeBackgroundSync();
        unawaited(refreshDaemon());
        break;
      case AppLifecycleState.inactive:
      case AppLifecycleState.paused:
      case AppLifecycleState.hidden:
      case AppLifecycleState.detached:
        _appInForeground = false;
        _autoSyncTimer?.cancel();
        _autoSyncTimer = null;
        break;
    }
  }

  void _maybeBackgroundSync() {
    if (_disposed) return;
    if (!_enableAutoSync && _injectedBackend != null) return;
    final relay = syncStatus.relayUrl;
    if (relay == null || relay.isEmpty || syncing || !status.unlocked) return;
    lastAutoSyncAt = DateTime.now();
    unawaited(syncNow(silent: true));
  }

  Future<void> syncNow({String? overrideRelayUrl, bool silent = false}) async {
    if (_disposed) return;
    final b = _backend;
    if (b == null || !status.unlocked || syncing) return;
    if (overrideRelayUrl != null && overrideRelayUrl.trim().isNotEmpty) {
      await setSyncRelayUrl(overrideRelayUrl.trim());
    }
    final relay = syncStatus.relayUrl;
    if (relay == null || relay.isEmpty) {
      if (!silent) {
        syncError = '请先填写同步服务器地址（例如官方中继 https://sync.kuropass.com）';
        notifyListeners();
      }
      return;
    }

    syncing = true;
    if (!silent) syncError = null;
    notifyListeners();

    try {
      String accountId;
      String authToken;
      String? deviceId;
      String? deviceName;
      String? platform;
      var changed = false;

      if (syncStatus.cursor == 0) {
        final fullExport = await b.call('sync_export', {'include_all': true});
        accountId = fullExport['account_id'] as String;
        authToken = fullExport['auth_token_b64'] as String;
        deviceId = (fullExport['device_id'] as String?)?.trim();
        deviceName = (fullExport['device_name'] as String?)?.trim();
        platform = (fullExport['platform'] as String?)?.trim();
        final bootResp = await _httpClient
            .post(
              Uri.parse('$relay/_veyl/sync/bootstrap'),
              headers: {'Content-Type': 'application/json'},
              body: jsonEncode({
                'bundle': fullExport['bundle'],
                'auth_token_b64': authToken,
                'vaults': fullExport['vaults'],
                'items': fullExport['items'],
                if (deviceId != null && deviceId.isNotEmpty)
                  'device_id': deviceId,
                'device_name': (deviceName != null && deviceName.isNotEmpty)
                    ? deviceName
                    : _deviceLabel(),
                'platform': (platform != null && platform.isNotEmpty)
                    ? platform
                    : Platform.operatingSystem,
              }),
            )
            .timeout(const Duration(seconds: 10));
        if (bootResp.statusCode != 200) {
          throw Exception(
            _formatRelayQuotaOrError(
              bootResp.statusCode,
              bootResp.body,
              '同步服务器响应 ${bootResp.statusCode}',
            ),
          );
        }
        final bj = jsonDecode(bootResp.body) as Map<String, dynamic>;
        await b.call('sync_mark_pushed', {
          'accepted': bj['accepted'],
          'cursor': bj['cursor'],
        });
        changed = true;
      } else {
        final dirtyExport = await b.call('sync_export', {'include_all': false});
        accountId = dirtyExport['account_id'] as String;
        authToken = dirtyExport['auth_token_b64'] as String;
        deviceId = (dirtyExport['device_id'] as String?)?.trim();
        deviceName = (dirtyExport['device_name'] as String?)?.trim();
        platform = (dirtyExport['platform'] as String?)?.trim();
        final dirtyItems = dirtyExport['items'] as List? ?? const [];
        if (dirtyItems.isNotEmpty) {
          final pushBody = {
            'vaults': dirtyExport['vaults'],
            'items': dirtyItems.map((it) {
              final m = it as Map;
              final rev = (m['revision'] as num?)?.toInt() ?? 1;
              return {
                'item': m,
                'expected_base_revision': rev > 1 ? rev - 1 : 0,
              };
            }).toList(),
          };
          final pushResp = await _httpClient
              .post(
                Uri.parse('$relay/_veyl/sync/push'),
                headers: {
                  'Content-Type': 'application/json',
                  ..._syncAuthHeaders(
                    accountId: accountId,
                    authToken: authToken,
                    deviceId: deviceId,
                    deviceName: deviceName,
                    platform: platform,
                  ),
                },
                body: jsonEncode(pushBody),
              )
              .timeout(const Duration(seconds: 10));
          if (pushResp.statusCode != 200) {
            throw Exception(
              _formatRelayQuotaOrError(
                pushResp.statusCode,
                pushResp.body,
                '推送变更失败 ${pushResp.statusCode}',
              ),
            );
          }
          final pj = jsonDecode(pushResp.body) as Map<String, dynamic>;
          final conflicts = pj['conflicts'] as List? ?? const [];
          if (conflicts.isNotEmpty) {
            await b.call('sync_apply_pull', {
              'vaults': const <Map<String, dynamic>>[],
              'items': conflicts,
              'cursor': syncStatus.cursor,
              'device_name': _deviceLabel(),
            });
          }
          await b.call('sync_mark_pushed', {
            'accepted': pj['accepted'],
          });
          changed = true;
        }
      }

      await refreshSyncStatus();
      final pullResp = await _httpClient
          .get(
            Uri.parse('$relay/_veyl/sync/pull?since=${syncStatus.cursor}'),
            headers: _syncAuthHeaders(
              accountId: accountId,
              authToken: authToken,
              deviceId: deviceId,
              deviceName: deviceName,
              platform: platform,
            ),
          )
          .timeout(const Duration(seconds: 10));
      if (pullResp.statusCode != 200) {
        throw Exception('拉取变更失败 ${pullResp.statusCode}: ${pullResp.body}');
      }
      final pullJson = jsonDecode(pullResp.body) as Map<String, dynamic>;
      final pulledVaults = pullJson['vaults'] as List? ?? const [];
      final pulledItems = pullJson['items'] as List? ?? const [];
      if (pulledItems.isNotEmpty || pulledVaults.isNotEmpty) {
        await b.call('sync_apply_pull', {
          'vaults': pulledVaults,
          'items': pulledItems,
          'cursor': pullJson['cursor'],
          'device_name': _deviceLabel(),
        });
        changed = true;
      } else {
        await b.call('sync_mark_pushed', {
          'accepted': const <List<dynamic>>[],
          'cursor': pullJson['cursor'],
        });
      }

      await _syncBlobsWithRelay(b, relay, accountId, authToken);
      await refreshSyncStatus();
      if (changed || !silent) {
        await refreshItems();
        await refreshTotpItems();
      }
      if (!_hasPublishedPubkeyThisSession || !silent) {
        final ok = await publishSharePubkey(silent: true);
        if (ok) {
          _hasPublishedPubkeyThisSession = true;
        }
      }
      syncError = null;
      lastAutoSyncAt = DateTime.now();
      _syncAutoSyncTimer();
      _notifyExternalDaemonReload();
      if (!silent) {
        showToast('零知识同步完成 · 游标 #${syncStatus.cursor}');
      }
    } catch (e) {
      if (!silent) {
        syncError = e.toString();
        showToast('同步失败，请检查同步服务是否开启');
      }
    } finally {
      syncing = false;
      notifyListeners();
    }
  }

  Future<void> _syncBlobsWithRelay(
    VeylBackend b,
    String relay,
    String accountId,
    String authToken,
  ) async {
    try {
      final dirtyRes = await b.call('sync_dirty_blobs', {'include_all': false});
      final dirtyBlobs = (dirtyRes['blobs'] as List? ?? const []);
      for (final raw in dirtyBlobs) {
        final blob = Map<String, dynamic>.from(raw as Map);
        final blobId = blob['blob_id'] as String;
        if (blob['deleted'] == true) {
          final delResp = await _httpClient
              .delete(
                Uri.parse('$relay/_veyl/sync/blobs/$blobId'),
                headers: {
                  'X-Veyl-Account': accountId,
                  'X-Veyl-Auth': authToken,
                },
              )
              .timeout(const Duration(seconds: 15));
          if (delResp.statusCode == 200) {
            await b.call('sync_mark_blob_synced', {'blob_id': blobId});
          } else if (delResp.statusCode == 404) {
            return;
          }
        } else {
          final putResp = await _httpClient
              .put(
                Uri.parse('$relay/_veyl/sync/blobs/$blobId'),
                headers: {
                  'Content-Type': 'application/json',
                  'X-Veyl-Account': accountId,
                  'X-Veyl-Auth': authToken,
                },
                body: jsonEncode({
                  'vault_id': blob['vault_id'],
                  'crypto_version': blob['crypto_version'],
                  'nonce_b64': blob['nonce_b64'],
                  'ciphertext_b64': blob['ciphertext_b64'],
                  'size_bytes': blob['size_bytes'],
                  'updated_at': blob['updated_at'],
                }),
              )
              .timeout(const Duration(seconds: 60));
          if (putResp.statusCode == 200) {
            await b.call('sync_mark_blob_synced', {'blob_id': blobId});
          } else if (putResp.statusCode == 404) {
            return;
          } else if (putResp.statusCode == 413) {
            throw Exception('云端文件存储已达 50 MB 上限');
          }
        }
      }

      final missingRes = await b.call('sync_missing_blobs');
      final missingIds = List<String>.from(missingRes['blob_ids'] as List? ?? const []);
      for (final blobId in missingIds) {
        final getResp = await _httpClient
            .get(
              Uri.parse('$relay/_veyl/sync/blobs/$blobId'),
              headers: {
                'X-Veyl-Account': accountId,
                'X-Veyl-Auth': authToken,
              },
            )
            .timeout(const Duration(seconds: 60));
        if (getResp.statusCode == 200) {
          final body = jsonDecode(getResp.body) as Map<String, dynamic>;
          final remoteBlob = body['blob'];
          if (remoteBlob is Map) {
            await b.call('sync_apply_blob', {'blob': remoteBlob});
          }
        }
      }
    } catch (e) {
      if (e.toString().contains('50 MB')) rethrow;
    }
  }

  Future<bool> joinFromSyncServer({
    required String relayUrl,
    required String email,
    required String masterPassword,
    bool enableBiometricAfterUnlock = false,
  }) async {
    final b = _backend;
    if (b == null) return false;
    final cleanRelay = relayUrl.trim().replaceAll(RegExp(r'/+$'), '');
    final cleanEmail = email.trim().toLowerCase();

    busy = true;
    lastError = null;
    notifyListeners();
    try {
      final preResp = await _httpClient
          .post(
            Uri.parse('$cleanRelay/_veyl/sync/prelogin'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({'email': cleanEmail}),
          )
          .timeout(const Duration(seconds: 8));
      if (preResp.statusCode != 200) {
        throw Exception('未在同步服务器找到该账户 (${preResp.statusCode})');
      }
      final pre = jsonDecode(preResp.body) as Map<String, dynamic>;
      final kdfJson = pre['kdf_params_json'] as String? ?? '{}';
      final authRes = await b.call('sync_derive_login_auth', {
        'email': cleanEmail,
        'master_password': masterPassword,
        'account_salt_b64': pre['account_salt_b64'],
        'kdf_params_json': kdfJson,
      });

      final deviceId = (authRes['device_id'] as String?)?.trim();
      final loginResp = await _httpClient
          .post(
            Uri.parse('$cleanRelay/_veyl/sync/login'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'email': cleanEmail,
              'auth_token_b64': authRes['auth_token_b64'],
              if (deviceId != null && deviceId.isNotEmpty) 'device_id': deviceId,
              'device_name': _deviceLabel(),
              'platform': Platform.operatingSystem,
            }),
          )
          .timeout(const Duration(seconds: 12));
      if (loginResp.statusCode != 200) {
        if (loginResp.statusCode == 401) {
          throw Exception('同步登录验证失败：主密码不匹配');
        }
        throw Exception(
          _formatRelayQuotaOrError(
            loginResp.statusCode,
            loginResp.body,
            '同步登录失败 (${loginResp.statusCode})',
          ),
        );
      }
      final lj = jsonDecode(loginResp.body) as Map<String, dynamic>;
      final impRes = await b.call('sync_import_account', {
        'bundle': lj['account'],
        'vaults': lj['vaults'],
        'items': lj['items'],
        'cursor': lj['cursor'],
        'master_password': masterPassword,
        if (deviceId != null && deviceId.isNotEmpty) 'device_id': deviceId,
        'device_name': _deviceLabel(),
        'platform': Platform.operatingSystem,
        'relay_url': cleanRelay,
      });
      await refreshStatus();
      if (enableBiometricAfterUnlock && biometricCapability.supported) {
        await enableBiometricUnlock(skipPrompt: true);
      }
      await publishSharePubkey(silent: true);
      _hasPublishedPubkeyThisSession = true;
      showToast('已零知识同步并解密 ${impRes['imported_count']} 条凭证');
      await _onVaultUnlocked();
      return true;
    } catch (e) {
      lastError = _friendlyError(e, action: 'unlock');
      return false;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  String _friendlyError(Object e, {String action = 'general'}) {
    final raw = e.toString().replaceFirst('Exception: ', '').trim();
    final lower = raw.toLowerCase();
    if (lower.contains('aead authentication failed') ||
        lower.contains('authenticationfailed') ||
        lower.contains('authentication failed')) {
      return switch (action) {
        'unlock' => '主密码不正确，请检查大小写或符号后重试',
        'recover' => '恢复码不正确，请核对 KPR1-... 恢复码是否完整',
        'change_password' => '当前主密码不正确',
        _ => '加密认证校验失败，请检查输入的凭据是否正确',
      };
    }
    if (lower.contains('invalid recovery code') ||
        lower.contains('invalidrecoverycode')) {
      return '恢复码格式或校验和无效，请核对 KPR1-... 恢复码';
    }
    return raw;
  }

  Map<String, String> _syncAuthHeaders({
    required String accountId,
    required String authToken,
    String? deviceId,
    String? deviceName,
    String? platform,
  }) {
    final headers = <String, String>{
      'X-Veyl-Account': accountId,
      'X-Veyl-Auth': authToken,
    };
    if (deviceId != null && deviceId.isNotEmpty) {
      headers['X-Veyl-Device'] = deviceId;
      headers['X-Veyl-Device-Name'] =
          (deviceName != null && deviceName.isNotEmpty) ? deviceName : _deviceLabel();
      headers['X-Veyl-Platform'] =
          (platform != null && platform.isNotEmpty) ? platform : Platform.operatingSystem;
    }
    return headers;
  }

  static String formatByteLimit(int bytes) {
    const mib = 1024 * 1024;
    if (bytes >= mib && bytes % mib == 0) return '${bytes ~/ mib} MB';
    if (bytes >= mib) return '${(bytes / mib).toStringAsFixed(1)} MB';
    return '$bytes 字节';
  }

  String _formatTtlLimit(int seconds) {
    if (seconds <= 0) return '0 秒';
    if (seconds % 86400 == 0) return '${seconds ~/ 86400} 天';
    if (seconds % 3600 == 0) return '${seconds ~/ 3600} 小时';
    if (seconds % 60 == 0) return '${seconds ~/ 60} 分钟';
    return '$seconds 秒';
  }

  Map<String, dynamic>? get cachedShareLimits {
    final relay = _effectiveRelayUrl();
    if (relay.isEmpty || _cachedShareLimits == null || _cachedShareLimitsKey == null) {
      return null;
    }
    final acct = (syncStatus.accountId ?? '').trim();
    if (acct.isNotEmpty) {
      return _cachedShareLimitsKey == '$relay|$acct' ? _cachedShareLimits : null;
    }
    return _cachedShareLimitsKey!.startsWith('$relay|') ? _cachedShareLimits : null;
  }

  Future<Map<String, dynamic>?> fetchShareLimits() async {
    final b = _backend;
    if (b == null || !status.unlocked) return null;
    final relay = _effectiveRelayUrl();
    if (relay.isEmpty) return null;
    try {
      final myPubRes = await b.call('account_share_pubkey');
      final myPub = myPubRes['pubkey'] as Map<String, dynamic>?;
      final accountId = (myPub?['account_id'] ?? '').toString().trim();
      final authToken = (myPubRes['auth_token_b64'] ?? '').toString().trim();
      if (accountId.isEmpty || authToken.isEmpty) return null;
      final resp = await _httpClient
          .get(
            Uri.parse('$relay/_veyl/devices'),
            headers: {
              'X-Veyl-Account': accountId,
              'X-Veyl-Auth': authToken,
            },
          )
          .timeout(const Duration(seconds: 6));
      if (resp.statusCode != 200) return null;
      final decoded = jsonDecode(resp.body);
      if (decoded is! Map) return null;
      final tier = (decoded['tier'] ?? '').toString().trim().toLowerCase();
      final maxTtl = (decoded['max_share_ttl_sec'] as num?)?.toInt() ??
          _defaultShareTtlForTier(tier);
      final maxClaims = (decoded['max_share_claims'] as num?)?.toInt() ??
          _defaultShareClaimsForTier(tier);
      final maxBytes = (decoded['max_share_payload_bytes'] as num?)?.toInt() ??
          _defaultSharePayloadBytesForTier(tier);
      if (maxTtl == null && maxClaims == null && maxBytes == null) return null;
      final limits = <String, dynamic>{'tier': tier};
      if (maxTtl != null) limits['max_share_ttl_sec'] = maxTtl;
      if (maxClaims != null) limits['max_share_claims'] = maxClaims;
      if (maxBytes != null) limits['max_share_payload_bytes'] = maxBytes;
      _cachedShareLimitsKey = '$relay|$accountId';
      _cachedShareLimits = Map<String, dynamic>.unmodifiable(limits);
      return limits;
    } catch (_) {
      return null;
    }
  }

  int? _defaultShareTtlForTier(String tier) {
    if (tier.isEmpty) return null;
    return tier == 'free' ? 7 * 86400 : 30 * 86400;
  }

  int? _defaultShareClaimsForTier(String tier) {
    if (tier.isEmpty) return null;
    return tier == 'free' ? 5 : 100;
  }

  int? _defaultSharePayloadBytesForTier(String tier) {
    if (tier.isEmpty) return null;
    return tier == 'free' ? 5 * 1024 * 1024 : 64 * 1024 * 1024;
  }

  String _formatRelayQuotaOrError(int statusCode, String bodyStr, String fallback) {
    try {
      final decoded = jsonDecode(bodyStr);
      if (decoded is Map) {
        final code = decoded['code']?.toString() ?? '';
        switch (code) {
          case 'DEVICE_LIMIT_EXCEEDED':
            return '该同步节点已达设备数量上限，请先解绑闲置设备或切换其他同步节点';
          case 'CLOUD_TRIAL_EXPIRED':
            return '该同步节点的免费云同步体验期已结束；本机密文库读写与导出不受影响，可切换自建同步节点';
          case 'DEVICE_REVOKE_LIMIT_EXCEEDED':
            return '该同步节点在最近 30 天内的设备解绑次数已达上限，请稍后再试或切换其他同步节点';
          case 'DEVICE_REVOKE_OTP_REQUIRED':
            return '该同步节点要求完成邮箱验证码确认后方可解绑设备';
          case 'STORAGE_QUOTA_EXCEEDED':
            return '该同步节点密文存储空间已达上限，请清理旧条目或切换其他同步节点';
          case 'SHARE_PAYLOAD_TOO_LARGE':
            final maxBytes = (decoded['max_share_payload_bytes'] as num?)?.toInt();
            final limit = maxBytes != null
                ? '（当前上限 ${formatByteLimit(maxBytes)}）'
                : '';
            return '分享内容超出当前套餐上限$limit，请缩减分享内容后重试';
          case 'SHARE_TTL_EXCEEDED':
            final maxTtl = (decoded['max_share_ttl_sec'] as num?)?.toInt();
            final limit =
                maxTtl != null ? '（最长 ${_formatTtlLimit(maxTtl)}）' : '';
            return '分享有效期超出当前套餐上限$limit，请缩短有效期后重试';
          case 'SHARE_CLAIMS_EXCEEDED':
            final maxClaims = (decoded['max_share_claims'] as num?)?.toInt();
            final limit = maxClaims != null ? '（最多 $maxClaims 次）' : '';
            return '可提取次数超出当前套餐上限$limit，请减少可提取次数后重试';
        }
        if (statusCode == 413) {
          return '分享或上传内容过大，超出服务端载荷上限，请缩减内容或附件后重试';
        }
        final err = decoded['error']?.toString() ?? '';
        if (err.isNotEmpty) return '$fallback: $err';
      }
    } catch (_) {}
    if (statusCode == 413) {
      return '分享或上传内容过大，超出服务端载荷上限，请缩减内容或附件后重试';
    }
    return '$fallback: $bodyStr';
  }

  String _parseErrorFromResponse(http.Response resp, String fallback) {
    try {
      final body = jsonDecode(resp.body);
      if (body is Map && body['error'] is String && (body['error'] as String).isNotEmpty) {
        return body['error'] as String;
      }
    } catch (_) {}
    return '$fallback (HTTP ${resp.statusCode})';
  }

  Future<PasswordStrengthInfo> checkPasswordStrength(
    String password, {
    String? email,
  }) async {
    final b = _backend;
    if (b == null) {
      return const PasswordStrengthInfo(
        score: 0,
        label: '极弱',
        guessesLog10: 0.0,
        crackTimeDisplay: 'less than a second',
        charCount: 0,
        meetsMasterPolicy: false,
      );
    }
    final res = await b.call('check_password_strength', {
      'password': password,
      if (email != null && email.trim().isNotEmpty) 'email': email.trim(),
    });
    return PasswordStrengthInfo.fromJson(res);
  }

  Future<Map<String, dynamic>> probeRelayHealth(String relayUrl) async {
    final cleanRelay = relayUrl.trim().replaceAll(RegExp(r'/+$'), '');
    if (cleanRelay.isEmpty) {
      return const {
        'online': false,
        'emailVerificationRequired': false,
        'emailNotifications': false,
        'supportsAccountReset': false,
      };
    }
    try {
      final resp = await _httpClient
          .get(Uri.parse('$cleanRelay/_veyl/sync/health'))
          .timeout(const Duration(seconds: 6));
      if (resp.statusCode != 200) {
        return const {
          'online': false,
          'emailVerificationRequired': false,
          'emailNotifications': false,
          'supportsAccountReset': false,
        };
      }
      final j = jsonDecode(resp.body) as Map<String, dynamic>;
      return {
        'online': j['ok'] == true,
        'emailVerificationRequired': j['email_verification_required'] == true,
        'emailNotifications': j['email_notifications'] == true,
        'supportsAccountReset': j['supports_account_reset'] == true,
      };
    } catch (_) {
      return const {
        'online': false,
        'emailVerificationRequired': false,
        'emailNotifications': false,
        'supportsAccountReset': false,
      };
    }
  }

  Future<Map<String, dynamic>> sendVerificationCode({
    required String relayUrl,
    required String email,
    required String purpose,
  }) async {
    final cleanRelay = relayUrl.trim().replaceAll(RegExp(r'/+$'), '');
    final cleanEmail = email.trim().toLowerCase();
    final resp = await _httpClient
        .post(
          Uri.parse('$cleanRelay/_veyl/auth/send-code'),
          headers: {'Content-Type': 'application/json'},
          body: jsonEncode({'email': cleanEmail, 'purpose': purpose}),
        )
        .timeout(const Duration(seconds: 12));
    if (resp.statusCode != 200) {
      throw Exception(_parseErrorFromResponse(resp, '获取邮箱验证码失败'));
    }
    return jsonDecode(resp.body) as Map<String, dynamic>;
  }

  Future<bool> registerCloudAccount({
    required String relayUrl,
    required String email,
    required String masterPassword,
    String? verificationCode,
    String? passwordHint,
    bool autoSetupRecoveryCode = true,
    bool enableBiometricAfterUnlock = false,
  }) async {
    final b = _backend;
    if (b == null) return false;
    final cleanRelay = relayUrl.trim().replaceAll(RegExp(r'/+$'), '');
    final cleanEmail = email.trim().toLowerCase();
    final cleanHint = passwordHint?.trim() ?? '';

    busy = true;
    lastError = null;
    notifyListeners();
    var localInitialized = false;
    try {
      await b.call('init_account', {
        'email': cleanEmail,
        'master_password': masterPassword,
        'device_name': _deviceLabel(),
        'platform': Platform.operatingSystem,
        if (cleanHint.isNotEmpty) 'password_hint': cleanHint,
      });
      localInitialized = true;

      final fullExport = await b.call('sync_export', {'include_all': true});
      final resp = await _httpClient
          .post(
            Uri.parse('$cleanRelay/_veyl/auth/register'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'bundle': fullExport['bundle'],
              'auth_token_b64': fullExport['auth_token_b64'],
              if (verificationCode != null && verificationCode.trim().isNotEmpty)
                'verification_code': verificationCode.trim(),
              'vaults': fullExport['vaults'],
              'items': fullExport['items'],
            }),
          )
          .timeout(const Duration(seconds: 15));

      if (resp.statusCode != 200) {
        throw Exception(_parseErrorFromResponse(resp, '云端账号注册失败'));
      }

      final rj = jsonDecode(resp.body) as Map<String, dynamic>;
      await b.call('sync_set_relay', {'relay_url': cleanRelay});
      await b.call('sync_mark_pushed', {
        'accepted': rj['accepted'] ?? const <List<dynamic>>[],
        'cursor': rj['cursor'] ?? 0,
      });

      if (autoSetupRecoveryCode) {
        await _setupRecoveryCodeInternal(
          syncToCloud: true,
          overrideRelayUrl: cleanRelay,
        );
      }
      await refreshStatus();
      if (enableBiometricAfterUnlock && biometricCapability.supported) {
        await enableBiometricUnlock(skipPrompt: true);
      }
      await publishSharePubkey(silent: true);
      _hasPublishedPubkeyThisSession = true;
      showToast('账号注册成功并已启用云端零知识同步');
      await _onVaultUnlocked();
      return true;
    } catch (e) {
      if (localInitialized) {
        try {
          await b.call('reset_local_vault', {'confirm': true});
        } catch (_) {}
      }
      lastError = _friendlyError(e);
      return false;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<bool> setPasswordHint(String? hint) async {
    final b = _backend;
    if (b == null || !status.unlocked) return false;
    busy = true;
    lastError = null;
    notifyListeners();
    try {
      final cleanHint = hint?.trim() ?? '';
      await b.call('set_password_hint', {'hint': cleanHint});
      final relay = _effectiveRelayUrl();
      if (relay.isNotEmpty) {
        final exp = await b.call('sync_export', {'include_all': false});
        final resp = await _httpClient
            .post(
              Uri.parse('$relay/_veyl/sync/hint'),
              headers: {
                'Content-Type': 'application/json',
                'X-Veyl-Account': exp['account_id'] as String,
                'X-Veyl-Auth': exp['auth_token_b64'] as String,
              },
              body: jsonEncode({
                'password_hint': cleanHint.isEmpty ? null : cleanHint,
              }),
            )
            .timeout(const Duration(seconds: 8));
        if (resp.statusCode != 200 && resp.statusCode != 404) {
          throw Exception(_parseErrorFromResponse(resp, '云端同步密码提示失败'));
        }
      }
      await refreshStatus();
      showToast(cleanHint.isEmpty ? '已清除密码提示词' : '密码提示词已保存');
      return true;
    } catch (e) {
      lastError = _friendlyError(e);
      return false;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<String?> _setupRecoveryCodeInternal({
    bool syncToCloud = true,
    String? overrideRelayUrl,
  }) async {
    final b = _backend;
    if (b == null) return null;
    final res = await b.call('setup_recovery_code');
    final code = res['recovery_code'] as String?;
    newlyCreatedRecoveryCode = code;
    final relay = (overrideRelayUrl ?? _effectiveRelayUrl())
        .trim()
        .replaceAll(RegExp(r'/+$'), '');
    if (syncToCloud && relay.isNotEmpty) {
      try {
        final exp = await b.call('sync_export', {'include_all': false});
        final resp = await _httpClient
            .post(
              Uri.parse('$relay/_veyl/sync/recovery/setup'),
              headers: {
                'Content-Type': 'application/json',
                'X-Veyl-Account': exp['account_id'] as String,
                'X-Veyl-Auth': exp['auth_token_b64'] as String,
              },
              body: jsonEncode({
                'recovery_salt_b64': res['recovery_salt_b64'],
                'recovery_version': res['recovery_version'],
                'recovery_encrypted_keyset_b64':
                    res['recovery_encrypted_keyset_b64'],
                'recovery_auth_token_b64': res['recovery_auth_token_b64'],
              }),
            )
            .timeout(const Duration(seconds: 10));
        if (resp.statusCode != 200 && resp.statusCode != 404) {
          throw Exception(_parseErrorFromResponse(resp, '上传恢复码云端备份失败'));
        }
      } catch (_) {
        // Unupgraded / offline relay keeps local recovery intact without failing setup.
      }
    }
    return code;
  }

  Future<String?> setupRecoveryCode({bool silentToast = false}) async {
    final b = _backend;
    if (b == null || !status.unlocked) return null;
    busy = true;
    lastError = null;
    notifyListeners();
    try {
      final code = await _setupRecoveryCodeInternal(syncToCloud: true);
      await refreshStatus();
      if (!silentToast && code != null) {
        showToast('已生成离线恢复码 (KPR1)，请立即妥善备份');
      }
      return code;
    } catch (e) {
      lastError = _friendlyError(e);
      return null;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<bool> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
  }) async {
    final b = _backend;
    if (b == null) return false;

    busy = true;
    lastError = null;
    notifyListeners();
    try {
      final prep = await b.call('prepare_password_change', {
        'current_password': currentPassword,
        'new_password': newPassword,
      });

      final relay = syncStatus.relayUrl?.trim().replaceAll(RegExp(r'/+$'), '');
      if (relay != null && relay.isNotEmpty) {
        final resp = await _httpClient
            .post(
              Uri.parse('$relay/_veyl/sync/change-password'),
              headers: {
                'Content-Type': 'application/json',
                'X-Veyl-Account': prep['account_id'] as String,
                'X-Veyl-Auth': prep['old_auth_token_b64'] as String,
              },
              body: jsonEncode({
                'new_auth_token_b64': prep['new_auth_token_b64'],
                'bundle': prep['bundle'],
              }),
            )
            .timeout(const Duration(seconds: 15));
        if (resp.statusCode != 200 && resp.statusCode != 404) {
          try {
            await b.call('cancel_password_change');
          } catch (_) {}
          throw Exception(_parseErrorFromResponse(resp, '云端主密码同步更新失败'));
        }
      }

      final committed = await b.call('commit_password_change');
      await refreshStatus();
      await _refreshBiometricBundleIfEnabled();
      final ver = committed['keyset_version'] ?? '';
      showToast('主密码已安全更新（Keyset v$ver）');
      return true;
    } catch (e) {
      try {
        await b.call('cancel_password_change');
      } catch (_) {}
      lastError = _friendlyError(e, action: 'change_password');
      return false;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<bool> resetMasterPasswordWithBiometrics({
    required String newPassword,
    String? passwordHint,
  }) async {
    final b = _backend;
    if (b == null || !status.unlocked) return false;

    busy = true;
    lastError = null;
    notifyListeners();
    try {
      biometricCapability = await _biometricAuth.checkCapability();
      if (!biometricCapability.supported || !biometricEnabled) {
        throw Exception('需先开启生物识别快速登录才能免旧密码重设主密码');
      }
      final authed = await _biometricAuth.authenticate(
        reason: '验证${biometricCapability.displayLabel}以无损重设主密码',
      );
      if (!authed) {
        return false;
      }

      final cleanHint = passwordHint?.trim() ?? '';
      final prep = await b.call('prepare_biometric_password_reset', {
        'new_password': newPassword,
        if (cleanHint.isNotEmpty) 'password_hint': cleanHint,
      });

      final relay = syncStatus.relayUrl;
      if (relay != null && relay.isNotEmpty) {
        final resp = await _httpClient
            .post(
              Uri.parse('$relay/_veyl/sync/change-password'),
              headers: {
                'Content-Type': 'application/json',
                'X-Veyl-Account': prep['account_id'] as String,
                'X-Veyl-Auth': prep['old_auth_token_b64'] as String,
              },
              body: jsonEncode({
                'new_auth_token_b64': prep['new_auth_token_b64'],
                'bundle': prep['bundle'],
              }),
            )
            .timeout(const Duration(seconds: 15));
        if (resp.statusCode != 200 && resp.statusCode != 404) {
          try {
            await b.call('cancel_password_change');
          } catch (_) {}
          throw Exception(_parseErrorFromResponse(resp, '云端同步新主密码失败'));
        }
      }

      final committed = await b.call('commit_password_change');
      if (cleanHint.isNotEmpty) {
        await b.call('set_password_hint', {'hint': cleanHint});
      }
      await refreshStatus();
      await _refreshBiometricBundleIfEnabled();
      final ver = committed['keyset_version'] ?? '';
      showToast('已通过生物识别无损重设主密码（Keyset v$ver）');
      return true;
    } catch (e) {
      try {
        await b.call('cancel_password_change');
      } catch (_) {}
      lastError = _friendlyError(e, action: 'change_password');
      return false;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<bool> recoverLocalWithCode({
    required String recoveryCode,
    required String newPassword,
    String? passwordHint,
  }) async {
    final b = _backend;
    if (b == null) return false;

    busy = true;
    lastError = null;
    notifyListeners();
    try {
      final cleanHint = passwordHint?.trim() ?? '';
      if (cleanHint.isNotEmpty && cleanHint == newPassword) {
        throw Exception('密码提示词不能与主密码相同');
      }
      final prep = await b.call('prepare_recovery_with_code', {
        'recovery_code': recoveryCode.trim(),
        'new_password': newPassword,
      });

      final bundle = Map<String, dynamic>.from(prep['bundle'] as Map);
      if (cleanHint.isNotEmpty) {
        bundle['password_hint'] = cleanHint;
      }

      var cloud404 = false;
      final relay = syncStatus.relayUrl;
      if (relay != null && relay.isNotEmpty) {
        final resp = await _httpClient
            .post(
              Uri.parse('$relay/_veyl/sync/recover'),
              headers: {'Content-Type': 'application/json'},
              body: jsonEncode({
                'email': prep['email'],
                'recovery_auth_token_b64': prep['recovery_auth_token_b64'],
                'new_auth_token_b64': prep['new_auth_token_b64'],
                'bundle': bundle,
              }),
            )
            .timeout(const Duration(seconds: 15));
        if (resp.statusCode == 404) {
          cloud404 = true;
        } else if (resp.statusCode != 200) {
          try {
            await b.call('cancel_password_change');
          } catch (_) {}
          throw Exception(_parseErrorFromResponse(resp, '云端恢复码重设主密码失败'));
        }
      }

      await b.call('commit_recovery_password_change');
      if (cleanHint.isNotEmpty) {
        await b.call('set_password_hint', {'hint': cleanHint});
      }
      await refreshStatus();
      await _refreshBiometricBundleIfEnabled();
      _syncAutoSyncTimer();
      showToast(
        cloud404
            ? '本地主密码已恢复并解锁（当前云中继版本暂不支持恢复码同步）'
            : '已使用恢复码无损恢复全部凭证并设置新主密码',
      );
      return true;
    } catch (e) {
      try {
        await b.call('cancel_password_change');
      } catch (_) {}
      lastError = _friendlyError(e, action: 'recover');
      return false;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<bool> recoverRemoteWithCode({
    required String relayUrl,
    required String email,
    required String recoveryCode,
    required String newPassword,
    String? passwordHint,
  }) async {
    final b = _backend;
    if (b == null) return false;
    final cleanRelay = relayUrl.trim().replaceAll(RegExp(r'/+$'), '');
    final cleanEmail = email.trim().toLowerCase();
    final cleanCode = recoveryCode.trim();
    final cleanHint = passwordHint?.trim() ?? '';

    busy = true;
    lastError = null;
    notifyListeners();
    var localInitialized = false;
    try {
      if (cleanHint.isNotEmpty && cleanHint == newPassword) {
        throw Exception('密码提示词不能与主密码相同');
      }
      final preResp = await _httpClient
          .post(
            Uri.parse('$cleanRelay/_veyl/sync/prelogin'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({'email': cleanEmail}),
          )
          .timeout(const Duration(seconds: 8));
      if (preResp.statusCode != 200) {
        throw Exception(_parseErrorFromResponse(preResp, '未在同步服务器找到该账号'));
      }
      final pre = jsonDecode(preResp.body) as Map<String, dynamic>;
      final recSaltB64 = pre['recovery_salt_b64'] as String?;
      if (pre['has_recovery_code'] != true ||
          recSaltB64 == null ||
          recSaltB64.isEmpty) {
        throw Exception('该云端账号尚未开启恢复码备份');
      }

      final authRes = await b.call('derive_recovery_auth', {
        'recovery_code': cleanCode,
        'recovery_salt_b64': recSaltB64,
      });
      final recAuth = authRes['recovery_auth_token_b64'] as String;

      final fetchResp = await _httpClient
          .post(
            Uri.parse('$cleanRelay/_veyl/sync/recovery/fetch'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'email': cleanEmail,
              'recovery_auth_token_b64': recAuth,
            }),
          )
          .timeout(const Duration(seconds: 15));
      if (fetchResp.statusCode != 200) {
        throw Exception(_parseErrorFromResponse(fetchResp, '恢复码验证或拉取云端密文失败'));
      }
      final fj = jsonDecode(fetchResp.body) as Map<String, dynamic>;

      final recRes = await b.call('recover_remote_account', {
        'recovery_code': cleanCode,
        'new_password': newPassword,
        'bundle': fj['account'],
        'vaults': fj['vaults'],
        'items': fj['items'],
        'cursor': fj['cursor'] ?? 0,
        'device_name': _deviceLabel(),
        'platform': Platform.operatingSystem,
        'relay_url': cleanRelay,
      });
      localInitialized = true;

      final chg = Map<String, dynamic>.from(recRes['change_result'] as Map);
      final bundle = Map<String, dynamic>.from(chg['bundle'] as Map);
      if (cleanHint.isNotEmpty) {
        bundle['password_hint'] = cleanHint;
      }

      final commitResp = await _httpClient
          .post(
            Uri.parse('$cleanRelay/_veyl/sync/recover'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'email': cleanEmail,
              'recovery_auth_token_b64': recAuth,
              'new_auth_token_b64': chg['new_auth_token_b64'],
              'bundle': bundle,
            }),
          )
          .timeout(const Duration(seconds: 15));
      if (commitResp.statusCode != 200) {
        throw Exception(_parseErrorFromResponse(commitResp, '云端同步新主密码失败'));
      }

      if (cleanHint.isNotEmpty) {
        await b.call('set_password_hint', {'hint': cleanHint});
      }
      await refreshStatus();
      await publishSharePubkey(silent: true);
      _hasPublishedPubkeyThisSession = true;
      _syncAutoSyncTimer();
      showToast('已从云端恢复 ${recRes['imported_count']} 条凭证并重设主密码');
      return true;
    } catch (e) {
      if (localInitialized) {
        try {
          await b.call('reset_local_vault', {'confirm': true});
        } catch (_) {}
      }
      lastError = _friendlyError(e, action: 'recover');
      return false;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<bool> resetAccount({
    required bool resetCloud,
    String? relayUrl,
    String? email,
    String? verificationCode,
  }) async {
    final b = _backend;
    if (b == null) return false;

    busy = true;
    lastError = null;
    notifyListeners();
    try {
      if (resetCloud) {
        final cleanRelay = (relayUrl ?? '').trim().replaceAll(RegExp(r'/+$'), '');
        final cleanEmail = (email ?? '').trim().toLowerCase();
        if (cleanRelay.isEmpty || cleanEmail.isEmpty) {
          throw Exception('请填写同步服务地址与账号邮箱');
        }
        final resp = await _httpClient
            .post(
              Uri.parse('$cleanRelay/_veyl/auth/reset-account'),
              headers: {'Content-Type': 'application/json'},
              body: jsonEncode({
                'email': cleanEmail,
                'verification_code': (verificationCode ?? '').trim(),
                'confirm_erase': true,
              }),
            )
            .timeout(const Duration(seconds: 15));
        if (resp.statusCode != 200) {
          throw Exception(_parseErrorFromResponse(resp, '云端账号重置失败'));
        }
      }

      await _stopEmbeddedDaemon();
      await b.call('reset_local_vault', {'confirm': true});
      await _biometricAuth.deleteUnlockBundle();
      _prefBiometricEnabled = false;
      biometricEnabled = false;
      await _savePrefs();
      newlyCreatedRecoveryCode = null;
      _lastSeenReloadSeq = 0;
      items = [];
      selectedItemId = null;
      selectedItemPayload = null;
      drafts = [];
      totpItems = [];
      directShareInbox = [];
      syncError = null;
      _cachedShareLimitsKey = null;
      _cachedShareLimits = null;
      await refreshStatus();
      await refreshDaemon(allowAutoStart: false);
      showToast('账号已重置，可重新注册');
      return true;
    } catch (e) {
      lastError = e.toString().replaceFirst('Exception: ', '');
      return false;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  String buildEmergencyKitText({String? recoveryCode}) {
    final rc = (recoveryCode ?? newlyCreatedRecoveryCode ?? '').trim();
    final email = status.email ?? syncStatus.email ?? '-';
    final acct = syncStatus.accountId ?? '-';
    final relay = syncStatus.relayUrl ?? kDefaultRelayUrl;
    final rcLine = rc.isNotEmpty
        ? 'Recovery Code: $rc\n'
        : (status.hasRecoveryCode ? 'Recovery Code: <已在本地/云端加密保护>\n' : '');
    return 'KuroPass Account Info (零知识账户备份)\n'
        'Email: $email\n'
        'Account ID: $acct\n'
        'Sync Relay: $relay\n'
        '$rcLine'
        'Note: 请妥善保存恢复码（忘密时可无损解密全部数据并重设主密码）。';
  }

  Future<String?> buildSyncPairingUri(String relayUrl) async {
    final b = _backend;
    if (b == null) return null;
    final res = await b.call('sync_build_pairing_uri', {
      'relay_url': relayUrl.trim(),
    });
    return res['uri'] as String?;
  }

  Future<Map<String, dynamic>> parseSyncPairingUri(String uri) async {
    return _backend!.call('sync_parse_pairing_uri', {'uri': uri});
  }

  Future<void> refreshDrafts() async {
    final b = _backend;
    if (b == null || !status.unlocked) return;
    final dr = await b.call('list_generator_drafts', {'limit': 15});
    drafts = (dr['drafts'] as List? ?? const [])
        .map((e) => GeneratorDraft.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
    notifyListeners();
  }

  Future<void> seedDemoWorkspace() async {
    if (_backend == null || !status.unlocked) return;
    await putItem({
      'kind': 'login',
      'title': 'GitHub Enterprise',
      'tags': ['work', 'sso'],
      'username': 'demo@kuropass.com',
      'password': 'KuroPass-Demo#2026!',
      'uris': [
        {'uri': 'https://github.com', 'match_mode': 'domain'}
      ],
      'totp': {'secret_b32': 'JBSWY3DPEHPK3PXP', 'digits': 6, 'period': 30, 'algorithm': 'SHA1'},
      'notes': '包含实时 6 位 TOTP 验证码与自动剪贴板自毁演示',
    });
    await putItem({
      'kind': 'api_secret',
      'title': 'Stripe Live Production',
      'project': 'my-app',
      'env': 'prod',
      'tags': ['billing', 'agent-controlled'],
      'value': 'sk_live_51DemoZeroPlaintext998877',
      'env_var': 'STRIPE_API_KEY',
      'inject_mode': 'header',
      'header_name': 'Authorization',
      'header_prefix': 'Bearer ',
      'allowed_hosts': ['api.stripe.com'],
      'risk_tier': 'high',
      'git_repos': [
        {'repo_id': 'github.com/example/my-app', 'branch_env_map': {}, 'auto_inject_mode': 'proxy_placeholder'}
      ],
      'rules': [
        {'methods': ['GET', 'HEAD'], 'path_prefix': '/v1/', 'action': 'allow', 'max_ttl_sec': 3600},
        {
          'methods': ['POST', 'DELETE'],
          'path_prefix': '/v1/refunds',
          'action': 'require_approval',
          'max_ttl_sec': 300,
          'body_constraints': [
            {'json_path': r'$.amount', 'max_number': 50000},
            {'json_path': r'$.currency', 'allow_values': ['usd', 'eur']}
          ]
        }
      ],
    });
    await putItem({
      'kind': 'api_secret',
      'title': 'OpenAI Dev Sandbox',
      'project': 'my-app',
      'env': 'dev',
      'tags': ['ai', 'agent'],
      'value': 'sk-proj-DemoOpenAIDevKey2026',
      'env_var': 'OPENAI_API_KEY',
      'inject_mode': 'header',
      'header_name': 'Authorization',
      'header_prefix': 'Bearer ',
      'allowed_hosts': ['api.openai.com'],
      'risk_tier': 'medium',
      'git_repos': [
        {'repo_id': 'github.com/example/my-app', 'branch_env_map': {}, 'auto_inject_mode': 'proxy_placeholder'}
      ],
      'rules': [
        {'methods': ['GET', 'POST'], 'path_prefix': '/v1/', 'action': 'allow', 'max_ttl_sec': 3600}
      ],
    });
    await putItem({
      'kind': 'env_bundle',
      'title': 'Sample Backend Dev Env',
      'project': 'my-app',
      'env': 'dev',
      'tags': ['backend'],
      'git_repos': [
        {'repo_id': 'github.com/example/my-app', 'branch_env_map': {}, 'auto_inject_mode': 'proxy_placeholder'}
      ],
      'entries': [
        {'key': 'DATABASE_URL', 'value': 'postgres://dev:local@127.0.0.1:5432/app', 'secret': true},
        {'key': 'LOG_LEVEL', 'value': 'debug', 'secret': false}
      ],
    });
    showToast('已导入 4 条真实演示凭证');
  }

  Future<void> refreshDaemon({bool allowAutoStart = true}) async {
    try {
      final hResp = await _httpClient
          .get(Uri.parse('$daemonUrl/_veyl/health'))
          .timeout(const Duration(seconds: 2));
      if (hResp.statusCode == 200) {
        daemonHealth = DaemonHealth.fromJson(jsonDecode(hResp.body) as Map<String, dynamic>);
        if (daemonHealth.isEmbedded) {
          embeddedDaemonMode = 'embedded';
          embeddedDaemonError = null;
        } else {
          embeddedDaemonMode = daemonHealth.unlocked ? 'external' : 'external_locked';
        }
        final aResp = await _httpClient
            .get(Uri.parse('$daemonUrl/_veyl/approvals'))
            .timeout(const Duration(seconds: 2));
        if (aResp.statusCode == 200) {
          final body = jsonDecode(aResp.body) as Map<String, dynamic>;
          pendingApprovals = (body['approvals'] as List? ?? const [])
              .map((e) => ApprovalChallenge.fromJson(Map<String, dynamic>.from(e as Map)))
              .toList();
        }
        try {
          final uResp = await _httpClient
              .get(Uri.parse('$daemonUrl/_veyl/unlock/challenges'))
              .timeout(const Duration(seconds: 2));
          if (uResp.statusCode == 200) {
            final uBody = jsonDecode(uResp.body) as Map<String, dynamic>;
            pendingUnlockChallenges = (uBody['challenges'] as List? ?? const [])
                .map((e) => RemoteUnlockChallenge.fromJson(
                    Map<String, dynamic>.from(e as Map)))
                .toList();
          } else {
            pendingUnlockChallenges = [];
          }
        } catch (_) {
          pendingUnlockChallenges = [];
        }
        _startDaemonPolling();
        if (status.unlocked && daemonHealth.reloadSeq > _lastSeenReloadSeq) {
          _lastSeenReloadSeq = daemonHealth.reloadSeq;
          try {
            await refreshItems();
            await refreshTotpItems();
          } catch (_) {}
        }
      } else {
        daemonHealth = const DaemonHealth(online: false);
        pendingApprovals = [];
        pendingUnlockChallenges = [];
        _stopDaemonPolling();
      }
    } catch (_) {
      daemonHealth = const DaemonHealth(online: false);
      pendingApprovals = [];
      pendingUnlockChallenges = [];
      _stopDaemonPolling();
    }

    if (allowAutoStart &&
        !daemonHealth.online &&
        status.unlocked &&
        _autoManageEmbeddedDaemon &&
        _isLocalDaemonUrl(daemonUrl)) {
      final lastTry = _lastTakeoverAttemptAt;
      if (lastTry == null || DateTime.now().difference(lastTry) >= const Duration(seconds: 15)) {
        await ensureEmbeddedDaemonStarted(silent: true);
        return;
      }
    }
    notifyListeners();
  }

  Future<void> decideApproval(String challengeId, bool approve) async {
    try {
      final resp = await _httpClient
          .post(
            Uri.parse('$daemonUrl/_veyl/approvals/$challengeId/decide'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'decision': approve ? 'approve' : 'deny',
              'ttl_sec': 300,
              'max_uses': 3,
            }),
          )
          .timeout(const Duration(seconds: 3));
      if (resp.statusCode == 200) {
        await refreshDaemon();
        showToast(approve ? '已批准 5 分钟租约（最多 3 次）' : '已拒绝该请求');
      }
    } catch (e) {
      lastError = '审批提交失败: $e';
      notifyListeners();
    }
  }

  /// Phone side: verifies Face ID / Touch ID, independently checks the anti-MITM verification code,
  /// seals the same-account unlock bundle to the desktop's one-time X25519 key, and sends it over LAN.
  Future<bool> decideRemoteUnlock(RemoteUnlockChallenge ch, bool approve) async {
    final b = _backend;
    if (b == null || !status.unlocked) {
      lastError = '请先在本机解锁 KuroPass 后再批准电脑解锁';
      notifyListeners();
      return false;
    }
    try {
      if (!approve) {
        final resp = await _httpClient
            .post(
              Uri.parse('$daemonUrl/_veyl/unlock/challenge/${ch.challengeId}/approve'),
              headers: {'Content-Type': 'application/json'},
              body: jsonEncode({
                'decision': 'deny',
                'approver_device': _deviceLabel(),
              }),
            )
            .timeout(const Duration(seconds: 4));
        if (resp.statusCode == 200) {
          await refreshDaemon();
          showToast('已拒绝电脑远程解锁请求');
          return true;
        }
        return false;
      }

      // Require biometric verification on mobile/supported devices before sealing unlock bundle.
      biometricCapability = await _biometricAuth.checkCapability();
      if (biometricCapability.supported) {
        final authed = await _biometricAuth.authenticate(
          reason: '核对码 ${ch.verificationCode} · 验证${biometricCapability.displayLabel}以解锁电脑 ${ch.requesterName}',
        );
        if (!authed) {
          return false;
        }
      }

      final sealedRes = await b.call('remote_unlock_seal_approval', {
        'challenge_id': ch.challengeId,
        'account_id': ch.accountId,
        'keyset_version': ch.keysetVersion,
        'ephemeral_pk_b64': ch.ephemeralPkB64,
      });
      final recomputedCode = sealedRes['verification_code']?.toString() ?? '';
      if (ch.verificationCode.isNotEmpty && recomputedCode != ch.verificationCode) {
        throw Exception('安全核对码不匹配，已中止（疑似局域网篡改）');
      }

      final resp = await _httpClient
          .post(
            Uri.parse('$daemonUrl/_veyl/unlock/challenge/${ch.challengeId}/approve'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'decision': 'approve',
              'sealed_b64': sealedRes['sealed_b64'],
              'approver_device': _deviceLabel(),
            }),
          )
          .timeout(const Duration(seconds: 5));
      final body = jsonDecode(resp.body) as Map<String, dynamic>;
      if (resp.statusCode != 200) {
        throw Exception(body['error']?.toString() ?? '远程解锁提交失败');
      }
      await refreshDaemon();
      showToast('已安全解锁电脑 ${ch.requesterName}');
      return true;
    } catch (e) {
      lastError = '远程解锁失败: ${e.toString().replaceFirst('Exception: ', '')}';
      showToast(lastError!);
      notifyListeners();
      return false;
    }
  }

  /// Phone side: parses `kuropass://lan-unlock?url=...&cid=...&pk=...` scanned from desktop lock screen,
  /// saves the LAN daemon URL, verifies the pinned ephemeral key, and triggers Face ID approval.
  Future<bool> handleLanUnlockQrUri(String rawUri) async {
    try {
      final uri = Uri.tryParse(rawUri.trim());
      if (uri == null ||
          uri.scheme.toLowerCase() != 'kuropass' ||
          uri.host.toLowerCase() != 'lan-unlock') {
        throw Exception('无效的局域网解锁二维码');
      }
      final url = uri.queryParameters['url']?.trim() ?? '';
      final cid = uri.queryParameters['cid']?.trim() ?? '';
      final pinnedPk = uri.queryParameters['pk']?.trim() ?? '';
      if (url.isEmpty || cid.isEmpty || pinnedPk.isEmpty) {
        throw Exception('二维码缺少必要参数');
      }
      await setDaemonUrl(url);
      final resp = await _httpClient
          .get(Uri.parse('$daemonUrl/_veyl/unlock/challenge/$cid'))
          .timeout(const Duration(seconds: 4));
      if (resp.statusCode != 200) {
        throw Exception('无法连接电脑（请确认手机和电脑在同一 Wi-Fi）');
      }
      final body = jsonDecode(resp.body) as Map<String, dynamic>;
      final ch = RemoteUnlockChallenge.fromJson(
        Map<String, dynamic>.from(body['challenge'] as Map),
      );
      if (ch.ephemeralPkB64 != pinnedPk) {
        throw Exception('公钥校验不匹配，已拒绝（防中间人攻击）');
      }
      return await decideRemoteUnlock(ch, true);
    } catch (e) {
      lastError = e.toString().replaceFirst('Exception: ', '');
      showToast(lastError!);
      notifyListeners();
      return false;
    }
  }

  /// Discovers KuroPass desktop devices on the same Wi-Fi using BOTH:
  /// 1) Fast batched TCP /24 port-4789 scan + HTTP `/_veyl/health` (works 100% on iOS without
  ///    Apple's restricted multicast entitlement),
  /// 2) UDP 47890 discovery broadcast (instant on Android/macOS/Linux),
  /// plus probing the currently configured non-loopback `daemonUrl`.
  Future<void> discoverLanDevices() async {
    if (discoveringLan) return;
    discoveringLan = true;
    notifyListeners();

    final found = <String, LanDiscoveredDevice>{};
    final localIps = <String>{};
    final subnetPrefixes = <String>{};
    final broadcastTargets = <InternetAddress>{
      InternetAddress('255.255.255.255'),
    };

    try {
      final ifaces = await NetworkInterface.list(
        type: InternetAddressType.IPv4,
        includeLoopback: false,
      );
      for (final iface in ifaces) {
        for (final addr in iface.addresses) {
          final ip = addr.address;
          localIps.add(ip);
          final parts = ip.split('.');
          if (parts.length == 4) {
            final prefix = '${parts[0]}.${parts[1]}.${parts[2]}';
            if (ip.startsWith('192.168.') ||
                ip.startsWith('10.') ||
                ip.startsWith('172.')) {
              subnetPrefixes.add(prefix);
            }
            final bcast = InternetAddress.tryParse('$prefix.255');
            if (bcast != null) {
              broadcastTargets.add(bcast);
            }
          }
        }
      }
    } catch (_) {}

    Future<void> probeHttpHost(String host, int port) async {
      if (localIps.contains(host)) return;
      try {
        final resp = await _httpClient
            .get(Uri.parse('http://$host:$port/_veyl/health'))
            .timeout(const Duration(milliseconds: 900));
        if (resp.statusCode != 200) return;
        final map = jsonDecode(resp.body);
        if (map is! Map<String, dynamic>) return;
        if (map['status'] != 'ok') return;
        final tag = map['account_tag'] as String? ?? '';
        if (tag.isEmpty) return;
        final dev = LanDiscoveredDevice.fromBeacon(host, {
          ...map,
          'port': port,
        });
        found['$host:$port'] = dev;
      } catch (_) {}
    }

    Future<void> runUdpDiscovery() async {
      RawDatagramSocket? sock;
      try {
        sock = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
        sock.broadcastEnabled = true;
        final sub = sock.listen((event) {
          if (event != RawSocketEvent.read) return;
          final dg = sock?.receive();
          if (dg == null) return;
          try {
            final host = dg.address.address;
            if (localIps.contains(host)) return;
            final raw = utf8.decode(dg.data);
            final map = jsonDecode(raw);
            if (map is! Map<String, dynamic>) return;
            if (map['proto'] != 'kuropass-lan-v1') return;
            final dev = LanDiscoveredDevice.fromBeacon(host, map);
            found['${dev.host}:${dev.port}'] = dev;
          } catch (_) {}
        });
        final probe = utf8.encode('KUROPASS_DISCOVER_V1');
        for (final target in broadcastTargets) {
          try {
            sock.send(probe, target, 47890);
          } catch (_) {}
        }
        await Future.delayed(const Duration(milliseconds: 600));
        await sub.cancel();
      } catch (_) {
        // Expected on iOS without multicast entitlement; TCP scan below handles discovery.
      } finally {
        sock?.close();
      }
    }

    Future<void> runTcpSubnetScan() async {
      // 1. Always probe saved non-loopback daemonUrl first.
      final curUri = Uri.tryParse(daemonUrl.trim());
      if (curUri != null &&
          curUri.host.isNotEmpty &&
          !_isLocalDaemonUrl(daemonUrl)) {
        await probeHttpHost(curUri.host, curUri.hasPort ? curUri.port : 4789);
      }

      // 2. Fast batched TCP connect scan on port 4789 across active private /24 subnet(s).
      const port = 4789;
      for (final prefix in subnetPrefixes.take(2)) {
        final candidates = <String>[];
        for (int hostNum = 1; hostNum <= 254; hostNum++) {
          final ip = '$prefix.$hostNum';
          if (!localIps.contains(ip) && !found.containsKey('$ip:$port')) {
            candidates.add(ip);
          }
        }
        const batchSize = 64;
        for (int i = 0; i < candidates.length; i += batchSize) {
          final slice = candidates.sublist(
            i,
            (i + batchSize > candidates.length) ? candidates.length : i + batchSize,
          );
          await Future.wait(slice.map((ip) async {
            Socket? s;
            try {
              s = await Socket.connect(
                ip,
                port,
                timeout: const Duration(milliseconds: 350),
              );
              s.destroy();
              await probeHttpHost(ip, port);
            } catch (_) {
              s?.destroy();
            }
          }));
        }
      }
    }

    try {
      await Future.wait([runUdpDiscovery(), runTcpSubnetScan()]);
      final list = found.values.toList();
      final myTag = status.accountTag;
      list.sort((a, b) {
        final aMatch = a.matchesAccountTag(myTag) ? 0 : 1;
        final bMatch = b.matchesAccountTag(myTag) ? 0 : 1;
        if (aMatch != bMatch) return aMatch.compareTo(bMatch);
        final aNeed = (!a.unlocked || a.pendingUnlocks > 0) ? 0 : 1;
        final bNeed = (!b.unlocked || b.pendingUnlocks > 0) ? 0 : 1;
        if (aNeed != bNeed) return aNeed.compareTo(bNeed);
        return a.deviceName.compareTo(b.deviceName);
      });
      discoveredLanDevices = list;
    } catch (_) {
      // Keep previous list if offline
    } finally {
      discoveringLan = false;
      notifyListeners();
    }
  }

  /// Phone side: 1-tap remote unlock of a discovered same-account locked computer over LAN
  /// without even touching the computer screen.
  Future<bool> initiateAndApproveRemoteUnlock(LanDiscoveredDevice dev) async {
    if (!status.unlocked) {
      lastError = '请先在本机解锁 KuroPass';
      notifyListeners();
      return false;
    }
    if (!dev.matchesAccountTag(status.accountTag)) {
      lastError = '账号不匹配：该电脑登录的是 ${dev.emailHint}，与手机当前账号不同';
      showToast(lastError!);
      notifyListeners();
      return false;
    }
    try {
      await setDaemonUrl(dev.url);
      final resp = await _httpClient
          .post(
            Uri.parse('${dev.url}/_veyl/unlock/challenge'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'requester_name': dev.deviceName,
              'ttl_sec': 120,
              'account_tag': status.accountTag,
            }),
          )
          .timeout(const Duration(seconds: 4));
      final body = jsonDecode(resp.body) as Map<String, dynamic>;
      if (resp.statusCode != 200) {
        throw Exception(body['error']?.toString() ?? '发起隔空解锁失败');
      }
      if (body['already_unlocked'] == true) {
        await refreshDaemon();
        unawaited(discoverLanDevices());
        showToast('${dev.deviceName} 已经处于解锁状态');
        return true;
      }
      final ch = RemoteUnlockChallenge.fromJson(
        Map<String, dynamic>.from(body['challenge'] as Map),
      );
      final ok = await decideRemoteUnlock(ch, true);
      if (ok) {
        unawaited(discoverLanDevices());
      }
      return ok;
    } catch (e) {
      lastError = '隔空解锁失败: ${e.toString().replaceFirst('Exception: ', '')}';
      showToast(lastError!);
      notifyListeners();
      return false;
    }
  }

  Future<void> copySensitive(String value, {String label = '敏感内容'}) async {
    await Clipboard.setData(ClipboardData(text: value));
    _lastCopiedValue = value;
    _clipboardTimer?.cancel();
    _clipboardTimer = Timer(const Duration(seconds: 30), () async {
      try {
        final cur = await Clipboard.getData(Clipboard.kTextPlain);
        if (cur?.text == _lastCopiedValue) {
          await Clipboard.setData(const ClipboardData(text: ''));
        }
      } catch (_) {}
    });
    showToast('$label已复制 · 30 秒后自动清空剪贴板');
  }

  Future<void> copyPublicText(String value, {required String label}) async {
    await Clipboard.setData(ClipboardData(text: value));
    showToast('$label已复制');
  }

  Future<UpdateReleaseInfo?> checkForUpdates({bool silent = false}) async {
    if (!kEnableSelfUpdate || checkingUpdate || _disposed) return null;
    final service = _updateService;
    if (service == null) return null;
    checkingUpdate = true;
    if (!silent) {
      updateError = null;
      notifyListeners();
    }
    try {
      final info = await service.checkForUpdate();
      if (_disposed) return info;
      updateInfo = info;
      updateError = null;
      if (!silent) {
        showToast(
          info.hasUpdate
              ? '发现新版本 v${info.latestVersion}'
              : '当前已是最新版本 v${info.currentVersion}',
        );
      }
      notifyListeners();
      return info;
    } catch (e) {
      if (_disposed) return null;
      if (!silent) {
        updateError = e.toString();
        showToast('检查更新失败，请稍后重试');
        notifyListeners();
      }
      return null;
    } finally {
      checkingUpdate = false;
      if (!_disposed && !silent) {
        notifyListeners();
      }
    }
  }

  void dismissUpdateBanner() {
    updateBannerDismissed = true;
    notifyListeners();
  }

  void showToast(String msg) {
    toastMessage = msg;
    notifyListeners();
    Future.delayed(const Duration(seconds: 3), () {
      if (toastMessage == msg) {
        toastMessage = null;
        notifyListeners();
      }
    });
  }

  String _deviceLabel() {
    if (Platform.isMacOS) return 'Mac';
    if (Platform.isIOS) return 'iPhone/iPad';
    if (Platform.isAndroid) return 'Android';
    if (Platform.isLinux) return 'Linux';
    if (Platform.isWindows) return 'Windows';
    return 'Desktop';
  }

  @override
  void notifyListeners() {
    if (_disposed) return;
    super.notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    _daemonTimer?.cancel();
    _remoteUnlockPollTimer?.cancel();
    _lockedLanWatchTimer?.cancel();
    _autoSyncTimer?.cancel();
    _clipboardTimer?.cancel();
    _deepLinkSub?.cancel();
    if (_ownsDeepLinkService) {
      _deepLinkService.dispose();
    }
    unawaited(_stopEmbeddedDaemon());
    if (_ownsHttpClient) {
      _httpClient.close();
    }
    _backend?.close();
    super.dispose();
  }
}
