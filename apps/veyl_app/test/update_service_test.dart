import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:veyl_app/ffi/veyl_bridge.dart';
import 'package:veyl_app/screens/home_shell.dart';
import 'package:veyl_app/screens/tools_view.dart';
import 'package:veyl_app/services/build_features.dart';
import 'package:veyl_app/services/update_service.dart';
import 'package:veyl_app/state/vault_controller.dart';

class _MinimalBackend implements VeylBackend {
  @override
  Future<Map<String, dynamic>> call(
    String cmd, [
    Map<String, dynamic> args = const {},
  ]) async {
    return switch (cmd) {
      'status' => {
          'initialized': true,
          'unlocked': true,
          'db_path': '/tmp/test.db',
          'email': 'demo@kuropass.com',
          'has_recovery_code': false,
        },
      'list_items' => {'items': <Map<String, dynamic>>[]},
      'audit_tail' => {'entries': <Map<String, dynamic>>[]},
      'raw_blobs' => {'blobs': <Map<String, dynamic>>[]},
      'list_drafts' => {'drafts': <Map<String, dynamic>>[]},
      'list_totp_items' => {'items': <Map<String, dynamic>>[]},
      'sync_status' => {'cursor': 0, 'dirty_count': 0},
      _ => <String, dynamic>{},
    };
  }

  @override
  void close() {}
}

String _sampleManifest({
  String version = '1.2.0',
  String notes = 'New release with atomic CLI self-update.',
}) {
  return jsonEncode({
    'schema_version': 1,
    'version': version,
    'tag': 'v$version',
    'published_at': '2026-12-18T00:00:00Z',
    'downloads_page_url': 'https://kuropass.com/downloads.html',
    'notes': notes,
    'platforms': {
      'macos-arm64': {
        'filename': 'KuroPass-macos-arm64.zip',
        'url': 'https://kuropass.com/downloads/KuroPass-macos-arm64.zip',
        'sha256':
            '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        'size_human': '14.6 MB',
      },
      'linux-x86_64': {
        'filename': 'KuroPass-linux-x86_64.tar.gz',
        'url': 'https://kuropass.com/downloads/KuroPass-linux-x86_64.tar.gz',
        'sha256':
            'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
        'size_human': '19.4 MB',
      },
    },
  });
}

void main() {
  test('UpdateService compares semver strings accurately', () {
    expect(UpdateService.compareSemver('1.0.1', '1.0.0'), greaterThan(0));
    expect(UpdateService.compareSemver('v1.2.0', '1.0.9'), greaterThan(0));
    expect(UpdateService.compareSemver('1.0.0', '1.0.0'), equals(0));
    expect(UpdateService.compareSemver('1.0.0-beta.1', '1.0.0'), lessThan(0));
  });

  test('UpdateService detects update available and up-to-date states', () async {
    final client = MockClient((req) async {
      return http.Response(_sampleManifest(version: '1.3.0'), 200);
    });
    final service = UpdateService(
      httpClient: client,
      currentVersion: '1.0.0',
      platformKeyOverride: 'macos-arm64',
    );

    final newer = await service.checkForUpdate();
    expect(newer.hasUpdate, isTrue);
    expect(newer.latestVersion, '1.3.0');
    expect(
      newer.downloadUrl,
      'https://kuropass.com/downloads/KuroPass-macos-arm64.zip',
    );

    final sameClient = MockClient((req) async {
      return http.Response(_sampleManifest(version: '1.0.0'), 200);
    });
    final upToDate = await UpdateService(
      httpClient: sameClient,
      currentVersion: '1.0.0',
      platformKeyOverride: 'macos-arm64',
    ).checkForUpdate();
    expect(upToDate.hasUpdate, isFalse);
  });

  if (kEnableSelfUpdate) {
    test('VaultController silent update check fails safely on network error',
        () async {
      final failingClient = MockClient((req) async {
        return http.Response('server error', 503);
      });
      final ctrl = VaultController(
        backend: _MinimalBackend(),
        httpClient: failingClient,
        enableAutoUpdateCheck: true,
      );
      await ctrl.initialize();
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(ctrl.hasAvailableUpdate, isFalse);
      expect(ctrl.updateError, isNull);
      ctrl.dispose();
    });

    testWidgets('HomeShell renders update banner and dismisses cleanly',
        (WidgetTester tester) async {
      String? copiedText;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') {
          copiedText = (call.arguments as Map?)?['text'] as String?;
        }
        return null;
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, null);
      });

      final client = MockClient((req) async {
        if (req.url.path.endsWith('/latest.json')) {
          return http.Response(_sampleManifest(version: '2.0.0'), 200);
        }
        return http.Response('not found', 404);
      });
      final updateService = UpdateService(
        httpClient: client,
        currentVersion: '1.0.0',
        platformKeyOverride: 'macos-arm64',
      );
      final ctrl = VaultController(
        backend: _MinimalBackend(),
        httpClient: client,
        updateService: updateService,
        enableAutoUpdateCheck: true,
      );
      await ctrl.initialize();

      await tester.pumpWidget(
        MaterialApp(
          home: AnimatedBuilder(
            animation: ctrl,
            builder: (context, _) => HomeShell(
              controller: ctrl,
              themeMode: ThemeMode.light,
              onToggleTheme: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('update_available_banner')), findsOneWidget);
      expect(find.textContaining('v2.0.0'), findsOneWidget);

      await tester.tap(find.byKey(const Key('update_banner_copy_btn')));
      await tester.pump();
      expect(
        copiedText,
        'https://kuropass.com/downloads/KuroPass-macos-arm64.zip',
      );
      expect(ctrl.toastMessage, '新版下载链接已复制');

      await tester.tap(find.byKey(const Key('update_banner_dismiss_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('update_available_banner')), findsNothing);

      await tester.pump(const Duration(seconds: 4));
      ctrl.dispose();
    });
  }

  if (kStoreDistribution) {
    testWidgets(
        'Store distribution disables self-updater, external download links, and network checks',
        (WidgetTester tester) async {
      var manifestCalls = 0;
      final client = MockClient((req) async {
        if (req.url.path.endsWith('/latest.json')) {
          manifestCalls += 1;
          return http.Response(_sampleManifest(version: '9.9.9'), 200);
        }
        return http.Response('not found', 404);
      });
      final ctrl = VaultController(
        backend: _MinimalBackend(),
        httpClient: client,
        enableAutoUpdateCheck: true,
      );
      await ctrl.initialize();
      await ctrl.checkForUpdates();

      expect(manifestCalls, 0);
      expect(ctrl.hasAvailableUpdate, isFalse);

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: ToolsView(controller: ctrl),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.textContaining('v$kCurrentAppVersion'), findsWidgets);
      expect(find.text('已安装最新稳定版本。'), findsOneWidget);
      expect(find.byKey(const Key('check_updates_btn')), findsNothing);
      expect(find.byKey(const Key('copy_update_download_btn')), findsNothing);
      expect(find.byKey(const Key('copy_cli_update_btn')), findsNothing);
      ctrl.dispose();
    });
  }

  test('Relay quota errors do not steer users to external billing URLs',
      () async {
    final quotaCodes = [
      'DEVICE_LIMIT_EXCEEDED',
      'CLOUD_TRIAL_EXPIRED',
      'DEVICE_REVOKE_LIMIT_EXCEEDED',
      'DEVICE_REVOKE_OTP_REQUIRED',
      'STORAGE_QUOTA_EXCEEDED',
    ];
    for (final code in quotaCodes) {
      final client = MockClient((req) async {
        if (req.url.path.endsWith('/_veyl/sync/bootstrap')) {
          return http.Response(
            jsonEncode({'code': code, 'error': 'quota reached'}),
            403,
          );
        }
        return http.Response('not found', 404);
      });
      final ctrl = VaultController(
        backend: _QuotaTestBackend(),
        httpClient: client,
        enableAutoUpdateCheck: false,
        enableAutoSync: false,
      );
      await ctrl.initialize();
      await ctrl.syncNow(overrideRelayUrl: 'https://sync.kuropass.com');

      expect(ctrl.syncError, isNotNull);
      expect(ctrl.syncError, isNot(contains('account.html')));
      expect(ctrl.syncError, isNot(contains('kuropass.com')));
      expect(ctrl.syncError, isNot(contains('升级 Pro')));
      await Future<void>.delayed(const Duration(seconds: 4));
      ctrl.dispose();
    }
  });
}

class _QuotaTestBackend implements VeylBackend {
  @override
  Future<Map<String, dynamic>> call(
    String cmd, [
    Map<String, dynamic> args = const {},
  ]) async {
    return switch (cmd) {
      'status' => {
          'initialized': true,
          'unlocked': true,
          'db_path': '/tmp/test.db',
          'email': 'demo@kuropass.com',
          'has_recovery_code': false,
        },
      'sync_status' => {
          'cursor': 0,
          'dirty_count': 0,
          'relay_url': 'https://sync.kuropass.com',
        },
      'sync_export' => {
          'account_id': 'acct_1',
          'auth_token_b64': 'dG9rZW4=',
          'bundle': <String, dynamic>{},
          'vaults': <Map<String, dynamic>>[],
          'items': <Map<String, dynamic>>[],
        },
      'list_items' => {'items': <Map<String, dynamic>>[]},
      'list_totp_items' => {'items': <Map<String, dynamic>>[]},
      _ => <String, dynamic>{},
    };
  }

  @override
  void close() {}
}
