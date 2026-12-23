import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;

import 'build_features.dart';
export 'build_features.dart' show kCurrentAppVersion;

const String kDefaultUpdateManifestUrl =
    'https://kuropass.com/downloads/latest.json';

class UpdateReleaseInfo {
  const UpdateReleaseInfo({
    required this.currentVersion,
    required this.latestVersion,
    required this.tag,
    required this.hasUpdate,
    required this.downloadsPageUrl,
    required this.downloadUrl,
    this.publishedAt,
    this.notes,
    this.releaseNotesUrl,
    this.filename,
    this.sha256,
    this.sizeHuman,
  });

  final String currentVersion;
  final String latestVersion;
  final String tag;
  final bool hasUpdate;
  final String? publishedAt;
  final String? notes;
  final String? releaseNotesUrl;
  final String downloadsPageUrl;
  final String downloadUrl;
  final String? filename;
  final String? sha256;
  final String? sizeHuman;
}

class UpdateService {
  UpdateService({
    required http.Client httpClient,
    this.manifestUrl = kDefaultUpdateManifestUrl,
    this.currentVersion = kCurrentAppVersion,
    this.platformKeyOverride,
  }) : _httpClient = httpClient;

  final http.Client _httpClient;
  final String manifestUrl;
  final String currentVersion;
  final String? platformKeyOverride;

  static (int, int, int, String?) _parseSemver(String raw) {
    var trimmed = raw.trim();
    if (trimmed.startsWith('v') || trimmed.startsWith('V')) {
      trimmed = trimmed.substring(1);
    }
    if (trimmed.isEmpty) {
      throw const FormatException('Empty version string');
    }
    final plusIdx = trimmed.indexOf('+');
    if (plusIdx >= 0) {
      trimmed = trimmed.substring(0, plusIdx);
    }
    String? prerelease;
    final dashIdx = trimmed.indexOf('-');
    if (dashIdx >= 0) {
      prerelease = trimmed.substring(dashIdx + 1);
      if (prerelease.isEmpty) prerelease = null;
      trimmed = trimmed.substring(0, dashIdx);
    }
    final parts = trimmed.split('.');
    if (parts.isEmpty || parts.length > 3) {
      throw FormatException('Invalid semver: $raw');
    }
    final major = int.parse(parts[0]);
    final minor = parts.length > 1 ? int.parse(parts[1]) : 0;
    final patch = parts.length > 2 ? int.parse(parts[2]) : 0;
    return (major, minor, patch, prerelease);
  }

  static int compareSemver(String a, String b) {
    final (ma, na, pa, preA) = _parseSemver(a);
    final (mb, nb, pb, preB) = _parseSemver(b);
    if (ma != mb) return ma.compareTo(mb);
    if (na != nb) return na.compareTo(nb);
    if (pa != pb) return pa.compareTo(pb);
    if (preA == null && preB == null) return 0;
    if (preA == null) return 1;
    if (preB == null) return -1;
    return preA.compareTo(preB);
  }

  static String? currentPlatformKey() {
    if (Platform.isMacOS) return 'macos-arm64';
    if (Platform.isLinux) return 'linux-x86_64';
    if (Platform.isWindows) return 'windows-x64';
    if (Platform.isAndroid) return 'android-arm64';
    return null;
  }

  Future<UpdateReleaseInfo> checkForUpdate() async {
    final resp = await _httpClient
        .get(Uri.parse(manifestUrl))
        .timeout(const Duration(seconds: 5));
    if (resp.statusCode != 200) {
      throw HttpException('HTTP ${resp.statusCode} when checking updates');
    }
    final decoded = jsonDecode(resp.body);
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('Invalid update manifest JSON');
    }
    final latestVersion = (decoded['version'] as String?)?.trim() ?? '';
    if (latestVersion.isEmpty) {
      throw const FormatException('Manifest missing version');
    }
    final tag =
        (decoded['tag'] as String?)?.trim() ?? 'v${latestVersion.replaceFirst(RegExp(r'^[vV]'), '')}';
    final downloadsPageUrl =
        (decoded['downloads_page_url'] as String?)?.trim() ??
            'https://kuropass.com/downloads.html';

    final platformKey = platformKeyOverride ?? currentPlatformKey();
    Map<String, dynamic>? platformData;
    final platformsRaw = decoded['platforms'];
    if (platformKey != null && platformsRaw is Map) {
      final cand = platformsRaw[platformKey];
      if (cand is Map) {
        platformData = Map<String, dynamic>.from(cand);
      }
    }

    final hasUpdate = compareSemver(latestVersion, currentVersion) > 0;
    final downloadUrl =
        (platformData?['url'] as String?)?.trim().isNotEmpty == true
            ? (platformData!['url'] as String).trim()
            : downloadsPageUrl;

    return UpdateReleaseInfo(
      currentVersion: currentVersion,
      latestVersion: latestVersion,
      tag: tag,
      hasUpdate: hasUpdate,
      publishedAt: decoded['published_at'] as String?,
      notes: decoded['notes'] as String?,
      releaseNotesUrl: decoded['release_notes_url'] as String?,
      downloadsPageUrl: downloadsPageUrl,
      downloadUrl: downloadUrl,
      filename: platformData?['filename'] as String?,
      sha256: platformData?['sha256'] as String?,
      sizeHuman: platformData?['size_human'] as String?,
    );
  }
}
