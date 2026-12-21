import 'dart:convert';

enum ShareInputKind {
  relayDrop,
  inlineArchive,
  legacySealed,
  unknown,
}

class ParsedShareInput {
  final ShareInputKind kind;
  final String shareId;
  final String fragmentKey;
  final String relayUrl;
  final String shareKey;
  final String sealedB64;

  const ParsedShareInput({
    required this.kind,
    this.shareId = '',
    this.fragmentKey = '',
    this.relayUrl = '',
    this.shareKey = '',
    this.sealedB64 = '',
  });

  bool get isValid =>
      kind != ShareInputKind.unknown &&
      fragmentKey.isNotEmpty &&
      ((kind == ShareInputKind.relayDrop && shareId.isNotEmpty) ||
          (kind != ShareInputKind.relayDrop && sealedB64.isNotEmpty));
}

class ShareLinkParser {
  static final RegExp _urlRegex = RegExp(
    r'''(https?://[^\s\n"'<>]+|kuropass://[^\s\n"'<>]+|kuroshare://[^\s\n"'<>]+)''',
    caseSensitive: false,
  );
  static final RegExp _kpKeyRegex = RegExp(
    r'\bKP-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}\b',
    caseSensitive: false,
  );
  static final RegExp _labeledKeyRegex = RegExp(
    r'(?:提取密钥|分享密钥|密钥|Access\s*Key|Share\s*Key)\s*[：:]\s*([^\s\n]+)',
    caseSensitive: false,
  );
  static final RegExp _legacySealedRegex = RegExp(
    r'([A-Za-z0-9+/=_-]{16,})#([A-Za-z0-9_-]{16,})',
  );

  static ParsedShareInput parse(String raw) {
    final text = raw.trim();
    if (text.isEmpty) {
      return const ParsedShareInput(kind: ShareInputKind.unknown);
    }

    var extractedKey = '';
    final kpMatch = _kpKeyRegex.firstMatch(text);
    if (kpMatch != null) {
      extractedKey = kpMatch.group(0)!.toUpperCase();
    } else {
      final lblMatch = _labeledKeyRegex.firstMatch(text);
      if (lblMatch != null) {
        extractedKey = (lblMatch.group(1) ?? '').trim();
      }
    }

    final urlMatch = _urlRegex.firstMatch(text);
    if (urlMatch != null) {
      final urlStr = urlMatch.group(0)!.trim();
      final hashIdx = urlStr.indexOf('#');
      final left = hashIdx >= 0 ? urlStr.substring(0, hashIdx) : urlStr;
      final frag = hashIdx >= 0 ? urlStr.substring(hashIdx + 1).trim() : '';
      final lowerLeft = left.toLowerCase();

      if (lowerLeft.startsWith('kuropass://share-inline') ||
          lowerLeft.startsWith('kuroshare://v2')) {
        final uri = Uri.tryParse(left);
        final qKey = uri?.queryParameters['k'] ?? uri?.queryParameters['share_key'];
        if (extractedKey.isEmpty && qKey != null && qKey.trim().isNotEmpty) {
          extractedKey = _normalizeKeyHint(qKey);
        }
        final dotIdx = frag.indexOf('.');
        if (dotIdx > 0 && dotIdx < frag.length - 1) {
          final sealedB64u = frag.substring(0, dotIdx).trim();
          final fragKey = frag.substring(dotIdx + 1).trim();
          final stdB64 = _base64UrlToStdBase64(sealedB64u);
          if (stdB64.isNotEmpty && fragKey.isNotEmpty) {
            return ParsedShareInput(
              kind: ShareInputKind.inlineArchive,
              sealedB64: stdB64,
              fragmentKey: fragKey,
              shareKey: extractedKey,
            );
          }
        }
        return const ParsedShareInput(kind: ShareInputKind.unknown);
      }

      if (lowerLeft.startsWith('kuropass://share/')) {
        final uri = Uri.tryParse(left);
        final shareId = (uri?.path ?? '').replaceAll(RegExp(r'^/+|/+$'), '');
        final relay = (uri?.queryParameters['relay'] ?? '')
            .trim()
            .replaceAll(RegExp(r'/+$'), '');
        final qKey = uri?.queryParameters['k'] ?? uri?.queryParameters['share_key'];
        if (extractedKey.isEmpty && qKey != null && qKey.trim().isNotEmpty) {
          extractedKey = _normalizeKeyHint(qKey);
        }
        return ParsedShareInput(
          kind: ShareInputKind.relayDrop,
          shareId: shareId,
          fragmentKey: frag,
          relayUrl: relay,
          shareKey: extractedKey,
        );
      }

      if (lowerLeft.startsWith('http://') || lowerLeft.startsWith('https://')) {
        final uri = Uri.tryParse(left);
        if (uri != null) {
          var shareId = (uri.queryParameters['id'] ?? '').trim();
          if (shareId.isEmpty && uri.pathSegments.isNotEmpty) {
            final last = uri.pathSegments.last.trim();
            if (last.isNotEmpty && !last.endsWith('.html')) {
              shareId = last;
            }
          }
          var relay = (uri.queryParameters['relay'] ?? '')
              .trim()
              .replaceAll(RegExp(r'/+$'), '');
          if (relay.isEmpty && uri.host.isNotEmpty) {
            final host = uri.host.toLowerCase();
            if (host == 'kuropass.com' || host == 'www.kuropass.com') {
              relay = 'https://sync.kuropass.com';
            } else {
              relay = uri.hasPort
                  ? '${uri.scheme}://${uri.host}:${uri.port}'
                  : '${uri.scheme}://${uri.host}';
            }
          }
          final qKey = uri.queryParameters['k'] ?? uri.queryParameters['share_key'];
          if (extractedKey.isEmpty && qKey != null && qKey.trim().isNotEmpty) {
            extractedKey = _normalizeKeyHint(qKey);
          }
          return ParsedShareInput(
            kind: ShareInputKind.relayDrop,
            shareId: shareId,
            fragmentKey: frag,
            relayUrl: relay,
            shareKey: extractedKey,
          );
        }
      }
    }

    final legacyMatch = _legacySealedRegex.firstMatch(text);
    if (legacyMatch != null) {
      return ParsedShareInput(
        kind: ShareInputKind.legacySealed,
        sealedB64: (legacyMatch.group(1) ?? '').trim(),
        fragmentKey: (legacyMatch.group(2) ?? '').trim(),
        shareKey: extractedKey,
      );
    }

    return const ParsedShareInput(kind: ShareInputKind.unknown);
  }

  static String formatShareSnippet({
    required String title,
    required String primaryUrl,
    String? shareKey,
    String? deepLink,
  }) {
    final lines = <String>[
      'KuroPass 加密分享（$title · 独立快照不会随原密钥更新）',
      '打开或导入：$primaryUrl',
      if (deepLink != null && deepLink.isNotEmpty && deepLink != primaryUrl)
        '客户端直达：$deepLink',
      if (shareKey != null && shareKey.trim().isNotEmpty)
        '提取密钥：${shareKey.trim()}',
    ];
    return lines.join('\n');
  }

  static String _normalizeKeyHint(String raw) {
    final trimmed = raw.trim();
    if (RegExp(r'^kp-[a-z0-9]{4}-[a-z0-9]{4}$', caseSensitive: false)
        .hasMatch(trimmed)) {
      return trimmed.toUpperCase();
    }
    return trimmed;
  }

  static String _base64UrlToStdBase64(String b64u) {
    try {
      final bytes = base64Url.decode(base64Url.normalize(b64u));
      return base64.encode(bytes);
    } catch (_) {
      return '';
    }
  }
}
