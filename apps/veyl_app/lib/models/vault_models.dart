import 'dart:typed_data';

const int kMaxFileBytes = 10 * 1024 * 1024;
const int kMaxTotalFileBytes = 50 * 1024 * 1024;

String formatByteSize(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  return '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MB';
}

class FileAttachmentInfo {
  final String blobId;
  final String fileName;
  final String mimeType;
  final int sizeBytes;
  final String sha256Hex;
  final int createdAt;

  const FileAttachmentInfo({
    required this.blobId,
    required this.fileName,
    required this.mimeType,
    required this.sizeBytes,
    this.sha256Hex = '',
    this.createdAt = 0,
  });

  factory FileAttachmentInfo.fromJson(Map<String, dynamic> j) =>
      FileAttachmentInfo(
        blobId: j['blob_id'] as String,
        fileName: j['file_name'] as String? ?? 'file',
        mimeType: j['mime_type'] as String? ?? 'application/octet-stream',
        sizeBytes: (j['size_bytes'] as num?)?.toInt() ?? 0,
        sha256Hex: j['sha256_hex'] as String? ?? '',
        createdAt: (j['created_at'] as num?)?.toInt() ?? 0,
      );

  Map<String, dynamic> toJson() => {
        'blob_id': blobId,
        'file_name': fileName,
        'mime_type': mimeType,
        'size_bytes': sizeBytes,
        'sha256_hex': sha256Hex,
        'created_at': createdAt,
      };

  String get formattedSize => formatByteSize(sizeBytes);

  bool get isImage => mimeType.toLowerCase().startsWith('image/');

  bool get isTextPreviewable {
    final m = mimeType.toLowerCase();
    if (m.startsWith('text/')) return true;
    if (const {
      'application/json',
      'application/yaml',
      'application/toml',
      'application/xml',
      'application/x-pem-file',
      'application/x-x509-ca-cert',
    }.contains(m)) {
      return true;
    }
    final lower = fileName.toLowerCase();
    for (final ext in const [
      '.pem',
      '.key',
      '.crt',
      '.cer',
      '.pub',
      '.json',
      '.yaml',
      '.yml',
      '.toml',
      '.env',
      '.txt',
      '.md',
      '.csv',
      '.xml',
      '.conf',
      '.cfg',
      '.ini',
      '.sh',
      '.sql',
    ]) {
      if (lower.endsWith(ext)) return true;
    }
    return false;
  }
}

class StorageUsage {
  final int usedBytes;
  final int maxTotalBytes;
  final int maxFileBytes;
  final int fileCount;

  const StorageUsage({
    this.usedBytes = 0,
    this.maxTotalBytes = kMaxTotalFileBytes,
    this.maxFileBytes = kMaxFileBytes,
    this.fileCount = 0,
  });

  factory StorageUsage.fromJson(Map<String, dynamic> j) => StorageUsage(
        usedBytes: (j['used_bytes'] as num?)?.toInt() ?? 0,
        maxTotalBytes:
            (j['max_total_bytes'] as num?)?.toInt() ?? kMaxTotalFileBytes,
        maxFileBytes: (j['max_file_bytes'] as num?)?.toInt() ?? kMaxFileBytes,
        fileCount: (j['file_count'] as num?)?.toInt() ?? 0,
      );

  int get remainingBytes => (maxTotalBytes - usedBytes).clamp(0, maxTotalBytes);

  double get ratio =>
      maxTotalBytes <= 0 ? 0.0 : (usedBytes / maxTotalBytes).clamp(0.0, 1.0);

  String get formattedUsed => formatByteSize(usedBytes);
  String get formattedMaxTotal => formatByteSize(maxTotalBytes);
  String get formattedMaxFile => formatByteSize(maxFileBytes);
}

class PickedLocalFile {
  final String fileName;
  final String? path;
  final Uint8List? bytes;
  final int sizeBytes;
  final String? mimeType;

  const PickedLocalFile({
    required this.fileName,
    this.path,
    this.bytes,
    required this.sizeBytes,
    this.mimeType,
  });
}

class VaultStatus {
  final bool initialized;
  final bool unlocked;
  final String? accountId;
  final String? accountTag;
  final String? email;
  final String? emailHint;
  final int itemCount;
  final String dbPath;
  final bool hasRecoveryCode;
  final String? passwordHint;

  const VaultStatus({
    required this.initialized,
    required this.unlocked,
    this.accountId,
    this.accountTag,
    this.email,
    this.emailHint,
    this.itemCount = 0,
    required this.dbPath,
    this.hasRecoveryCode = false,
    this.passwordHint,
  });

  factory VaultStatus.fromJson(Map<String, dynamic> j) => VaultStatus(
        initialized: j['initialized'] as bool? ?? false,
        unlocked: j['unlocked'] as bool? ?? false,
        accountId: j['account_id'] as String?,
        accountTag: j['account_tag'] as String?,
        email: j['email'] as String?,
        emailHint: j['email_hint'] as String?,
        itemCount: (j['item_count'] as num?)?.toInt() ?? 0,
        dbPath: j['db_path'] as String? ?? '',
        hasRecoveryCode: j['has_recovery_code'] as bool? ?? false,
        passwordHint: j['password_hint'] as String?,
      );
}

class ItemSummary {
  final String itemId;
  final String vaultId;
  final String vaultType;
  final int revision;
  final String kind;
  final String title;
  final String? project;
  final String? env;
  final List<String> allowedHosts;
  final List<String> gitRepos;
  final List<String> tags;
  final bool hasTotp;
  final String? username;
  final int attachmentCount;
  final String? fileName;
  final int? fileSize;
  final String? mimeType;

  const ItemSummary({
    required this.itemId,
    required this.vaultId,
    required this.vaultType,
    required this.revision,
    required this.kind,
    required this.title,
    this.project,
    this.env,
    this.allowedHosts = const [],
    this.gitRepos = const [],
    this.tags = const [],
    this.hasTotp = false,
    this.username,
    this.attachmentCount = 0,
    this.fileName,
    this.fileSize,
    this.mimeType,
  });

  factory ItemSummary.fromJson(Map<String, dynamic> j) => ItemSummary(
        itemId: j['item_id'] as String,
        vaultId: j['vault_id'] as String,
        vaultType: j['vault_type'] as String? ?? 'personal',
        revision: (j['revision'] as num?)?.toInt() ?? 1,
        kind: j['kind'] as String,
        title: j['title'] as String,
        project: j['project'] as String?,
        env: j['env'] as String?,
        allowedHosts: List<String>.from(j['allowed_hosts'] ?? const []),
        gitRepos: List<String>.from(j['git_repos'] ?? const []),
        tags: List<String>.from(j['tags'] ?? const []),
        hasTotp: j['has_totp'] as bool? ?? false,
        username: j['username'] as String?,
        attachmentCount: (j['attachment_count'] as num?)?.toInt() ?? 0,
        fileName: j['file_name'] as String?,
        fileSize: (j['file_size'] as num?)?.toInt(),
        mimeType: j['mime_type'] as String?,
      );

  bool get isSshHost => tags.contains('ssh-host');

  String? get effectiveProject {
    final p = project?.trim();
    if (p != null && p.isNotEmpty) return p;
    if (gitRepos.isNotEmpty) {
      var r = gitRepos.first.trim();
      while (r.endsWith('/')) {
        r = r.substring(0, r.length - 1);
      }
      if (r.endsWith('.git')) {
        r = r.substring(0, r.length - 4);
      }
      final idx = r.lastIndexOf('/');
      final tail = (idx >= 0 ? r.substring(idx + 1) : r).trim();
      if (tail.isNotEmpty) return tail;
    }
    return null;
  }

  String get kindLabel {
    if (isSshHost) return 'SSH 账户';
    return switch (kind) {
      'login' => '网页账密',
      'passkey' => 'Passkey',
      'api_secret' => 'API 密钥',
      'oauth_credential' => 'OAuth 凭证',
      'env_bundle' => '环境变量集',
      'ssh_key' => 'SSH 密钥',
      'secure_note' => '安全笔记',
      'secure_file' => '安全文件',
      _ => kind,
    };
  }
}

class ProjectGroup {
  final String? projectName;
  final List<ItemSummary> items;
  final List<String> gitRepos;
  final Map<String, int> envCounts;
  final Map<String, int> kindCounts;

  const ProjectGroup({
    required this.projectName,
    required this.items,
    this.gitRepos = const [],
    this.envCounts = const {},
    this.kindCounts = const {},
  });

  bool get isUnassigned => projectName == null;
  String get displayName => projectName ?? '未归类';
  String get key => projectName?.toLowerCase() ?? '__unassigned__';
  String? get primaryRepo => gitRepos.isEmpty ? null : gitRepos.first;
  String get shareTarget => primaryRepo ?? displayName;

  static List<ProjectGroup> groupItems(List<ItemSummary> items) {
    final buckets = <String, _ProjectBucket>{};
    _ProjectBucket? unassigned;

    for (final item in items) {
      final eff = item.effectiveProject;
      if (eff == null || eff.isEmpty) {
        unassigned ??= _ProjectBucket(null);
        unassigned.add(item, isExplicit: false);
      } else {
        final normKey = eff.toLowerCase();
        final bucket = buckets.putIfAbsent(normKey, () => _ProjectBucket(eff));
        final hasExplicit = item.project != null && item.project!.trim().isNotEmpty;
        bucket.add(item, isExplicit: hasExplicit, candidateName: eff);
      }
    }

    final named = buckets.values.map((b) => b.build()).toList()
      ..sort((a, b) => a.displayName.toLowerCase().compareTo(b.displayName.toLowerCase()));
    if (unassigned != null && unassigned.items.isNotEmpty) {
      named.add(unassigned.build());
    }
    return named;
  }
}

class _ProjectBucket {
  String? name;
  bool _hasExplicitName = false;
  final List<ItemSummary> items = [];
  final Set<String> _repos = {};
  final Map<String, int> _envCounts = {};
  final Map<String, int> _kindCounts = {};

  _ProjectBucket(this.name);

  void add(
    ItemSummary item, {
    required bool isExplicit,
    String? candidateName,
  }) {
    if (candidateName != null && isExplicit && !_hasExplicitName) {
      name = candidateName;
      _hasExplicitName = true;
    }
    items.add(item);
    for (final repo in item.gitRepos) {
      final clean = repo.trim();
      if (clean.isNotEmpty) _repos.add(clean);
    }
    final e = item.env?.trim().toLowerCase();
    if (e != null && e.isNotEmpty) {
      _envCounts[e] = (_envCounts[e] ?? 0) + 1;
    }
    _kindCounts[item.kind] = (_kindCounts[item.kind] ?? 0) + 1;
  }

  ProjectGroup build() {
    final sortedRepos = _repos.toList()..sort();
    return ProjectGroup(
      projectName: name,
      items: List.unmodifiable(items),
      gitRepos: List.unmodifiable(sortedRepos),
      envCounts: Map.unmodifiable(_envCounts),
      kindCounts: Map.unmodifiable(_kindCounts),
    );
  }
}

class GeneratorDraft {
  final String draftId;
  final String domain;
  final String generatedPassword;
  final String sourceDevice;
  final int createdAt;

  const GeneratorDraft({
    required this.draftId,
    required this.domain,
    required this.generatedPassword,
    required this.sourceDevice,
    required this.createdAt,
  });

  factory GeneratorDraft.fromJson(Map<String, dynamic> j) => GeneratorDraft(
        draftId: j['draft_id'] as String,
        domain: j['domain'] as String,
        generatedPassword: j['generated_password'] as String,
        sourceDevice: j['source_device'] as String,
        createdAt: (j['created_at'] as num).toInt(),
      );
}

class ApprovalChallenge {
  final String challengeId;
  final String nonce;
  final String requesterProcess;
  final String itemId;
  final String itemTitle;
  final String targetHost;
  final String httpMethod;
  final String httpPath;
  final String reason;
  final int suggestedTtlSec;
  final int expiresAt;

  const ApprovalChallenge({
    required this.challengeId,
    required this.nonce,
    required this.requesterProcess,
    required this.itemId,
    required this.itemTitle,
    required this.targetHost,
    required this.httpMethod,
    required this.httpPath,
    required this.reason,
    required this.suggestedTtlSec,
    required this.expiresAt,
  });

  factory ApprovalChallenge.fromJson(Map<String, dynamic> j) => ApprovalChallenge(
        challengeId: j['challenge_id'] as String,
        nonce: j['nonce'] as String,
        requesterProcess: j['requester_process'] as String? ?? 'agent',
        itemId: j['item_id'] as String,
        itemTitle: j['item_title'] as String,
        targetHost: j['target_host'] as String,
        httpMethod: j['http_method'] as String,
        httpPath: j['http_path'] as String,
        reason: j['reason'] as String? ?? '',
        suggestedTtlSec: (j['suggested_ttl_sec'] as num?)?.toInt() ?? 300,
        expiresAt: (j['expires_at'] as num?)?.toInt() ?? 0,
      );
}

class RemoteUnlockChallenge {
  final String challengeId;
  final String requesterName;
  final String accountId;
  final String email;
  final int keysetVersion;
  final String ephemeralPkB64;
  final String verificationCode;
  final int createdAt;
  final int expiresAt;
  final String status;
  final String? approvedBy;

  const RemoteUnlockChallenge({
    required this.challengeId,
    required this.requesterName,
    required this.accountId,
    required this.email,
    required this.keysetVersion,
    required this.ephemeralPkB64,
    required this.verificationCode,
    required this.createdAt,
    required this.expiresAt,
    required this.status,
    this.approvedBy,
  });

  factory RemoteUnlockChallenge.fromJson(Map<String, dynamic> j) =>
      RemoteUnlockChallenge(
        challengeId: j['challenge_id'] as String,
        requesterName: j['requester_name'] as String? ?? 'Desktop',
        accountId: j['account_id'] as String? ?? '',
        email: j['email'] as String? ?? '',
        keysetVersion: (j['keyset_version'] as num?)?.toInt() ?? 1,
        ephemeralPkB64: j['ephemeral_pk_b64'] as String? ?? '',
        verificationCode: j['verification_code'] as String? ?? '',
        createdAt: (j['created_at'] as num?)?.toInt() ?? 0,
        expiresAt: (j['expires_at'] as num?)?.toInt() ?? 0,
        status: j['status'] as String? ?? 'pending',
        approvedBy: j['approved_by'] as String?,
      );
}

class LanDiscoveredDevice {
  final String host;
  final int port;
  final String deviceName;
  final String os;
  final String source;
  final String accountTag;
  final String emailHint;
  final bool unlocked;
  final int pendingUnlocks;
  final int pendingApprovals;

  const LanDiscoveredDevice({
    required this.host,
    required this.port,
    required this.deviceName,
    required this.os,
    required this.source,
    required this.accountTag,
    required this.emailHint,
    required this.unlocked,
    this.pendingUnlocks = 0,
    this.pendingApprovals = 0,
  });

  String get url => 'http://$host:$port';

  bool matchesAccountTag(String? myTag) =>
      myTag != null &&
      myTag.isNotEmpty &&
      accountTag.isNotEmpty &&
      accountTag.toLowerCase() == myTag.toLowerCase();

  factory LanDiscoveredDevice.fromBeacon(String host, Map<String, dynamic> j) =>
      LanDiscoveredDevice(
        host: host,
        port: (j['port'] as num?)?.toInt() ?? 4789,
        deviceName: j['device_name'] as String? ?? host,
        os: j['os'] as String? ?? 'desktop',
        source: j['source'] as String? ?? 'kuropass-app',
        accountTag: j['account_tag'] as String? ?? '',
        emailHint: j['email_hint'] as String? ?? '***',
        unlocked: j['unlocked'] as bool? ?? false,
        pendingUnlocks: (j['pending_unlocks'] as num?)?.toInt() ?? 0,
        pendingApprovals: (j['pending_approvals'] as num?)?.toInt() ?? 0,
      );
}

class DaemonHealth {
  final bool online;
  final bool unlocked;
  final String source;
  final String? deviceName;
  final String? accountTag;
  final String? emailHint;
  final int routesCount;
  final int pendingApprovals;
  final int pendingUnlocks;
  final int activeLeases;
  final int totalRequests;
  final int blockedExfils;
  final int reloadSeq;

  const DaemonHealth({
    required this.online,
    this.unlocked = false,
    this.source = '',
    this.deviceName,
    this.accountTag,
    this.emailHint,
    this.routesCount = 0,
    this.pendingApprovals = 0,
    this.pendingUnlocks = 0,
    this.activeLeases = 0,
    this.totalRequests = 0,
    this.blockedExfils = 0,
    this.reloadSeq = 0,
  });

  bool get isEmbedded => source == 'kuropass-app';

  factory DaemonHealth.fromJson(Map<String, dynamic> j) => DaemonHealth(
        online: true,
        unlocked: j['unlocked'] as bool? ?? false,
        source: j['source'] as String? ?? '',
        deviceName: j['device_name'] as String?,
        accountTag: j['account_tag'] as String?,
        emailHint: j['email_hint'] as String?,
        routesCount: (j['routes_count'] as num?)?.toInt() ?? 0,
        pendingApprovals: (j['pending_approvals'] as num?)?.toInt() ?? 0,
        pendingUnlocks: (j['pending_unlocks'] as num?)?.toInt() ?? 0,
        activeLeases: (j['active_leases'] as num?)?.toInt() ?? 0,
        totalRequests: (j['total_requests'] as num?)?.toInt() ?? 0,
        blockedExfils: (j['blocked_exfils'] as num?)?.toInt() ?? 0,
        reloadSeq: (j['reload_seq'] as num?)?.toInt() ?? 0,
      );
}

class TotpItemEntry {
  final String itemId;
  final String title;
  final String username;
  final String? issuer;
  final String? account;
  final String secretB32;
  final int digits;
  final int period;
  final String algorithm;
  final List<String> tags;
  final String code;
  final int remainingSec;

  const TotpItemEntry({
    required this.itemId,
    required this.title,
    required this.username,
    this.issuer,
    this.account,
    required this.secretB32,
    this.digits = 6,
    this.period = 30,
    this.algorithm = 'SHA1',
    this.tags = const [],
    this.code = '------',
    this.remainingSec = 30,
  });

  factory TotpItemEntry.fromJson(Map<String, dynamic> j) => TotpItemEntry(
        itemId: j['item_id'] as String,
        title: j['title'] as String? ?? '',
        username: j['username'] as String? ?? '',
        issuer: j['issuer'] as String?,
        account: j['account'] as String?,
        secretB32: j['secret_b32'] as String? ?? '',
        digits: (j['digits'] as num?)?.toInt() ?? 6,
        period: ((j['period'] as num?)?.toInt() ?? 30).clamp(1, 300),
        algorithm: j['algorithm'] as String? ?? 'SHA1',
        tags: List<String>.from(j['tags'] ?? const []),
        code: j['code'] as String? ?? '------',
        remainingSec: (j['remaining_sec'] as num?)?.toInt() ?? 30,
      );
}

class BitwardenPreview {
  final String format;
  final bool encrypted;
  final bool needsPassword;
  final int totalItems;
  final int loginCount;
  final int totpCount;
  final int noteCount;
  final int sshCount;
  final int cardCount;
  final int identityCount;

  const BitwardenPreview({
    required this.format,
    required this.encrypted,
    required this.needsPassword,
    required this.totalItems,
    required this.loginCount,
    required this.totpCount,
    required this.noteCount,
    required this.sshCount,
    required this.cardCount,
    required this.identityCount,
  });

  factory BitwardenPreview.fromJson(Map<String, dynamic> j) => BitwardenPreview(
        format: j['format'] as String? ?? 'unknown',
        encrypted: j['encrypted'] as bool? ?? false,
        needsPassword: j['needs_password'] as bool? ?? false,
        totalItems: (j['total_items'] as num?)?.toInt() ?? 0,
        loginCount: (j['login_count'] as num?)?.toInt() ?? 0,
        totpCount: (j['totp_count'] as num?)?.toInt() ?? 0,
        noteCount: (j['note_count'] as num?)?.toInt() ?? 0,
        sshCount: (j['ssh_count'] as num?)?.toInt() ?? 0,
        cardCount: (j['card_count'] as num?)?.toInt() ?? 0,
        identityCount: (j['identity_count'] as num?)?.toInt() ?? 0,
      );
}

class SyncStatusInfo {
  final String? relayUrl;
  final int cursor;
  final int? lastSyncAt;
  final int dirtyCount;
  final String? accountId;
  final String? email;

  const SyncStatusInfo({
    this.relayUrl,
    this.cursor = 0,
    this.lastSyncAt,
    this.dirtyCount = 0,
    this.accountId,
    this.email,
  });

  factory SyncStatusInfo.fromJson(Map<String, dynamic> j) => SyncStatusInfo(
        relayUrl: (j['relay_url'] as String?)?.isNotEmpty == true ? j['relay_url'] as String : null,
        cursor: (j['cursor'] as num?)?.toInt() ?? 0,
        lastSyncAt: (j['last_sync_at'] as num?)?.toInt(),
        dirtyCount: (j['dirty_count'] as num?)?.toInt() ?? 0,
        accountId: j['account_id'] as String?,
        email: j['email'] as String?,
      );
}

class PasswordStrengthInfo {
  final int score;
  final String label;
  final double guessesLog10;
  final String crackTimeDisplay;
  final String? warning;
  final List<String> suggestions;
  final int charCount;
  final bool meetsMasterPolicy;

  const PasswordStrengthInfo({
    required this.score,
    required this.label,
    required this.guessesLog10,
    required this.crackTimeDisplay,
    this.warning,
    this.suggestions = const [],
    required this.charCount,
    required this.meetsMasterPolicy,
  });

  factory PasswordStrengthInfo.fromJson(Map<String, dynamic> j) =>
      PasswordStrengthInfo(
        score: (j['score'] as num?)?.toInt() ?? 0,
        label: j['label'] as String? ?? '极弱',
        guessesLog10: (j['guesses_log10'] as num?)?.toDouble() ?? 0.0,
        crackTimeDisplay: j['crack_time_display'] as String? ?? '',
        warning: j['warning'] as String?,
        suggestions: List<String>.from(j['suggestions'] ?? const []),
        charCount: (j['char_count'] as num?)?.toInt() ?? 0,
        meetsMasterPolicy: j['meets_master_policy'] as bool? ?? false,
      );
}

class SshKeyPreviewItem {
  final String filename;
  final String title;
  final String algorithm;
  final String? fingerprint;
  final String? comment;
  final bool encrypted;
  final bool hasPublicKey;
  final List<String> boundHosts;
  final bool alreadyImported;

  const SshKeyPreviewItem({
    required this.filename,
    required this.title,
    required this.algorithm,
    this.fingerprint,
    this.comment,
    this.encrypted = false,
    this.hasPublicKey = false,
    this.boundHosts = const [],
    this.alreadyImported = false,
  });

  factory SshKeyPreviewItem.fromJson(Map<String, dynamic> j) =>
      SshKeyPreviewItem(
        filename: j['filename'] as String? ?? '',
        title: j['title'] as String? ?? '',
        algorithm: j['algorithm'] as String? ?? 'ed25519',
        fingerprint: j['fingerprint'] as String?,
        comment: j['comment'] as String?,
        encrypted: j['encrypted'] as bool? ?? false,
        hasPublicKey: j['has_public_key'] as bool? ?? false,
        boundHosts: List<String>.from(j['bound_hosts'] ?? const []),
        alreadyImported: j['already_imported'] as bool? ?? false,
      );
}

class SshHostPreviewItem {
  final String alias;
  final String? hostname;
  final String? user;
  final int port;
  final String? identityFile;
  final String sshCommand;
  final bool alreadyImported;

  const SshHostPreviewItem({
    required this.alias,
    this.hostname,
    this.user,
    this.port = 22,
    this.identityFile,
    required this.sshCommand,
    this.alreadyImported = false,
  });

  factory SshHostPreviewItem.fromJson(Map<String, dynamic> j) =>
      SshHostPreviewItem(
        alias: j['alias'] as String? ?? '',
        hostname: j['hostname'] as String?,
        user: j['user'] as String?,
        port: (j['port'] as num?)?.toInt() ?? 22,
        identityFile: j['identity_file'] as String?,
        sshCommand: j['ssh_command'] as String? ?? '',
        alreadyImported: j['already_imported'] as bool? ?? false,
      );
}

class SshScanPreview {
  final String sshDir;
  final bool exists;
  final List<SshKeyPreviewItem> keys;
  final List<SshHostPreviewItem> hosts;
  final int totalKeys;
  final int totalHosts;
  final int newKeys;
  final int newHosts;
  final int skippedKeys;
  final int skippedHosts;

  const SshScanPreview({
    required this.sshDir,
    required this.exists,
    this.keys = const [],
    this.hosts = const [],
    this.totalKeys = 0,
    this.totalHosts = 0,
    this.newKeys = 0,
    this.newHosts = 0,
    this.skippedKeys = 0,
    this.skippedHosts = 0,
  });

  factory SshScanPreview.fromJson(Map<String, dynamic> j) => SshScanPreview(
        sshDir: j['ssh_dir'] as String? ?? '',
        exists: j['exists'] as bool? ?? false,
        keys: (j['keys'] as List? ?? const [])
            .map((e) => SshKeyPreviewItem.fromJson(Map<String, dynamic>.from(e as Map)))
            .toList(),
        hosts: (j['hosts'] as List? ?? const [])
            .map((e) => SshHostPreviewItem.fromJson(Map<String, dynamic>.from(e as Map)))
            .toList(),
        totalKeys: (j['total_keys'] as num?)?.toInt() ?? 0,
        totalHosts: (j['total_hosts'] as num?)?.toInt() ?? 0,
        newKeys: (j['new_keys'] as num?)?.toInt() ?? 0,
        newHosts: (j['new_hosts'] as num?)?.toInt() ?? 0,
        skippedKeys: (j['skipped_keys'] as num?)?.toInt() ?? 0,
        skippedHosts: (j['skipped_hosts'] as num?)?.toInt() ?? 0,
      );
}

class SshImportResult {
  final String sshDir;
  final int importedKeys;
  final int importedHosts;
  final int skippedKeys;
  final int skippedHosts;
  final List<String> keyTitles;
  final List<String> hostAliases;

  const SshImportResult({
    required this.sshDir,
    this.importedKeys = 0,
    this.importedHosts = 0,
    this.skippedKeys = 0,
    this.skippedHosts = 0,
    this.keyTitles = const [],
    this.hostAliases = const [],
  });

  factory SshImportResult.fromJson(Map<String, dynamic> j) => SshImportResult(
        sshDir: j['ssh_dir'] as String? ?? '',
        importedKeys: (j['imported_keys'] as num?)?.toInt() ?? 0,
        importedHosts: (j['imported_hosts'] as num?)?.toInt() ?? 0,
        skippedKeys: (j['skipped_keys'] as num?)?.toInt() ?? 0,
        skippedHosts: (j['skipped_hosts'] as num?)?.toInt() ?? 0,
        keyTitles: List<String>.from(j['key_titles'] ?? const []),
        hostAliases: List<String>.from(j['host_aliases'] ?? const []),
      );
}
