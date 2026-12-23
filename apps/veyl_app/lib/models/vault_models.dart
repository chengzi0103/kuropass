class VaultStatus {
  final bool initialized;
  final bool unlocked;
  final String? email;
  final int itemCount;
  final String dbPath;
  final bool hasRecoveryCode;
  final String? passwordHint;

  const VaultStatus({
    required this.initialized,
    required this.unlocked,
    this.email,
    this.itemCount = 0,
    required this.dbPath,
    this.hasRecoveryCode = false,
    this.passwordHint,
  });

  factory VaultStatus.fromJson(Map<String, dynamic> j) => VaultStatus(
        initialized: j['initialized'] as bool? ?? false,
        unlocked: j['unlocked'] as bool? ?? false,
        email: j['email'] as String?,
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

class AuditEntry {
  final int seq;
  final String eventId;
  final int ts;
  final String actor;
  final String eventType;
  final String? itemId;
  final String? targetHost;
  final String? httpMethod;
  final String? httpPath;
  final int? statusCode;
  final String detailJson;

  const AuditEntry({
    required this.seq,
    required this.eventId,
    required this.ts,
    required this.actor,
    required this.eventType,
    this.itemId,
    this.targetHost,
    this.httpMethod,
    this.httpPath,
    this.statusCode,
    required this.detailJson,
  });

  factory AuditEntry.fromJson(Map<String, dynamic> j) => AuditEntry(
        seq: (j['seq'] as num).toInt(),
        eventId: j['event_id'] as String,
        ts: (j['ts'] as num).toInt(),
        actor: j['actor'] as String,
        eventType: j['event_type'] as String,
        itemId: j['item_id'] as String?,
        targetHost: j['target_host'] as String?,
        httpMethod: j['http_method'] as String?,
        httpPath: j['http_path'] as String?,
        statusCode: (j['status_code'] as num?)?.toInt(),
        detailJson: j['detail_json'] as String? ?? '{}',
      );
}

class RawCiphertextBlob {
  final String itemId;
  final String vaultId;
  final int revision;
  final String nonceHex;
  final String ciphertextPrefixHex;
  final int ciphertextBytes;

  const RawCiphertextBlob({
    required this.itemId,
    required this.vaultId,
    required this.revision,
    required this.nonceHex,
    required this.ciphertextPrefixHex,
    required this.ciphertextBytes,
  });

  factory RawCiphertextBlob.fromJson(Map<String, dynamic> j) => RawCiphertextBlob(
        itemId: j['item_id'] as String,
        vaultId: j['vault_id'] as String,
        revision: (j['revision'] as num).toInt(),
        nonceHex: j['nonce_hex'] as String,
        ciphertextPrefixHex: j['ciphertext_prefix_hex'] as String,
        ciphertextBytes: (j['ciphertext_bytes'] as num).toInt(),
      );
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

class DaemonHealth {
  final bool online;
  final int routesCount;
  final int pendingApprovals;
  final int activeLeases;
  final int totalRequests;
  final int blockedExfils;

  const DaemonHealth({
    required this.online,
    this.routesCount = 0,
    this.pendingApprovals = 0,
    this.activeLeases = 0,
    this.totalRequests = 0,
    this.blockedExfils = 0,
  });

  factory DaemonHealth.fromJson(Map<String, dynamic> j) => DaemonHealth(
        online: true,
        routesCount: (j['routes_count'] as num?)?.toInt() ?? 0,
        pendingApprovals: (j['pending_approvals'] as num?)?.toInt() ?? 0,
        activeLeases: (j['active_leases'] as num?)?.toInt() ?? 0,
        totalRequests: (j['total_requests'] as num?)?.toInt() ?? 0,
        blockedExfils: (j['blocked_exfils'] as num?)?.toInt() ?? 0,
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
