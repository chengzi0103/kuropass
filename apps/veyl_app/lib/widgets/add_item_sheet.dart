import 'package:flutter/material.dart';
import '../models/vault_models.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import 'file_storage_widgets.dart';
import 'password_strength_meter.dart';
import 'qr_scanner_sheet.dart';

Future<void> showAddOrEditItemSheet(
  BuildContext context,
  VaultController controller, {
  String? existingItemId,
  Map<String, dynamic>? existingPayload,
  String initialKind = 'api_secret',
  String? initialProject,
  String? initialRepoId,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    backgroundColor: Colors.transparent,
    builder: (ctx) => Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 620),
        child: Container(
          margin: EdgeInsets.only(
            top: 24,
            left: 12,
            right: 12,
            bottom: MediaQuery.of(ctx).viewInsets.bottom + 12,
          ),
          decoration: BoxDecoration(
            color: VeylTheme.surfaceOf(ctx),
            borderRadius: BorderRadius.circular(18),
            border: Border.all(color: VeylTheme.borderOf(ctx)),
          ),
          child: _AddItemForm(
            controller: controller,
            existingItemId: existingItemId,
            existingPayload: existingPayload,
            initialKind: existingPayload?['kind'] as String? ?? initialKind,
            initialProject: initialProject,
            initialRepoId: initialRepoId,
          ),
        ),
      ),
    ),
  );
}

class _AddItemForm extends StatefulWidget {
  const _AddItemForm({
    required this.controller,
    required this.initialKind,
    this.existingItemId,
    this.existingPayload,
    this.initialProject,
    this.initialRepoId,
  });

  final VaultController controller;
  final String initialKind;
  final String? existingItemId;
  final Map<String, dynamic>? existingPayload;
  final String? initialProject;
  final String? initialRepoId;

  @override
  State<_AddItemForm> createState() => _AddItemFormState();
}

class _AddItemFormState extends State<_AddItemForm> {
  late String _kind;
  late TextEditingController _titleCtrl;
  late TextEditingController _tagsCtrl;

  // login
  late TextEditingController _usernameCtrl;
  late TextEditingController _passwordCtrl;
  late TextEditingController _uriCtrl;
  late TextEditingController _totpCtrl;
  late TextEditingController _notesCtrl;
  int _totpDigits = 6;
  int _totpPeriod = 30;
  String _totpAlgorithm = 'SHA1';
  String? _totpIssuer;
  String? _totpAccount;

  // api_secret
  String _env = 'dev';
  String _riskTier = 'medium';
  String _ruleAction = 'allow';
  late TextEditingController _apiValueCtrl;
  late TextEditingController _envVarCtrl;
  late TextEditingController _hostsCtrl;
  late TextEditingController _repoCtrl;

  // env_bundle
  late TextEditingController _projectCtrl;
  late TextEditingController _envEntriesCtrl;

  // ssh_key
  String _sshAlgo = 'ed25519';
  late TextEditingController _sshPubCtrl;
  late TextEditingController _sshPrivCtrl;
  late TextEditingController _sshPassCtrl;

  // secure_note
  late TextEditingController _markdownCtrl;

  // secure_file
  PickedLocalFile? _pickedFile;
  Map<String, dynamic>? _existingFile;
  String? _fileEnv;

  bool _saving = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _kind = widget.initialKind;
    final p = widget.existingPayload ?? const <String, dynamic>{};

    _titleCtrl = TextEditingController(text: p['title'] as String? ?? '');
    _tagsCtrl = TextEditingController(
      text: (p['tags'] as List?)?.join(', ') ?? '',
    );

    _usernameCtrl = TextEditingController(
      text: p['username'] as String? ?? '',
    );
    _passwordCtrl = TextEditingController(
      text: p['password'] as String? ?? '',
    );
    final uris = p['uris'] as List? ?? const [];
    _uriCtrl = TextEditingController(
      text: uris.isNotEmpty
          ? (uris.first as Map)['uri'] as String? ?? ''
          : '',
    );
    final totp = p['totp'] as Map?;
    _totpCtrl = TextEditingController(
      text: totp?['secret_b32'] as String? ?? '',
    );
    _totpDigits = (totp?['digits'] as num?)?.toInt() ?? 6;
    _totpPeriod = (totp?['period'] as num?)?.toInt() ?? 30;
    _totpAlgorithm = totp?['algorithm'] as String? ?? 'SHA1';
    _totpIssuer = totp?['issuer'] as String?;
    _totpAccount = totp?['account'] as String?;
    _notesCtrl = TextEditingController(text: p['notes'] as String? ?? '');

    _env = p['env'] as String? ?? 'dev';
    _riskTier = p['risk_tier'] as String? ?? 'medium';
    final rules = p['rules'] as List? ?? const [];
    if (rules.isNotEmpty) {
      _ruleAction = (rules.first as Map)['action'] as String? ?? 'allow';
    }
    _apiValueCtrl = TextEditingController(text: p['value'] as String? ?? '');
    _envVarCtrl = TextEditingController(text: p['env_var'] as String? ?? '');
    _hostsCtrl = TextEditingController(
      text: (p['allowed_hosts'] as List?)?.join(', ') ?? '',
    );
    final repos = p['git_repos'] as List? ?? const [];
    _repoCtrl = TextEditingController(
      text: repos.isNotEmpty
          ? (repos.first as Map)['repo_id'] as String? ?? ''
          : (widget.initialRepoId ?? ''),
    );

    _projectCtrl = TextEditingController(
      text: (p['project'] as String?) ?? widget.initialProject ?? '',
    );
    final entries = p['entries'] as List? ?? const [];
    _envEntriesCtrl = TextEditingController(
      text: entries
          .map((e) => '${(e as Map)['key']}=${e['value']}')
          .join('\n'),
    );

    _sshAlgo = p['algorithm'] as String? ?? 'ed25519';
    _sshPubCtrl = TextEditingController(
      text: p['public_key'] as String? ?? '',
    );
    _sshPrivCtrl = TextEditingController(
      text: p['private_key'] as String? ?? '',
    );
    _sshPassCtrl = TextEditingController(
      text: p['passphrase'] as String? ?? '',
    );

    _markdownCtrl = TextEditingController(
      text: p['markdown'] as String? ?? '',
    );

    if (p['file'] is Map) {
      _existingFile = Map<String, dynamic>.from(p['file'] as Map);
    }
    _fileEnv = (p['env'] as String?)?.trim().isNotEmpty == true
        ? p['env'] as String
        : null;
  }

  @override
  void dispose() {
    _titleCtrl.dispose();
    _tagsCtrl.dispose();
    _usernameCtrl.dispose();
    _passwordCtrl.dispose();
    _uriCtrl.dispose();
    _totpCtrl.dispose();
    _notesCtrl.dispose();
    _apiValueCtrl.dispose();
    _envVarCtrl.dispose();
    _hostsCtrl.dispose();
    _repoCtrl.dispose();
    _projectCtrl.dispose();
    _envEntriesCtrl.dispose();
    _sshPubCtrl.dispose();
    _sshPrivCtrl.dispose();
    _sshPassCtrl.dispose();
    _markdownCtrl.dispose();
    super.dispose();
  }

  List<String> _splitCsv(String raw) => raw
      .split(',')
      .map((s) => s.trim())
      .where((s) => s.isNotEmpty)
      .toList();

  Future<void> _generateForLogin() async {
    final domain = _uriCtrl.text.trim().isNotEmpty
        ? _uriCtrl.text.trim()
        : 'login';
    final pwd = await widget.controller.generatePassword(
      length: 20,
      symbols: true,
      domain: domain,
    );
    if (mounted) {
      setState(() => _passwordCtrl.text = pwd);
    }
  }

  Future<void> _pickSecureFile() async {
    setState(() => _error = null);
    final picked = await widget.controller.pickLocalFile();
    if (picked == null || !mounted) return;
    final usage = widget.controller.storageUsage;
    if (picked.sizeBytes > usage.maxFileBytes) {
      setState(() => _error = '单个文件大小不能超过 10 MB（当前 ${formatByteSize(picked.sizeBytes)}）');
      return;
    }
    if (usage.usedBytes + picked.sizeBytes > usage.maxTotalBytes) {
      setState(() => _error = '文件总存储空间将超过 50 MB 上限（剩余 ${formatByteSize(usage.remainingBytes)}）');
      return;
    }
    setState(() {
      _pickedFile = picked;
      if (_titleCtrl.text.trim().isEmpty) {
        _titleCtrl.text = picked.fileName;
      }
    });
  }

  Future<void> _save() async {
    final title = _titleCtrl.text.trim();
    if (title.isEmpty) {
      setState(() => _error = '请输入条目标题');
      return;
    }
    if (_kind == 'secure_file' && _pickedFile == null && _existingFile == null) {
      setState(() => _error = '请选择要加密存储的文件');
      return;
    }

    final tags = _splitCsv(_tagsCtrl.text);
    final projectText = _projectCtrl.text.trim();
    final repoText = _repoCtrl.text.trim();
    final existingAttachments =
        (widget.existingPayload?['attachments'] as List?) ?? const <dynamic>[];
    final gitRepos = repoText.isEmpty
        ? <Map<String, dynamic>>[]
        : [
            {
              'repo_id': repoText,
              'branch_env_map': <String, String>{},
              'auto_inject_mode': 'proxy_placeholder',
            }
          ];

    setState(() {
      _saving = true;
      _error = null;
    });

    String? newlyStoredBlobId;
    try {
      late Map<String, dynamic> payload;
      switch (_kind) {
        case 'login':
          payload = {
            'kind': 'login',
            'title': title,
            if (projectText.isNotEmpty) 'project': projectText,
            'tags': tags,
            'username': _usernameCtrl.text.trim(),
            'password': _passwordCtrl.text,
            'uris': _uriCtrl.text.trim().isEmpty
                ? <Map<String, dynamic>>[]
                : [
                    {'uri': _uriCtrl.text.trim(), 'match_mode': 'domain'}
                  ],
            'totp': _totpCtrl.text.trim().isEmpty
                ? null
                : {
                    'secret_b32': _totpCtrl.text.trim().replaceAll(' ', ''),
                    'digits': _totpDigits,
                    'period': _totpPeriod,
                    'algorithm': _totpAlgorithm,
                    if (_totpIssuer != null) 'issuer': _totpIssuer,
                    if (_totpAccount != null) 'account': _totpAccount,
                  },
            'notes': _notesCtrl.text.trim().isEmpty
                ? null
                : _notesCtrl.text.trim(),
            if (existingAttachments.isNotEmpty)
              'attachments': existingAttachments,
          };
          break;
        case 'api_secret':
          final envVar = _envVarCtrl.text.trim().isEmpty
              ? title.toUpperCase().replaceAll(RegExp(r'[^A-Z0-9]+'), '_')
              : _envVarCtrl.text.trim();
          payload = {
            'kind': 'api_secret',
            'title': title,
            if (projectText.isNotEmpty) 'project': projectText,
            'env': _env,
            'tags': tags,
            'value': _apiValueCtrl.text,
            'env_var': envVar,
            'inject_mode': 'header',
            'header_name': 'Authorization',
            'header_prefix': 'Bearer ',
            'allowed_hosts': _splitCsv(_hostsCtrl.text),
            'risk_tier': _riskTier,
            'git_repos': gitRepos,
            'rules': [
              {
                'methods': ['GET', 'HEAD', 'POST'],
                'path_prefix': '/',
                'action': _ruleAction,
                'max_ttl_sec': 300,
                'body_constraints': <Map<String, dynamic>>[],
              }
            ],
            if (existingAttachments.isNotEmpty)
              'attachments': existingAttachments,
          };
          break;
        case 'env_bundle':
          final entries = <Map<String, dynamic>>[];
          for (final rawLine in _envEntriesCtrl.text.split('\n')) {
            final line = rawLine.trim();
            if (line.isEmpty || line.startsWith('#')) continue;
            final idx = line.indexOf('=');
            if (idx <= 0) continue;
            final k = line.substring(0, idx).trim();
            final v = line.substring(idx + 1).trim();
            entries.add({
              'key': k,
              'value': v,
              'secret': !k.endsWith('LEVEL') && !k.endsWith('PORT'),
            });
          }
          payload = {
            'kind': 'env_bundle',
            'title': title,
            'project': projectText.isEmpty ? title : projectText,
            'env': _env,
            'tags': tags,
            'git_repos': gitRepos,
            'entries': entries,
            if (existingAttachments.isNotEmpty)
              'attachments': existingAttachments,
          };
          break;
        case 'ssh_key':
          final init = widget.existingPayload;
          payload = {
            'kind': 'ssh_key',
            'title': title,
            if (projectText.isNotEmpty) 'project': projectText,
            'tags': tags,
            'algorithm': _sshAlgo,
            'private_key': _sshPrivCtrl.text,
            'public_key': _sshPubCtrl.text.trim(),
            'passphrase':
                _sshPassCtrl.text.isEmpty ? null : _sshPassCtrl.text,
            if (init?['fingerprint'] != null) 'fingerprint': init!['fingerprint'],
            if (init?['source_path'] != null) 'source_path': init!['source_path'],
            if (init?['hosts'] != null) 'hosts': init!['hosts'],
            if (init?['notes'] != null) 'notes': init!['notes'],
            if (existingAttachments.isNotEmpty)
              'attachments': existingAttachments,
          };
          break;
        case 'secure_file':
          late Map<String, dynamic> fileMeta;
          if (_pickedFile != null) {
            final att = await widget.controller.storeFileBlob(_pickedFile!);
            newlyStoredBlobId = att.blobId;
            fileMeta = att.toJson();
          } else {
            fileMeta = _existingFile!;
          }
          payload = {
            'kind': 'secure_file',
            'title': title,
            if (projectText.isNotEmpty) 'project': projectText,
            if (_fileEnv != null) 'env': _fileEnv,
            'tags': tags,
            'file': fileMeta,
            'notes': _notesCtrl.text.trim().isEmpty
                ? null
                : _notesCtrl.text.trim(),
            if (existingAttachments.isNotEmpty)
              'attachments': existingAttachments,
          };
          break;
        case 'secure_note':
        default:
          payload = {
            'kind': 'secure_note',
            'title': title,
            if (projectText.isNotEmpty) 'project': projectText,
            'tags': tags,
            'markdown': _markdownCtrl.text,
            'custom_fields': <Map<String, dynamic>>[],
            if (existingAttachments.isNotEmpty)
              'attachments': existingAttachments,
          };
          break;
      }

      await widget.controller.putItem(
        payload,
        itemId: widget.existingItemId,
      );
      if (mounted) Navigator.of(context).pop();
    } catch (e) {
      if (newlyStoredBlobId != null) {
        try {
          await widget.controller.deleteFileBlob(newlyStoredBlobId);
        } catch (_) {}
      }
      if (mounted) {
        setState(() {
          _error = e.toString().replaceFirst('Exception: ', '');
          _saving = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final isEdit = widget.existingItemId != null;
    final muted = VeylTheme.mutedOf(context);
    final kinds = [
      ('login', '网页登录'),
      ('api_secret', 'API 密钥'),
      ('env_bundle', '.env 配置'),
      ('ssh_key', 'SSH 密钥'),
      ('secure_note', '安全笔记'),
      ('secure_file', '安全文件'),
    ];

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  isEdit ? '编辑加密凭证' : '新增零明文凭证',
                  style: Theme.of(context).textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
              ),
              IconButton(
                onPressed: () => Navigator.of(context).pop(),
                icon: const Icon(Icons.close, size: 20),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: kinds.map((k) {
              final selected = _kind == k.$1;
              return ChoiceChip(
                label: Text(k.$2),
                selected: selected,
                onSelected: isEdit
                    ? null
                    : (_) => setState(() => _kind = k.$1),
              );
            }).toList(),
          ),
          const SizedBox(height: 14),
          TextField(
            key: const Key('add_item_title_field'),
            controller: _titleCtrl,
            decoration: const InputDecoration(
              labelText: '名称 / 标题',
              hintText: '例如 Stripe Production / GitHub Login',
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            key: const Key('add_item_project_field'),
            controller: _projectCtrl,
            onChanged: (_) => setState(() {}),
            decoration: const InputDecoration(
              labelText: '所属项目 (可选)',
              hintText: '例如 my-app / kuropass',
              prefixIcon: Icon(Icons.workspaces_outlined, size: 18),
            ),
          ),
          if (widget.controller.projectNames.isNotEmpty) ...[
            const SizedBox(height: 8),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: widget.controller.projectNames.map((projName) {
                final selected = _projectCtrl.text.trim().toLowerCase() ==
                    projName.toLowerCase();
                return ChoiceChip(
                  label: Text(projName, style: const TextStyle(fontSize: 12)),
                  selected: selected,
                  visualDensity: VisualDensity.compact,
                  onSelected: (_) {
                    setState(() {
                      _projectCtrl.text = projName;
                      if (_repoCtrl.text.trim().isEmpty) {
                        final repo = widget.controller.projectPrimaryRepos[
                            projName.toLowerCase()];
                        if (repo != null && repo.isNotEmpty) {
                          _repoCtrl.text = repo;
                        }
                      }
                    });
                  },
                );
              }).toList(),
            ),
          ],
          const SizedBox(height: 12),
          if (_kind == 'login') ...[
            TextField(
              controller: _usernameCtrl,
              decoration: const InputDecoration(labelText: '用户名 / 邮箱'),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: _passwordCtrl,
                    onChanged: (_) => setState(() {}),
                    decoration: const InputDecoration(labelText: '密码'),
                  ),
                ),
                const SizedBox(width: 8),
                OutlinedButton.icon(
                  onPressed: _generateForLogin,
                  icon: const Icon(Icons.casino_outlined, size: 16),
                  label: const Text('随机生成'),
                ),
              ],
            ),
            PasswordStrengthMeter(
              controller: widget.controller,
              password: _passwordCtrl.text,
              email: _usernameCtrl.text,
              requireMasterPolicy: false,
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _uriCtrl,
              decoration: const InputDecoration(
                labelText: '网址 (URI)',
                hintText: 'https://github.com',
              ),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: _totpCtrl,
                    decoration: const InputDecoration(
                      labelText: 'TOTP 密钥或 otpauth:// (可选)',
                      hintText: 'JBSWY3DPEHPK3PXP',
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                OutlinedButton.icon(
                  onPressed: () async {
                    final raw = await showQrScannerSheet(
                      context,
                      widget.controller,
                      title: '绑定 2FA 二维码',
                      hint: '扫描 otpauth:// 二维码或粘贴链接，自动提取密钥与算法',
                    );
                    if (raw == null || raw.isEmpty) return;
                    try {
                      final entries = await widget.controller.parseOtpAuth(raw);
                      if (entries.isEmpty || !mounted) return;
                      final first = entries.first;
                      setState(() {
                        _totpCtrl.text = first['secret_b32'] as String? ?? '';
                        _totpDigits = (first['digits'] as num?)?.toInt() ?? 6;
                        _totpPeriod = (first['period'] as num?)?.toInt() ?? 30;
                        _totpAlgorithm =
                            first['algorithm'] as String? ?? 'SHA1';
                        _totpIssuer = first['issuer'] as String?;
                        _totpAccount = first['account'] as String?;
                        if (_titleCtrl.text.trim().isEmpty &&
                            (first['title'] as String?)?.isNotEmpty == true) {
                          _titleCtrl.text = first['title'] as String;
                        }
                        if (_usernameCtrl.text.trim().isEmpty &&
                            (first['account'] as String?)?.isNotEmpty == true) {
                          _usernameCtrl.text = first['account'] as String;
                        }
                      });
                    } catch (e) {
                      if (mounted) {
                        setState(() => _error = e.toString());
                      }
                    }
                  },
                  icon: const Icon(Icons.qr_code_scanner, size: 16),
                  label: const Text('扫码'),
                ),
              ],
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _notesCtrl,
              maxLines: 2,
              decoration: const InputDecoration(labelText: '备注 (可选)'),
            ),
          ] else if (_kind == 'api_secret') ...[
            TextField(
              controller: _apiValueCtrl,
              decoration: const InputDecoration(
                labelText: '密钥明文（保存时 XChaCha20-Poly1305 加密）',
                hintText: 'sk_live_...',
              ),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: _envVarCtrl,
                    decoration: const InputDecoration(
                      labelText: '环境变量名',
                      hintText: 'STRIPE_API_KEY',
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                DropdownButton<String>(
                  value: _env,
                  items: const [
                    DropdownMenuItem(value: 'dev', child: Text('dev')),
                    DropdownMenuItem(value: 'staging', child: Text('staging')),
                    DropdownMenuItem(value: 'prod', child: Text('prod')),
                  ],
                  onChanged: (v) => setState(() => _env = v ?? 'dev'),
                ),
              ],
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _hostsCtrl,
              decoration: const InputDecoration(
                labelText: '允许出口域名 (逗号分隔，防外泄白名单)',
                hintText: 'api.stripe.com, api.openai.com',
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _repoCtrl,
              decoration: const InputDecoration(
                labelText: '绑定 Git 仓库 (可选)',
                hintText: 'github.com/example/my-app',
              ),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: InputDecorator(
                    decoration: const InputDecoration(
                      labelText: '风险等级',
                      contentPadding: EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 4,
                      ),
                    ),
                    child: DropdownButtonHideUnderline(
                      child: DropdownButton<String>(
                        value: _riskTier,
                        isExpanded: true,
                        items: const [
                          DropdownMenuItem(value: 'low', child: Text('低风险')),
                          DropdownMenuItem(value: 'medium', child: Text('中风险')),
                          DropdownMenuItem(value: 'high', child: Text('高风险')),
                        ],
                        onChanged: (v) =>
                            setState(() => _riskTier = v ?? 'medium'),
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: InputDecorator(
                    decoration: const InputDecoration(
                      labelText: '默认 Agent 策略',
                      contentPadding: EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 4,
                      ),
                    ),
                    child: DropdownButtonHideUnderline(
                      child: DropdownButton<String>(
                        value: _ruleAction,
                        isExpanded: true,
                        items: const [
                          DropdownMenuItem(value: 'allow', child: Text('自动放行')),
                          DropdownMenuItem(
                            value: 'require_approval',
                            child: Text('人工审批'),
                          ),
                          DropdownMenuItem(value: 'deny', child: Text('默认拒绝')),
                        ],
                        onChanged: (v) =>
                            setState(() => _ruleAction = v ?? 'allow'),
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ] else if (_kind == 'env_bundle') ...[
            Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: _repoCtrl,
                    decoration: const InputDecoration(
                      labelText: '绑定 Git 仓库 (可选)',
                      hintText: 'github.com/example/my-app',
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                DropdownButton<String>(
                  value: _env,
                  items: const [
                    DropdownMenuItem(value: 'dev', child: Text('dev')),
                    DropdownMenuItem(value: 'staging', child: Text('staging')),
                    DropdownMenuItem(value: 'prod', child: Text('prod')),
                  ],
                  onChanged: (v) => setState(() => _env = v ?? 'dev'),
                ),
              ],
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _envEntriesCtrl,
              maxLines: 5,
              decoration: const InputDecoration(
                labelText: 'KEY=VALUE 列表 (每行一条)',
                hintText: 'DATABASE_URL=postgres://...\nREDIS_URL=redis://...',
              ),
            ),
          ] else if (_kind == 'ssh_key') ...[
            InputDecorator(
              decoration: const InputDecoration(
                labelText: '算法',
                contentPadding: EdgeInsets.symmetric(horizontal: 12, vertical: 4),
              ),
              child: DropdownButtonHideUnderline(
                child: DropdownButton<String>(
                  value: _sshAlgo,
                  isExpanded: true,
                  items: const [
                    DropdownMenuItem(value: 'ed25519', child: Text('Ed25519')),
                    DropdownMenuItem(value: 'rsa', child: Text('RSA')),
                  ],
                  onChanged: (v) => setState(() => _sshAlgo = v ?? 'ed25519'),
                ),
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _sshPubCtrl,
              maxLines: 2,
              decoration: const InputDecoration(labelText: '公钥 (Public Key)'),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _sshPrivCtrl,
              maxLines: 3,
              decoration: const InputDecoration(labelText: '私钥 (OpenSSH PEM)'),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _sshPassCtrl,
              decoration: const InputDecoration(labelText: '私钥口令 (可选)'),
            ),
          ] else if (_kind == 'secure_file') ...[
            StorageQuotaBar(usage: widget.controller.storageUsage),
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: VeylTheme.borderOf(context)),
              ),
              child: Row(
                children: [
                  Icon(
                    Icons.insert_drive_file_outlined,
                    size: 20,
                    color: VeylTheme.accentOf(context),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          _pickedFile != null
                              ? _pickedFile!.fileName
                              : (_existingFile?['file_name'] as String?) ??
                                  '未选择文件',
                          style: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w600,
                          ),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                        Text(
                          _pickedFile != null
                              ? formatByteSize(_pickedFile!.sizeBytes)
                              : _existingFile != null
                                  ? formatByteSize(
                                      (_existingFile!['size_bytes'] as num?)
                                              ?.toInt() ??
                                          0,
                                    )
                                  : '支持任意文件（单个 ≤ 10 MB，总空间 ≤ 50 MB）',
                          style: TextStyle(fontSize: 11.5, color: muted),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 8),
                  OutlinedButton.icon(
                    key: const Key('add_file_pick_btn'),
                    onPressed: _saving ? null : _pickSecureFile,
                    icon: const Icon(Icons.upload_file_outlined, size: 17),
                    label: Text(
                      _pickedFile != null || _existingFile != null
                          ? '更换文件'
                          : '选择文件',
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 10),
            InputDecorator(
              decoration: const InputDecoration(
                labelText: '所属环境 (可选)',
                contentPadding:
                    EdgeInsets.symmetric(horizontal: 12, vertical: 4),
              ),
              child: DropdownButtonHideUnderline(
                child: DropdownButton<String?>(
                  value: _fileEnv,
                  isExpanded: true,
                  items: const [
                    DropdownMenuItem<String?>(value: null, child: Text('不指定环境')),
                    DropdownMenuItem<String?>(value: 'dev', child: Text('dev')),
                    DropdownMenuItem<String?>(
                      value: 'staging',
                      child: Text('staging'),
                    ),
                    DropdownMenuItem<String?>(value: 'prod', child: Text('prod')),
                  ],
                  onChanged: (v) => setState(() => _fileEnv = v),
                ),
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _notesCtrl,
              maxLines: 2,
              decoration: const InputDecoration(labelText: '文件备注 (可选)'),
            ),
          ] else ...[
            TextField(
              controller: _markdownCtrl,
              maxLines: 6,
              decoration: const InputDecoration(labelText: '安全笔记内容 (Markdown)'),
            ),
          ],
          const SizedBox(height: 10),
          TextField(
            controller: _tagsCtrl,
            decoration: InputDecoration(
              labelText: '标签 (逗号分隔)',
              hintText: 'prod, billing',
              helperText: '所有明文均仅在本地 Rust 内存中存在，落盘即密文',
              helperStyle: TextStyle(color: muted, fontSize: 11.5),
            ),
          ),
          if (_error != null) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: VeylColors.dangerBg,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                _error!,
                style: const TextStyle(fontSize: 12, color: VeylColors.dangerFg),
              ),
            ),
          ],
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(
                child: OutlinedButton(
                  onPressed: _saving ? null : () => Navigator.of(context).pop(),
                  child: const Text('取消'),
                ),
              ),
              const SizedBox(width: 10),
                Expanded(
                  child: FilledButton(
                    key: const Key('add_item_save_btn'),
                    onPressed: _saving ? null : _save,
                    child: Text(_saving ? '加密保存中...' : '加密保存'),
                  ),
                ),
            ],
          ),
        ],
      ),
    );
  }
}
