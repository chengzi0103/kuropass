import 'dart:math';

import 'package:flutter/material.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';

Future<void> showProjectImportEnvSheet(
  BuildContext context,
  VaultController controller, {
  required String projectName,
  String? repoId,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    backgroundColor: Colors.transparent,
    builder: (ctx) => Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 580),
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
          child: _ProjectImportEnvForm(
            controller: controller,
            projectName: projectName,
            initialRepoId: repoId,
          ),
        ),
      ),
    ),
  );
}

class _ProjectImportEnvForm extends StatefulWidget {
  const _ProjectImportEnvForm({
    required this.controller,
    required this.projectName,
    this.initialRepoId,
  });

  final VaultController controller;
  final String projectName;
  final String? initialRepoId;

  @override
  State<_ProjectImportEnvForm> createState() => _ProjectImportEnvFormState();
}

class _ProjectImportEnvFormState extends State<_ProjectImportEnvForm> {
  late final TextEditingController _repoCtrl;
  final _dotenvCtrl = TextEditingController();
  String _env = 'dev';
  bool _importing = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _repoCtrl = TextEditingController(text: widget.initialRepoId ?? '');
  }

  @override
  void dispose() {
    _repoCtrl.dispose();
    _dotenvCtrl.dispose();
    super.dispose();
  }

  void _fillSample() {
    setState(() {
      _dotenvCtrl.text = '''
# 自动识别高敏密钥与普通配置
OPENAI_API_KEY=sk-proj-sample-key-987654
STRIPE_SECRET_KEY=sk_test_sample_51abc
DATABASE_URL=postgres://dev:pass@127.0.0.1:5432/app
LOG_LEVEL=debug
APP_PORT=8080
''';
    });
  }

  Future<void> _submit() async {
    final text = _dotenvCtrl.text.trim();
    if (text.isEmpty) {
      setState(() => _error = '请粘贴或填入 .env 内容');
      return;
    }
    setState(() {
      _importing = true;
      _error = null;
    });
    try {
      await widget.controller.importEnv(
        text,
        project: widget.projectName,
        repoId: _repoCtrl.text.trim(),
        env: _env,
      );
      if (mounted) Navigator.of(context).pop();
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = e.toString().replaceFirst('Exception: ', '');
          _importing = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final muted = VeylTheme.mutedOf(context);
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);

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
                  '导入 .env 到项目',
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
          const SizedBox(height: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            decoration: BoxDecoration(
              color: accentSoft,
              borderRadius: BorderRadius.circular(10),
            ),
            child: Row(
              children: [
                Icon(Icons.workspaces_outlined, size: 17, color: accent),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    '目标项目：${widget.projectName}',
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w600,
                      color: accent,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: TextField(
                  key: const Key('project_import_repo_field'),
                  controller: _repoCtrl,
                  decoration: const InputDecoration(
                    labelText: '绑定 Git 仓库 (可选)',
                    hintText: 'github.com/org/repo',
                  ),
                ),
              ),
              const SizedBox(width: 10),
              DropdownButton<String>(
                key: const Key('project_import_env_dropdown'),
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
            key: const Key('project_import_dotenv_field'),
            controller: _dotenvCtrl,
            maxLines: 6,
            decoration: const InputDecoration(
              labelText: '粘贴 .env 内容',
              hintText: 'OPENAI_API_KEY=sk-...\nDATABASE_URL=postgres://...',
            ),
          ),
          const SizedBox(height: 6),
          Text(
            '自动拆分高敏 API 密钥 (ApiSecret) 与环境变量集 (EnvBundle)，并全部归入项目「${widget.projectName}」。',
            style: TextStyle(fontSize: 11.5, color: muted),
          ),
          if (_error != null) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: VeylTheme.dangerBgOf(context),
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                _error!,
                style: TextStyle(
                  fontSize: 12,
                  color: VeylTheme.dangerFgOf(context),
                ),
              ),
            ),
          ],
          const SizedBox(height: 14),
          Wrap(
            spacing: 10,
            runSpacing: 8,
            alignment: WrapAlignment.spaceBetween,
            children: [
              OutlinedButton(
                key: const Key('project_import_sample_btn'),
                onPressed: _importing ? null : _fillSample,
                child: const Text('填入示例 .env'),
              ),
              FilledButton.icon(
                key: const Key('project_import_submit_btn'),
                onPressed: _importing ? null : _submit,
                icon: const Icon(Icons.upload_file_outlined, size: 18),
                label: Text(_importing ? '加密导入中...' : '自动分类并加密导入'),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

Future<void> showProjectShareSheet(
  BuildContext context,
  VaultController controller, {
  required String projectName,
  String? repoId,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    backgroundColor: Colors.transparent,
    builder: (ctx) => Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 580),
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
          child: _ProjectShareForm(
            controller: controller,
            projectName: projectName,
            repoId: repoId,
          ),
        ),
      ),
    ),
  );
}

class _ProjectShareForm extends StatefulWidget {
  const _ProjectShareForm({
    required this.controller,
    required this.projectName,
    this.repoId,
  });

  final VaultController controller;
  final String projectName;
  final String? repoId;

  @override
  State<_ProjectShareForm> createState() => _ProjectShareFormState();
}

class _ProjectShareFormState extends State<_ProjectShareForm> {
  static const _alphabet = '23456789ABCDEFGHJKMNPQRSTVWXYZ';

  int _mode = 0; // 0: direct E2EE, 1: offline .kuroshare
  final _emailCtrl = TextEditingController();
  final _titleCtrl = TextEditingController();
  final _shareKeyCtrl = TextEditingController();
  bool _busy = false;
  String? _error;
  Map<String, dynamic>? _directResult;
  Map<String, dynamic>? _exportResult;

  String get _shareTarget {
    final r = widget.repoId?.trim();
    if (r != null && r.isNotEmpty) return r;
    return widget.projectName;
  }

  @override
  void initState() {
    super.initState();
    _regenerateKey();
  }

  @override
  void dispose() {
    _emailCtrl.dispose();
    _titleCtrl.dispose();
    _shareKeyCtrl.dispose();
    super.dispose();
  }

  String _fallbackShareKey() {
    final rng = Random.secure();
    final chars = List<String>.generate(
      8,
      (_) => _alphabet[rng.nextInt(_alphabet.length)],
    ).join();
    return 'KP-${chars.substring(0, 4)}-${chars.substring(4)}';
  }

  Future<void> _regenerateKey() async {
    try {
      final k = await widget.controller.generateShareKey();
      if (mounted) {
        setState(() => _shareKeyCtrl.text = k);
      }
    } catch (_) {
      if (mounted) {
        setState(() => _shareKeyCtrl.text = _fallbackShareKey());
      }
    }
  }

  Future<void> _sendDirect() async {
    final keyText = _shareKeyCtrl.text.trim();
    if (keyText.runes.length < 4) {
      setState(() => _error = '提取密钥至少需要 4 个字符');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final res = await widget.controller.sendDirectShare(
        recipientEmail: _emailCtrl.text,
        repoId: _shareTarget,
        title: _titleCtrl.text.trim().isEmpty
            ? widget.projectName
            : _titleCtrl.text.trim(),
        shareKey: keyText,
        requireShareKey: true,
      );
      if (mounted) {
        setState(() {
          _directResult = res;
          _busy = false;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = e.toString().replaceFirst('Exception: ', '');
          _busy = false;
        });
      }
    }
  }

  Future<void> _exportOffline() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final res = await widget.controller.exportShareInline(
        repoId: _shareTarget,
        requireShareKey: false,
      );
      if (mounted) {
        setState(() {
          _exportResult = res;
          _busy = false;
        });
        widget.controller.showToast('已生成项目加密分享包裹');
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = e.toString().replaceFirst('Exception: ', '');
          _busy = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final muted = VeylTheme.mutedOf(context);
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);
    final hasRelay =
        ctrl.syncStatus.relayUrl != null && ctrl.syncStatus.relayUrl!.isNotEmpty;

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
                  '分享项目密钥：${widget.projectName}',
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
          const SizedBox(height: 6),
          Text(
            '目标标识：$_shareTarget · 接收方仅写入最低信任 SharedIn 层级',
            style: TextStyle(fontSize: 12, color: muted),
          ),
          const SizedBox(height: 12),
          SegmentedButton<int>(
            segments: const [
              ButtonSegment(value: 0, label: Text('账号直发 (E2EE)')),
              ButtonSegment(value: 1, label: Text('离线分享包 (.kuroshare)')),
            ],
            selected: {_mode},
            onSelectionChanged: (s) => setState(() {
              _mode = s.first;
              _error = null;
            }),
          ),
          const SizedBox(height: 14),
          if (_mode == 0) ...[
            if (!hasRelay)
              Padding(
                padding: const EdgeInsets.only(bottom: 10),
                child: Text(
                  '提示：尚未开启云端自动同步，请先到「同步与迁移 → 多端同步」开启云端自动同步。',
                  style: TextStyle(
                    fontSize: 12,
                    color: VeylTheme.warnFgOf(context),
                  ),
                ),
              ),
            TextField(
              key: const Key('project_share_email_field'),
              controller: _emailCtrl,
              decoration: const InputDecoration(
                labelText: '接收方 KuroPass 邮箱',
                hintText: 'teammate@kuropass.com',
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('project_share_title_field'),
              controller: _titleCtrl,
              decoration: InputDecoration(
                labelText: '分享备注名称 (可选)',
                hintText: widget.projectName,
              ),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('project_share_key_field'),
                    controller: _shareKeyCtrl,
                    decoration: const InputDecoration(
                      labelText: '提取密钥（需一起告诉对方）',
                      hintText: 'KP-XXXX-XXXX 或自定义 ≥4 位口令',
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                IconButton.filledTonal(
                  key: const Key('project_share_regen_key_btn'),
                  tooltip: '重新生成随机提取密钥',
                  onPressed: _busy ? null : _regenerateKey,
                  icon: const Icon(Icons.refresh, size: 19),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Align(
              alignment: Alignment.centerLeft,
              child: FilledButton.icon(
                key: const Key('project_share_send_btn'),
                onPressed: _busy ? null : _sendDirect,
                icon: const Icon(Icons.send_outlined, size: 18),
                label: Text(_busy ? '加密发送中...' : '发送端到端加密分享'),
              ),
            ),
            if (_directResult != null) ...[
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: VeylTheme.successBgOf(context),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Builder(
                  builder: (ctx) {
                    final sentKey =
                        ((_directResult!['share_key'] as String?) ??
                                _shareKeyCtrl.text)
                            .trim();
                    return Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          '已通过 X25519 发送 ${_directResult!['item_count']} 条 (${_directResult!['repo_id']}) -> ${_directResult!['recipient_email']}',
                          style: TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600,
                            color: VeylTheme.successFgOf(ctx),
                          ),
                        ),
                        if (sentKey.isNotEmpty) ...[
                          const SizedBox(height: 6),
                          SelectableText(
                            '提取密钥（请单独发给对方）: $sentKey',
                            key: const Key('project_share_direct_result_key'),
                            style: TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 12.5,
                              fontWeight: FontWeight.w700,
                              color: VeylTheme.successFgOf(ctx),
                            ),
                          ),
                          const SizedBox(height: 4),
                          TextButton.icon(
                            key: const Key('project_share_copy_key_btn'),
                            onPressed: () =>
                                ctrl.copySensitive(sentKey, label: '提取密钥'),
                            icon: const Icon(Icons.copy, size: 16),
                            label: const Text('复制提取密钥发给对方'),
                          ),
                        ],
                      ],
                    );
                  },
                ),
              ),
            ],
          ] else ...[
            Text(
              '密文包裹与 Fragment 密钥分渠道发送，任何中继或聊天记录均无法单独解密。',
              style: TextStyle(fontSize: 12.5, color: muted),
            ),
            const SizedBox(height: 12),
            Align(
              alignment: Alignment.centerLeft,
              child: FilledButton.icon(
                key: const Key('project_share_export_btn'),
                onPressed: _busy ? null : _exportOffline,
                icon: const Icon(Icons.ios_share, size: 18),
                label: Text(_busy ? '正在打包加密...' : '生成分享包'),
              ),
            ),
            if (_exportResult != null) ...[
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: accentSoft,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '已打包 ${_exportResult!['count']} 条项目凭证 (${_exportResult!['repo_id']})',
                      style: TextStyle(
                        fontWeight: FontWeight.w700,
                        color: accent,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            '密文包裹: ${(_exportResult!['sealed_b64'] as String).substring(0, ((_exportResult!['sealed_b64'] as String).length).clamp(0, 36))}...',
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 12,
                            ),
                          ),
                        ),
                        TextButton(
                          onPressed: () => ctrl.copySensitive(
                            _exportResult!['sealed_b64'] as String,
                            label: '密文包裹',
                          ),
                          child: const Text('复制密文'),
                        ),
                      ],
                    ),
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            'Fragment 密钥: ${_exportResult!['fragment_key']}',
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 12,
                            ),
                          ),
                        ),
                        TextButton(
                          onPressed: () => ctrl.copySensitive(
                            _exportResult!['fragment_key'] as String,
                            label: 'Fragment 密钥',
                          ),
                          child: const Text('复制密钥'),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ],
          ],
          if (_error != null) ...[
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: VeylTheme.dangerBgOf(context),
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                _error!,
                style: TextStyle(
                  fontSize: 12,
                  color: VeylTheme.dangerFgOf(context),
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}
