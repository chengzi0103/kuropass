import 'dart:math';

import 'package:flutter/material.dart';
import '../models/vault_models.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import '../widgets/accept_share_sheet.dart';
import '../widgets/share_item_sheet.dart';

class ReposShareView extends StatefulWidget {
  const ReposShareView({super.key, required this.controller});

  final VaultController controller;

  @override
  State<ReposShareView> createState() => _ReposShareViewState();
}

class _ReposShareViewState extends State<ReposShareView> {
  static const _alphabet = '23456789ABCDEFGHJKMNPQRSTVWXYZ';

  final _sendToEmailCtrl = TextEditingController();
  final _sendRepoCtrl =
      TextEditingController(text: 'github.com/example/my-app');
  final _sendTitleCtrl = TextEditingController();
  final _sendShareKeyCtrl = TextEditingController();
  Map<String, dynamic>? _directSendResult;
  bool _sendingDirect = false;

  final Map<String, TextEditingController> _inboxKeyCtrls = {};

  final _repoEnvCtrl =
      TextEditingController(text: 'github.com/example/my-app');
  final _dotenvCtrl = TextEditingController();
  String _importEnv = 'dev';

  final _exportRepoCtrl =
      TextEditingController(text: 'github.com/example/my-app');
  final _exportShareKeyCtrl = TextEditingController();
  Map<String, dynamic>? _exportResult;

  final _acceptSealedCtrl = TextEditingController();
  final _acceptFragCtrl = TextEditingController();
  final _acceptShareKeyCtrl = TextEditingController();
  Map<String, dynamic>? _acceptResult;

  String? _error;

  @override
  void initState() {
    super.initState();
    _sendShareKeyCtrl.text = _fallbackKey();
    _exportShareKeyCtrl.text = _fallbackKey();
    _initShareKeys();
  }

  String _fallbackKey() {
    final rng = Random.secure();
    final chars =
        List<String>.generate(8, (_) => _alphabet[rng.nextInt(_alphabet.length)])
            .join();
    return 'KP-${chars.substring(0, 4)}-${chars.substring(4)}';
  }

  Future<void> _initShareKeys() async {
    try {
      final k1 = await widget.controller.generateShareKey();
      final k2 = await widget.controller.generateShareKey();
      if (mounted) {
        setState(() {
          _sendShareKeyCtrl.text = k1;
          _exportShareKeyCtrl.text = k2;
        });
      }
    } catch (_) {}
  }

  TextEditingController _inboxCtrlFor(String sid) =>
      _inboxKeyCtrls.putIfAbsent(sid, TextEditingController.new);

  @override
  void dispose() {
    _sendToEmailCtrl.dispose();
    _sendRepoCtrl.dispose();
    _sendTitleCtrl.dispose();
    _sendShareKeyCtrl.dispose();
    for (final c in _inboxKeyCtrls.values) {
      c.dispose();
    }
    _repoEnvCtrl.dispose();
    _dotenvCtrl.dispose();
    _exportRepoCtrl.dispose();
    _exportShareKeyCtrl.dispose();
    _acceptSealedCtrl.dispose();
    _acceptFragCtrl.dispose();
    _acceptShareKeyCtrl.dispose();
    super.dispose();
  }

  Future<void> _runDirectSend() async {
    setState(() {
      _error = null;
      _sendingDirect = true;
    });
    try {
      final res = await widget.controller.sendDirectShare(
        recipientEmail: _sendToEmailCtrl.text,
        repoId: _sendRepoCtrl.text,
        title: _sendTitleCtrl.text,
        shareKey: _sendShareKeyCtrl.text,
        requireShareKey: _sendShareKeyCtrl.text.trim().isNotEmpty,
      );
      setState(() => _directSendResult = res);
    } catch (e) {
      setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
    } finally {
      if (mounted) {
        setState(() => _sendingDirect = false);
      }
    }
  }

  Future<void> _runRefreshInbox() async {
    setState(() => _error = null);
    try {
      await widget.controller.fetchDirectShareInbox();
    } catch (e) {
      setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
    }
  }

  Future<void> _runUnlockInboxItem(Map<String, dynamic> item) async {
    final sid = item['share_id'] as String;
    final key = _inboxCtrlFor(sid).text.trim();
    if (key.isEmpty) {
      setState(() => _error = '请输入发送方提供的提取密钥');
      return;
    }
    setState(() => _error = null);
    try {
      await widget.controller.previewDirectShareWithKey(item, key);
    } catch (e) {
      setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
    }
  }

  Future<void> _runAcceptInboxItem(Map<String, dynamic> item) async {
    final sid = item['share_id'] as String;
    final typedKey = _inboxCtrlFor(sid).text.trim();
    final storedKey = (item['share_key'] as String?)?.trim() ?? '';
    final effectiveKey = typedKey.isNotEmpty ? typedKey : storedKey;
    if (item['requires_share_key'] == true && effectiveKey.isEmpty) {
      setState(() => _error = '该分享受提取密钥保护，请先输入提取密钥');
      return;
    }
    setState(() => _error = null);
    try {
      final res = await widget.controller.acceptDirectShareItem(
        item,
        shareKey: effectiveKey.isNotEmpty ? effectiveKey : null,
      );
      setState(() => _acceptResult = res);
    } catch (e) {
      setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
    }
  }

  Future<void> _runRejectInboxItem(String shareId) async {
    setState(() => _error = null);
    try {
      await widget.controller.rejectDirectShareItem(shareId);
    } catch (e) {
      setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
    }
  }

  Map<String, List<ItemSummary>> _groupByRepo() {
    final map = <String, List<ItemSummary>>{};
    for (final it in widget.controller.items) {
      for (final repo in it.gitRepos) {
        map.putIfAbsent(repo, () => []).add(it);
      }
    }
    return map;
  }

  void _fillSampleDotenv() {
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

  Future<void> _runImport() async {
    if (_dotenvCtrl.text.trim().isEmpty) return;
    setState(() => _error = null);
    try {
      await widget.controller.importEnv(
        _dotenvCtrl.text,
        repoId: _repoEnvCtrl.text.trim(),
        env: _importEnv,
      );
      setState(() => _dotenvCtrl.clear());
    } catch (e) {
      setState(() => _error = e.toString());
    }
  }

  Future<void> _runExportShare() async {
    final repo = _exportRepoCtrl.text.trim();
    if (repo.isEmpty) return;
    setState(() => _error = null);
    try {
      final keyText = _exportShareKeyCtrl.text.trim();
      final res = await widget.controller.exportShareInline(
        repoId: repo,
        shareKey: keyText.isNotEmpty ? keyText : null,
        requireShareKey: true,
      );
      setState(() => _exportResult = res);
      widget.controller.showToast('已生成带提取密钥的 Zero-Server 加密分享包裹');
    } catch (e) {
      setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
    }
  }

  Future<void> _runAcceptShare() async {
    var sealed = _acceptSealedCtrl.text.trim();
    var frag = _acceptFragCtrl.text.trim();
    if (sealed.contains('#') && frag.isEmpty) {
      final idx = sealed.indexOf('#');
      frag = sealed.substring(idx + 1).trim();
      sealed = sealed.substring(0, idx).trim();
    }
    if (sealed.isEmpty || frag.isEmpty) {
      setState(() => _error = '请填写密文包裹 (sealed_b64) 和片段密钥 (fragment_key)');
      return;
    }
    setState(() => _error = null);
    try {
      final key = _acceptShareKeyCtrl.text.trim();
      final res = await widget.controller.acceptShareInline(
        sealed,
        frag,
        shareKey: key.isNotEmpty ? key : null,
      );
      setState(() => _acceptResult = res);
      widget.controller.showToast(
        '已导入 ${res['imported_count']} 条项目凭证到 SharedIn 信任层级',
      );
    } catch (e) {
      setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
    }
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final grouped = _groupByRepo();
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final surface = VeylTheme.surfaceOf(context);

    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (_error != null) ...[
            Container(
              padding: const EdgeInsets.all(12),
              margin: const EdgeInsets.only(bottom: 12),
              decoration: BoxDecoration(
                color: VeylColors.dangerBg,
                borderRadius: BorderRadius.circular(10),
              ),
              child: Text(
                _error!,
                style: const TextStyle(color: VeylColors.dangerFg, fontSize: 12.5),
              ),
            ),
          ],
          _Card(
            surface: surface,
            border: border,
            title: '在线账号直发（端到端加密 X25519 + Ed25519）',
            subtitle: '输入对方 KuroPass 注册邮箱即可直发项目密钥；中继仅存储对方公钥加密后的密文，任何时候无法解密',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (ctrl.syncStatus.relayUrl == null ||
                    ctrl.syncStatus.relayUrl!.isEmpty)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 10),
                    child: Text(
                      '提示：当前尚未开启云端自动同步，请先到「同步与迁移 → 多端同步」开启云端自动同步。',
                      style: TextStyle(color: VeylColors.warnFg, fontSize: 12),
                    ),
                  ),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        key: const Key('direct_send_email_field'),
                        controller: _sendToEmailCtrl,
                        decoration: const InputDecoration(
                          labelText: '接收方邮箱',
                          hintText: 'teammate@kuropass.com',
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: TextField(
                        key: const Key('direct_send_repo_field'),
                        controller: _sendRepoCtrl,
                        decoration: const InputDecoration(
                          labelText: '要分享的 Git 仓库 ID',
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        key: const Key('direct_send_title_field'),
                        controller: _sendTitleCtrl,
                        decoration: const InputDecoration(
                          labelText: '分享备注名称 (可选)',
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: TextField(
                        key: const Key('direct_send_key_field'),
                        controller: _sendShareKeyCtrl,
                        decoration: const InputDecoration(
                          labelText: '提取密钥（发给对方）',
                          hintText: 'KP-XXXX-XXXX',
                        ),
                      ),
                    ),
                    const SizedBox(width: 6),
                    IconButton.filledTonal(
                      tooltip: '重新生成随机提取密钥',
                      onPressed: () async {
                        try {
                          final k = await widget.controller.generateShareKey();
                          if (mounted) {
                            setState(() => _sendShareKeyCtrl.text = k);
                          }
                        } catch (_) {}
                      },
                      icon: const Icon(Icons.refresh, size: 18),
                    ),
                    const SizedBox(width: 8),
                    FilledButton.icon(
                      key: const Key('direct_send_btn'),
                      onPressed: _sendingDirect ? null : _runDirectSend,
                      icon: const Icon(Icons.send_outlined, size: 18),
                      label: Text(_sendingDirect ? '加密发送中...' : '发送加密分享'),
                    ),
                  ],
                ),
                if (_directSendResult != null) ...[
                  const SizedBox(height: 10),
                  Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: VeylColors.successBg,
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          '已通过 X25519 发送 ${_directSendResult!['item_count']} 条 (${_directSendResult!['repo_id']}) -> ${_directSendResult!['recipient_email']}',
                          style: const TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600,
                            color: VeylColors.successFg,
                          ),
                        ),
                        if ((_directSendResult!['share_key'] as String?)
                                ?.isNotEmpty ==
                            true) ...[
                          const SizedBox(height: 6),
                          Row(
                            children: [
                              Expanded(
                                child: SelectableText(
                                  '提取密钥（请一起发给对方）: ${_directSendResult!['share_key']}',
                                  style: const TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w700,
                                    color: VeylColors.successFg,
                                  ),
                                ),
                              ),
                              TextButton(
                                onPressed: () => widget.controller.copySensitive(
                                  '${_directSendResult!['share_key']}',
                                  label: '提取密钥',
                                ),
                                child: const Text('复制密钥'),
                              ),
                            ],
                          ),
                        ],
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 14),
          _Card(
            surface: surface,
            border: border,
            title: '我的分享收件箱',
            subtitle: '拉取后在本地使用您的 X25519 私钥解包并校验发送方 Ed25519 签名；确认后才写入 SharedIn 层级',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Align(
                  alignment: Alignment.centerLeft,
                  child: OutlinedButton.icon(
                    key: const Key('refresh_inbox_btn'),
                    onPressed: ctrl.loadingInbox ? null : _runRefreshInbox,
                    icon: const Icon(Icons.inbox_outlined, size: 18),
                    label: Text(ctrl.loadingInbox ? '拉取解密中...' : '刷新收件箱'),
                  ),
                ),
                const SizedBox(height: 10),
                if (ctrl.directShareInbox.isEmpty)
                  Text(
                    '收件箱暂无待接收分享。点击「刷新收件箱」可检查云端新投递。',
                    style: TextStyle(color: muted, fontSize: 12.5),
                  )
                else
                  ...ctrl.directShareInbox.map((item) {
                    final sid = item['share_id'] as String;
                    final requiresKey = item['requires_share_key'] == true;
                    final unlocked = item['unlocked'] != false;
                    final envVars =
                        List<String>.from(item['env_vars'] as List? ?? const []);
                    final hosts = List<String>.from(
                        item['allowed_hosts'] as List? ?? const []);
                    final fileNames = List<String>.from(
                        item['file_names'] as List? ?? const []);
                    final fileCount =
                        (item['file_count'] as num?)?.toInt() ?? fileNames.length;
                    final conflict = item['has_higher_trust_conflict'] == true;
                    return Container(
                      margin: const EdgeInsets.only(bottom: 10),
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(
                          color: conflict ? VeylColors.warnFg : border,
                        ),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Expanded(
                                child: Text(
                                  '来自 ${item['sender_email']} · ${(item['repo_id'] as String? ?? '').isNotEmpty ? item['repo_id'] : item['title']}',
                                  style: const TextStyle(fontWeight: FontWeight.w700),
                                ),
                              ),
                              if (requiresKey && !unlocked)
                                Container(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 8,
                                    vertical: 3,
                                  ),
                                  decoration: BoxDecoration(
                                    color: VeylColors.warnBg,
                                    borderRadius: BorderRadius.circular(99),
                                  ),
                                  child: const Text(
                                    '🔒 需输入提取密钥',
                                    style: TextStyle(
                                      fontSize: 11,
                                      fontWeight: FontWeight.w600,
                                      color: VeylColors.warnFg,
                                    ),
                                  ),
                                ),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text(
                            '标题: ${item['title']} · 共 ${item['item_count']} 项${fileCount > 0 ? ' · $fileCount 个加密文件' : ''} · 允许主机: ${hosts.isEmpty ? "无外部主机" : hosts.join(", ")}',
                            style: TextStyle(fontSize: 12, color: muted),
                          ),
                          if (requiresKey && !unlocked) ...[
                            const SizedBox(height: 8),
                            Row(
                              children: [
                                Expanded(
                                  child: TextField(
                                    key: Key('inbox_share_key_field_$sid'),
                                    controller: _inboxCtrlFor(sid),
                                    decoration: const InputDecoration(
                                      labelText: '输入提取密钥以预览和导入',
                                      hintText: 'KP-XXXX-XXXX',
                                    ),
                                  ),
                                ),
                                const SizedBox(width: 8),
                                OutlinedButton(
                                  key: Key('unlock_inbox_btn_$sid'),
                                  onPressed: () => _runUnlockInboxItem(item),
                                  child: const Text('解锁预览'),
                                ),
                              ],
                            ),
                          ],
                          if (envVars.isNotEmpty || fileNames.isNotEmpty) ...[
                            const SizedBox(height: 6),
                            Wrap(
                              spacing: 6,
                              runSpacing: 6,
                              children: [
                                ...envVars.map((k) => Chip(
                                      label: Text(
                                        k,
                                        style: const TextStyle(fontSize: 11),
                                      ),
                                      visualDensity: VisualDensity.compact,
                                    )),
                                ...fileNames.map((fn) => Chip(
                                      avatar: const Icon(
                                        Icons.attach_file,
                                        size: 14,
                                      ),
                                      label: Text(
                                        fn,
                                        style: const TextStyle(fontSize: 11),
                                      ),
                                      visualDensity: VisualDensity.compact,
                                    )),
                              ],
                            ),
                          ],
                          if (conflict && item['warning'] != null) ...[
                            const SizedBox(height: 6),
                            Container(
                              padding: const EdgeInsets.all(8),
                              decoration: BoxDecoration(
                                color: VeylColors.warnBg,
                                borderRadius: BorderRadius.circular(8),
                              ),
                              child: Text(
                                '${item['warning']}',
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  color: VeylColors.warnFg,
                                ),
                              ),
                            ),
                          ],
                          const SizedBox(height: 8),
                          Wrap(
                            spacing: 8,
                            children: [
                              FilledButton.icon(
                                key: Key('accept_inbox_btn_$sid'),
                                onPressed: () => _runAcceptInboxItem(item),
                                icon: const Icon(Icons.check, size: 16),
                                label: Text(
                                  requiresKey && !unlocked
                                      ? '解锁并导入 SharedIn'
                                      : '接收导入到 SharedIn',
                                ),
                              ),
                              TextButton(
                                key: Key('reject_inbox_btn_$sid'),
                                onPressed: () => _runRejectInboxItem(sid),
                                child: const Text('拒绝'),
                              ),
                            ],
                          ),
                        ],
                      ),
                    );
                  }),
              ],
            ),
          ),
          const SizedBox(height: 14),
          _Card(
            surface: surface,
            border: border,
            title: 'Git 仓库自动注入绑定',
            subtitle: '在工作目录执行 `kuropass run -- <cmd>` 或 `eval "\$(kuropass hook-env)"` 即可免复制 .env 启动项目',
            child: grouped.isEmpty
                ? Text(
                    '暂未绑定 Git 仓库。可点击「Vault」一键导入演示数据，或在下方导入 .env 时填写仓库 ID。',
                    style: TextStyle(color: muted, fontSize: 13),
                  )
                : Column(
                    children: grouped.entries.map((entry) {
                      return Container(
                        margin: const EdgeInsets.only(bottom: 10),
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: border),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              children: [
                                Icon(
                                  Icons.folder_special_outlined,
                                  size: 18,
                                  color: VeylTheme.accentOf(context),
                                ),
                                const SizedBox(width: 8),
                                Expanded(
                                  child: Text(
                                    entry.key,
                                    style: const TextStyle(
                                      fontWeight: FontWeight.w700,
                                    ),
                                  ),
                                ),
                                TextButton(
                                  onPressed: () => showShareItemSheet(
                                    context,
                                    ctrl,
                                    repoId: entry.key,
                                  ),
                                  child: const Text('一键分享此仓库'),
                                ),
                              ],
                            ),
                            const SizedBox(height: 6),
                            Wrap(
                              spacing: 6,
                              runSpacing: 6,
                              children: entry.value
                                  .map(
                                    (it) => Chip(
                                      label: Text(
                                        '${it.title} (${it.env ?? it.kindLabel})',
                                        style: const TextStyle(fontSize: 11.5),
                                      ),
                                      visualDensity: VisualDensity.compact,
                                    ),
                                  )
                                  .toList(),
                            ),
                          ],
                        ),
                      );
                    }).toList(),
                  ),
          ),
          const SizedBox(height: 14),
          _Card(
            surface: surface,
            border: border,
            title: '.env 智能分级导入',
            subtitle: '自动拆分高敏 API 密钥 (ApiSecret) 与普通配置 (EnvBundle)，并可绑定 Git 仓库',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _repoEnvCtrl,
                        decoration: const InputDecoration(
                          labelText: '绑定 Git 仓库 (可选)',
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    DropdownButton<String>(
                      value: _importEnv,
                      items: const [
                        DropdownMenuItem(value: 'dev', child: Text('dev')),
                        DropdownMenuItem(value: 'staging', child: Text('staging')),
                        DropdownMenuItem(value: 'prod', child: Text('prod')),
                      ],
                      onChanged: (v) =>
                          setState(() => _importEnv = v ?? 'dev'),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _dotenvCtrl,
                  maxLines: 5,
                  decoration: const InputDecoration(
                    labelText: '粘贴 .env 内容',
                    hintText: 'OPENAI_API_KEY=sk-...\nLOG_LEVEL=debug',
                  ),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  children: [
                    OutlinedButton(
                      onPressed: _fillSampleDotenv,
                      child: const Text('填入示例 .env'),
                    ),
                    FilledButton.icon(
                      onPressed: _runImport,
                      icon: const Icon(Icons.upload_file_outlined, size: 18),
                      label: const Text('自动分类并加密导入'),
                    ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          _Card(
            surface: surface,
            border: border,
            title: 'Zero-Server 项目密钥分享 (.kuroshare + #fragment)',
            subtitle: '密文与片段密钥分渠道传递，任何中转服务器/聊天记录均无法单独解密；接收方本地写入最低信任 SharedIn 层级',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _exportRepoCtrl,
                        decoration: const InputDecoration(
                          labelText: '要分享的 Git 仓库 ID',
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: TextField(
                        controller: _exportShareKeyCtrl,
                        decoration: const InputDecoration(
                          labelText: '提取密钥 (可选，默认自动生成)',
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    FilledButton.icon(
                      onPressed: _runExportShare,
                      icon: const Icon(Icons.ios_share, size: 18),
                      label: const Text('生成分享包'),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Align(
                  alignment: Alignment.centerLeft,
                  child: OutlinedButton.icon(
                    onPressed: () => showAcceptShareSheet(context, ctrl),
                    icon: const Icon(Icons.qr_code_scanner, size: 17),
                    label: const Text('打开快捷接收分享弹窗（支持网页链接/扫码/文案解析）'),
                  ),
                ),
                if (_exportResult != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: VeylTheme.accentSoftOf(context),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          '已打包 ${_exportResult!['count']} 条项目凭证 (${_exportResult!['repo_id']})',
                          style: TextStyle(
                            fontWeight: FontWeight.w700,
                            color: VeylTheme.accentOf(context),
                          ),
                        ),
                        if ((_exportResult!['share_key'] as String?)
                                ?.isNotEmpty ==
                            true) ...[
                          const SizedBox(height: 6),
                          Row(
                            children: [
                              Expanded(
                                child: Text(
                                  '提取密钥: ${_exportResult!['share_key']}',
                                  style: const TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                              ),
                              TextButton(
                                onPressed: () => ctrl.copySensitive(
                                  _exportResult!['share_key'] as String,
                                  label: '提取密钥',
                                ),
                                child: const Text('复制提取密钥'),
                              ),
                            ],
                          ),
                        ],
                        const SizedBox(height: 6),
                        Row(
                          children: [
                            Expanded(
                              child: Text(
                                '密文包裹 (Base64): ${(_exportResult!['sealed_b64'] as String).substring(0, ((_exportResult!['sealed_b64'] as String).length).clamp(0, 44))}...',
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
                                'Fragment 解密片段: ${_exportResult!['fragment_key']}',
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
                        TextButton.icon(
                          onPressed: () {
                            setState(() {
                              _acceptSealedCtrl.text =
                                  _exportResult!['sealed_b64'] as String;
                              _acceptFragCtrl.text =
                                  _exportResult!['fragment_key'] as String;
                              _acceptShareKeyCtrl.text =
                                  (_exportResult!['share_key'] as String?) ??
                                      '';
                            });
                          },
                          icon: const Icon(Icons.south, size: 16),
                          label: const Text('填入下方接收框立即验证解包'),
                        ),
                      ],
                    ),
                  ),
                ],
                const Divider(height: 24),
                TextField(
                  controller: _acceptSealedCtrl,
                  maxLines: 2,
                  decoration: const InputDecoration(
                    labelText: '接收密文包裹 (sealed_b64，或完整 sealed#fragment)',
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _acceptFragCtrl,
                        decoration: const InputDecoration(
                          labelText: 'Fragment 解密密钥',
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: TextField(
                        controller: _acceptShareKeyCtrl,
                        decoration: const InputDecoration(
                          labelText: '提取密钥 (v2 分享包必填)',
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Align(
                  alignment: Alignment.centerLeft,
                  child: FilledButton.icon(
                    onPressed: _runAcceptShare,
                    icon: const Icon(Icons.download_done_outlined, size: 18),
                    label: const Text('解包并导入到 SharedIn'),
                  ),
                ),
                if (_acceptResult != null) ...[
                  const SizedBox(height: 10),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: VeylColors.successBg,
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          '导入成功：${_acceptResult!['imported_count']} 条 (${_acceptResult!['repo_id']})',
                          style: const TextStyle(
                            fontWeight: FontWeight.w700,
                            color: VeylColors.successFg,
                          ),
                        ),
                        if (_acceptResult!['warning'] != null)
                          Padding(
                            padding: const EdgeInsets.only(top: 4),
                            child: Text(
                              '${_acceptResult!['warning']}',
                              style: const TextStyle(
                                fontSize: 12,
                                color: VeylColors.warnFg,
                              ),
                            ),
                          ),
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _Card extends StatelessWidget {
  const _Card({
    required this.surface,
    required this.border,
    required this.title,
    required this.subtitle,
    required this.child,
  });

  final Color surface;
  final Color border;
  final String title;
  final String subtitle;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final muted = VeylTheme.mutedOf(context);
    return Container(
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            title,
            style: Theme.of(context).textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
          ),
          const SizedBox(height: 4),
          Text(subtitle, style: TextStyle(fontSize: 12.5, color: muted)),
          const SizedBox(height: 14),
          child,
        ],
      ),
    );
  }
}
