import 'dart:async';
import 'dart:io';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:qr_flutter/qr_flutter.dart';
import '../models/vault_models.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import '../widgets/accept_share_sheet.dart';
import '../widgets/add_item_sheet.dart';
import '../widgets/share_item_sheet.dart';

class VaultView extends StatefulWidget {
  const VaultView({super.key, required this.controller});

  final VaultController controller;

  @override
  State<VaultView> createState() => _VaultViewState();
}

class _VaultViewState extends State<VaultView> {
  late final TextEditingController _searchCtrl;

  @override
  void initState() {
    super.initState();
    _searchCtrl = TextEditingController(text: widget.controller.activeQuery);
  }

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;

    return Column(
      children: [
        _FilterBar(
          searchCtrl: _searchCtrl,
          kindFilter: ctrl.activeKindFilter,
          onQueryChanged: (q) => ctrl.setItemFilter(query: q, updateQuery: true),
          onKindChanged: (k) => ctrl.setItemFilter(kind: k, updateKind: true),
          onAcceptSharePressed: () => showAcceptShareSheet(context, ctrl),
          onAddPressed: () => showAddOrEditItemSheet(context, ctrl),
        ),
        if (ctrl.activeKindFilter == 'ssh_key' &&
            (Platform.isMacOS || Platform.isLinux || Platform.isWindows) &&
            !ctrl.isSandboxedMacAppStore)
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
            child: Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              decoration: BoxDecoration(
                color: VeylTheme.surfaceOf(context),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: VeylTheme.borderOf(context)),
              ),
              child: Wrap(
                spacing: 10,
                runSpacing: 8,
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(
                        Icons.terminal_outlined,
                        size: 18,
                        color: VeylColors.cobalt,
                      ),
                      const SizedBox(width: 8),
                      Text(
                        '已同步 ${ctrl.items.length} 项 SSH 密钥/账户',
                        style: const TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ],
                  ),
                  FilledButton.tonalIcon(
                    key: const Key('vault_import_local_ssh_btn'),
                    onPressed: ctrl.busy || ctrl.syncing
                        ? null
                        : () => ctrl.importLocalSsh(syncAfter: true),
                    icon: const Icon(Icons.upload_outlined, size: 16),
                    label: const Text('同步本机 ~/.ssh'),
                  ),
                ],
              ),
            ),
          ),
        Expanded(
          child: LayoutBuilder(
            builder: (context, constraints) {
              final isWide = constraints.maxWidth >= 780;
              if (ctrl.items.isEmpty) {
                return _EmptyVaultState(ctrl: ctrl);
              }
              if (isWide) {
                return Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    SizedBox(
                      width: 340,
                      child: _ItemListPane(
                        ctrl: ctrl,
                        onTapItem: (item) => ctrl.selectItem(item.itemId),
                      ),
                    ),
                    VerticalDivider(
                      width: 1,
                      color: VeylTheme.borderOf(context),
                    ),
                    Expanded(
                      child: _DetailContainer(ctrl: ctrl),
                    ),
                  ],
                );
              }
              return _ItemListPane(
                ctrl: ctrl,
                onTapItem: (item) async {
                  await ctrl.selectItem(item.itemId);
                  if (!context.mounted) return;
                  Navigator.of(context).push(
                    MaterialPageRoute<void>(
                      builder: (_) => Scaffold(
                        appBar: AppBar(title: Text(item.title)),
                        body: SafeArea(
                          child: AnimatedBuilder(
                            animation: ctrl,
                            builder: (_, _) => _DetailContainer(ctrl: ctrl),
                          ),
                        ),
                      ),
                    ),
                  );
                },
              );
            },
          ),
        ),
      ],
    );
  }
}

class _FilterBar extends StatelessWidget {
  const _FilterBar({
    required this.searchCtrl,
    required this.kindFilter,
    required this.onQueryChanged,
    required this.onKindChanged,
    required this.onAcceptSharePressed,
    required this.onAddPressed,
  });

  final TextEditingController searchCtrl;
  final String? kindFilter;
  final ValueChanged<String> onQueryChanged;
  final ValueChanged<String?> onKindChanged;
  final VoidCallback onAcceptSharePressed;
  final VoidCallback onAddPressed;

  @override
  Widget build(BuildContext context) {
    const filters = [
      (null, '全部'),
      ('login', '网页登录'),
      ('api_secret', 'API 密钥'),
      ('env_bundle', '.env'),
      ('ssh_key', 'SSH'),
      ('secure_note', '笔记'),
      ('secure_file', '文件'),
    ];

    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: searchCtrl,
                  onChanged: onQueryChanged,
                  decoration: InputDecoration(
                    hintText: '搜索名称、仓库、主机域名或环境变量...',
                    prefixIcon: const Icon(Icons.search, size: 20),
                    suffixIcon: searchCtrl.text.isEmpty
                        ? null
                        : IconButton(
                            icon: const Icon(Icons.clear, size: 18),
                            onPressed: () {
                              searchCtrl.clear();
                              onQueryChanged('');
                            },
                          ),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              OutlinedButton.icon(
                key: const Key('vault_accept_share_btn'),
                onPressed: onAcceptSharePressed,
                icon: const Icon(Icons.download_for_offline_outlined, size: 18),
                label: const Text('接收分享'),
              ),
              const SizedBox(width: 8),
              FilledButton.icon(
                onPressed: onAddPressed,
                icon: const Icon(Icons.add, size: 18),
                label: const Text('新增'),
              ),
            ],
          ),
          const SizedBox(height: 10),
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Row(
              children: filters.map((f) {
                final selected = kindFilter == f.$1;
                return Padding(
                  padding: const EdgeInsets.only(right: 8),
                  child: ChoiceChip(
                    label: Text(f.$2),
                    selected: selected,
                    onSelected: (_) => onKindChanged(f.$1),
                  ),
                );
              }).toList(),
            ),
          ),
        ],
      ),
    );
  }
}

class _EmptyVaultState extends StatelessWidget {
  const _EmptyVaultState({required this.ctrl});
  final VaultController ctrl;

  @override
  Widget build(BuildContext context) {
    final muted = VeylTheme.mutedOf(context);
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Column(
            children: [
              Icon(Icons.lock_open_outlined, size: 44, color: muted),
              const SizedBox(height: 12),
              Text(
                '当前筛选下暂无加密凭证',
                style: Theme.of(context).textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
              ),
              const SizedBox(height: 6),
              Text(
                '您可以手动新增网页密码、API 密钥或 .env，也可以一键生成包含 GitHub 登录+TOTP、Stripe、OpenAI 与 Git 仓库绑定的 4 条真实演示凭证。',
                textAlign: TextAlign.center,
                style: TextStyle(color: muted, fontSize: 13),
              ),
              const SizedBox(height: 16),
              Wrap(
                spacing: 10,
                runSpacing: 10,
                alignment: WrapAlignment.center,
                children: [
                  FilledButton.icon(
                    onPressed: () => ctrl.seedDemoWorkspace(),
                    icon: const Icon(Icons.auto_awesome_outlined, size: 18),
                    label: const Text('一键导入 4 条演示凭证'),
                  ),
                  OutlinedButton.icon(
                    onPressed: () => showAddOrEditItemSheet(context, ctrl),
                    icon: const Icon(Icons.add, size: 18),
                    label: const Text('手动新增'),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _ItemListPane extends StatelessWidget {
  const _ItemListPane({required this.ctrl, required this.onTapItem});
  final VaultController ctrl;
  final ValueChanged<ItemSummary> onTapItem;

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);

    return ListView.separated(
      padding: const EdgeInsets.fromLTRB(16, 4, 16, 20),
      itemCount: ctrl.items.length,
      separatorBuilder: (_, _) => const SizedBox(height: 8),
      itemBuilder: (context, idx) {
        final item = ctrl.items[idx];
        final selected = item.itemId == ctrl.selectedItemId;
        final subParts = <String>[
          item.kindLabel,
          if (item.isSshHost && (item.username?.isNotEmpty ?? false))
            item.username!,
          if (item.env != null) item.env!,
          if (item.gitRepos.isNotEmpty) item.gitRepos.first,
          if (item.allowedHosts.isNotEmpty) item.allowedHosts.first,
        ];

        return InkWell(
          borderRadius: BorderRadius.circular(12),
          onTap: () => onTapItem(item),
          child: Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: selected
                  ? VeylColors.cobaltSoft
                  : VeylTheme.surfaceOf(context),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(
                color: selected ? VeylColors.cobalt : border,
                width: selected ? 1.5 : 1,
              ),
            ),
            child: Row(
              children: [
                _KindIconBadge(kind: item.kind, isSshHost: item.isSshHost),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        item.title,
                        style: const TextStyle(
                          fontWeight: FontWeight.w600,
                          fontSize: 14,
                        ),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                      const SizedBox(height: 3),
                      Text(
                        subParts.join(' · '),
                        style: TextStyle(fontSize: 12, color: muted),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                _TrustBadge(vaultType: item.vaultType),
              ],
            ),
          ),
        );
      },
    );
  }
}

class _KindIconBadge extends StatelessWidget {
  const _KindIconBadge({required this.kind, this.isSshHost = false});
  final String kind;
  final bool isSshHost;

  @override
  Widget build(BuildContext context) {
    final icon = isSshHost
        ? Icons.terminal_outlined
        : switch (kind) {
            'login' => Icons.language_outlined,
            'api_secret' => Icons.vpn_key_outlined,
            'env_bundle' => Icons.layers_outlined,
            'ssh_key' => Icons.terminal_outlined,
            'secure_file' => Icons.insert_drive_file_outlined,
            'oauth' => Icons.verified_outlined,
            _ => Icons.description_outlined,
          };
    return Container(
      width: 36,
      height: 36,
      decoration: BoxDecoration(
        color: VeylColors.cobaltSoft,
        borderRadius: BorderRadius.circular(10),
      ),
      child: Icon(icon, size: 18, color: VeylColors.cobalt),
    );
  }
}

class _TrustBadge extends StatelessWidget {
  const _TrustBadge({required this.vaultType});
  final String vaultType;

  @override
  Widget build(BuildContext context) {
    final (label, fg, bg) = switch (vaultType) {
      'SharedIn' => ('分享', VeylColors.warnFg, VeylColors.warnBg),
      'Team' => ('团队', VeylColors.cobalt, VeylColors.cobaltSoft),
      _ => ('个人', VeylColors.successFg, VeylColors.successBg),
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(99),
      ),
      child: Text(
        label,
        style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600, color: fg),
      ),
    );
  }
}

class _DetailContainer extends StatefulWidget {
  const _DetailContainer({required this.ctrl});
  final VaultController ctrl;

  @override
  State<_DetailContainer> createState() => _DetailContainerState();
}

class _DetailContainerState extends State<_DetailContainer> {
  final Set<String> _revealedKeys = {};

  void _toggleReveal(String key) {
    setState(() {
      if (!_revealedKeys.add(key)) {
        _revealedKeys.remove(key);
      }
    });
  }

  Future<void> _confirmDelete(BuildContext context, String title) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('删除加密条目？'),
        content: Text('确定删除「$title」吗？操作将永久写入 SHA-256 审计日志。'),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('删除'),
          ),
        ],
      ),
    );
    if (ok == true) {
      await widget.ctrl.deleteSelectedItem();
    }
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.ctrl;
    final payload = ctrl.selectedItemPayload;
    final itemId = ctrl.selectedItemId;
    final muted = VeylTheme.mutedOf(context);

    if (payload == null || itemId == null) {
      return Center(
        child: Text(
          '点击左侧凭证查看解密详情、TOTP 验证码或 Agent 策略',
          style: TextStyle(color: muted, fontSize: 13.5),
        ),
      );
    }

    final kind = payload['kind'] as String? ?? 'unknown';
    final title = payload['title'] as String? ?? '未命名';
    final tags = (payload['tags'] as List? ?? const []).cast<Object?>();
    final isSharedIn = ctrl.items.any(
      (it) => it.itemId == itemId && it.vaultType == 'SharedIn',
    );

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (isSharedIn) ...[
            Container(
              padding: const EdgeInsets.all(10),
              margin: const EdgeInsets.only(bottom: 12),
              decoration: BoxDecoration(
                color: VeylColors.warnBg,
                borderRadius: BorderRadius.circular(10),
              ),
              child: const Row(
                children: [
                  Icon(Icons.shield_outlined, size: 18, color: VeylColors.warnFg),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      '来自他人分享的独立快照（SharedIn 隔离层）· 原密钥更新不会同步至此副本',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: VeylColors.warnFg,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
          Wrap(
            spacing: 10,
            runSpacing: 10,
            crossAxisAlignment: WrapCrossAlignment.center,
            alignment: WrapAlignment.spaceBetween,
            children: [
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  _KindIconBadge(kind: kind),
                  const SizedBox(width: 12),
                  Flexible(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          title,
                          style: Theme.of(context).textTheme.titleLarge?.copyWith(
                                fontWeight: FontWeight.w700,
                              ),
                        ),
                        Text(
                          'ID: $itemId',
                          style: TextStyle(fontSize: 11.5, color: muted),
                          overflow: TextOverflow.ellipsis,
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  FilledButton.tonalIcon(
                    key: const Key('vault_share_item_btn'),
                    onPressed: () => showShareItemSheet(
                      context,
                      ctrl,
                      itemId: itemId,
                      itemTitle: title,
                    ),
                    icon: const Icon(Icons.ios_share, size: 16),
                    label: const Text('分享'),
                  ),
                  const SizedBox(width: 6),
                  OutlinedButton.icon(
                    onPressed: () => showAddOrEditItemSheet(
                      context,
                      ctrl,
                      existingItemId: itemId,
                      existingPayload: payload,
                    ),
                    icon: const Icon(Icons.edit_outlined, size: 16),
                    label: const Text('编辑'),
                  ),
                  const SizedBox(width: 6),
                  IconButton(
                    tooltip: '删除条目',
                    onPressed: () => _confirmDelete(context, title),
                    icon: const Icon(
                      Icons.delete_outline,
                      color: VeylColors.dangerFg,
                    ),
                  ),
                ],
              ),
            ],
          ),
          if (tags.isNotEmpty) ...[
            const SizedBox(height: 12),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: tags
                  .map(
                    (t) => Chip(
                      label: Text('$t', style: const TextStyle(fontSize: 11.5)),
                      visualDensity: VisualDensity.compact,
                    ),
                  )
                  .toList(),
            ),
          ],
          const SizedBox(height: 16),
          if (kind == 'login') ...[
            if (tags.contains('ssh-host')) ...[
              _FieldCard(
                label: 'SSH 用户名',
                value: payload['username'] as String? ?? '-',
                onCopy: () => ctrl.copySensitive(
                  payload['username'] as String? ?? '',
                  label: 'SSH 用户名',
                ),
              ),
              const SizedBox(height: 10),
              () {
                var sshAlias = '';
                for (final rawTag in tags) {
                  final ts = '$rawTag';
                  if (ts.startsWith('ssh-host:')) {
                    sshAlias = ts.substring('ssh-host:'.length);
                    break;
                  }
                }
                for (final rawTag in tags) {
                  final ts = '$rawTag';
                  if (ts != 'ssh' &&
                      ts != 'ssh-host' &&
                      !ts.startsWith('ssh-host:') &&
                      (sshAlias.isEmpty ||
                          ts.toLowerCase() == sshAlias.toLowerCase())) {
                    sshAlias = ts;
                    break;
                  }
                }
                if (sshAlias.isEmpty) {
                  sshAlias = title.replaceFirst('SSH 账户 · ', '').trim();
                }
                return _FieldCard(
                  label: '快捷连接命令',
                  value: 'ssh $sshAlias',
                  onCopy: () => ctrl.copySensitive(
                    'ssh $sshAlias',
                    label: 'SSH 命令',
                  ),
                );
              }(),
              if ((payload['password'] as String? ?? '').isNotEmpty) ...[
                const SizedBox(height: 10),
                _SecretFieldCard(
                  label: '登录密码',
                  value: payload['password'] as String? ?? '',
                  revealed: _revealedKeys.contains('login_pw_$itemId'),
                  onToggleReveal: () => _toggleReveal('login_pw_$itemId'),
                  onCopy: () => ctrl.copySensitive(
                    payload['password'] as String? ?? '',
                    label: '登录密码',
                  ),
                ),
              ],
              if ((payload['uris'] as List? ?? const []).isNotEmpty) ...[
                const SizedBox(height: 10),
                _FieldCard(
                  label: 'SSH 连接地址',
                  value: (payload['uris'] as List)
                      .map((u) => '${(u as Map)['uri']}')
                      .join('\n'),
                  onCopy: () => ctrl.copySensitive(
                    '${((payload['uris'] as List).first as Map)['uri']}',
                    label: 'SSH 连接地址',
                  ),
                ),
              ],
              if (payload['notes'] != null &&
                  (payload['notes'] as String).isNotEmpty) ...[
                const SizedBox(height: 10),
                _SectionCard(
                  title: 'SSH 配置与命令',
                  child: SelectableText(payload['notes'] as String),
                ),
              ],
            ] else ...[
              _FieldCard(
                label: '用户名',
                value: payload['username'] as String? ?? '',
                onCopy: () => ctrl.copySensitive(
                  payload['username'] as String? ?? '',
                  label: '用户名',
                ),
              ),
              const SizedBox(height: 10),
              _SecretFieldCard(
                label: '登录密码',
                value: payload['password'] as String? ?? '',
                revealed: _revealedKeys.contains('login_pw_$itemId'),
                onToggleReveal: () => _toggleReveal('login_pw_$itemId'),
                onCopy: () => ctrl.copySensitive(
                  payload['password'] as String? ?? '',
                  label: '登录密码',
                ),
              ),
              if (payload['totp'] is Map) ...[
                const SizedBox(height: 10),
                _LiveTotpCard(
                  ctrl: ctrl,
                  itemId: itemId,
                  title: title,
                  secretB32:
                      (payload['totp'] as Map)['secret_b32'] as String? ?? '',
                  digits:
                      ((payload['totp'] as Map)['digits'] as num?)?.toInt() ?? 6,
                  period:
                      ((payload['totp'] as Map)['period'] as num?)?.toInt() ?? 30,
                  algorithm:
                      (payload['totp'] as Map)['algorithm'] as String? ?? 'SHA1',
                ),
              ],
              if ((payload['uris'] as List? ?? const []).isNotEmpty) ...[
                const SizedBox(height: 10),
                _SectionCard(
                  title: '关联网址',
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: (payload['uris'] as List)
                        .map((u) => SelectableText('${(u as Map)['uri']}'))
                        .toList(),
                  ),
                ),
              ],
              if (payload['notes'] != null &&
                  (payload['notes'] as String).isNotEmpty) ...[
                const SizedBox(height: 10),
                _SectionCard(
                  title: '备注',
                  child: SelectableText(payload['notes'] as String),
                ),
              ],
            ],
          ] else if (kind == 'api_secret') ...[
            _FieldCard(
              label: '环境变量 / 环境',
              value:
                  '${payload['env_var'] ?? ''} (${payload['env'] ?? 'dev'})',
              onCopy: () => ctrl.copySensitive(
                payload['env_var'] as String? ?? '',
                label: '变量名',
              ),
            ),
            const SizedBox(height: 10),
            _SecretFieldCard(
              label: '真实密钥值（Agent 不可见，仅代理内存注入）',
              value: payload['value'] as String? ?? '',
              revealed: _revealedKeys.contains('api_$itemId'),
              onToggleReveal: () => _toggleReveal('api_$itemId'),
              onCopy: () => ctrl.copySensitive(
                payload['value'] as String? ?? '',
                label: 'API 密钥',
              ),
            ),
            const SizedBox(height: 10),
            _SectionCard(
              title: '防外泄出口白名单与 Git 绑定',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    '允许 Hosts: ${(payload['allowed_hosts'] as List? ?? const []).join(', ')}',
                  ),
                  const SizedBox(height: 6),
                  Text(
                    '风险等级: ${payload['risk_tier'] ?? 'medium'} · 策略规则数: ${(payload['rules'] as List? ?? const []).length}',
                  ),
                  if ((payload['git_repos'] as List? ?? const []).isNotEmpty)
                    Padding(
                      padding: const EdgeInsets.only(top: 6),
                      child: Text(
                        'Git 仓库: ${(payload['git_repos'] as List).map((r) => (r as Map)['repo_id']).join(', ')}',
                      ),
                    ),
                ],
              ),
            ),
          ] else if (kind == 'env_bundle') ...[
            _SectionCard(
              title:
                  '项目 ${payload['project'] ?? ''} · 环境 ${payload['env'] ?? ''}',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  if ((payload['git_repos'] as List? ?? const []).isNotEmpty)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 10),
                      child: Text(
                        '绑定仓库: ${(payload['git_repos'] as List).map((r) => (r as Map)['repo_id']).join(', ')}',
                        style: const TextStyle(fontWeight: FontWeight.w600),
                      ),
                    ),
                  ...(payload['entries'] as List? ?? const []).map((e) {
                    final m = e as Map;
                    final k = m['key'] as String? ?? '';
                    final v = m['value'] as String? ?? '';
                    final isSec = m['secret'] as bool? ?? false;
                    final rev = _revealedKeys.contains('env_${itemId}_$k');
                    return Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Row(
                        children: [
                          Expanded(
                            child: Text(
                              '$k = ${isSec && !rev ? '••••••••' : v}',
                              style: const TextStyle(
                                fontFamily: 'monospace',
                                fontSize: 12.5,
                              ),
                            ),
                          ),
                          if (isSec)
                            IconButton(
                              icon: Icon(
                                rev
                                    ? Icons.visibility_off_outlined
                                    : Icons.visibility_outlined,
                                size: 17,
                              ),
                              onPressed: () =>
                                  _toggleReveal('env_${itemId}_$k'),
                            ),
                          IconButton(
                            icon: const Icon(Icons.copy, size: 17),
                            onPressed: () =>
                                ctrl.copySensitive('$k=$v', label: k),
                          ),
                        ],
                      ),
                    );
                  }),
                ],
              ),
            ),
          ] else if (kind == 'ssh_key') ...[
            _FieldCard(
              label: '算法与公钥',
              value: '${payload['algorithm'] ?? 'ed25519'}\n${payload['public_key'] ?? ''}',
              onCopy: () => ctrl.copySensitive(
                payload['public_key'] as String? ?? '',
                label: 'SSH 公钥',
              ),
            ),
            if ((payload['fingerprint'] as String?)?.trim().isNotEmpty == true) ...[
              const SizedBox(height: 10),
              _FieldCard(
                label: 'SSH 指纹 (SHA-256)',
                value: payload['fingerprint'] as String,
                onCopy: () => ctrl.copySensitive(
                  payload['fingerprint'] as String,
                  label: 'SSH 指纹',
                ),
              ),
            ],
            if ((payload['source_path'] as String?)?.trim().isNotEmpty == true) ...[
              const SizedBox(height: 10),
              _SectionCard(
                title: '本机密钥路径',
                child: SelectableText(payload['source_path'] as String),
              ),
            ],
            if ((payload['hosts'] as List? ?? const []).isNotEmpty) ...[
              const SizedBox(height: 10),
              _SectionCard(
                title: '关联 SSH 服务器账户',
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: (payload['hosts'] as List).map((rawHost) {
                    final h = rawHost as Map;
                    final alias = h['alias'] as String? ?? '';
                    final hostname = h['hostname'] as String? ?? alias;
                    final user = h['user'] as String?;
                    final port = (h['port'] as num?)?.toInt() ?? 22;
                    final userPart = (user != null && user.isNotEmpty) ? '$user@' : '';
                    final portPart = port != 22 ? ' -p $port' : '';
                    return Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: Row(
                        children: [
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  alias,
                                  style: const TextStyle(fontWeight: FontWeight.w600),
                                ),
                                Text(
                                  '$userPart$hostname${port != 22 ? ":$port" : ""}',
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: VeylTheme.mutedOf(context),
                                  ),
                                ),
                              ],
                            ),
                          ),
                          IconButton(
                            tooltip: '复制 ssh $alias',
                            icon: const Icon(Icons.copy, size: 17),
                            onPressed: () => ctrl.copySensitive(
                              'ssh $alias',
                              label: 'SSH 命令 ($alias)',
                            ),
                          ),
                          if (portPart.isNotEmpty || userPart.isNotEmpty)
                            IconButton(
                              tooltip: '复制直连命令',
                              icon: const Icon(Icons.terminal_outlined, size: 17),
                              onPressed: () => ctrl.copySensitive(
                                'ssh$portPart $userPart$hostname',
                                label: '直连命令',
                              ),
                            ),
                        ],
                      ),
                    );
                  }).toList(),
                ),
              ),
            ],
            const SizedBox(height: 10),
            _SecretFieldCard(
              label: 'SSH 私钥 (仅签名代理内存使用)',
              value: payload['private_key'] as String? ?? '',
              revealed: _revealedKeys.contains('ssh_$itemId'),
              onToggleReveal: () => _toggleReveal('ssh_$itemId'),
              onCopy: () => ctrl.copySensitive(
                payload['private_key'] as String? ?? '',
                label: 'SSH 私钥',
              ),
            ),
            if ((payload['notes'] as String?)?.trim().isNotEmpty == true) ...[
              const SizedBox(height: 10),
              _SectionCard(
                title: 'SSH 备注',
                child: SelectableText(payload['notes'] as String),
              ),
            ],
          ] else if (kind == 'secure_file' && payload['file'] is Map) ...[
            () {
              final f = payload['file'] as Map;
              final blobId = f['blob_id'] as String? ?? '';
              final fileName = f['file_name'] as String? ?? title;
              final sizeBytes = (f['size_bytes'] as num?)?.toInt() ?? 0;
              final mimeType =
                  f['mime_type'] as String? ?? 'application/octet-stream';
              final shaHex = f['sha256_hex'] as String? ?? '';
              return _SectionCard(
                title: '加密文件详情',
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    SelectableText(
                      fileName,
                      style: const TextStyle(
                        fontWeight: FontWeight.w600,
                        fontSize: 14,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      '大小: ${_formatBytes(sizeBytes)} · 类型: $mimeType',
                      style: TextStyle(fontSize: 12.5, color: muted),
                    ),
                    if ((payload['project'] as String?)?.trim().isNotEmpty ==
                        true)
                      Padding(
                        padding: const EdgeInsets.only(top: 4),
                        child: Text(
                          '项目: ${payload['project']}${(payload['env'] as String?)?.trim().isNotEmpty == true ? ' · ${payload['env']}' : ''}',
                          style: TextStyle(fontSize: 12.5, color: muted),
                        ),
                      ),
                    if (shaHex.isNotEmpty)
                      Padding(
                        padding: const EdgeInsets.only(top: 6),
                        child: SelectableText(
                          'SHA-256: $shaHex',
                          style: TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 11.5,
                            color: muted,
                          ),
                        ),
                      ),
                    const SizedBox(height: 12),
                    FilledButton.icon(
                      onPressed: blobId.isEmpty
                          ? null
                          : () => _exportBlob(context, ctrl, blobId, fileName),
                      icon: const Icon(Icons.download_outlined, size: 17),
                      label: const Text('解密并导出文件'),
                    ),
                  ],
                ),
              );
            }(),
            if ((payload['notes'] as String?)?.trim().isNotEmpty == true) ...[
              const SizedBox(height: 10),
              _SectionCard(
                title: '文件备注',
                child: SelectableText(payload['notes'] as String),
              ),
            ],
          ] else ...[
            _SectionCard(
              title: '安全笔记内容',
              child: SelectableText(payload['markdown'] as String? ?? ''),
            ),
          ],
          if ((payload['attachments'] as List?)?.isNotEmpty == true) ...[
            const SizedBox(height: 10),
            _SectionCard(
              title: '加密附件',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: (payload['attachments'] as List).map((raw) {
                  final att = raw as Map;
                  final blobId = att['blob_id'] as String? ?? '';
                  final fileName = att['file_name'] as String? ?? 'attachment';
                  final sizeBytes = (att['size_bytes'] as num?)?.toInt() ?? 0;
                  return Padding(
                    padding: const EdgeInsets.only(bottom: 6),
                    child: Row(
                      children: [
                        const Icon(Icons.attach_file, size: 16),
                        const SizedBox(width: 6),
                        Expanded(
                          child: Text(
                            '$fileName (${_formatBytes(sizeBytes)})',
                            style: const TextStyle(fontSize: 13),
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                        TextButton.icon(
                          onPressed: blobId.isEmpty
                              ? null
                              : () =>
                                  _exportBlob(context, ctrl, blobId, fileName),
                          icon: const Icon(Icons.download_outlined, size: 16),
                          label: const Text('导出'),
                        ),
                      ],
                    ),
                  );
                }).toList(),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

String _formatBytes(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  return '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MB';
}

Future<void> _exportBlob(
  BuildContext context,
  VaultController ctrl,
  String blobId,
  String fileName,
) async {
  try {
    final loc = await getSaveLocation(suggestedName: fileName);
    if (loc == null) return;
    await ctrl.exportFileBlob(blobId, loc.path);
  } catch (e) {
    if (!context.mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('导出失败: $e')),
    );
  }
}

class _FieldCard extends StatelessWidget {
  const _FieldCard({
    required this.label,
    required this.value,
    required this.onCopy,
  });

  final String label;
  final String value;
  final VoidCallback onCopy;

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: VeylTheme.surfaceOf(context),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: border),
      ),
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(label, style: TextStyle(fontSize: 11.5, color: muted)),
                const SizedBox(height: 4),
                SelectableText(
                  value,
                  style: const TextStyle(fontWeight: FontWeight.w500),
                ),
              ],
            ),
          ),
          IconButton(
            tooltip: '复制',
            onPressed: onCopy,
            icon: const Icon(Icons.copy, size: 18),
          ),
        ],
      ),
    );
  }
}

class _SecretFieldCard extends StatelessWidget {
  const _SecretFieldCard({
    required this.label,
    required this.value,
    required this.revealed,
    required this.onToggleReveal,
    required this.onCopy,
  });

  final String label;
  final String value;
  final bool revealed;
  final VoidCallback onToggleReveal;
  final VoidCallback onCopy;

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: VeylTheme.surfaceOf(context),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: border),
      ),
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(label, style: TextStyle(fontSize: 11.5, color: muted)),
                const SizedBox(height: 4),
                SelectableText(
                  revealed ? value : '••••••••••••••••••••',
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 13.5,
                  ),
                ),
              ],
            ),
          ),
          IconButton(
            tooltip: revealed ? '隐藏' : '显示',
            onPressed: onToggleReveal,
            icon: Icon(
              revealed
                  ? Icons.visibility_off_outlined
                  : Icons.visibility_outlined,
              size: 18,
            ),
          ),
          IconButton(
            tooltip: '复制（30 秒自毁）',
            onPressed: onCopy,
            icon: const Icon(Icons.copy, size: 18),
          ),
        ],
      ),
    );
  }
}

class _SectionCard extends StatelessWidget {
  const _SectionCard({required this.title, required this.child});
  final String title;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: VeylTheme.surfaceOf(context),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(title, style: TextStyle(fontSize: 11.5, color: muted)),
          const SizedBox(height: 8),
          child,
        ],
      ),
    );
  }
}

class _LiveTotpCard extends StatefulWidget {
  const _LiveTotpCard({
    required this.ctrl,
    required this.itemId,
    required this.title,
    required this.secretB32,
    this.digits = 6,
    this.period = 30,
    this.algorithm = 'SHA1',
  });
  final VaultController ctrl;
  final String itemId;
  final String title;
  final String secretB32;
  final int digits;
  final int period;
  final String algorithm;

  @override
  State<_LiveTotpCard> createState() => _LiveTotpCardState();
}

class _LiveTotpCardState extends State<_LiveTotpCard> {
  String _code = '------';
  int _remaining = 30;
  int _period = 30;
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _tick();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => _tick());
  }

  @override
  void didUpdateWidget(covariant _LiveTotpCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.secretB32 != widget.secretB32 ||
        oldWidget.algorithm != widget.algorithm) {
      _tick();
    }
  }

  Future<void> _tick() async {
    if (widget.secretB32.isEmpty) return;
    try {
      final res = await widget.ctrl.computeTotp(
        widget.secretB32,
        digits: widget.digits,
        period: widget.period,
        algorithm: widget.algorithm,
      );
      if (!mounted) return;
      setState(() {
        _code = res['code'] as String? ?? '------';
        _remaining = (res['remaining_sec'] as num?)?.toInt() ?? 30;
        _period = (res['period'] as num?)?.toInt() ?? 30;
      });
    } catch (_) {}
  }

  Future<void> _showQr() async {
    try {
      final uri = await widget.ctrl.buildOtpAuthUri(widget.itemId);
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text('${widget.title} · 2FA 二维码'),
          content: SizedBox(
            width: 280,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: Colors.white,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: QrImageView(
                    data: uri,
                    version: QrVersions.auto,
                    size: 200,
                    backgroundColor: Colors.white,
                  ),
                ),
                const SizedBox(height: 10),
                Text(
                  '可扫描此二维码将此 2FA 导出到其他验证器',
                  textAlign: TextAlign.center,
                  style: TextStyle(fontSize: 12, color: VeylTheme.mutedOf(ctx)),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () =>
                  widget.ctrl.copySensitive(uri, label: 'otpauth 链接'),
              child: const Text('复制链接'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('关闭'),
            ),
          ],
        ),
      );
    } catch (_) {}
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final formatted = _code.length == 6
        ? '${_code.substring(0, 3)} ${_code.substring(3)}'
        : _code.length == 8
            ? '${_code.substring(0, 4)} ${_code.substring(4)}'
            : _code;

    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: VeylTheme.surfaceOf(context),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: border),
      ),
      child: Row(
        children: [
          SizedBox(
            width: 32,
            height: 32,
            child: CircularProgressIndicator(
              value: _remaining / (_period > 0 ? _period : 30),
              strokeWidth: 3,
            ),
          ),
          const SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '动态 TOTP 验证码 (${widget.algorithm} · 剩余 $_remaining 秒)',
                  style: TextStyle(fontSize: 11.5, color: muted),
                ),
                const SizedBox(height: 2),
                SelectableText(
                  formatted,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 22,
                    fontWeight: FontWeight.w700,
                    letterSpacing: 1.5,
                  ),
                ),
              ],
            ),
          ),
          IconButton(
            tooltip: '显示 2FA 二维码',
            onPressed: _showQr,
            icon: const Icon(Icons.qr_code_2_outlined, size: 19),
          ),
          IconButton(
            tooltip: '复制 TOTP',
            onPressed: () =>
                widget.ctrl.copySensitive(_code, label: 'TOTP 验证码'),
            icon: const Icon(Icons.copy, size: 18),
          ),
        ],
      ),
    );
  }
}
