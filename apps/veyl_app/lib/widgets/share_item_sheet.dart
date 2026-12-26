import 'dart:math';

import 'package:flutter/material.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../services/share_link_parser.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';

Future<void> showShareItemSheet(
  BuildContext context,
  VaultController controller, {
  String? itemId,
  String? itemTitle,
  String? repoId,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    backgroundColor: Colors.transparent,
    builder: (ctx) => Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 600),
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
          child: _ShareItemBody(
            controller: controller,
            itemId: itemId,
            itemTitle: itemTitle,
            repoId: repoId,
          ),
        ),
      ),
    ),
  );
}

class _ShareItemBody extends StatefulWidget {
  const _ShareItemBody({
    required this.controller,
    this.itemId,
    this.itemTitle,
    this.repoId,
  });

  final VaultController controller;
  final String? itemId;
  final String? itemTitle;
  final String? repoId;

  @override
  State<_ShareItemBody> createState() => _ShareItemBodyState();
}

class _ShareItemBodyState extends State<_ShareItemBody> {
  static const _alphabet = '23456789ABCDEFGHJKMNPQRSTVWXYZ';

  int _mode = 0; // 0: link/QR, 1: direct email
  int _ttlSec = 604800; // 7 days
  int _maxClaims = 5;
  int? _maxTtlSec;
  int? _maxClaimsLimit;
  int? _maxPayloadBytes;
  String _tier = '';
  bool _loadingLimits = false;
  bool _limitsFetchFailed = false;

  static const int _safeDefaultMaxTtlSec = 604800;
  static const int _safeDefaultMaxClaims = 5;
  static const int _safeDefaultMaxPayloadBytes = 5 * 1024 * 1024;

  bool get _hasCloudRelay =>
      (widget.controller.syncStatus.relayUrl ?? '').trim().isNotEmpty;

  static const Map<int, String> _ttlOptions = {
    3600: '1 小时',
    86400: '24 小时',
    604800: '7 天',
    2592000: '30 天',
  };

  static const Map<int, String> _claimOptions = {
    1: '1 次（阅后即焚）',
    5: '5 次（默认）',
    20: '20 次',
    100: '100 次',
  };

  final _shareKeyCtrl = TextEditingController();
  final _directEmailCtrl = TextEditingController();
  final _directTitleCtrl = TextEditingController();

  bool _busy = false;
  String? _error;
  Map<String, dynamic>? _dropResult;
  Map<String, dynamic>? _directResult;

  String get _displayTarget {
    if (widget.itemTitle != null && widget.itemTitle!.trim().isNotEmpty) {
      return widget.itemTitle!.trim();
    }
    if (widget.repoId != null && widget.repoId!.trim().isNotEmpty) {
      return widget.repoId!.trim();
    }
    return '凭证快照';
  }

  @override
  void initState() {
    super.initState();
    _directTitleCtrl.text = _displayTarget;
    _regenerateKey();
    if (_hasCloudRelay) {
      final cached = widget.controller.cachedShareLimits;
      if (cached != null) {
        _applyShareLimits(cached);
      } else {
        _maxTtlSec = _safeDefaultMaxTtlSec;
        _maxClaimsLimit = _safeDefaultMaxClaims;
        _maxPayloadBytes = _safeDefaultMaxPayloadBytes;
        _loadingLimits = true;
      }
      _loadShareLimits();
    }
  }

  void _applyShareLimits(Map<String, dynamic> limits) {
    final maxTtl = (limits['max_share_ttl_sec'] as num?)?.toInt();
    final maxClaims = (limits['max_share_claims'] as num?)?.toInt();
    final maxBytes = (limits['max_share_payload_bytes'] as num?)?.toInt();
    final tier = (limits['tier'] ?? '').toString();
    _tier = tier;
    _maxTtlSec = maxTtl;
    _maxClaimsLimit = maxClaims;
    _maxPayloadBytes = maxBytes;
    if (maxTtl != null && _ttlSec > maxTtl) {
      final allowed = _ttlOptions.keys.where((v) => v <= maxTtl).toList();
      _ttlSec = allowed.isNotEmpty ? allowed.last : maxTtl;
    }
    if (maxClaims != null && _maxClaims > maxClaims) {
      final allowed = _claimOptions.keys.where((v) => v <= maxClaims).toList();
      _maxClaims = allowed.isNotEmpty ? allowed.last : maxClaims;
    }
  }

  Future<void> _loadShareLimits({bool fromRetry = false}) async {
    if (!_hasCloudRelay) return;
    if (fromRetry && mounted) {
      setState(() {
        _loadingLimits = true;
        _limitsFetchFailed = false;
      });
    }
    final limits = await widget.controller.fetchShareLimits();
    if (!mounted) return;
    if (limits != null) {
      setState(() {
        _loadingLimits = false;
        _limitsFetchFailed = false;
        _applyShareLimits(limits);
      });
    } else {
      setState(() {
        _loadingLimits = false;
        _limitsFetchFailed = true;
      });
    }
  }

  String _tierLabel(String tier) {
    switch (tier) {
      case 'free':
        return 'Free';
      case 'pro':
        return 'Pro';
      case 'founder':
        return 'Founder';
      case 'team':
        return 'Team';
      case 'enterprise':
        return 'Enterprise';
      case 'self_hosted':
        return '自建节点';
      default:
        return tier;
    }
  }

  String _formatTtlOption(int seconds) {
    if (seconds % 86400 == 0) return '${seconds ~/ 86400} 天';
    if (seconds % 3600 == 0) return '${seconds ~/ 3600} 小时';
    if (seconds % 60 == 0) return '${seconds ~/ 60} 分钟';
    return '$seconds 秒';
  }

  String _limitHint() {
    if (_tier.isEmpty && _loadingLimits) {
      return '正在校验套餐分享上限，当前先按安全上限显示（最长 7 天 · 最多 5 次）…';
    }
    if (_tier.isEmpty && _limitsFetchFailed) {
      return '未能读取套餐配额，当前按默认安全上限显示（最长 7 天 · 最多 5 次）';
    }
    final parts = <String>[];
    if (_maxTtlSec != null) {
      parts.add('有效期最长 ${_formatTtlOption(_maxTtlSec!)}');
    }
    if (_maxClaimsLimit != null) {
      parts.add('最多提取 $_maxClaimsLimit 次');
    }
    if (_maxPayloadBytes != null) {
      parts.add('单次密文 ≤ ${VaultController.formatByteLimit(_maxPayloadBytes!)}');
    }
    if (parts.isEmpty) return '';
    final tierName = _tierLabel(_tier);
    if (tierName.isEmpty) return '当前分享上限：${parts.join(' · ')}';
    return '当前套餐（$tierName）分享上限：${parts.join(' · ')}';
  }

  List<DropdownMenuItem<int>> _ttlItems() {
    final entries = _ttlOptions.entries
        .where((e) => _maxTtlSec == null || e.key <= _maxTtlSec!)
        .toList();
    if (entries.isEmpty && _maxTtlSec != null) {
      return [
        DropdownMenuItem(
          value: _maxTtlSec,
          child: Text(_formatTtlOption(_maxTtlSec!)),
        ),
      ];
    }
    return [
      for (final entry in entries)
        DropdownMenuItem(value: entry.key, child: Text(entry.value)),
    ];
  }

  List<DropdownMenuItem<int>> _claimItems() {
    final entries = _claimOptions.entries
        .where((e) => _maxClaimsLimit == null || e.key <= _maxClaimsLimit!)
        .toList();
    if (entries.isEmpty && _maxClaimsLimit != null) {
      return [
        DropdownMenuItem(
          value: _maxClaimsLimit,
          child: Text('$_maxClaimsLimit 次'),
        ),
      ];
    }
    return [
      for (final entry in entries)
        DropdownMenuItem(value: entry.key, child: Text(entry.value)),
    ];
  }

  @override
  void dispose() {
    _shareKeyCtrl.dispose();
    _directEmailCtrl.dispose();
    _directTitleCtrl.dispose();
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

  Future<void> _createLinkShare() async {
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
      final res = await widget.controller.createRelayShareDrop(
        itemIds: widget.itemId != null ? [widget.itemId!] : null,
        repoId: widget.repoId,
        title: _displayTarget,
        ttlSec: _ttlSec,
        maxClaims: _maxClaims,
        shareKey: keyText,
        requireShareKey: true,
      );
      if (!mounted) return;
      setState(() => _dropResult = res);
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
    } finally {
      if (mounted) setState(() => _busy = false);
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
        recipientEmail: _directEmailCtrl.text,
        repoId: widget.repoId,
        itemIds: widget.itemId != null ? [widget.itemId!] : null,
        title: _directTitleCtrl.text,
        shareKey: keyText,
        requireShareKey: true,
      );
      if (!mounted) return;
      setState(() => _directResult = res);
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final muted = VeylTheme.mutedOf(context);
    final border = VeylTheme.borderOf(context);

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Row(
            children: [
              const Icon(Icons.ios_share, color: VeylColors.cobalt),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '分享「$_displayTarget」',
                      style: Theme.of(context).textTheme.titleMedium?.copyWith(
                            fontWeight: FontWeight.w700,
                          ),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                    Text(
                      '接收方需凭「提取密钥」解密查看或导入 SharedIn 隔离层',
                      style: TextStyle(fontSize: 12, color: muted),
                    ),
                  ],
                ),
              ),
              IconButton(
                onPressed: () => Navigator.of(context).pop(),
                icon: const Icon(Icons.close, size: 20),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: VeylColors.cobaltSoft,
              borderRadius: BorderRadius.circular(10),
            ),
            child: const Text(
              '独立快照隔离：分享的是此刻加密快照，您之后修改原密钥不会同步更新给对方。',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: VeylColors.cobalt,
              ),
            ),
          ),
          const SizedBox(height: 12),
          SegmentedButton<int>(
            segments: const [
              ButtonSegment(value: 0, label: Text('分享链接 / 二维码')),
              ButtonSegment(value: 1, label: Text('邮箱直发 (E2EE)')),
            ],
            selected: {_mode},
            onSelectionChanged: (s) => setState(() {
              _mode = s.first;
              _error = null;
            }),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: TextField(
                  key: const Key('share_access_key_field'),
                  controller: _shareKeyCtrl,
                  decoration: const InputDecoration(
                    labelText: '提取密钥（需一起告诉对方）',
                    hintText: 'KP-XXXX-XXXX 或自定义 ≥4 位口令',
                  ),
                ),
              ),
              const SizedBox(width: 8),
              IconButton.filledTonal(
                key: const Key('share_regen_key_btn'),
                tooltip: '重新生成随机提取密钥',
                onPressed: _busy ? null : _regenerateKey,
                icon: const Icon(Icons.refresh, size: 19),
              ),
            ],
          ),
          const SizedBox(height: 12),
          if (_mode == 0) ...[
            Row(
              children: [
                Expanded(
                  child: DropdownButtonFormField<int>(
                    key: ValueKey('share_ttl_${_maxTtlSec ?? 'all'}'),
                    initialValue: _ttlSec,
                    decoration: const InputDecoration(labelText: '有效期'),
                    items: _ttlItems(),
                    onChanged: (v) => setState(() => _ttlSec = v ?? _ttlSec),
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: DropdownButtonFormField<int>(
                    key: ValueKey('share_claims_${_maxClaimsLimit ?? 'all'}'),
                    initialValue: _maxClaims,
                    decoration: const InputDecoration(labelText: '可提取次数'),
                    items: _claimItems(),
                    onChanged: (v) => setState(() => _maxClaims = v ?? _maxClaims),
                  ),
                ),
              ],
            ),
            if (_limitHint().isNotEmpty) ...[
              const SizedBox(height: 8),
              Row(
                children: [
                  Expanded(
                    child: Text(
                      _limitHint(),
                      key: const Key('share_tier_limit_hint'),
                      style: TextStyle(fontSize: 11.5, color: muted),
                    ),
                  ),
                  if (_limitsFetchFailed && _tier.isEmpty)
                    TextButton(
                      key: const Key('share_retry_limits_btn'),
                      onPressed: () => _loadShareLimits(fromRetry: true),
                      style: TextButton.styleFrom(
                        padding: const EdgeInsets.symmetric(horizontal: 8),
                        minimumSize: const Size(0, 28),
                        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                      ),
                      child: const Text('重试', style: TextStyle(fontSize: 12)),
                    ),
                ],
              ),
            ],
            const SizedBox(height: 12),
            FilledButton.icon(
              key: const Key('share_generate_link_btn'),
              onPressed: _busy ? null : _createLinkShare,
              icon: const Icon(Icons.qr_code_2, size: 18),
              label: Text(_busy ? '正在生成加密分享…' : '生成加密分享链接与提取密钥'),
            ),
            if (_dropResult != null) ...[
              const SizedBox(height: 14),
              Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: border),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Center(
                      child: Container(
                        padding: const EdgeInsets.all(10),
                        decoration: BoxDecoration(
                          color: Colors.white,
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(color: border),
                        ),
                        child: QrImageView(
                          data: (_dropResult!['web_url'] as String?) ??
                              (_dropResult!['deep_link'] as String),
                          version: QrVersions.auto,
                          size: 170,
                          backgroundColor: Colors.white,
                        ),
                      ),
                    ),
                    const SizedBox(height: 10),
                    Text(
                      _dropResult!['mode'] == 'relay'
                          ? '网页查看与客户端快捷导入链接:'
                          : '离线零知识快捷导入链接 (未连接云中继):',
                      style: TextStyle(fontSize: 12, color: muted),
                    ),
                    const SizedBox(height: 4),
                    SelectableText(
                      (_dropResult!['web_url'] as String?) ??
                          (_dropResult!['deep_link'] as String),
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 12,
                      ),
                    ),
                    const SizedBox(height: 10),
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: VeylColors.warnBg,
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: Row(
                        children: [
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                const Text(
                                  '提取密钥（请与链接一起发给对方）',
                                  style: TextStyle(
                                    fontSize: 11.5,
                                    color: VeylColors.warnFg,
                                  ),
                                ),
                                const SizedBox(height: 2),
                                SelectableText(
                                  '${_dropResult!['share_key'] ?? _shareKeyCtrl.text}',
                                  style: const TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 15,
                                    fontWeight: FontWeight.w700,
                                    color: VeylColors.warnFg,
                                  ),
                                ),
                              ],
                            ),
                          ),
                          TextButton(
                            key: const Key('share_copy_key_btn'),
                            onPressed: () => widget.controller.copySensitive(
                              '${_dropResult!['share_key'] ?? _shareKeyCtrl.text}',
                              label: '提取密钥',
                            ),
                            child: const Text('复制密钥'),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 10),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        FilledButton.icon(
                          key: const Key('share_copy_all_btn'),
                          onPressed: () {
                            final primary =
                                (_dropResult!['web_url'] as String?) ??
                                    (_dropResult!['deep_link'] as String);
                            final deep = _dropResult!['deep_link'] as String?;
                            final key =
                                '${_dropResult!['share_key'] ?? _shareKeyCtrl.text}';
                            final text = ShareLinkParser.formatShareSnippet(
                              title: _displayTarget,
                              primaryUrl: primary,
                              deepLink: deep,
                              shareKey: key,
                            );
                            widget.controller.copySensitive(
                              text,
                              label: '完整分享内容（含提取密钥）',
                            );
                          },
                          icon: const Icon(Icons.copy_all, size: 18),
                          label: const Text('一键复制链接 + 提取密钥'),
                        ),
                        OutlinedButton(
                          onPressed: () {
                            final link = (_dropResult!['web_url'] as String?) ??
                                (_dropResult!['deep_link'] as String);
                            widget.controller.copySensitive(link, label: '分享链接');
                          },
                          child: const Text('仅复制链接'),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ],
          ] else ...[
            if (widget.controller.syncStatus.relayUrl == null ||
                widget.controller.syncStatus.relayUrl!.isEmpty)
              Padding(
                padding: const EdgeInsets.only(bottom: 10),
                child: Text(
                  '提示：尚未连接云中继，请先在「同步与迁移」连接同步中继，或切换「分享链接 / 二维码」。',
                  style: TextStyle(fontSize: 12, color: VeylColors.warnFg),
                ),
              ),
            TextField(
              key: const Key('share_direct_email_field'),
              controller: _directEmailCtrl,
              decoration: const InputDecoration(
                labelText: '接收方 KuroPass 邮箱',
                hintText: 'teammate@kuropass.com',
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('share_direct_title_field'),
              controller: _directTitleCtrl,
              decoration: const InputDecoration(labelText: '分享备注名称 (可选)'),
            ),
            const SizedBox(height: 12),
            FilledButton.icon(
              key: const Key('share_direct_submit_btn'),
              onPressed: _busy ? null : _sendDirect,
              icon: const Icon(Icons.send_outlined, size: 18),
              label: Text(_busy ? '正在加密发送…' : '加密直发给对方'),
            ),
            if (_directResult != null) ...[
              const SizedBox(height: 12),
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
                      '已发送至 ${_directResult!['recipient_email']}（${_directResult!['item_count']} 条）',
                      style: const TextStyle(
                        fontWeight: FontWeight.w700,
                        color: VeylColors.successFg,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      '提取密钥: ${_directResult!['share_key'] ?? _shareKeyCtrl.text}',
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontWeight: FontWeight.w700,
                        color: VeylColors.successFg,
                      ),
                    ),
                    const SizedBox(height: 6),
                    TextButton.icon(
                      onPressed: () => widget.controller.copySensitive(
                        '${_directResult!['share_key'] ?? _shareKeyCtrl.text}',
                        label: '提取密钥',
                      ),
                      icon: const Icon(Icons.copy, size: 16),
                      label: const Text('复制提取密钥发给对方'),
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
                color: VeylColors.dangerBg,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                _error!,
                style: const TextStyle(fontSize: 12, color: VeylColors.dangerFg),
              ),
            ),
          ],
        ],
      ),
    );
  }
}
