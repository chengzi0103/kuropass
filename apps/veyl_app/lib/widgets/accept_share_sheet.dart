import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../services/share_link_parser.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import 'qr_scanner_sheet.dart';

Future<void> showAcceptShareSheet(
  BuildContext context,
  VaultController controller, {
  String? initialInput,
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
          child: _AcceptShareBody(
            controller: controller,
            initialInput: initialInput,
          ),
        ),
      ),
    ),
  );
}

class _AcceptShareBody extends StatefulWidget {
  const _AcceptShareBody({
    required this.controller,
    this.initialInput,
  });

  final VaultController controller;
  final String? initialInput;

  @override
  State<_AcceptShareBody> createState() => _AcceptShareBodyState();
}

class _AcceptShareBodyState extends State<_AcceptShareBody> {
  final _inputCtrl = TextEditingController();
  final _keyCtrl = TextEditingController();

  bool _busy = false;
  bool _importing = false;
  String? _error;

  ParsedShareInput _parsed = const ParsedShareInput(kind: ShareInputKind.unknown);
  Map<String, dynamic>? _meta;
  String? _lastMetaShareId;

  // Cache claimed relay ciphertext in memory so wrong-key retries do not consume claims again.
  String? _cachedClaimShareId;
  String? _cachedClaimSealedB64;

  Map<String, dynamic>? _preview;
  String? _resolvedFragKey;
  String? _resolvedSealedB64;

  @override
  void initState() {
    super.initState();
    final init = widget.initialInput?.trim();
    if (init != null && init.isNotEmpty) {
      _inputCtrl.text = init;
      _parseInput(init, autoFillKey: true);
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        if (_parsed.kind == ShareInputKind.relayDrop && _parsed.shareId.isNotEmpty) {
          _loadMeta(_parsed.shareId, _parsed.relayUrl);
        }
        if (_parsed.isValid && _keyCtrl.text.trim().isNotEmpty) {
          _runPreview();
        }
      });
    }
  }

  @override
  void dispose() {
    _inputCtrl.dispose();
    _keyCtrl.dispose();
    super.dispose();
  }

  void _parseInput(String raw, {bool autoFillKey = true}) {
    final parsed = ShareLinkParser.parse(raw);
    setState(() {
      _parsed = parsed;
      _error = null;
      if (autoFillKey && parsed.shareKey.isNotEmpty) {
        _keyCtrl.text = parsed.shareKey;
      }
      if (parsed.shareId != _cachedClaimShareId) {
        _cachedClaimShareId = null;
        _cachedClaimSealedB64 = null;
      }
      _preview = null;
    });
    if (parsed.kind == ShareInputKind.relayDrop &&
        parsed.shareId.isNotEmpty &&
        parsed.shareId != _lastMetaShareId) {
      _loadMeta(parsed.shareId, parsed.relayUrl);
    }
  }

  Future<void> _loadMeta(String shareId, String relayUrl) async {
    _lastMetaShareId = shareId;
    try {
      final meta = await widget.controller.fetchShareDropMeta(
        shareId,
        relayUrl: relayUrl.isNotEmpty ? relayUrl : null,
      );
      if (mounted) {
        setState(() => _meta = meta);
      }
    } catch (_) {}
  }

  Future<void> _readClipboard() async {
    try {
      final data = await Clipboard.getData(Clipboard.kTextPlain);
      final text = data?.text?.trim() ?? '';
      if (text.isEmpty) {
        setState(() => _error = '剪贴板中暂无分享文本或链接');
        return;
      }
      _inputCtrl.text = text;
      _parseInput(text, autoFillKey: true);
    } catch (e) {
      setState(() => _error = '读取剪贴板失败: $e');
    }
  }

  Future<void> _scanQr() async {
    final scanned = await showQrScannerSheet(
      context,
      widget.controller,
      title: '扫描分享二维码',
      hint: '支持 KuroPass 分享网页链接二维码、kuropass:// 深链二维码',
    );
    if (scanned == null || scanned.trim().isEmpty || !mounted) return;
    _inputCtrl.text = scanned.trim();
    _parseInput(scanned.trim(), autoFillKey: true);
  }

  Future<void> _runPreview() async {
    final parsed = ShareLinkParser.parse(_inputCtrl.text);
    if (!parsed.isValid) {
      setState(() => _error = '请粘贴有效的分享链接（含 #fragment）或离线导入码');
      return;
    }
    setState(() {
      _parsed = parsed;
      _busy = true;
      _error = null;
    });
    try {
      String sealedB64;
      if (parsed.kind == ShareInputKind.relayDrop) {
        if (_cachedClaimShareId == parsed.shareId &&
            _cachedClaimSealedB64 != null) {
          sealedB64 = _cachedClaimSealedB64!;
        } else {
          final claimed = await widget.controller.claimShareDropCiphertext(
            parsed.shareId,
            relayUrl: parsed.relayUrl.isNotEmpty ? parsed.relayUrl : null,
          );
          sealedB64 = claimed['sealed_b64'] as String;
          _cachedClaimShareId = parsed.shareId;
          _cachedClaimSealedB64 = sealedB64;
          if (mounted) {
            setState(() {
              _meta = {
                'remaining_claims': claimed['remaining_claims'],
                'expires_at': claimed['expires_at'],
              };
            });
          }
        }
      } else {
        sealedB64 = parsed.sealedB64;
      }

      final key = _keyCtrl.text.trim();
      final prev = await widget.controller.previewShareInline(
        sealedB64,
        parsed.fragmentKey,
        shareKey: key.isNotEmpty ? key : null,
      );
      if (!mounted) return;
      if (prev['requires_share_key'] == true && prev['unlocked'] != true) {
        setState(() {
          _resolvedSealedB64 = sealedB64;
          _resolvedFragKey = parsed.fragmentKey;
          _error = '请输入发送方单独提供的提取密钥（例如 KP-XXXX-XXXX）';
        });
        return;
      }
      setState(() {
        _resolvedSealedB64 = sealedB64;
        _resolvedFragKey = parsed.fragmentKey;
        _preview = prev;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _confirmImport() async {
    final sealed = _resolvedSealedB64;
    final frag = _resolvedFragKey;
    if (sealed == null || frag == null) return;
    setState(() {
      _importing = true;
      _error = null;
    });
    try {
      final res = await widget.controller.acceptShareInline(
        sealed,
        frag,
        shareKey: _keyCtrl.text.trim().isNotEmpty ? _keyCtrl.text.trim() : null,
      );
      if (!mounted) return;
      Navigator.of(context).pop();
      widget.controller.showToast(
        '已成功导入 ${res['imported_count']} 项凭证到 SharedIn 隔离层',
      );
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
    } finally {
      if (mounted) setState(() => _importing = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final muted = VeylTheme.mutedOf(context);
    final border = VeylTheme.borderOf(context);
    final previewItems = (_preview?['items'] as List? ?? const [])
        .map((e) => Map<String, dynamic>.from(e as Map))
        .toList();

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Row(
            children: [
              const Icon(Icons.download_for_offline_outlined, color: VeylColors.cobalt),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '接收并快捷添加到 KuroPass',
                      style: Theme.of(context).textTheme.titleMedium?.copyWith(
                            fontWeight: FontWeight.w700,
                          ),
                    ),
                    Text(
                      '自动解析网页链接、kuropass:// 导入码及提取密钥，写入 SharedIn 隔离层',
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
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              OutlinedButton.icon(
                key: const Key('accept_read_clipboard_btn'),
                onPressed: _busy || _importing ? null : _readClipboard,
                icon: const Icon(Icons.content_paste_go, size: 17),
                label: const Text('读取剪贴板'),
              ),
              OutlinedButton.icon(
                key: const Key('accept_scan_qr_btn'),
                onPressed: _busy || _importing ? null : _scanQr,
                icon: const Icon(Icons.qr_code_scanner, size: 17),
                label: const Text('扫码导入'),
              ),
            ],
          ),
          const SizedBox(height: 10),
          TextField(
            key: const Key('accept_share_input_field'),
            controller: _inputCtrl,
            maxLines: 3,
            onChanged: (v) => _parseInput(v, autoFillKey: true),
            decoration: const InputDecoration(
              labelText: '分享链接 / 完整分享文案 / 密文导入码',
              hintText: '支持粘贴完整微信/飞书分享消息（自动识别链接和 KP-... 提取密钥）',
            ),
          ),
          if (_meta != null) ...[
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                Chip(
                  label: Text(
                    '剩余可提取 ${_meta!['remaining_claims'] ?? '-'} 次',
                    style: const TextStyle(fontSize: 11.5),
                  ),
                  visualDensity: VisualDensity.compact,
                ),
              ],
            ),
          ],
          const SizedBox(height: 10),
          TextField(
            key: const Key('accept_share_key_field'),
            controller: _keyCtrl,
            decoration: const InputDecoration(
              labelText: '提取密钥（由发送方提供）',
              hintText: 'KP-XXXX-XXXX 或自定义提取密钥',
            ),
          ),
          const SizedBox(height: 12),
          FilledButton.tonalIcon(
            key: const Key('accept_preview_btn'),
            onPressed: _busy || _importing ? null : _runPreview,
            icon: const Icon(Icons.lock_open_outlined, size: 18),
            label: Text(_busy ? '正在零知识解密预览…' : '解密预览'),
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
          if (_preview != null && _preview!['unlocked'] == true) ...[
            const SizedBox(height: 14),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: VeylColors.cobaltSoft,
                borderRadius: BorderRadius.circular(10),
              ),
              child: const Text(
                '独立快照隔离：导入后将存入您的 SharedIn 低信任层，发送方后续更新原密钥不会同步至此副本。',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: VeylColors.cobalt,
                ),
              ),
            ),
            if (_preview!['has_higher_trust_conflict'] == true &&
                _preview!['warning'] != null) ...[
              const SizedBox(height: 8),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: VeylColors.warnBg,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Text(
                  '${_preview!['warning']}',
                  style: const TextStyle(fontSize: 12, color: VeylColors.warnFg),
                ),
              ),
            ],
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: border),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    '${_preview!['title'] ?? '加密分享'} · 共 ${_preview!['item_count'] ?? previewItems.length} 项',
                    style: const TextStyle(fontWeight: FontWeight.w700),
                  ),
                  if ((_preview!['sender_email'] as String?)?.isNotEmpty == true)
                    Padding(
                      padding: const EdgeInsets.only(top: 2),
                      child: Text(
                        '发送方: ${_preview!['sender_email']}',
                        style: TextStyle(fontSize: 12, color: muted),
                      ),
                    ),
                  const SizedBox(height: 8),
                  ...previewItems.map(
                    (it) => Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: Row(
                        children: [
                          const Icon(Icons.vpn_key_outlined, size: 16, color: VeylColors.cobalt),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              '${it['title']} (${it['kind']}${it['username'] != null ? ' · ${it['username']}' : ''}${it['env_var'] != null ? ' · ${it['env_var']}' : ''})',
                              style: const TextStyle(fontSize: 13),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 12),
            FilledButton.icon(
              key: const Key('accept_confirm_import_btn'),
              onPressed: _importing ? null : _confirmImport,
              icon: const Icon(Icons.add_task, size: 18),
              label: Text(_importing ? '正在写入 SharedIn…' : '一键添加到我的凭证库 (SharedIn)'),
            ),
          ],
        ],
      ),
    );
  }
}
