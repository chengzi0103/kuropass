import 'dart:async';

import 'package:flutter/material.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../models/vault_models.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import '../widgets/qr_scanner_sheet.dart';

class AuthenticatorView extends StatefulWidget {
  const AuthenticatorView({super.key, required this.controller});

  final VaultController controller;

  @override
  State<AuthenticatorView> createState() => _AuthenticatorViewState();
}

class _AuthenticatorViewState extends State<AuthenticatorView> {
  final _searchCtrl = TextEditingController();
  Timer? _tickTimer;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      widget.controller.refreshTotpItems();
    });
    _tickTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted && widget.controller.status.unlocked) {
        widget.controller.refreshTotpItems();
      }
    });
  }

  @override
  void dispose() {
    _tickTimer?.cancel();
    _searchCtrl.dispose();
    super.dispose();
  }

  Future<void> _scanAndImport() async {
    final raw = await showQrScannerSheet(
      context,
      widget.controller,
      title: '扫描 2FA 验证器二维码',
      hint: '支持标准 otpauth://totp 与 Google Authenticator 批量导出码 otpauth-migration://',
    );
    if (raw == null || raw.isEmpty || !mounted) return;
    try {
      final entries = await widget.controller.parseOtpAuth(raw);
      await widget.controller.addTotpEntries(entries);
    } catch (e) {
      if (mounted) {
        widget.controller.showToast('解析 2FA 失败: $e');
      }
    }
  }

  Future<void> _showManualAddDialog() async {
    final titleCtrl = TextEditingController();
    final acctCtrl = TextEditingController();
    final secretOrUriCtrl = TextEditingController();
    String algorithm = 'SHA1';
    int digits = 6;
    String? err;

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setStateDlg) => AlertDialog(
          title: const Text('添加 2FA 验证码'),
          content: SizedBox(
            width: 440,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  TextField(
                    controller: secretOrUriCtrl,
                    maxLines: 2,
                    decoration: const InputDecoration(
                      labelText: 'otpauth:// 链接或 Base32 密钥 *',
                      hintText: 'otpauth://totp/... 或 JBSWY3DPEHPK3PXP',
                    ),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: titleCtrl,
                    decoration: const InputDecoration(
                      labelText: '名称 (如 GitHub、Cloudflare；粘贴链接可留空)',
                    ),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: acctCtrl,
                    decoration: const InputDecoration(
                      labelText: '账号/邮箱 (可选)',
                    ),
                  ),
                  const SizedBox(height: 10),
                  Row(
                    children: [
                      Expanded(
                        child: DropdownButtonFormField<String>(
                          initialValue: algorithm,
                          decoration: const InputDecoration(labelText: '算法'),
                          items: const [
                            DropdownMenuItem(value: 'SHA1', child: Text('SHA1')),
                            DropdownMenuItem(value: 'SHA256', child: Text('SHA256')),
                            DropdownMenuItem(value: 'SHA512', child: Text('SHA512')),
                          ],
                          onChanged: (v) =>
                              setStateDlg(() => algorithm = v ?? 'SHA1'),
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: DropdownButtonFormField<int>(
                          initialValue: digits,
                          decoration: const InputDecoration(labelText: '位数'),
                          items: const [
                            DropdownMenuItem(value: 6, child: Text('6 位')),
                            DropdownMenuItem(value: 8, child: Text('8 位')),
                          ],
                          onChanged: (v) => setStateDlg(() => digits = v ?? 6),
                        ),
                      ),
                    ],
                  ),
                  if (err != null) ...[
                    const SizedBox(height: 10),
                    Text(
                      err!,
                      style: const TextStyle(color: VeylColors.dangerFg, fontSize: 12),
                    ),
                  ],
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () async {
                final raw = secretOrUriCtrl.text.trim();
                if (raw.isEmpty) {
                  setStateDlg(() => err = '请输入密钥或 otpauth:// 链接');
                  return;
                }
                try {
                  final parsed = await widget.controller.parseOtpAuth(raw);
                  final normalized = parsed.map((e) {
                    final m = Map<String, dynamic>.from(e);
                    if (titleCtrl.text.trim().isNotEmpty) {
                      m['title'] = titleCtrl.text.trim();
                    }
                    if (acctCtrl.text.trim().isNotEmpty) {
                      m['account'] = acctCtrl.text.trim();
                    }
                    if (!raw.contains('://')) {
                      m['algorithm'] = algorithm;
                      m['digits'] = digits;
                    }
                    return m;
                  }).toList();
                  await widget.controller.addTotpEntries(normalized);
                  if (ctx.mounted) Navigator.of(ctx).pop();
                } catch (e) {
                  setStateDlg(() => err = e.toString());
                }
              },
              child: const Text('加密保存'),
            ),
          ],
        ),
      ),
    );
    titleCtrl.dispose();
    acctCtrl.dispose();
    secretOrUriCtrl.dispose();
  }

  Future<void> _showExportQr(TotpItemEntry item) async {
    try {
      final uri = await widget.controller.buildOtpAuthUri(item.itemId);
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text('${item.title} · 2FA 转移二维码'),
          content: SizedBox(
            width: 300,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: Colors.white,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: QrImageView(
                    data: uri,
                    version: QrVersions.auto,
                    size: 210,
                    backgroundColor: Colors.white,
                  ),
                ),
                const SizedBox(height: 12),
                Text(
                  '使用任意验证器（或另一台 KuroPass）扫码即可导入该 2FA 密钥',
                  textAlign: TextAlign.center,
                  style: TextStyle(fontSize: 12, color: VeylTheme.mutedOf(ctx)),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () =>
                  widget.controller.copySensitive(uri, label: 'otpauth 链接'),
              child: const Text('复制链接'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('完成'),
            ),
          ],
        ),
      );
    } catch (e) {
      if (mounted) widget.controller.showToast('生成二维码失败: $e');
    }
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final surface = VeylTheme.surfaceOf(context);
    final q = _searchCtrl.text.trim().toLowerCase();

    final list = ctrl.totpItems.where((it) {
      if (q.isEmpty) return true;
      return it.title.toLowerCase().contains(q) ||
          it.username.toLowerCase().contains(q) ||
          (it.issuer ?? '').toLowerCase().contains(q) ||
          (it.account ?? '').toLowerCase().contains(q);
    }).toList();

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 10),
          child: Wrap(
            spacing: 10,
            runSpacing: 10,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 220, maxWidth: 420),
                child: TextField(
                  controller: _searchCtrl,
                  onChanged: (_) => setState(() {}),
                  decoration: const InputDecoration(
                    hintText: '搜索 2FA 服务名称或账号...',
                    prefixIcon: Icon(Icons.search, size: 20),
                  ),
                ),
              ),
              FilledButton.icon(
                onPressed: _scanAndImport,
                icon: const Icon(Icons.qr_code_scanner, size: 18),
                label: const Text('扫码导入 2FA'),
              ),
              OutlinedButton.icon(
                onPressed: _showManualAddDialog,
                icon: const Icon(Icons.add, size: 18),
                label: const Text('手动/粘贴链接'),
              ),
            ],
          ),
        ),
        Expanded(
          child: list.isEmpty
              ? Center(
                  child: SingleChildScrollView(
                    padding: const EdgeInsets.all(24),
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 420),
                      child: Column(
                        children: [
                          Icon(Icons.phonelink_lock_outlined, size: 46, color: muted),
                          const SizedBox(height: 12),
                          Text(
                            '暂无 2FA 两步验证码',
                            style: Theme.of(context)
                                .textTheme
                                .titleMedium
                                ?.copyWith(fontWeight: FontWeight.w700),
                          ),
                          const SizedBox(height: 6),
                          Text(
                            '支持扫标准 otpauth:// 二维码、Google Authenticator 迁移码，或直接从「同步与迁移」导入 Bitwarden 自带的全部 TOTP。',
                            textAlign: TextAlign.center,
                            style: TextStyle(fontSize: 13, color: muted),
                          ),
                        ],
                      ),
                    ),
                  ),
                )
              : ListView.separated(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 20),
                  itemCount: list.length,
                  separatorBuilder: (_, _) => const SizedBox(height: 10),
                  itemBuilder: (context, idx) {
                    final item = list[idx];
                    final formatted = item.code.length == 6
                        ? '${item.code.substring(0, 3)} ${item.code.substring(3)}'
                        : item.code.length == 8
                            ? '${item.code.substring(0, 4)} ${item.code.substring(4)}'
                            : item.code;
                    final expiring = item.remainingSec <= 5;
                    final ringColor = expiring
                        ? VeylTheme.warnFgOf(context)
                        : VeylTheme.accentOf(context);
                    final sub = [
                      if ((item.account ?? '').isNotEmpty)
                        item.account!
                      else if (item.username.isNotEmpty)
                        item.username,
                      if (item.algorithm != 'SHA1' || item.digits != 6)
                        '${item.algorithm} · ${item.digits}位',
                    ].join(' · ');

                    return InkWell(
                      borderRadius: BorderRadius.circular(14),
                      onTap: () => ctrl.copySensitive(
                        item.code,
                        label: '${item.title} 验证码',
                      ),
                      child: Container(
                        padding: const EdgeInsets.all(14),
                        decoration: BoxDecoration(
                          color: surface,
                          borderRadius: BorderRadius.circular(14),
                          border: Border.all(color: border),
                        ),
                        child: Row(
                          children: [
                            Stack(
                              alignment: Alignment.center,
                              children: [
                                SizedBox(
                                  width: 40,
                                  height: 40,
                                  child: CircularProgressIndicator(
                                    value: item.remainingSec / item.period,
                                    strokeWidth: 3.5,
                                    color: ringColor,
                                    backgroundColor: border,
                                  ),
                                ),
                                Text(
                                  '${item.remainingSec}',
                                  style: TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w700,
                                    color: ringColor,
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(width: 14),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    item.title,
                                    style: const TextStyle(
                                      fontWeight: FontWeight.w700,
                                      fontSize: 14.5,
                                    ),
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                  ),
                                  if (sub.isNotEmpty)
                                    Text(
                                      sub,
                                      style: TextStyle(fontSize: 12, color: muted),
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                    ),
                                ],
                              ),
                            ),
                            const SizedBox(width: 8),
                            SelectableText(
                              formatted,
                              style: TextStyle(
                                fontFamily: 'monospace',
                                fontSize: 22,
                                fontWeight: FontWeight.w700,
                                letterSpacing: 1.2,
                                color: expiring ? VeylColors.warnFg : null,
                              ),
                            ),
                            const SizedBox(width: 4),
                            IconButton(
                              tooltip: '显示转移二维码',
                              icon: const Icon(Icons.qr_code_2_outlined, size: 20),
                              onPressed: () => _showExportQr(item),
                            ),
                          ],
                        ),
                      ),
                    );
                  },
                ),
        ),
      ],
    );
  }
}
