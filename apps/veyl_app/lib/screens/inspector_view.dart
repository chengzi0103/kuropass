import 'package:flutter/material.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';

class InspectorView extends StatefulWidget {
  const InspectorView({super.key, required this.controller});

  final VaultController controller;

  @override
  State<InspectorView> createState() => _InspectorViewState();
}

class _InspectorViewState extends State<InspectorView> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      widget.controller.refreshInspectorAndDrafts();
    });
  }

  String _formatTs(int ts) {
    if (ts <= 0) return '-';
    final dt = DateTime.fromMillisecondsSinceEpoch(ts * 1000).toLocal();
    String p2(int n) => n.toString().padLeft(2, '0');
    return '${dt.month}/${dt.day} ${p2(dt.hour)}:${p2(dt.minute)}:${p2(dt.second)}';
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final surface = VeylTheme.surfaceOf(context);

    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Container(
            padding: const EdgeInsets.all(18),
            decoration: BoxDecoration(
              color: surface,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: border),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  alignment: WrapAlignment.spaceBetween,
                  children: [
                    Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'SHA-256 防篡改审计哈希链',
                          style: Theme.of(context)
                              .textTheme
                              .titleMedium
                              ?.copyWith(fontWeight: FontWeight.w700),
                        ),
                        Text(
                          '每条增删、导入、策略判定与外泄拦截均级联签名不可篡改',
                          style: TextStyle(fontSize: 12, color: muted),
                        ),
                      ],
                    ),
                    Wrap(
                      spacing: 8,
                      children: [
                        OutlinedButton.icon(
                          onPressed: ctrl.refreshInspectorAndDrafts,
                          icon: const Icon(Icons.refresh, size: 17),
                          label: const Text('刷新'),
                        ),
                        FilledButton.icon(
                          onPressed: ctrl.verifyAuditChain,
                          icon: const Icon(Icons.verified_outlined, size: 17),
                          label: const Text('校验哈希链'),
                        ),
                      ],
                    ),
                  ],
                ),
                if (ctrl.auditValid != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: ctrl.auditValid == true
                          ? VeylColors.successBg
                          : VeylColors.dangerBg,
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Text(
                      ctrl.auditValid == true
                          ? '审计链校验通过：共 ${ctrl.auditVerifiedCount ?? 0} 条记录完整性 100% 完好'
                          : '审计链校验异常！',
                      style: TextStyle(
                        fontWeight: FontWeight.w600,
                        color: ctrl.auditValid == true
                            ? VeylColors.successFg
                            : VeylColors.dangerFg,
                      ),
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                if (ctrl.auditEntries.isEmpty)
                  Text('暂无审计记录', style: TextStyle(color: muted))
                else
                  ...ctrl.auditEntries.take(20).map((a) {
                    final isDeny = a.eventType.contains('deny') ||
                        a.eventType.contains('exfil');
                    return Container(
                      margin: const EdgeInsets.only(bottom: 8),
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: border),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Flexible(
                                child: Container(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 8,
                                    vertical: 4,
                                  ),
                                  decoration: BoxDecoration(
                                    color: isDeny
                                        ? VeylColors.dangerBg
                                        : VeylColors.cobaltSoft,
                                    borderRadius: BorderRadius.circular(6),
                                  ),
                                  child: Text(
                                    '#${a.seq} ${a.eventType}',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontFamily: 'monospace',
                                      fontSize: 11.5,
                                      fontWeight: FontWeight.w700,
                                      color: isDeny
                                          ? VeylColors.dangerFg
                                          : VeylColors.cobalt,
                                    ),
                                  ),
                                ),
                              ),
                              const SizedBox(width: 8),
                              Text(
                                _formatTs(a.ts),
                                style: TextStyle(fontSize: 11, color: muted),
                              ),
                            ],
                          ),
                          const SizedBox(height: 6),
                          Text(
                            [
                              a.actor,
                              if (a.httpMethod != null) a.httpMethod!,
                              if (a.targetHost != null) a.targetHost!,
                              if (a.httpPath != null) a.httpPath!,
                            ].join(' · '),
                            style: const TextStyle(fontSize: 12.5),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          if (a.detailJson != '{}' && a.detailJson.isNotEmpty)
                            Text(
                              a.detailJson,
                              style: TextStyle(
                                fontSize: 11,
                                color: muted,
                                fontFamily: 'monospace',
                              ),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                            ),
                        ],
                      ),
                    );
                  }),
              ],
            ),
          ),
          const SizedBox(height: 14),
          Container(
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
                  '零明文 SQLite 密文底层透视 (Raw Ciphertext Blobs)',
                  style: Theme.of(context).textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 4),
                Text(
                  '直接读取数据库磁盘 `items` 表原始列，确认标题、密码、Host 白名单、Repo 绑定均以 XChaCha20-Poly1305 密文落盘',
                  style: TextStyle(fontSize: 12, color: muted),
                ),
                const SizedBox(height: 12),
                if (ctrl.rawBlobs.isEmpty)
                  Text('当前数据库暂无密文块', style: TextStyle(color: muted))
                else
                  ...ctrl.rawBlobs.map((b) => Container(
                        margin: const EdgeInsets.only(bottom: 8),
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: border),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'item: ${b.itemId} · rev ${b.revision} · ${b.ciphertextBytes} bytes',
                              style: const TextStyle(
                                fontWeight: FontWeight.w600,
                                fontSize: 12.5,
                              ),
                            ),
                            const SizedBox(height: 4),
                            SelectableText(
                              'nonce(24B): ${b.nonceHex}\nciphertext: ${b.ciphertextPrefixHex}...',
                              style: TextStyle(
                                fontFamily: 'monospace',
                                fontSize: 11.5,
                                color: muted,
                              ),
                            ),
                          ],
                        ),
                      )),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
