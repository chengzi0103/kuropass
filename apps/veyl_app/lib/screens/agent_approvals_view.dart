import 'dart:io';
import 'package:flutter/material.dart';
import '../services/build_features.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';

class AgentApprovalsView extends StatefulWidget {
  const AgentApprovalsView({super.key, required this.controller});

  final VaultController controller;

  @override
  State<AgentApprovalsView> createState() => _AgentApprovalsViewState();
}

class _AgentApprovalsViewState extends State<AgentApprovalsView> {
  late TextEditingController _daemonCtrl;

  @override
  void initState() {
    super.initState();
    _daemonCtrl = TextEditingController(text: widget.controller.daemonUrl);
  }

  @override
  void dispose() {
    _daemonCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final health = ctrl.daemonHealth;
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
                Row(
                  children: [
                    Container(
                      width: 10,
                      height: 10,
                      decoration: BoxDecoration(
                        shape: BoxShape.circle,
                        color: health.online
                            ? VeylColors.successFg
                            : VeylColors.dangerFg,
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        health.online
                            ? (health.isEmbedded
                                ? '内置 MCP & 代理服务在线（随 App 自动运行）'
                                : (health.unlocked
                                    ? '外部 kuropassd 守护进程在线'
                                    : '外部 kuropassd 在线（未解锁）'))
                            : '未检测到本地/局域网 MCP 守护进程',
                        style: const TextStyle(
                          fontWeight: FontWeight.w700,
                          fontSize: 15,
                        ),
                      ),
                    ),
                    OutlinedButton.icon(
                      onPressed: ctrl.refreshDaemon,
                      icon: const Icon(Icons.refresh, size: 17),
                      label: const Text('刷新'),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _daemonCtrl,
                        decoration: const InputDecoration(
                          labelText: 'Daemon URL（手机远程审批可填 Mac 局域网 IP:4789）',
                          hintText: 'http://127.0.0.1:4789',
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    FilledButton(
                      onPressed: () =>
                          ctrl.setDaemonUrl(_daemonCtrl.text.trim()),
                      child: const Text('应用'),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  children: [
                    _StatPill(
                      label: '活动路由',
                      value: '${health.routesCount}',
                    ),
                    _StatPill(
                      label: '待审批',
                      value: '${health.pendingApprovals}',
                    ),
                    _StatPill(
                      label: '已放行请求',
                      value: '${health.totalRequests}',
                    ),
                    _StatPill(
                      label: '拦截外泄',
                      value: '${health.blockedExfils}',
                      danger: health.blockedExfils > 0,
                    ),
                  ],
                ),
                if (ctrl.embeddedDaemonMode == 'external_locked') ...[
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: VeylColors.warnBg,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(
                        color: VeylColors.warnFg.withValues(alpha: 0.3),
                      ),
                    ),
                    child: const Text(
                      '端口已被外部未解锁的 kuropassd 占用；关闭终端里的 kuropassd 后，KuroPass App 将自动接管内置 MCP 服务。',
                      style: TextStyle(fontSize: 12, color: VeylColors.warnFg),
                    ),
                  ),
                ],
                if (ctrl.embeddedDaemonError != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    '内置 MCP 启动提示: ${ctrl.embeddedDaemonError}',
                    style: const TextStyle(fontSize: 12, color: VeylColors.dangerFg),
                  ),
                ],
                if (kEnableEmbeddedDaemon &&
                    !health.online &&
                    (Platform.isMacOS || Platform.isWindows || Platform.isLinux) &&
                    ctrl.status.unlocked) ...[
                  const SizedBox(height: 12),
                  Align(
                    alignment: Alignment.centerLeft,
                    child: FilledButton.icon(
                      onPressed: () => ctrl.ensureEmbeddedDaemonStarted(),
                      icon: const Icon(Icons.play_circle_outline, size: 18),
                      label: const Text('启动内置 MCP 服务'),
                    ),
                  ),
                ],
                if (!health.online) ...[
                  const SizedBox(height: 12),
                  Text(
                    kEnableEmbeddedDaemon
                        ? '桌面端解锁 KuroPass App 即自动启动内置 MCP 服务；手机跨端审批需在桌面终端使用 `kuropassd --lan`'
                        : '终端启动 `kuropassd`（手机跨端需加 `--lan`）即可开启实时守护审批',
                    style: TextStyle(fontSize: 12, color: muted),
                  ),
                ],
              ],
            ),
          ),
          if (ctrl.pendingApprovals.isNotEmpty) ...[
            const SizedBox(height: 14),
            Text(
              '待处理 Agent 审批 (${ctrl.pendingApprovals.length})',
              style: Theme.of(context).textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
            ),
            const SizedBox(height: 8),
            ...ctrl.pendingApprovals.map((ch) => Container(
                  margin: const EdgeInsets.only(bottom: 10),
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: VeylColors.warnBg,
                    borderRadius: BorderRadius.circular(14),
                    border: Border.all(
                      color: VeylColors.warnFg.withValues(alpha: 0.3),
                    ),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          const Icon(
                            Icons.gpp_maybe_outlined,
                            color: VeylColors.warnFg,
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              '${ch.requesterProcess} 请求使用 ${ch.itemTitle}',
                              style: const TextStyle(
                                fontWeight: FontWeight.w700,
                                color: VeylColors.warnFg,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text(
                        '${ch.httpMethod} https://${ch.targetHost}${ch.httpPath}',
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 12.5,
                          color: VeylColors.warnFg,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        '原因: ${ch.reason} · 建议租约 ${ch.suggestedTtlSec}s',
                        style: const TextStyle(
                          fontSize: 12,
                          color: VeylColors.warnFg,
                        ),
                      ),
                      const SizedBox(height: 12),
                      Row(
                        children: [
                          OutlinedButton(
                            onPressed: () =>
                                ctrl.decideApproval(ch.challengeId, false),
                            child: const Text('拒绝'),
                          ),
                          const SizedBox(width: 10),
                          FilledButton(
                            onPressed: () =>
                                ctrl.decideApproval(ch.challengeId, true),
                            child: const Text('批准 5 分钟租约'),
                          ),
                        ],
                      ),
                    ],
                  ),
                )),
          ],
        ],
      ),
    );
  }
}

class _StatPill extends StatelessWidget {
  const _StatPill({
    required this.label,
    required this.value,
    this.danger = false,
  });

  final String label;
  final String value;
  final bool danger;

  @override
  Widget build(BuildContext context) {
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);
    final dangerFg = VeylTheme.dangerFgOf(context);
    final dangerBg = VeylTheme.dangerBgOf(context);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
      decoration: BoxDecoration(
        color: danger ? dangerBg : accentSoft,
        borderRadius: BorderRadius.circular(10),
      ),
      child: Text(
        '$label: $value',
        style: TextStyle(
          fontSize: 12.5,
          fontWeight: FontWeight.w600,
          color: danger ? dangerFg : accent,
        ),
      ),
    );
  }
}
