import 'dart:io';
import 'package:flutter/material.dart';
import '../services/build_features.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import '../widgets/qr_scanner_sheet.dart';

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
    if (Platform.isIOS || Platform.isAndroid) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          widget.controller.discoverLanDevices();
        }
      });
    }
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
    final isDark = VeylTheme.isDark(context);
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final surface = VeylTheme.surfaceOf(context);
    final canvas = isDark ? VeylColors.darkCanvas : VeylColors.lightCanvas;
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);
    final successFg = VeylTheme.successFgOf(context);
    final successBg = VeylTheme.successBgOf(context);
    final warnFg = VeylTheme.warnFgOf(context);
    final warnBg = VeylTheme.warnBgOf(context);
    final dangerFg = VeylTheme.dangerFgOf(context);
    final onSurface = Theme.of(context).colorScheme.onSurface;
    final sameAccountPeers = ctrl.discoveredLanDevices
        .where((d) => d.matchesAccountTag(ctrl.status.accountTag))
        .toList();
    final otherAccountPeers = ctrl.discoveredLanDevices
        .where((d) => !d.matchesAccountTag(ctrl.status.accountTag))
        .toList();

    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (Platform.isIOS || Platform.isAndroid) ...[
            Container(
              margin: const EdgeInsets.only(bottom: 14),
              padding: const EdgeInsets.all(16),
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
                      Icon(Icons.wifi_tethering, size: 19, color: accent),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            const Text(
                              '同局域网电脑（同账号自动匹配）',
                              style: TextStyle(
                                fontWeight: FontWeight.w700,
                                fontSize: 14.5,
                              ),
                            ),
                            if (ctrl.status.emailHint != null ||
                                ctrl.status.email != null)
                              Text(
                                '本机账号: ${ctrl.status.emailHint ?? ctrl.status.email}',
                                style: TextStyle(fontSize: 11.5, color: muted),
                              ),
                          ],
                        ),
                      ),
                      const SizedBox(width: 8),
                      OutlinedButton.icon(
                        key: const Key('discover_lan_devices_btn'),
                        onPressed: ctrl.discoveringLan
                            ? null
                            : () => ctrl.discoverLanDevices(),
                        icon: Icon(
                          ctrl.discoveringLan ? Icons.sync : Icons.radar,
                          size: 16,
                        ),
                        label: Text(ctrl.discoveringLan ? '扫描中' : '扫描'),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  if (sameAccountPeers.isEmpty && otherAccountPeers.isEmpty)
                    Text(
                      ctrl.discoveringLan
                          ? '正在同一 Wi-Fi 下搜索同账号电脑...'
                          : '暂未发现同局域网电脑。确认电脑已打开 KuroPass 且与手机在同一 Wi-Fi，或点下方扫码连接。',
                      style: TextStyle(fontSize: 12, color: muted),
                    ),
                  ...sameAccountPeers.map((dev) {
                    final isSelected = ctrl.daemonUrl.trim() == dev.url;
                    return Container(
                      key: Key('lan_peer_${dev.host}_${dev.port}'),
                      margin: const EdgeInsets.only(top: 8),
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        color: isSelected ? accentSoft : canvas,
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(
                          color: isSelected
                              ? accent.withValues(alpha: 0.45)
                              : border,
                        ),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Icon(
                                dev.unlocked
                                    ? Icons.laptop_mac
                                    : Icons.lock_outline,
                                size: 18,
                                color: dev.unlocked ? successFg : accent,
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  dev.deviceName,
                                  style: TextStyle(
                                    fontWeight: FontWeight.w700,
                                    fontSize: 14,
                                    color: onSurface,
                                  ),
                                ),
                              ),
                              const SizedBox(width: 8),
                              Container(
                                padding: const EdgeInsets.symmetric(
                                    horizontal: 9, vertical: 3),
                                decoration: BoxDecoration(
                                  color: dev.unlocked ? successBg : warnBg,
                                  borderRadius: BorderRadius.circular(99),
                                  border: Border.all(
                                    color: (dev.unlocked ? successFg : warnFg)
                                        .withValues(alpha: 0.28),
                                  ),
                                ),
                                child: Text(
                                  dev.unlocked ? '已解锁' : '已锁定',
                                  style: TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w600,
                                    color: dev.unlocked ? successFg : warnFg,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 5),
                          Text(
                            '同账号 (${dev.emailHint}) · ${dev.host}:${dev.port}',
                            style: TextStyle(
                              fontSize: 11.5,
                              color: muted,
                              fontFamily: 'monospace',
                            ),
                          ),
                          const SizedBox(height: 12),
                          Row(
                            children: [
                              if (!dev.unlocked)
                                FilledButton.icon(
                                  key: Key('lan_unlock_btn_${dev.host}'),
                                  style: FilledButton.styleFrom(
                                    backgroundColor: accent,
                                    foregroundColor: isDark
                                        ? VeylColors.darkCanvas
                                        : Colors.white,
                                    padding: const EdgeInsets.symmetric(
                                        horizontal: 14, vertical: 10),
                                  ),
                                  onPressed: () async {
                                    await ctrl
                                        .initiateAndApproveRemoteUnlock(dev);
                                    if (mounted) {
                                      _daemonCtrl.text = ctrl.daemonUrl;
                                    }
                                  },
                                  icon: const Icon(Icons.face_outlined,
                                      size: 17),
                                  label: const Text('Face ID 隔空解锁电脑'),
                                )
                              else
                                OutlinedButton.icon(
                                  style: isSelected
                                      ? OutlinedButton.styleFrom(
                                          foregroundColor: accent,
                                          backgroundColor: accent.withValues(
                                              alpha: isDark ? 0.14 : 0.08),
                                          side: BorderSide(
                                            color: accent.withValues(
                                                alpha: 0.45),
                                          ),
                                          padding: const EdgeInsets.symmetric(
                                              horizontal: 14, vertical: 10),
                                        )
                                      : OutlinedButton.styleFrom(
                                          padding: const EdgeInsets.symmetric(
                                              horizontal: 14, vertical: 10),
                                        ),
                                  onPressed: () async {
                                    await ctrl.setDaemonUrl(dev.url);
                                    if (mounted) {
                                      _daemonCtrl.text = ctrl.daemonUrl;
                                    }
                                  },
                                  icon: Icon(
                                    isSelected
                                        ? Icons.check_circle_outline
                                        : Icons.link,
                                    size: 16,
                                  ),
                                  label: Text(isSelected ? '当前已连接' : '切换到此电脑'),
                                ),
                            ],
                          ),
                        ],
                      ),
                    );
                  }),
                  if (otherAccountPeers.isNotEmpty) ...[
                    const SizedBox(height: 10),
                    Text(
                      '其他账号设备（不可解锁）',
                      style: TextStyle(
                        fontSize: 11.5,
                        fontWeight: FontWeight.w600,
                        color: muted,
                      ),
                    ),
                    ...otherAccountPeers.map((dev) => Container(
                          margin: const EdgeInsets.only(top: 6),
                          padding: const EdgeInsets.symmetric(
                              horizontal: 10, vertical: 8),
                          decoration: BoxDecoration(
                            color: canvas,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: border),
                          ),
                          child: Row(
                            children: [
                              Icon(Icons.desktop_access_disabled,
                                  size: 16, color: muted),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  '${dev.deviceName} · ${dev.emailHint} (${dev.host})',
                                  style:
                                      TextStyle(fontSize: 12, color: muted),
                                ),
                              ),
                              Text(
                                '账号不同',
                                style: TextStyle(fontSize: 11, color: muted),
                              ),
                            ],
                          ),
                        )),
                  ],
                ],
              ),
            ),
          ],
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
                        color: health.online ? successFg : dangerFg,
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        health.online
                            ? (health.isEmbedded
                                ? '内置 MCP & 代理服务在线'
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
                    const SizedBox(width: 8),
                    OutlinedButton.icon(
                      onPressed: ctrl.refreshDaemon,
                      icon: const Icon(Icons.refresh, size: 17),
                      label: const Text('刷新'),
                    ),
                  ],
                ),
                if (Platform.isIOS || Platform.isAndroid) ...[
                  const SizedBox(height: 10),
                  FilledButton.tonalIcon(
                    key: const Key('scan_lan_unlock_qr_btn'),
                    onPressed: () async {
                      final scanned = await showQrScannerSheet(
                        context,
                        ctrl,
                        title: '扫码解锁同局域网电脑',
                        hint: '扫描电脑锁屏页的 KuroPass 局域网解锁二维码',
                      );
                      if (scanned != null && scanned.trim().isNotEmpty) {
                        await ctrl.handleLanUnlockQrUri(scanned);
                        if (mounted) {
                          _daemonCtrl.text = ctrl.daemonUrl;
                        }
                      }
                    },
                    icon: const Icon(Icons.qr_code_scanner, size: 18),
                    label: const Text('扫码连接 / Face ID 解锁电脑'),
                  ),
                ],
                if (kEnableEmbeddedDaemon &&
                    (Platform.isMacOS || Platform.isWindows || Platform.isLinux)) ...[
                  const SizedBox(height: 8),
                  SwitchListTile(
                    key: const Key('enable_lan_daemon_switch'),
                    contentPadding: EdgeInsets.zero,
                    dense: true,
                    title: const Text(
                      '允许同局域网手机连接 (0.0.0.0:4789)',
                      style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                    ),
                    subtitle: Text(
                      ctrl.enableLanDaemon
                          ? '已开启（本地代理/MCP 严格限制 127.0.0.1；局域网仅开放同账号自动发现、审批与 E2EE 远程解锁）'
                          : '仅限本机 127.0.0.1 访问，关闭后手机无法发现或隔空解锁本机',
                      style: TextStyle(fontSize: 11.5, color: muted),
                    ),
                    value: ctrl.enableLanDaemon,
                    onChanged: (v) => ctrl.setEnableLanDaemon(v),
                  ),
                ],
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
                    FilledButton.tonal(
                      style: FilledButton.styleFrom(
                        side: BorderSide(
                          color: accent.withValues(alpha: 0.3),
                        ),
                      ),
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
                    if (ctrl.pendingUnlockChallenges.isNotEmpty)
                      _StatPill(
                        label: '待解锁电脑',
                        value: '${ctrl.pendingUnlockChallenges.length}',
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
                      color: warnBg,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(
                        color: warnFg.withValues(alpha: 0.3),
                      ),
                    ),
                    child: Text(
                      '端口已被外部未解锁的 kuropassd 占用；关闭终端里的 kuropassd 后，KuroPass App 将自动接管内置 MCP 服务。',
                      style: TextStyle(fontSize: 12, color: warnFg),
                    ),
                  ),
                ],
                if (ctrl.embeddedDaemonError != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    '内置 MCP 启动提示: ${ctrl.embeddedDaemonError}',
                    style: TextStyle(fontSize: 12, color: dangerFg),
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
          if (ctrl.pendingUnlockChallenges.isNotEmpty) ...[
            const SizedBox(height: 14),
            Text(
              '电脑请求远程解锁 (${ctrl.pendingUnlockChallenges.length})',
              style: Theme.of(context).textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
            ),
            const SizedBox(height: 8),
            ...ctrl.pendingUnlockChallenges.map((ch) => Container(
                  key: Key('remote_unlock_card_${ch.challengeId}'),
                  margin: const EdgeInsets.only(bottom: 10),
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: accentSoft,
                    borderRadius: BorderRadius.circular(14),
                    border: Border.all(
                      color: accent.withValues(alpha: 0.4),
                    ),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Icon(
                            Icons.phonelink_lock_outlined,
                            color: accent,
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              '${ch.requesterName} 请求使用本机远程解锁',
                              style: TextStyle(
                                fontWeight: FontWeight.w700,
                                color: accent,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text(
                        '账号: ${ch.email}',
                        style: TextStyle(fontSize: 12.5, color: muted),
                      ),
                      const SizedBox(height: 8),
                      Container(
                        padding: const EdgeInsets.symmetric(
                            horizontal: 12, vertical: 8),
                        decoration: BoxDecoration(
                          color: canvas,
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: border),
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Text(
                              '安全核对码: ',
                              style: TextStyle(fontSize: 12.5, color: muted),
                            ),
                            Text(
                              ch.verificationCode,
                              style: TextStyle(
                                fontFamily: 'monospace',
                                fontWeight: FontWeight.w800,
                                fontSize: 18,
                                letterSpacing: 1.5,
                                color: accent,
                              ),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(height: 12),
                      Row(
                        children: [
                          OutlinedButton(
                            onPressed: () => ctrl.decideRemoteUnlock(ch, false),
                            child: const Text('拒绝'),
                          ),
                          const SizedBox(width: 10),
                          FilledButton.icon(
                            key: Key('approve_remote_unlock_${ch.challengeId}'),
                            style: FilledButton.styleFrom(
                              backgroundColor: accent,
                              foregroundColor: isDark
                                  ? VeylColors.darkCanvas
                                  : Colors.white,
                            ),
                            onPressed: () => ctrl.decideRemoteUnlock(ch, true),
                            icon: const Icon(Icons.verified_user_outlined,
                                size: 18),
                            label: const Text('验证并批准解锁电脑'),
                          ),
                        ],
                      ),
                    ],
                  ),
                )),
          ],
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
                    color: warnBg,
                    borderRadius: BorderRadius.circular(14),
                    border: Border.all(
                      color: warnFg.withValues(alpha: 0.35),
                    ),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Icon(
                            Icons.gpp_maybe_outlined,
                            color: warnFg,
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              '${ch.requesterProcess} 请求使用 ${ch.itemTitle}',
                              style: TextStyle(
                                fontWeight: FontWeight.w700,
                                color: warnFg,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text(
                        '${ch.httpMethod} https://${ch.targetHost}${ch.httpPath}',
                        style: TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 12.5,
                          color: warnFg,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        '原因: ${ch.reason} · 建议租约 ${ch.suggestedTtlSec}s',
                        style: TextStyle(
                          fontSize: 12,
                          color: warnFg,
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
