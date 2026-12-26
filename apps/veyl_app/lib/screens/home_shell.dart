import 'package:flutter/material.dart';
import '../services/build_features.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import '../widgets/accept_share_sheet.dart';
import 'agent_approvals_view.dart';
import 'authenticator_view.dart';
import 'sync_migration_view.dart';
import 'tools_view.dart';
import 'vault_view.dart';

class HomeShell extends StatefulWidget {
  const HomeShell({
    super.key,
    required this.controller,
    required this.themeMode,
    required this.onToggleTheme,
  });

  final VaultController controller;
  final ThemeMode themeMode;
  final VoidCallback onToggleTheme;

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _index = 0;
  bool _showingDeepLinkSheet = false;

  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_checkPendingDeepLink);
    WidgetsBinding.instance.addPostFrameCallback((_) => _checkPendingDeepLink());
  }

  @override
  void didUpdateWidget(covariant HomeShell oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller) {
      oldWidget.controller.removeListener(_checkPendingDeepLink);
      widget.controller.addListener(_checkPendingDeepLink);
      WidgetsBinding.instance.addPostFrameCallback((_) => _checkPendingDeepLink());
    }
  }

  @override
  void dispose() {
    widget.controller.removeListener(_checkPendingDeepLink);
    super.dispose();
  }

  void _checkPendingDeepLink() {
    if (!mounted ||
        _showingDeepLinkSheet ||
        !widget.controller.status.unlocked ||
        widget.controller.pendingShareInput == null) {
      return;
    }
    final pending = widget.controller.consumePendingShareInput();
    if (pending == null || pending.isEmpty) return;
    _showingDeepLinkSheet = true;
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      try {
        if (!mounted) return;
        await showAcceptShareSheet(
          context,
          widget.controller,
          initialInput: pending,
        );
      } finally {
        _showingDeepLinkSheet = false;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final width = MediaQuery.of(context).size.width;
    final useRail = width >= 860;
    final pendingCount =
        ctrl.pendingApprovals.length + ctrl.pendingUnlockChallenges.length;
    final border = VeylTheme.borderOf(context);
    final surface = VeylTheme.surfaceOf(context);
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);
    final successFg = VeylTheme.successFgOf(context);
    final successBg = VeylTheme.successBgOf(context);

    final pages = [
      VaultView(controller: ctrl),
      AuthenticatorView(controller: ctrl),
      SyncMigrationView(controller: ctrl),
      AgentApprovalsView(controller: ctrl),
      ToolsView(controller: ctrl),
    ];

    final navDestinations = [
      (Icons.vpn_key_outlined, Icons.vpn_key, '凭证库'),
      (Icons.phonelink_lock_outlined, Icons.phonelink_lock, '2FA'),
      (Icons.sync_outlined, Icons.sync, '同步与迁移'),
      (Icons.gpp_good_outlined, Icons.gpp_good, 'Agent 审批'),
      (Icons.settings_outlined, Icons.settings, '设置'),
    ];

    final themeIcon = themeModeIcon(widget.themeMode);

    return Scaffold(
      appBar: AppBar(
        titleSpacing: 12,
        title: Row(
          children: [
            Icon(Icons.shield_outlined, color: accent, size: 20),
            const SizedBox(width: 6),
            const Flexible(
              child: Text(
                'KuroPass',
                style: TextStyle(fontWeight: FontWeight.w700, fontSize: 18),
                overflow: TextOverflow.ellipsis,
              ),
            ),
            const SizedBox(width: 8),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
              decoration: BoxDecoration(
                color: ctrl.daemonHealth.online ? successBg : accentSoft,
                borderRadius: BorderRadius.circular(99),
              ),
              child: Text(
                ctrl.daemonHealth.online
                    ? (ctrl.daemonHealth.isEmbedded ? '内置 MCP 在线' : '守护在线')
                    : '已解锁',
                style: TextStyle(
                  fontSize: 11,
                  fontWeight: FontWeight.w600,
                  color: ctrl.daemonHealth.online ? successFg : accent,
                ),
              ),
            ),
            if (width >= 520 && (ctrl.syncStatus.relayUrl?.isNotEmpty ?? false)) ...[
              const SizedBox(width: 6),
              InkWell(
                borderRadius: BorderRadius.circular(99),
                onTap: ctrl.syncing ? null : () => ctrl.syncNow(),
                child: Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: accentSoft,
                    borderRadius: BorderRadius.circular(99),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(
                        ctrl.syncing ? Icons.sync : Icons.cloud_done_outlined,
                        size: 12,
                        color: accent,
                      ),
                      const SizedBox(width: 4),
                      Text(
                        ctrl.syncing ? '同步中...' : '云端同步',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w600,
                          color: accent,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ],
        ),
        actions: [
          if (width < 520 && (ctrl.syncStatus.relayUrl?.isNotEmpty ?? false))
            IconButton(
              tooltip: ctrl.syncing ? '同步中...' : '后台自动同步已开启（点击刷新）',
              onPressed: ctrl.syncing ? null : () => ctrl.syncNow(),
              icon: Icon(
                ctrl.syncing ? Icons.sync : Icons.cloud_done_outlined,
                size: 20,
              ),
            ),
          IconButton(
            tooltip: '切换亮色/暗色主题',
            onPressed: widget.onToggleTheme,
            icon: Icon(themeIcon, size: 20),
          ),
          IconButton(
            tooltip: '锁定保险库',
            onPressed: ctrl.lock,
            icon: const Icon(Icons.lock_outline, size: 20),
          ),
          const SizedBox(width: 6),
        ],
        bottom: PreferredSize(
          preferredSize: const Size.fromHeight(1),
          child: Divider(height: 1, color: border),
        ),
      ),
      body: Stack(
        children: [
          Row(
            children: [
              if (useRail)
                Container(
                  decoration: BoxDecoration(
                    color: surface,
                    border: Border(right: BorderSide(color: border)),
                  ),
                  child: NavigationRail(
                    selectedIndex: _index,
                    extended: width >= 1120,
                    backgroundColor: surface,
                    onDestinationSelected: (i) => setState(() => _index = i),
                    destinations: navDestinations.asMap().entries.map((e) {
                      final i = e.key;
                      final d = e.value;
                      return NavigationRailDestination(
                        icon: i == 3 && pendingCount > 0
                            ? Badge(
                                label: Text('$pendingCount'),
                                child: Icon(d.$1),
                              )
                            : Icon(d.$1),
                        selectedIcon: Icon(d.$2),
                        label: Text(d.$3),
                      );
                    }).toList(),
                  ),
                ),
              Expanded(
                child: Column(
                  children: [
                    if (ctrl.newlyCreatedRecoveryCode != null)
                      Container(
                        width: double.infinity,
                        margin: const EdgeInsets.fromLTRB(12, 10, 12, 4),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 14,
                          vertical: 10,
                        ),
                        decoration: BoxDecoration(
                          color: VeylTheme.accentSoftOf(context),
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(
                            color: VeylTheme.accentOf(context)
                                .withValues(alpha: 0.35),
                          ),
                        ),
                        child: Wrap(
                          spacing: 10,
                          runSpacing: 6,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Icon(
                              Icons.health_and_safety_outlined,
                              color: VeylTheme.accentOf(context),
                              size: 18,
                            ),
                            Text(
                              '离线恢复码（忘密可无损找回）:',
                              style: TextStyle(
                                fontSize: 12.5,
                                fontWeight: FontWeight.w700,
                                color: VeylTheme.accentOf(context),
                              ),
                            ),
                            SelectableText(
                              ctrl.newlyCreatedRecoveryCode!,
                              style: const TextStyle(
                                fontFamily: 'monospace',
                                fontSize: 12.5,
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                            TextButton(
                              key: const Key('banner_copy_recovery_btn'),
                              onPressed: () => ctrl.copySensitive(
                                ctrl.newlyCreatedRecoveryCode!,
                                label: '离线恢复码',
                              ),
                              child: const Text('复制恢复码'),
                            ),
                            FilledButton.tonal(
                              key: const Key('banner_dismiss_recovery_btn'),
                              onPressed: ctrl.dismissNewRecoveryCodeBanner,
                              child: const Text('我已妥善保存'),
                            ),
                          ],
                        ),
                      ),
                    if (kEnableSelfUpdate && ctrl.hasAvailableUpdate)
                      Container(
                        key: const Key('update_available_banner'),
                        width: double.infinity,
                        margin: const EdgeInsets.fromLTRB(12, 8, 12, 4),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 14,
                          vertical: 10,
                        ),
                        decoration: BoxDecoration(
                          color: VeylTheme.accentSoftOf(context),
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(
                            color: VeylTheme.accentOf(context)
                                .withValues(alpha: 0.35),
                          ),
                        ),
                        child: Row(
                          children: [
                            Icon(
                              Icons.system_update_alt_outlined,
                              color: VeylTheme.accentOf(context),
                              size: 18,
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    '发现新版本 v${ctrl.updateInfo!.latestVersion}（当前 v${ctrl.currentAppVersion}）',
                                    style: TextStyle(
                                      fontSize: 12.5,
                                      fontWeight: FontWeight.w700,
                                      color: VeylTheme.accentOf(context),
                                    ),
                                  ),
                                  if (ctrl.updateInfo!.notes?.isNotEmpty == true)
                                    Text(
                                      ctrl.updateInfo!.notes!,
                                      maxLines: 2,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontSize: 11.5,
                                        color: VeylTheme.mutedOf(context),
                                      ),
                                    ),
                                ],
                              ),
                            ),
                            TextButton(
                              key: const Key('update_banner_copy_btn'),
                              onPressed: () => ctrl.copyPublicText(
                                ctrl.updateInfo!.downloadUrl,
                                label: '新版下载链接',
                              ),
                              child: const Text('复制下载链接'),
                            ),
                            TextButton(
                              key: const Key('update_banner_dismiss_btn'),
                              onPressed: ctrl.dismissUpdateBanner,
                              child: const Text('稍后提醒'),
                            ),
                          ],
                        ),
                      ),
                    Expanded(child: IndexedStack(index: _index, children: pages)),
                  ],
                ),
              ),
            ],
          ),
          if (ctrl.toastMessage != null)
            Positioned(
              left: 16,
              right: 16,
              bottom: 16,
              child: Center(
                child: Material(
                  elevation: 3,
                  borderRadius: BorderRadius.circular(12),
                  color: Theme.of(context).colorScheme.inverseSurface,
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 16,
                      vertical: 10,
                    ),
                    child: Text(
                      ctrl.toastMessage!,
                      style: TextStyle(
                        color: Theme.of(context).colorScheme.onInverseSurface,
                        fontSize: 13,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                  ),
                ),
              ),
            ),
        ],
      ),
      bottomNavigationBar: useRail
          ? null
          : NavigationBar(
              selectedIndex: _index,
              onDestinationSelected: (i) => setState(() => _index = i),
              destinations: navDestinations.asMap().entries.map((e) {
                final i = e.key;
                final d = e.value;
                return NavigationDestination(
                  icon: i == 3 && pendingCount > 0
                      ? Badge(
                          label: Text('$pendingCount'),
                          child: Icon(d.$1),
                        )
                      : Icon(d.$1),
                  selectedIcon: Icon(d.$2),
                  label: d.$3,
                );
              }).toList(),
            ),
    );
  }

  IconData themeModeIcon(ThemeMode mode) {
    return switch (mode) {
      ThemeMode.dark => Icons.light_mode_outlined,
      ThemeMode.light => Icons.dark_mode_outlined,
      ThemeMode.system => Icons.brightness_auto_outlined,
    };
  }
}
