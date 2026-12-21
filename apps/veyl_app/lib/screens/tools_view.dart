import 'package:flutter/material.dart';
import '../services/biometric_auth_service.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import '../widgets/change_password_sheet.dart';
import '../widgets/reset_account_sheet.dart';

class ToolsView extends StatefulWidget {
  const ToolsView({super.key, required this.controller});

  final VaultController controller;

  @override
  State<ToolsView> createState() => _ToolsViewState();
}

class _ToolsViewState extends State<ToolsView> {
  double _length = 22;
  bool _symbols = true;
  final _domainCtrl = TextEditingController(text: 'github.com');
  String? _generated;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      widget.controller.refreshInspectorAndDrafts();
    });
  }

  @override
  void dispose() {
    _domainCtrl.dispose();
    super.dispose();
  }

  Future<void> _generate() async {
    final pw = await widget.controller.generatePassword(
      length: _length.round(),
      symbols: _symbols,
      domain: _domainCtrl.text.trim().isEmpty
          ? 'manual'
          : _domainCtrl.text.trim(),
    );
    if (mounted) {
      setState(() => _generated = pw);
    }
  }

  Future<void> _setupAndShowRecoveryCode(VaultController ctrl) async {
    final code = await ctrl.setupRecoveryCode();
    if (!mounted || code == null) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('离线恢复码已生成 · 请立即妥善保存'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              '忘记主密码且没有生物识别设备时，仅需这串恢复码即可无损解密全部凭证并重设主密码（常规改密不会让它失效）：',
              style: TextStyle(fontSize: 12.5),
            ),
            const SizedBox(height: 12),
            SelectableText(
              code,
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 13.5,
                fontWeight: FontWeight.w700,
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => ctrl.copySensitive(code, label: '离线恢复码'),
            child: const Text('复制恢复码'),
          ),
          FilledButton(
            onPressed: () {
              ctrl.dismissNewRecoveryCodeBanner();
              Navigator.of(ctx).pop();
            },
            child: const Text('我已妥善备份'),
          ),
        ],
      ),
    );
  }

  Future<void> _showPasswordHintDialog(VaultController ctrl) async {
    await showDialog<void>(
      context: context,
      builder: (_) => _PasswordHintDialog(controller: ctrl),
    );
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final surface = VeylTheme.surfaceOf(context);

    const mcpSnippet = '''{
  "mcpServers": {
    "kuropass": {
      "command": "kuropass",
      "args": ["mcp"]
    }
  }
}''';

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
                Text(
                  '账户与主密码安全',
                  style: Theme.of(context).textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 4),
                Text(
                  '当前账号: ${ctrl.status.email ?? ctrl.syncStatus.email ?? "-"}',
                  style: TextStyle(fontSize: 12.5, color: muted),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    Chip(
                      avatar: Icon(
                        ctrl.syncStatus.relayUrl?.isNotEmpty == true
                            ? Icons.cloud_done_outlined
                            : Icons.devices_outlined,
                        size: 16,
                      ),
                      label: Text(
                        ctrl.syncStatus.relayUrl?.isNotEmpty == true
                            ? '云端同步: ${ctrl.syncStatus.relayUrl}'
                            : '仅本地保险库',
                        style: const TextStyle(fontSize: 12),
                      ),
                    ),
                    Chip(
                      avatar: Icon(
                        ctrl.status.hasRecoveryCode
                            ? Icons.health_and_safety_outlined
                            : Icons.warning_amber_rounded,
                        size: 16,
                      ),
                      label: Text(
                        ctrl.status.hasRecoveryCode
                            ? '离线恢复码: 已配置 (忘密可救)'
                            : '离线恢复码: 未配置',
                        style: const TextStyle(fontSize: 12),
                      ),
                    ),
                    if (ctrl.status.passwordHint?.isNotEmpty == true)
                      Chip(
                        avatar: const Icon(Icons.lightbulb_outline, size: 16),
                        label: Text(
                          '密码提示: ${ctrl.status.passwordHint}',
                          style: const TextStyle(fontSize: 12),
                        ),
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                SwitchListTile(
                  key: const Key('biometric_unlock_switch'),
                  contentPadding: EdgeInsets.zero,
                  secondary: Icon(
                    ctrl.biometricCapability.kind == BiometricKind.faceId
                        ? Icons.face_outlined
                        : Icons.fingerprint,
                    color: VeylColors.cobalt,
                  ),
                  title: const Text(
                    '生物识别快速登录（iPhone Face ID / Mac Touch ID）',
                    style: TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600),
                  ),
                  subtitle: Text(
                    !ctrl.biometricCapability.supported
                        ? '当前设备环境未检测到已录入的 Face ID 或 Touch ID（支持 iPhone 真机 / 带指纹传感器 Mac）'
                        : (ctrl.biometricEnabled
                            ? '已开启 ${ctrl.biometricCapability.displayLabel}：解锁时自动触发，主密码不落盘'
                            : '点击开启 ${ctrl.biometricCapability.displayLabel} 一键解锁本机保险库'),
                    style: TextStyle(fontSize: 12, color: muted),
                  ),
                  value: ctrl.biometricEnabled,
                  onChanged: !ctrl.biometricCapability.supported || ctrl.busy
                      ? null
                      : (v) async {
                          if (v) {
                            await ctrl.enableBiometricUnlock();
                          } else {
                            await ctrl.disableBiometricUnlock();
                          }
                        },
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  children: [
                    FilledButton.tonalIcon(
                      key: const Key('open_change_password_btn'),
                      onPressed: () => showChangePasswordSheet(context, ctrl),
                      icon: const Icon(Icons.lock_reset_outlined, size: 17),
                      label: Text(
                        ctrl.canUseBiometricUnlock
                            ? '修改 / 生物识别重设主密码'
                            : '修改主密码',
                      ),
                    ),
                    OutlinedButton.icon(
                      key: const Key('setup_recovery_code_btn'),
                      onPressed: ctrl.busy
                          ? null
                          : () => _setupAndShowRecoveryCode(ctrl),
                      icon: const Icon(
                        Icons.health_and_safety_outlined,
                        size: 17,
                      ),
                      label: const Text('生成 / 轮换离线恢复码 (KPR1)'),
                    ),
                    OutlinedButton.icon(
                      key: const Key('edit_password_hint_btn'),
                      onPressed: ctrl.busy
                          ? null
                          : () => _showPasswordHintDialog(ctrl),
                      icon: const Icon(Icons.lightbulb_outline, size: 17),
                      label: const Text('设置密码提示词'),
                    ),
                    OutlinedButton.icon(
                      key: const Key('copy_emergency_kit_btn'),
                      onPressed: () => ctrl.copySensitive(
                        ctrl.buildEmergencyKitText(),
                        label: '账户恢复信息',
                      ),
                      icon: const Icon(
                        Icons.medical_information_outlined,
                        size: 17,
                      ),
                      label: const Text('复制账户恢复信息'),
                    ),
                    OutlinedButton.icon(
                      key: const Key('open_reset_account_btn'),
                      onPressed: () => showResetAccountSheet(
                        context,
                        ctrl,
                        initialEmail: ctrl.status.email,
                        initialRelayUrl: ctrl.syncStatus.relayUrl,
                        hasLocalVault: true,
                      ),
                      icon: const Icon(Icons.restart_alt, size: 17),
                      label: const Text('忘记密码 / 注销删除账号 (Delete Account)'),
                    ),
                  ],
                ),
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
                  '加密随机密码生成器（防未保存丢失草稿库）',
                  style: Theme.of(context).textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 4),
                Text(
                  '每次生成自动加密写入本机 `generator_drafts` 历史，解决传统密码库忘记点击保存导致账号锁死痛点',
                  style: TextStyle(fontSize: 12, color: muted),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _domainCtrl,
                  decoration: const InputDecoration(
                    labelText: '用途 / 网站域名标签',
                    hintText: 'github.com',
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Text('长度: ${_length.round()} 位'),
                    Expanded(
                      child: Slider(
                        value: _length,
                        min: 10,
                        max: 48,
                        divisions: 38,
                        onChanged: (v) => setState(() => _length = v),
                      ),
                    ),
                    Switch(
                      value: _symbols,
                      onChanged: (v) => setState(() => _symbols = v),
                    ),
                    const Text('符号'),
                  ],
                ),
                Align(
                  alignment: Alignment.centerLeft,
                  child: FilledButton.icon(
                    onPressed: _generate,
                    icon: const Icon(Icons.casino_outlined, size: 18),
                    label: const Text('生成密码并存为安全草稿'),
                  ),
                ),
                if (_generated != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: VeylColors.cobaltSoft,
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Row(
                      children: [
                        Expanded(
                          child: SelectableText(
                            _generated!,
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 15,
                              fontWeight: FontWeight.w700,
                              color: VeylColors.cobalt,
                            ),
                          ),
                        ),
                        IconButton(
                          onPressed: () => ctrl.copySensitive(
                            _generated!,
                            label: '生成密码',
                          ),
                          icon: const Icon(
                            Icons.copy,
                            size: 18,
                            color: VeylColors.cobalt,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
                if (ctrl.drafts.isNotEmpty) ...[
                  const Divider(height: 24),
                  Text(
                    '最近加密草稿 (${ctrl.drafts.length})',
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 8),
                  ...ctrl.drafts.take(6).map((d) => ListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        leading: const Icon(Icons.history, size: 18),
                        title: Text('${d.domain} · ${d.sourceDevice}'),
                        subtitle: const Text('•••••••••••• (已加密)'),
                        trailing: IconButton(
                          icon: const Icon(Icons.copy, size: 18),
                          onPressed: () => ctrl.copySensitive(
                            d.generatedPassword,
                            label: '草稿密码',
                          ),
                        ),
                      )),
                ],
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
                  'AI Agent MCP 零明文接入',
                  style: Theme.of(context).textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 4),
                Text(
                  '将下列配置添加到 Claude Code / Cursor MCP 配置即可直接提供 `kuropass` (`veyl_http_request` 等 4 个零明文工具)',
                  style: TextStyle(fontSize: 12, color: muted),
                ),
                const SizedBox(height: 10),
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: border),
                  ),
                  child: SelectableText(
                    mcpSnippet,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 12.5,
                    ),
                  ),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  children: [
                    OutlinedButton.icon(
                      onPressed: () =>
                          ctrl.copySensitive(mcpSnippet, label: 'MCP 配置'),
                      icon: const Icon(Icons.copy, size: 17),
                      label: const Text('复制 MCP JSON'),
                    ),
                    OutlinedButton.icon(
                      onPressed: ctrl.lock,
                      icon: const Icon(Icons.lock_outline, size: 17),
                      label: const Text('立即锁定保险库'),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Text(
                  '本地数据库: ${ctrl.status.dbPath}',
                  style: TextStyle(fontSize: 11.5, color: muted),
                ),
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
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        '版本与客户端更新',
                        style: Theme.of(context).textTheme.titleMedium?.copyWith(
                              fontWeight: FontWeight.w700,
                            ),
                      ),
                    ),
                    Chip(
                      label: Text(
                        ctrl.isAppStoreBuild || ctrl.updateInfo == null
                            ? '当前 v${ctrl.currentAppVersion}'
                            : (ctrl.updateInfo!.hasUpdate
                                ? '可更新 v${ctrl.updateInfo!.latestVersion}'
                                : '已是最新 v${ctrl.currentAppVersion}'),
                        style: const TextStyle(fontSize: 12),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                if (ctrl.isAppStoreBuild)
                  Text(
                    '通过 App Store 自动接收安全更新（Updates are delivered via the App Store）。',
                    key: const Key('app_store_updates_note'),
                    style: TextStyle(fontSize: 12, color: muted),
                  )
                else ...[
                  Text(
                    '所有桌面、移动端、Chrome 扩展与 CLI 更新均通过 SHA-256 校验清单分发；CLI 可直接运行 `kuropass update` 原地原子升级。',
                    style: TextStyle(fontSize: 12, color: muted),
                  ),
                  if (ctrl.updateInfo != null) ...[
                    const SizedBox(height: 10),
                    if (ctrl.updateInfo!.notes?.isNotEmpty == true)
                      Text(
                        ctrl.updateInfo!.notes!,
                        style: const TextStyle(fontSize: 12.5),
                      ),
                    if (ctrl.updateInfo!.sha256?.isNotEmpty == true) ...[
                      const SizedBox(height: 6),
                      SelectableText(
                        'SHA-256: ${ctrl.updateInfo!.sha256}',
                        style: TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 11.5,
                          color: muted,
                        ),
                      ),
                    ],
                  ],
                  if (ctrl.updateError != null) ...[
                    const SizedBox(height: 8),
                    Text(
                      ctrl.updateError!,
                      style: const TextStyle(
                        fontSize: 12,
                        color: VeylColors.dangerFg,
                      ),
                    ),
                  ],
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 10,
                    runSpacing: 8,
                    children: [
                      FilledButton.tonalIcon(
                        key: const Key('check_updates_btn'),
                        onPressed: ctrl.checkingUpdate
                            ? null
                            : () => ctrl.checkForUpdates(),
                        icon: const Icon(
                          Icons.system_update_alt_outlined,
                          size: 17,
                        ),
                        label: Text(ctrl.checkingUpdate ? '检查中...' : '检查更新'),
                      ),
                      OutlinedButton.icon(
                        key: const Key('copy_update_download_btn'),
                        onPressed: () => ctrl.copyPublicText(
                          ctrl.updateInfo?.downloadUrl ??
                              'https://kuropass.com/downloads.html',
                          label: '下载链接',
                        ),
                        icon: const Icon(Icons.link, size: 17),
                        label: const Text('复制下载链接'),
                      ),
                      OutlinedButton.icon(
                        key: const Key('copy_cli_update_btn'),
                        onPressed: () => ctrl.copyPublicText(
                          'kuropass update',
                          label: 'CLI 升级命令',
                        ),
                        icon: const Icon(Icons.terminal, size: 17),
                        label: const Text('复制 CLI 升级命令'),
                      ),
                    ],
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

class _PasswordHintDialog extends StatefulWidget {
  const _PasswordHintDialog({required this.controller});
  final VaultController controller;

  @override
  State<_PasswordHintDialog> createState() => _PasswordHintDialogState();
}

class _PasswordHintDialogState extends State<_PasswordHintDialog> {
  late final TextEditingController _hintCtrl;
  String? _dialogError;

  @override
  void initState() {
    super.initState();
    _hintCtrl = TextEditingController(
      text: widget.controller.status.passwordHint ?? '',
    );
  }

  @override
  void dispose() {
    _hintCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final clean = _hintCtrl.text.trim();
    if (clean.length > 120) {
      setState(() => _dialogError = '密码提示词最多 120 个字符');
      return;
    }
    final ok = await widget.controller.setPasswordHint(clean);
    if (!mounted) return;
    if (ok) {
      Navigator.of(context).pop();
    } else {
      setState(() => _dialogError = widget.controller.lastError ?? '保存失败');
    }
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    return AnimatedBuilder(
      animation: ctrl,
      builder: (context, _) => AlertDialog(
        title: const Text('设置主密码提示词'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              '提示词会显示在锁屏界面帮助回忆，请勿直接包含明文主密码（留空保存即可清除）。',
              style: TextStyle(fontSize: 12.5),
            ),
            const SizedBox(height: 12),
            TextField(
              key: const Key('hint_dialog_field'),
              controller: _hintCtrl,
              maxLength: 120,
              onSubmitted: (_) => ctrl.busy ? null : _submit(),
              decoration: const InputDecoration(
                labelText: '密码提示词',
                hintText: '例如：常用前缀 + 纪念年',
              ),
            ),
            if (_dialogError != null) ...[
              const SizedBox(height: 8),
              Text(
                _dialogError!,
                style: const TextStyle(
                  fontSize: 12,
                  color: VeylColors.dangerFg,
                ),
              ),
            ],
          ],
        ),
        actions: [
          TextButton(
            onPressed: ctrl.busy ? null : () => Navigator.of(context).pop(),
            child: const Text('取消'),
          ),
          FilledButton(
            key: const Key('hint_dialog_save_btn'),
            onPressed: ctrl.busy ? null : _submit,
            child: const Text('保存'),
          ),
        ],
      ),
    );
  }
}
