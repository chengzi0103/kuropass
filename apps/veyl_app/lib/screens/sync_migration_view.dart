import 'dart:convert';
import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../models/vault_models.dart';
import '../services/build_features.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import 'repos_share_view.dart';

class SyncMigrationView extends StatefulWidget {
  const SyncMigrationView({super.key, required this.controller});

  final VaultController controller;

  @override
  State<SyncMigrationView> createState() => _SyncMigrationViewState();
}

class _SyncMigrationViewState extends State<SyncMigrationView> {
  int _subTab = 0; // 0: Sync, 1: Bitwarden, 2: Git/Share

  late final TextEditingController _relayCtrl;
  String? _pairingUri;
  bool _showAdvancedRelay = false;

  final _bwContentCtrl = TextEditingController();
  final _bwPasswordCtrl = TextEditingController();
  BitwardenPreview? _bwPreview;
  String? _bwError;

  SshScanPreview? _sshPreview;
  SshImportResult? _sshImportResult;
  bool _loadingSsh = false;
  String? _sshError;

  bool get _isDesktop =>
      kEnableLocalSshImport &&
      (Platform.isMacOS || Platform.isLinux || Platform.isWindows);

  @override
  void initState() {
    super.initState();
    _relayCtrl = TextEditingController(
      text: widget.controller.syncStatus.relayUrl ?? kDefaultRelayUrl,
    );
    if (kEnableLocalSshImport && _isDesktop) {
      Future.microtask(_scanLocalSsh);
    }
  }

  @override
  void didUpdateWidget(covariant SyncMigrationView oldWidget) {
    super.didUpdateWidget(oldWidget);
    final url = widget.controller.syncStatus.relayUrl;
    if (url != null && url.isNotEmpty && _relayCtrl.text.isEmpty) {
      _relayCtrl.text = url;
    }
  }

  @override
  void dispose() {
    _relayCtrl.dispose();
    _bwContentCtrl.dispose();
    _bwPasswordCtrl.dispose();
    super.dispose();
  }

  Future<void> _detectLanIp() async {
    try {
      final ifaces = await NetworkInterface.list(type: InternetAddressType.IPv4);
      for (final nic in ifaces) {
        for (final addr in nic.addresses) {
          if (!addr.isLoopback && !addr.address.startsWith('169.254.')) {
            setState(() => _relayCtrl.text = 'http://${addr.address}:4789');
            return;
          }
        }
      }
      widget.controller.showToast('未检测到局域网 IPv4，请手动输入主机 IP');
    } catch (_) {
      widget.controller.showToast('无法枚举网卡，请手动输入 http://<主机IP>:4789');
    }
  }

  Future<void> _generatePairingQr() async {
    final relay = _relayCtrl.text.trim();
    if (relay.isEmpty) {
      widget.controller.showToast('请先填写同步服务地址（推荐官方中继 https://sync.kuropass.com）');
      return;
    }
    final uri = await widget.controller.buildSyncPairingUri(relay);
    if (uri == null) {
      widget.controller.showToast('无法生成配对链接，请确认已完成初始化');
      return;
    }
    setState(() => _pairingUri = uri);
  }

  Future<void> _pickBitwardenFile() async {
    setState(() => _bwError = null);
    try {
      const group = XTypeGroup(
        label: 'Bitwarden 导出文件',
        extensions: ['json', 'csv'],
      );
      final file = await openFile(acceptedTypeGroups: [group]);
      if (file == null) return;
      final bytes = await file.readAsBytes();
      final text = utf8.decode(bytes);
      _bwContentCtrl.text = text;
      await _previewBw();
    } catch (e) {
      setState(() => _bwError = e.toString());
    }
  }

  Future<void> _previewBw() async {
    setState(() {
      _bwError = null;
      _bwPreview = null;
    });
    try {
      final prev = await widget.controller.previewBitwarden(
        _bwContentCtrl.text,
        password: _bwPasswordCtrl.text.trim().isEmpty
            ? null
            : _bwPasswordCtrl.text,
      );
      setState(() => _bwPreview = prev);
    } catch (e) {
      setState(() => _bwError = e.toString());
    }
  }

  Future<void> _importBw() async {
    setState(() => _bwError = null);
    try {
      final prev = await widget.controller.importBitwarden(
        _bwContentCtrl.text,
        password: _bwPasswordCtrl.text.trim().isEmpty
            ? null
            : _bwPasswordCtrl.text,
      );
      setState(() {
        _bwPreview = prev;
        _bwContentCtrl.clear();
        _bwPasswordCtrl.clear();
      });
    } catch (e) {
      setState(() => _bwError = e.toString());
    }
  }

  void _fillDemoBitwarden() {
    _bwContentCtrl.text = jsonEncode({
      'encrypted': false,
      'folders': [
        {'id': 'f_prod', 'name': 'Production'},
      ],
      'items': [
        {
          'type': 1,
          'name': 'Vercel Dashboard',
          'folderId': 'f_prod',
          'favorite': true,
          'login': {
            'username': 'demo@kuropass.com',
            'password': 'Migrated-From-Bitwarden#2026',
            'uris': [
              {'uri': 'https://vercel.com', 'match': 0},
            ],
            'totp':
                'otpauth://totp/Vercel:demo%40kuropass.com?secret=JBSWY3DPEHPK3PXP&issuer=Vercel',
          },
        },
        {
          'type': 2,
          'name': 'Bitwarden 紧急恢复备忘',
          'notes': '已无损迁移自 Bitwarden 备份',
        },
      ],
    });
    _previewBw();
  }

  Future<void> _scanLocalSsh() async {
    if (!mounted || !_isDesktop) return;
    setState(() {
      _loadingSsh = true;
      _sshError = null;
    });
    try {
      final prev = await widget.controller.previewLocalSsh();
      if (!mounted) return;
      setState(() => _sshPreview = prev);
    } catch (e) {
      if (!mounted) return;
      setState(() => _sshError = e.toString().replaceFirst('Exception: ', ''));
    } finally {
      if (mounted) {
        setState(() => _loadingSsh = false);
      }
    }
  }

  Future<void> _importLocalSsh() async {
    setState(() {
      _loadingSsh = true;
      _sshError = null;
    });
    try {
      final res = await widget.controller.importLocalSsh(syncAfter: true);
      if (!mounted) return;
      final prev = await widget.controller.previewLocalSsh();
      if (!mounted) return;
      setState(() {
        _sshImportResult = res;
        _sshPreview = prev;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _sshError = e.toString().replaceFirst('Exception: ', ''));
    } finally {
      if (mounted) {
        setState(() => _loadingSsh = false);
      }
    }
  }

  String _formatTs(int? ts) {
    if (ts == null || ts <= 0) return '尚未同步';
    final dt = DateTime.fromMillisecondsSinceEpoch(ts * 1000).toLocal();
    String p2(int n) => n.toString().padLeft(2, '0');
    return '${dt.month}/${dt.day} ${p2(dt.hour)}:${p2(dt.minute)}:${p2(dt.second)}';
  }

  String _relayHostLabel(String raw) {
    final clean = raw.trim();
    if (clean.isEmpty) return '-';
    final uri = Uri.tryParse(clean);
    if (uri != null && uri.host.isNotEmpty) {
      return '${uri.host}${uri.hasPort ? ':${uri.port}' : ''}';
    }
    return clean;
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final surface = VeylTheme.surfaceOf(context);

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 6),
          child: SizedBox(
            width: double.infinity,
            child: SegmentedButton<int>(
              segments: const [
                ButtonSegment(value: 0, label: Text('多端同步')),
                ButtonSegment(value: 1, label: Text('Bitwarden 迁移')),
                ButtonSegment(value: 2, label: Text('Git / 分享')),
              ],
              selected: {_subTab},
              onSelectionChanged: (s) => setState(() => _subTab = s.first),
            ),
          ),
        ),
        Expanded(
          child: _subTab == 2
              ? ReposShareView(controller: ctrl)
              : SingleChildScrollView(
                  padding: const EdgeInsets.all(16),
                  child: _subTab == 0
                      ? _buildSyncPanel(ctrl, surface, border, muted)
                      : _buildBitwardenPanel(ctrl, surface, border, muted),
                ),
        ),
      ],
    );
  }

  Widget _buildSyncPanel(
    VaultController ctrl,
    Color surface,
    Color border,
    Color muted,
  ) {
    final s = ctrl.syncStatus;
    final hasRelay = s.relayUrl != null && s.relayUrl!.trim().isNotEmpty;

    return Column(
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
              if (hasRelay) ...[
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Container(
                      width: 38,
                      height: 38,
                      decoration: BoxDecoration(
                        color: VeylTheme.successBgOf(context),
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: ctrl.syncing
                          ? const Padding(
                              padding: EdgeInsets.all(10),
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : Icon(
                              Icons.cloud_done_outlined,
                              color: VeylTheme.successFgOf(context),
                              size: 20,
                            ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            '后台自动同步已开启',
                            style: Theme.of(context)
                                .textTheme
                                .titleMedium
                                ?.copyWith(fontWeight: FontWeight.w700),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            '增删改凭证、切回前台及每 45 秒自动静默加密同步，无需手动点同步',
                            style: TextStyle(fontSize: 12.5, color: muted),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 4),
                    TextButton.icon(
                      key: const Key('sync_manual_refresh_btn'),
                      style: TextButton.styleFrom(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 6,
                        ),
                        minimumSize: Size.zero,
                        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                        visualDensity: VisualDensity.compact,
                      ),
                      onPressed: ctrl.syncing ? null : () => ctrl.syncNow(),
                      icon: const Icon(Icons.refresh, size: 16),
                      label: Text(
                        ctrl.syncing ? '同步中...' : '立即检查',
                        style: const TextStyle(fontSize: 12.5),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  children: [
                    _MetaChip('账户: ${s.email ?? ctrl.status.email ?? "-"}'),
                    _MetaChip('节点: ${_relayHostLabel(s.relayUrl!)}'),
                    _MetaChip('上次同步: ${_formatTs(s.lastSyncAt)}'),
                    if (s.dirtyCount > 0) _MetaChip('待同步变更: ${s.dirtyCount}'),
                  ],
                ),
                const SizedBox(height: 8),
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton.icon(
                    key: const Key('sync_toggle_advanced_relay_btn'),
                    style: TextButton.styleFrom(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 4,
                        vertical: 4,
                      ),
                      minimumSize: Size.zero,
                      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                      visualDensity: VisualDensity.compact,
                    ),
                    onPressed: () => setState(
                      () => _showAdvancedRelay = !_showAdvancedRelay,
                    ),
                    icon: Icon(
                      _showAdvancedRelay
                          ? Icons.expand_less
                          : Icons.tune_outlined,
                      size: 16,
                      color: muted,
                    ),
                    label: Text(
                      '自定义同步节点 / 局域网中继',
                      style: TextStyle(fontSize: 12, color: muted),
                    ),
                  ),
                ),
                if (_showAdvancedRelay) ...[
                  const SizedBox(height: 10),
                  TextField(
                    key: const Key('sync_relay_field'),
                    controller: _relayCtrl,
                    decoration: const InputDecoration(
                      labelText: '同步中继服务地址 (Relay URL)',
                      hintText: kDefaultRelayUrl,
                    ),
                  ),
                  const SizedBox(height: 10),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      OutlinedButton.icon(
                        onPressed: () =>
                            setState(() => _relayCtrl.text = kDefaultRelayUrl),
                        icon: const Icon(Icons.cloud_outlined, size: 17),
                        label: const Text('使用官方云中继'),
                      ),
                      OutlinedButton.icon(
                        onPressed: _detectLanIp,
                        icon: const Icon(Icons.wifi_tethering, size: 17),
                        label: const Text('使用本机局域网 IP'),
                      ),
                      FilledButton.tonalIcon(
                        key: const Key('sync_apply_relay_btn'),
                        onPressed: ctrl.syncing
                            ? null
                            : () => ctrl.syncNow(
                                  overrideRelayUrl: _relayCtrl.text,
                                ),
                        icon: const Icon(Icons.check, size: 17),
                        label: Text(ctrl.syncing ? '正在连接...' : '保存节点并测试'),
                      ),
                    ],
                  ),
                ],
              ] else ...[
                Text(
                  '云端零知识自动同步（未开启）',
                  style: Theme.of(context)
                      .textTheme
                      .titleMedium
                      ?.copyWith(fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 4),
                Text(
                  '开启后将自动在后台加密同步至所有设备（默认官方中继 https://sync.kuropass.com，也支持自建节点），服务端仅存密文。',
                  style: TextStyle(fontSize: 12.5, color: muted),
                ),
                const SizedBox(height: 14),
                TextField(
                  key: const Key('sync_relay_field'),
                  controller: _relayCtrl,
                  decoration: const InputDecoration(
                    labelText: '同步中继服务地址 (Relay URL)',
                    hintText: kDefaultRelayUrl,
                  ),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    OutlinedButton.icon(
                      onPressed: () =>
                          setState(() => _relayCtrl.text = kDefaultRelayUrl),
                      icon: const Icon(Icons.cloud_outlined, size: 17),
                      label: const Text('使用官方云中继'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _detectLanIp,
                      icon: const Icon(Icons.wifi_tethering, size: 17),
                      label: const Text('使用本机局域网 IP'),
                    ),
                    FilledButton.icon(
                      key: const Key('sync_enable_cloud_btn'),
                      onPressed: ctrl.syncing
                          ? null
                          : () => ctrl.syncNow(
                                overrideRelayUrl: _relayCtrl.text,
                              ),
                      icon: ctrl.syncing
                          ? const SizedBox(
                              width: 16,
                              height: 16,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: Colors.white,
                              ),
                            )
                          : const Icon(Icons.cloud_sync_outlined, size: 18),
                      label: Text(ctrl.syncing ? '正在连接...' : '开启云端自动同步'),
                    ),
                  ],
                ),
              ],
              if (ctrl.syncError != null) ...[
                const SizedBox(height: 10),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: VeylColors.dangerBg,
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Text(
                    ctrl.syncError!,
                    style: const TextStyle(
                      fontSize: 12,
                      color: VeylColors.dangerFg,
                    ),
                  ),
                ),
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
                '新设备快速填入二维码',
                style: Theme.of(context)
                    .textTheme
                    .titleMedium
                    ?.copyWith(fontWeight: FontWeight.w700),
              ),
              const SizedBox(height: 4),
              Text(
                '配对二维码包含同步服务地址与账号邮箱；新设备扫码后只需输入主密码即可解密同步（默认通过 https://sync.kuropass.com 跨网直连）。',
                style: TextStyle(fontSize: 12.5, color: muted),
              ),
              const SizedBox(height: 12),
              Align(
                alignment: Alignment.centerLeft,
                child: FilledButton.tonalIcon(
                  onPressed: _generatePairingQr,
                  icon: const Icon(Icons.qr_code_2, size: 18),
                  label: const Text('生成新设备配对二维码'),
                ),
              ),
              if (_pairingUri != null) ...[
                const SizedBox(height: 14),
                Center(
                  child: Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: Colors.white,
                      borderRadius: BorderRadius.circular(14),
                      border: Border.all(color: border),
                    ),
                    child: QrImageView(
                      data: _pairingUri!,
                      version: QrVersions.auto,
                      size: 210,
                      backgroundColor: Colors.white,
                    ),
                  ),
                ),
                const SizedBox(height: 10),
                Center(
                  child: TextButton.icon(
                    onPressed: () =>
                        ctrl.copySensitive(_pairingUri!, label: '设备配对链接'),
                    icon: const Icon(Icons.copy, size: 16),
                    label: const Text('复制加密配对链接 (30s 清空剪贴板)'),
                  ),
                ),
              ],
            ],
          ),
        ),
        if (kEnableLocalSshImport && _isDesktop) ...[
          const SizedBox(height: 14),
          _buildLocalSshPanel(ctrl, surface, border, muted),
        ],
      ],
    );
  }

  Widget _buildLocalSshPanel(
    VaultController ctrl,
    Color surface,
    Color border,
    Color muted,
  ) {
    final prev = _sshPreview;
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
            '本机 SSH 密钥与账户一键同步 (~/.ssh)',
            style: Theme.of(context)
                .textTheme
                .titleMedium
                ?.copyWith(fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 4),
          Text(
            '扫描 ~/.ssh 私钥与 config 服务器账户，在本地端到端加密存入密码库并自动同步到云端（iPhone 等其他端将在 30 秒内自动拉取）。',
            style: TextStyle(fontSize: 12.5, color: muted),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              OutlinedButton.icon(
                key: const Key('rescan_local_ssh_btn'),
                onPressed: _loadingSsh ? null : _scanLocalSsh,
                icon: const Icon(Icons.refresh, size: 17),
                label: const Text('重新扫描'),
              ),
              FilledButton.icon(
                key: const Key('import_local_ssh_btn'),
                onPressed: _loadingSsh || ctrl.busy || ctrl.syncing
                    ? null
                    : _importLocalSsh,
                icon: const Icon(Icons.terminal_outlined, size: 18),
                label: Text(_loadingSsh ? '处理中...' : '一键加密导入并同步到云端'),
              ),
            ],
          ),
          if (_sshError != null) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: VeylColors.dangerBg,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                _sshError!,
                style: const TextStyle(fontSize: 12, color: VeylColors.dangerFg),
              ),
            ),
          ],
          if (_sshImportResult != null) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: VeylColors.successBg,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                '本次已加密导入 ${_sshImportResult!.importedKeys} 把私钥、${_sshImportResult!.importedHosts} 个服务器账户（跳过已存在 ${_sshImportResult!.skippedKeys + _sshImportResult!.skippedHosts} 条）',
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: VeylColors.successFg,
                ),
              ),
            ),
          ],
          if (prev != null) ...[
            const SizedBox(height: 12),
            if (!prev.exists)
              Text(
                '未找到 ~/.ssh 目录（${prev.sshDir}）',
                style: TextStyle(fontSize: 12.5, color: muted),
              )
            else ...[
              Text(
                '已发现 ${prev.totalKeys} 把私钥（新增 ${prev.newKeys}）· ${prev.totalHosts} 个 SSH 主机账户（新增 ${prev.newHosts}）',
                style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
              ),
              if (prev.keys.isNotEmpty) ...[
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: prev.keys.map((k) {
                    final statusLabel = k.alreadyImported ? '已同步' : '待导入';
                    return Chip(
                      label: Text(
                        '${k.filename} (${k.algorithm} · $statusLabel)',
                        style: const TextStyle(fontSize: 11.5),
                      ),
                      visualDensity: VisualDensity.compact,
                    );
                  }).toList(),
                ),
              ],
              if (prev.hosts.isNotEmpty) ...[
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: prev.hosts.map((h) {
                    final statusLabel = h.alreadyImported ? '已同步' : '待导入';
                    return Chip(
                      label: Text(
                        '${h.alias} (${h.user ?? ""}@${h.hostname ?? h.alias} · $statusLabel)',
                        style: const TextStyle(fontSize: 11.5),
                      ),
                      visualDensity: VisualDensity.compact,
                    );
                  }).toList(),
                ),
              ],
            ],
          ],
        ],
      ),
    );
  }

  Widget _buildBitwardenPanel(
    VaultController ctrl,
    Color surface,
    Color border,
    Color muted,
  ) {
    final prev = _bwPreview;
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
            'Bitwarden 一键无损迁移（含登录账密、2FA、笔记、SSH 密钥与文件夹）',
            style: Theme.of(context)
                .textTheme
                .titleMedium
                ?.copyWith(fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 4),
          Text(
            '支持 Bitwarden 导出的未加密 `.json`、密码保护加密 `.json` 以及 `.csv`；全部解析与加密均在本地 Rust 引擎离线完成。',
            style: TextStyle(fontSize: 12.5, color: muted),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              FilledButton.tonalIcon(
                onPressed: _pickBitwardenFile,
                icon: const Icon(Icons.file_open_outlined, size: 18),
                label: const Text('选择 Bitwarden 文件 (.json / .csv)'),
              ),
              OutlinedButton(
                onPressed: _fillDemoBitwarden,
                child: const Text('填入演示 Bitwarden JSON'),
              ),
            ],
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _bwContentCtrl,
            maxLines: 5,
            onChanged: (_) => setState(() {}),
            decoration: const InputDecoration(
              labelText: '或者粘贴 Bitwarden JSON / CSV 内容',
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _bwPasswordCtrl,
            obscureText: true,
            decoration: const InputDecoration(
              labelText: 'Bitwarden 导出密码（仅加密 JSON 需要）',
            ),
          ),
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              OutlinedButton.icon(
                onPressed: _bwContentCtrl.text.trim().isEmpty ? null : _previewBw,
                icon: const Icon(Icons.preview_outlined, size: 18),
                label: const Text('解析预览'),
              ),
              FilledButton.icon(
                onPressed: _bwContentCtrl.text.trim().isEmpty || ctrl.busy
                    ? null
                    : _importBw,
                icon: const Icon(Icons.download_done_outlined, size: 18),
                label: const Text('开始加密迁移到 KuroPass'),
              ),
            ],
          ),
          if (_bwError != null) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: VeylColors.dangerBg,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                _bwError!,
                style: const TextStyle(fontSize: 12, color: VeylColors.dangerFg),
              ),
            ),
          ],
          if (prev != null) ...[
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: prev.needsPassword
                    ? VeylColors.warnBg
                    : VeylColors.successBg,
                borderRadius: BorderRadius.circular(10),
              ),
              child: Text(
                prev.needsPassword
                    ? '检测到受密码保护的 Bitwarden 加密备份，请在上方填写导出密码后点击「解析预览」或直接导入。'
                    : '格式: ${prev.format} · 共 ${prev.totalItems} 条（网页登录 ${prev.loginCount} · 含 2FA ${prev.totpCount} · 安全笔记 ${prev.noteCount} · SSH ${prev.sshCount}）',
                style: TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w600,
                  color: prev.needsPassword
                      ? VeylColors.warnFg
                      : VeylColors.successFg,
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _MetaChip extends StatelessWidget {
  const _MetaChip(this.label);
  final String label;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      decoration: BoxDecoration(
        color: VeylTheme.accentSoftOf(context),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Text(
        label,
        style: TextStyle(
          fontSize: 12,
          fontWeight: FontWeight.w600,
          color: VeylTheme.accentOf(context),
        ),
      ),
    );
  }
}
