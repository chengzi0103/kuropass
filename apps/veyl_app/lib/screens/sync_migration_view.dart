import 'dart:convert';
import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../models/vault_models.dart';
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

  final _bwContentCtrl = TextEditingController();
  final _bwPasswordCtrl = TextEditingController();
  BitwardenPreview? _bwPreview;
  String? _bwError;

  SshScanPreview? _sshPreview;
  SshImportResult? _sshImportResult;
  bool _loadingSsh = false;
  String? _sshError;

  bool get _isDesktop =>
      (Platform.isMacOS || Platform.isLinux || Platform.isWindows) &&
      !widget.controller.isSandboxedMacAppStore;

  @override
  void initState() {
    super.initState();
    _relayCtrl = TextEditingController(
      text: widget.controller.syncStatus.relayUrl ?? kDefaultRelayUrl,
    );
    if (_isDesktop) {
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
              Text(
                '零知识端到端多端同步 (macOS / iOS / Android / Windows)',
                style: Theme.of(context)
                    .textTheme
                    .titleMedium
                    ?.copyWith(fontWeight: FontWeight.w700),
              ),
              const SizedBox(height: 4),
              Text(
                '默认官方中继 https://sync.kuropass.com（也可切换自建 kuropass-relay 或局域网 kuropassd --lan），仅存储 XChaCha20 密文信封与盲化游标，无任何明文主密码。',
                style: TextStyle(fontSize: 12.5, color: muted),
              ),
              const SizedBox(height: 14),
              TextField(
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
                    onPressed: ctrl.syncing
                        ? null
                        : () => ctrl.syncNow(overrideRelayUrl: _relayCtrl.text),
                    icon: ctrl.syncing
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: Colors.white,
                            ),
                          )
                        : const Icon(Icons.sync, size: 18),
                    label: Text(ctrl.syncing ? '正在同步...' : '立即零知识同步'),
                  ),
                ],
              ),
              const SizedBox(height: 14),
              Wrap(
                spacing: 10,
                runSpacing: 8,
                children: [
                  _MetaChip('账户: ${s.email ?? ctrl.status.email ?? "-"}'),
                  _MetaChip('同步游标: #${s.cursor}'),
                  _MetaChip('待推送变更: ${s.dirtyCount}'),
                  _MetaChip('上次同步: ${_formatTs(s.lastSyncAt)}'),
                  if (s.relayUrl != null && s.relayUrl!.isNotEmpty)
                    _MetaChip(
                      '自动同步: 每 ${ctrl.autoSyncInterval.inSeconds} 秒 · 解锁/回前台即拉取',
                    ),
                ],
              ),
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
                '配对新设备 (扫码同步加入)',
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
        if (_isDesktop) ...[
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
        color: VeylColors.cobaltSoft,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Text(
        label,
        style: const TextStyle(
          fontSize: 12,
          fontWeight: FontWeight.w600,
          color: VeylColors.cobalt,
        ),
      ),
    );
  }
}
