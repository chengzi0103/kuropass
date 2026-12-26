import 'dart:async';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:pinput/pinput.dart';
import 'package:qr_flutter/qr_flutter.dart';
import '../models/vault_models.dart';
import '../services/biometric_auth_service.dart';
import '../services/build_features.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import '../widgets/password_strength_meter.dart';
import '../widgets/qr_scanner_sheet.dart';
import '../widgets/recover_with_code_sheet.dart';
import '../widgets/reset_account_sheet.dart';

class UnlockScreen extends StatefulWidget {
  const UnlockScreen({super.key, required this.controller});

  final VaultController controller;

  @override
  State<UnlockScreen> createState() => _UnlockScreenState();
}

class _UnlockScreenState extends State<UnlockScreen> {
  final _emailCtrl = TextEditingController();
  final _masterCtrl = TextEditingController();
  final _confirmCtrl = TextEditingController();
  final _relayCtrl = TextEditingController(text: kDefaultRelayUrl);
  final _otpCtrl = TextEditingController();
  final _hintCtrl = TextEditingController();

  bool _joinSyncMode = false;
  bool _cloudRegister = false;
  bool _autoRecoveryCode = true;
  bool _enableBiometricAfterUnlock = false;
  bool _revealHint = false;
  bool _obscureMaster = true;

  bool? _emailVerificationRequired;
  bool _probingRelay = false;
  bool _sendingCode = false;
  int _cooldownSec = 0;
  Timer? _cooldownTimer;
  String? _infoMsg;
  String? _localError;
  PasswordStrengthInfo? _strength;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && !widget.controller.status.initialized && _cloudRegister) {
        _probeRelay();
      }
    });
  }

  @override
  void dispose() {
    _cooldownTimer?.cancel();
    _emailCtrl.dispose();
    _masterCtrl.dispose();
    _confirmCtrl.dispose();
    _relayCtrl.dispose();
    _otpCtrl.dispose();
    _hintCtrl.dispose();
    super.dispose();
  }

  void _startCooldown(int seconds) {
    _cooldownTimer?.cancel();
    setState(() => _cooldownSec = seconds);
    _cooldownTimer = Timer.periodic(const Duration(seconds: 1), (t) {
      if (!mounted) {
        t.cancel();
        return;
      }
      if (_cooldownSec <= 1) {
        t.cancel();
        setState(() => _cooldownSec = 0);
      } else {
        setState(() => _cooldownSec--);
      }
    });
  }

  Future<bool?> _probeRelay() async {
    final relay = _relayCtrl.text.trim();
    if (relay.isEmpty) {
      setState(() => _emailVerificationRequired = null);
      return null;
    }
    setState(() => _probingRelay = true);
    final info = await widget.controller.probeRelayHealth(relay);
    if (!mounted) return null;
    final online = info['online'] == true;
    final reqOtp = info['emailVerificationRequired'] == true;
    setState(() {
      _probingRelay = false;
      _emailVerificationRequired = online ? reqOtp : null;
    });
    return online ? reqOtp : null;
  }

  Future<void> _sendRegistrationCode() async {
    setState(() {
      _localError = null;
      _infoMsg = null;
    });
    final relay = _relayCtrl.text.trim();
    final email = _emailCtrl.text.trim();
    if (relay.isEmpty) {
      setState(() => _localError = '请先填写同步服务地址');
      return;
    }
    if (email.isEmpty || !email.contains('@')) {
      setState(() => _localError = '请输入有效的邮箱地址');
      return;
    }

    setState(() => _sendingCode = true);
    try {
      final res = await widget.controller.sendVerificationCode(
        relayUrl: relay,
        email: email,
        purpose: 'register',
      );
      if (!mounted) return;
      final cd = (res['cooldown_sec'] as num?)?.toInt() ?? 60;
      _startCooldown(cd);
      setState(() {
        _emailVerificationRequired = true;
        _infoMsg = '验证码已发送至 $email，10 分钟内有效';
      });
    } catch (e) {
      if (!mounted) return;
      setState(
        () => _localError = e.toString().replaceFirst('Exception: ', ''),
      );
    } finally {
      if (mounted) {
        setState(() => _sendingCode = false);
      }
    }
  }

  Future<void> _scanPairingQr() async {
    final raw = await showQrScannerSheet(
      context,
      widget.controller,
      title: '扫描多端同步配对二维码',
      hint: '请用摄像头扫描或粘贴另一台 KuroPass 设备生成的 kuropasssync://pair?... 配对链接',
    );
    if (raw == null || raw.isEmpty) return;
    try {
      final parsed = await widget.controller.parseSyncPairingUri(raw);
      if (!mounted) return;
      setState(() {
        _relayCtrl.text = parsed['relay_url'] as String? ?? _relayCtrl.text;
        _emailCtrl.text = parsed['email'] as String? ?? _emailCtrl.text;
        _localError = null;
      });
    } catch (e) {
      if (mounted) setState(() => _localError = e.toString());
    }
  }

  Future<void> _submit() async {
    setState(() => _localError = null);
    final ctrl = widget.controller;
    final status = ctrl.status;
    final master = _masterCtrl.text;

    if (!status.initialized) {
      final email = _emailCtrl.text.trim();
      if (email.isEmpty || !email.contains('@')) {
        setState(() => _localError = '请输入有效的邮箱地址');
        return;
      }
      if (_joinSyncMode) {
        final relay = _relayCtrl.text.trim();
        if (relay.isEmpty) {
          setState(() => _localError = '请填写同步服务器地址');
          return;
        }
        if (master.isEmpty) {
          setState(() => _localError = '请输入主密码以解密远程同步数据');
          return;
        }
        await ctrl.joinFromSyncServer(
          relayUrl: relay,
          email: email,
          masterPassword: master,
          enableBiometricAfterUnlock: _enableBiometricAfterUnlock,
        );
        return;
      }

      if (master.length < 8) {
        setState(() => _localError = '主密码至少需要 8 位字符');
        return;
      }
      final strength = _strength ??
          await ctrl.checkPasswordStrength(master, email: email);
      if (!mounted) return;
      if (!strength.meetsMasterPolicy) {
        setState(
          () => _localError = '主密码强度不足（当前 ${strength.label}），请混合大小写字母、数字或随机词组',
        );
        return;
      }
      if (master != _confirmCtrl.text) {
        setState(() => _localError = '两次输入的主密码不一致');
        return;
      }
      final hint = _hintCtrl.text.trim();
      if (hint.isNotEmpty && hint == master) {
        setState(() => _localError = '密码提示词不能与主密码相同');
        return;
      }
      if (hint.length > 120) {
        setState(() => _localError = '密码提示词最多 120 个字符');
        return;
      }

      if (!_cloudRegister) {
        await ctrl.initAccount(
          email: email,
          masterPassword: master,
          passwordHint: hint.isEmpty ? null : hint,
          autoSetupRecoveryCode: _autoRecoveryCode,
          enableBiometricAfterUnlock: _enableBiometricAfterUnlock,
        );
        return;
      }

      final relay = _relayCtrl.text.trim();
      if (relay.isEmpty) {
        setState(() => _localError = '请填写同步服务器地址');
        return;
      }
      var reqOtp = _emailVerificationRequired;
      if (reqOtp == null && _otpCtrl.text.trim().isEmpty) {
        reqOtp = await _probeRelay();
        if (!mounted) return;
      }
      if (reqOtp != false && _otpCtrl.text.trim().length != 6) {
        setState(() => _localError = '请先获取并输入 6 位邮箱验证码');
        return;
      }
      await ctrl.registerCloudAccount(
        relayUrl: relay,
        email: email,
        masterPassword: master,
        verificationCode: _otpCtrl.text.trim(),
        passwordHint: hint.isEmpty ? null : hint,
        autoSetupRecoveryCode: _autoRecoveryCode,
        enableBiometricAfterUnlock: _enableBiometricAfterUnlock,
      );
      return;
    }

    if (master.isEmpty) {
      setState(() => _localError = '请输入主密码');
      return;
    }
    await ctrl.unlock(
      masterPassword: master,
      enableBiometricAfterUnlock: _enableBiometricAfterUnlock,
    );
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final status = ctrl.status;
    final isCreate = !status.initialized;
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final surface = VeylTheme.surfaceOf(context);
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);
    final successFg = VeylTheme.successFgOf(context);
    final successBg = VeylTheme.successBgOf(context);
    final dangerFg = VeylTheme.dangerFgOf(context);
    final dangerBg = VeylTheme.dangerBgOf(context);
    final errorMsg = _localError ?? ctrl.lastError;

    final pinTheme = PinTheme(
      width: 44,
      height: 48,
      textStyle: const TextStyle(
        fontSize: 18,
        fontWeight: FontWeight.w700,
        fontFamily: 'monospace',
      ),
      decoration: BoxDecoration(
        color: Theme.of(context).brightness == Brightness.dark
            ? VeylColors.darkCanvas
            : VeylColors.lightCanvas,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: border),
      ),
    );

    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 28),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 480),
              child: Container(
                padding: const EdgeInsets.all(28),
                decoration: BoxDecoration(
                  color: surface,
                  borderRadius: BorderRadius.circular(18),
                  border: Border.all(color: border),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      children: [
                        Container(
                          width: 44,
                          height: 44,
                          decoration: BoxDecoration(
                            color: accentSoft,
                            borderRadius: BorderRadius.circular(12),
                            border: Border.all(
                              color: accent.withValues(alpha: 0.25),
                            ),
                          ),
                          child: Icon(
                            Icons.shield_outlined,
                            color: accent,
                            size: 24,
                          ),
                        ),
                        const SizedBox(width: 14),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                isCreate ? '注册 / 初始化 KuroPass' : '解锁 KuroPass 保险库',
                                style: Theme.of(context)
                                    .textTheme
                                    .titleLarge
                                    ?.copyWith(fontWeight: FontWeight.w700),
                              ),
                              const SizedBox(height: 2),
                              Text(
                                isCreate
                                    ? '端到端零知识加密 · 仅主密码即可跨端登录'
                                    : (status.email ?? '本地加密保险库'),
                                style: Theme.of(context)
                                    .textTheme
                                    .bodySmall
                                    ?.copyWith(color: muted),
                                overflow: TextOverflow.ellipsis,
                              ),
                            ],
                          ),
                        ),
                        if (!isCreate)
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 10,
                              vertical: 5,
                            ),
                            decoration: BoxDecoration(
                              color: accentSoft,
                              borderRadius: BorderRadius.circular(99),
                            ),
                            child: Text(
                              '${status.itemCount} 项',
                              style: TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w600,
                                color: accent,
                              ),
                            ),
                          ),
                      ],
                    ),
                    const SizedBox(height: 18),
                    if (!isCreate && ctrl.canUseBiometricUnlock) ...[
                      FilledButton.tonalIcon(
                        key: const Key('unlock_biometric_btn'),
                        onPressed:
                            ctrl.busy ? null : () => ctrl.unlockWithBiometrics(),
                        icon: Icon(
                          ctrl.biometricCapability.kind == BiometricKind.faceId
                              ? Icons.face_outlined
                              : Icons.fingerprint,
                        ),
                        label: Text('使用${ctrl.biometricCapability.displayLabel}解锁'),
                      ),
                      const SizedBox(height: 12),
                      Row(
                        children: [
                          Expanded(child: Divider(color: border)),
                          Padding(
                            padding: const EdgeInsets.symmetric(horizontal: 10),
                            child: Text(
                              '或使用主密码解锁',
                              style: TextStyle(fontSize: 12, color: muted),
                            ),
                          ),
                          Expanded(child: Divider(color: border)),
                        ],
                      ),
                      const SizedBox(height: 12),
                    ],
                    if (!isCreate &&
                        kEnableEmbeddedDaemon &&
                        (Platform.isMacOS ||
                            Platform.isLinux ||
                            Platform.isWindows)) ...[
                      if (ctrl.activeRemoteUnlockChallenge == null)
                        OutlinedButton.icon(
                          key: const Key('desktop_remote_unlock_btn'),
                          onPressed: (ctrl.busy || ctrl.requestingRemoteUnlock)
                              ? null
                              : () => ctrl.startDesktopRemoteUnlock(),
                          icon: const Icon(Icons.phonelink_lock_outlined,
                              size: 18),
                          label: Text(ctrl.requestingRemoteUnlock
                              ? '正在启动局域网解锁...'
                              : '用同局域网手机 (Face ID) 解锁'),
                        )
                      else
                        Container(
                          key: const Key('desktop_remote_unlock_panel'),
                          padding: const EdgeInsets.all(14),
                          decoration: BoxDecoration(
                            color: accentSoft,
                            borderRadius: BorderRadius.circular(12),
                            border: Border.all(
                              color: accent.withValues(alpha: 0.35),
                            ),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.center,
                            children: [
                              Text(
                                '等待同局域网手机确认 (E2EE)',
                                style: TextStyle(
                                  fontWeight: FontWeight.w700,
                                  fontSize: 13.5,
                                  color: accent,
                                ),
                              ),
                              const SizedBox(height: 6),
                              Text(
                                '核对码: ${ctrl.activeRemoteUnlockChallenge!.verificationCode}',
                                style: TextStyle(
                                  fontFamily: 'monospace',
                                  fontWeight: FontWeight.w800,
                                  fontSize: 22,
                                  letterSpacing: 2,
                                  color: accent,
                                ),
                              ),
                              if (ctrl.activeRemoteUnlockLanUrl != null) ...[
                                const SizedBox(height: 4),
                                Text(
                                  ctrl.activeRemoteUnlockLanUrl!,
                                  style: TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 11.5,
                                    color: muted,
                                  ),
                                ),
                              ],
                              if (ctrl.activeRemoteUnlockQrUri != null) ...[
                                const SizedBox(height: 10),
                                Container(
                                  padding: const EdgeInsets.all(8),
                                  decoration: BoxDecoration(
                                    color: Colors.white,
                                    borderRadius: BorderRadius.circular(10),
                                  ),
                                  child: QrImageView(
                                    data: ctrl.activeRemoteUnlockQrUri!,
                                    size: 152,
                                  ),
                                ),
                              ],
                              const SizedBox(height: 8),
                              Text(
                                '打开手机 KuroPass → Agent 审批 → 扫码或核对验证码点批准',
                                textAlign: TextAlign.center,
                                style: TextStyle(fontSize: 11.5, color: muted),
                              ),
                              const SizedBox(height: 8),
                              TextButton(
                                onPressed: () =>
                                    ctrl.cancelDesktopRemoteUnlock(),
                                child: const Text('取消等待'),
                              ),
                            ],
                          ),
                        ),
                      const SizedBox(height: 12),
                    ],
                    if (isCreate) ...[
                      SegmentedButton<bool>(
                        key: const Key('unlock_mode_segment'),
                        segments: const [
                          ButtonSegment(value: false, label: Text('注册新账号')),
                          ButtonSegment(value: true, label: Text('从其他设备登录')),
                        ],
                        selected: {_joinSyncMode},
                        onSelectionChanged: (s) => setState(() {
                          _joinSyncMode = s.first;
                          _localError = null;
                          _infoMsg = null;
                        }),
                      ),
                      const SizedBox(height: 14),
                      if (!_joinSyncMode) ...[
                        SwitchListTile(
                          key: const Key('register_cloud_switch'),
                          contentPadding: EdgeInsets.zero,
                          title: const Text(
                            '启用云端零知识同步注册（可选）',
                            style: TextStyle(
                              fontSize: 13.5,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          subtitle: Text(
                            _cloudRegister
                                ? '通过邮箱验证绑定同步节点，换设备凭主密码即可同步恢复'
                                : '仅创建离线本地保险库，不同步至云端中继',
                            style: TextStyle(fontSize: 12, color: muted),
                          ),
                          value: _cloudRegister,
                          onChanged: (v) {
                            setState(() {
                              _cloudRegister = v;
                              _localError = null;
                              _infoMsg = null;
                            });
                            if (v) {
                              _probeRelay();
                            }
                          },
                        ),
                        if (_cloudRegister) ...[
                          const SizedBox(height: 8),
                          TextField(
                            key: const Key('register_relay_field'),
                            controller: _relayCtrl,
                            decoration: InputDecoration(
                              labelText: '同步服务地址 (Relay URL)',
                              hintText: kDefaultRelayUrl,
                              suffixIcon: TextButton(
                                onPressed: _probingRelay ? null : _probeRelay,
                                child: Text(_probingRelay ? '检测中' : '检测节点'),
                              ),
                            ),
                          ),
                          const SizedBox(height: 12),
                        ],
                      ] else ...[
                        Align(
                          alignment: Alignment.centerLeft,
                          child: FilledButton.tonalIcon(
                            onPressed: _scanPairingQr,
                            icon: const Icon(Icons.qr_code_scanner, size: 18),
                            label: const Text('扫描或粘贴其他设备的配对码'),
                          ),
                        ),
                        const SizedBox(height: 12),
                        TextField(
                          key: const Key('join_relay_field'),
                          controller: _relayCtrl,
                          decoration: const InputDecoration(
                            labelText: '同步服务地址 (Relay URL)',
                            hintText: kDefaultRelayUrl,
                          ),
                        ),
                        const SizedBox(height: 12),
                      ],
                      TextField(
                        key: const Key('unlock_email_field'),
                        controller: _emailCtrl,
                        keyboardType: TextInputType.emailAddress,
                        onChanged: (_) => setState(() {}),
                        decoration: const InputDecoration(
                          labelText: '账户邮箱',
                          hintText: 'you@kuropass.com',
                        ),
                      ),
                      if (!_joinSyncMode && _cloudRegister) ...[
                        const SizedBox(height: 12),
                        if (_emailVerificationRequired == false)
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 10,
                            ),
                            decoration: BoxDecoration(
                              color: accentSoft,
                              borderRadius: BorderRadius.circular(10),
                            ),
                            child: Row(
                              children: [
                                Icon(
                                  Icons.info_outline,
                                  size: 16,
                                  color: accent,
                                ),
                                const SizedBox(width: 8),
                                Expanded(
                                  child: Text(
                                    '当前中继未开启邮箱校验，可直接设置主密码完成注册',
                                    style: TextStyle(
                                      fontSize: 12,
                                      fontWeight: FontWeight.w500,
                                      color: accent,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          )
                        else ...[
                          Row(
                            crossAxisAlignment: CrossAxisAlignment.center,
                            children: [
                              Expanded(
                                child: Text(
                                  '邮箱 6 位安全验证码',
                                  style: TextStyle(
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w600,
                                    color: muted,
                                  ),
                                ),
                              ),
                              FilledButton.tonal(
                                key: const Key('register_send_code_btn'),
                                onPressed: (_sendingCode ||
                                        _cooldownSec > 0 ||
                                        ctrl.busy)
                                    ? null
                                    : _sendRegistrationCode,
                                child: Text(
                                  _cooldownSec > 0
                                      ? '${_cooldownSec}s 后重发'
                                      : (_sendingCode ? '发送中...' : '获取验证码'),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 8),
                          Center(
                            child: Pinput(
                              key: const Key('register_otp_pinput'),
                              controller: _otpCtrl,
                              length: 6,
                              defaultPinTheme: pinTheme,
                              focusedPinTheme: pinTheme.copyDecorationWith(
                                border: Border.all(
                                  color: accent,
                                  width: 1.5,
                                ),
                              ),
                            ),
                          ),
                        ],
                      ],
                      const SizedBox(height: 14),
                    ],
                    TextField(
                      key: const Key('unlock_master_field'),
                      controller: _masterCtrl,
                      obscureText: _obscureMaster,
                      onChanged: (_) => setState(() {}),
                      onSubmitted: (_) => _submit(),
                      decoration: InputDecoration(
                        labelText: '主密码 (Master Password)',
                        hintText: isCreate && !_joinSyncMode
                            ? '至少 8 位高强度密码'
                            : '输入主密码解密',
                        suffixIcon: IconButton(
                          tooltip: _obscureMaster ? '显示' : '隐藏',
                          icon: Icon(
                            _obscureMaster
                                ? Icons.visibility_outlined
                                : Icons.visibility_off_outlined,
                            size: 20,
                          ),
                          onPressed: () =>
                              setState(() => _obscureMaster = !_obscureMaster),
                        ),
                      ),
                    ),
                    if (isCreate && !_joinSyncMode)
                      PasswordStrengthMeter(
                        controller: ctrl,
                        password: _masterCtrl.text,
                        email: _emailCtrl.text,
                        onChanged: (info) => _strength = info,
                      ),
                    if (isCreate && !_joinSyncMode) ...[
                      const SizedBox(height: 14),
                      TextField(
                        key: const Key('unlock_confirm_field'),
                        controller: _confirmCtrl,
                        obscureText: _obscureMaster,
                        onSubmitted: (_) => _submit(),
                        decoration: const InputDecoration(
                          labelText: '确认主密码',
                          hintText: '再次输入主密码',
                        ),
                      ),
                      const SizedBox(height: 10),
                      TextField(
                        key: const Key('register_hint_field'),
                        controller: _hintCtrl,
                        decoration: const InputDecoration(
                          labelText: '密码提示词（可选，忘记时辅助回忆）',
                          hintText: '例如：常用前缀+纪念年（切勿直接填主密码）',
                        ),
                      ),
                      const SizedBox(height: 8),
                      SwitchListTile(
                        key: const Key('register_auto_recovery_switch'),
                        contentPadding: EdgeInsets.zero,
                        title: const Text(
                          '生成离线恢复码 KPR1（强烈推荐）',
                          style: TextStyle(
                            fontSize: 13.5,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        subtitle: Text(
                          _autoRecoveryCode
                              ? '注册后自动生成恢复码，忘记主密码可无损救回全部数据'
                              : '跳过生成（也可稍后在设置里随时生成）',
                          style: TextStyle(fontSize: 12, color: muted),
                        ),
                        value: _autoRecoveryCode,
                        onChanged: (v) => setState(() => _autoRecoveryCode = v),
                      ),
                    ],
                    if (!isCreate &&
                        status.passwordHint != null &&
                        status.passwordHint!.trim().isNotEmpty) ...[
                      const SizedBox(height: 6),
                      Align(
                        alignment: Alignment.centerLeft,
                        child: TextButton.icon(
                          key: const Key('unlock_toggle_hint_btn'),
                          onPressed: () =>
                              setState(() => _revealHint = !_revealHint),
                          icon: Icon(
                            _revealHint
                                ? Icons.lightbulb
                                : Icons.lightbulb_outline,
                            size: 16,
                          ),
                          label: Text(
                            _revealHint
                                ? '密码提示: ${status.passwordHint}'
                                : '忘记了？查看密码提示',
                            style: TextStyle(fontSize: 12.5, color: muted),
                          ),
                        ),
                      ),
                    ],
                    if (ctrl.biometricCapability.supported &&
                        !ctrl.biometricEnabled) ...[
                      const SizedBox(height: 6),
                      InkWell(
                        borderRadius: BorderRadius.circular(8),
                        onTap: () => setState(
                          () => _enableBiometricAfterUnlock =
                              !_enableBiometricAfterUnlock,
                        ),
                        child: Padding(
                          padding: const EdgeInsets.symmetric(vertical: 4),
                          child: Row(
                            children: [
                              SizedBox(
                                width: 22,
                                height: 22,
                                child: Checkbox(
                                  key: const Key('unlock_enable_biometric_checkbox'),
                                  value: _enableBiometricAfterUnlock,
                                  materialTapTargetSize:
                                      MaterialTapTargetSize.shrinkWrap,
                                  visualDensity: VisualDensity.compact,
                                  onChanged: (v) => setState(
                                    () => _enableBiometricAfterUnlock = v ?? false,
                                  ),
                                ),
                              ),
                              const SizedBox(width: 10),
                              Expanded(
                                child: Text(
                                  isCreate && !_joinSyncMode
                                      ? '注册后开启 ${ctrl.biometricCapability.displayLabel} 快速登录'
                                      : '解锁后开启 ${ctrl.biometricCapability.displayLabel} 快速登录',
                                  style: Theme.of(context).textTheme.bodySmall,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ],
                    if (_infoMsg != null) ...[
                      const SizedBox(height: 8),
                      Container(
                        padding: const EdgeInsets.all(10),
                        decoration: BoxDecoration(
                          color: successBg,
                          borderRadius: BorderRadius.circular(10),
                        ),
                        child: Text(
                          _infoMsg!,
                          style: TextStyle(
                            fontSize: 12.5,
                            color: successFg,
                          ),
                        ),
                      ),
                    ],
                    if (errorMsg != null) ...[
                      const SizedBox(height: 8),
                      Container(
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: dangerBg,
                          borderRadius: BorderRadius.circular(10),
                        ),
                        child: Text(
                          errorMsg,
                          style: TextStyle(
                            fontSize: 12.5,
                            color: dangerFg,
                          ),
                        ),
                      ),
                    ],
                    const SizedBox(height: 16),
                    FilledButton(
                      key: const Key('unlock_submit_button'),
                      onPressed: ctrl.busy ? null : _submit,
                      child: ctrl.busy
                          ? const SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: Colors.white,
                              ),
                            )
                          : Text(
                              isCreate
                                  ? (_joinSyncMode
                                      ? '连接并同步解密'
                                      : (_cloudRegister
                                          ? '验证并注册保险库'
                                          : '创建本地保险库'))
                                  : '解锁保险库',
                            ),
                    ),
                    if (!isCreate || _joinSyncMode) ...[
                      if ((!isCreate && status.hasRecoveryCode) ||
                          _joinSyncMode) ...[
                        const SizedBox(height: 10),
                        OutlinedButton.icon(
                          key: Key(
                            isCreate
                                ? 'join_recover_with_code_btn'
                                : 'unlock_recover_with_code_btn',
                          ),
                          onPressed: ctrl.busy
                              ? null
                              : () => showRecoverWithCodeSheet(
                                    context,
                                    ctrl,
                                    hasLocalVault: !isCreate,
                                    initialEmail:
                                        status.email ?? _emailCtrl.text,
                                    initialRelayUrl:
                                        ctrl.syncStatus.relayUrl ??
                                        _relayCtrl.text,
                                  ),
                          icon: const Icon(
                            Icons.health_and_safety_outlined,
                            size: 17,
                          ),
                          label: Text(
                            isCreate
                                ? '忘记主密码？用恢复码无损找回'
                                : '使用恢复码找回主密码（无损保留数据）',
                          ),
                        ),
                      ],
                      const SizedBox(height: 8),
                      Center(
                        child: TextButton(
                          key: const Key('unlock_forgot_password_btn'),
                          onPressed: ctrl.busy
                              ? null
                              : () => showResetAccountSheet(
                                    context,
                                    ctrl,
                                    initialEmail: status.email ?? _emailCtrl.text,
                                    initialRelayUrl:
                                        ctrl.syncStatus.relayUrl ?? _relayCtrl.text,
                                    hasLocalVault: !isCreate,
                                  ),
                          child: Text(
                            isCreate
                                ? '忘记主密码？重置云端账号'
                                : '忘记主密码 / 重置保险库',
                            style: TextStyle(fontSize: 12.5, color: muted),
                          ),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
