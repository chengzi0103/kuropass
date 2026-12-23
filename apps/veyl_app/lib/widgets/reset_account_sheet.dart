import 'dart:async';
import 'package:flutter/material.dart';
import 'package:pinput/pinput.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';

Future<void> showResetAccountSheet(
  BuildContext context,
  VaultController controller, {
  String? initialEmail,
  String? initialRelayUrl,
  bool hasLocalVault = true,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    backgroundColor: Colors.transparent,
    builder: (ctx) => Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 520),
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
          child: _ResetAccountForm(
            controller: controller,
            initialEmail: initialEmail,
            initialRelayUrl: initialRelayUrl,
            hasLocalVault: hasLocalVault,
          ),
        ),
      ),
    ),
  );
}

class _ResetAccountForm extends StatefulWidget {
  const _ResetAccountForm({
    required this.controller,
    this.initialEmail,
    this.initialRelayUrl,
    required this.hasLocalVault,
  });

  final VaultController controller;
  final String? initialEmail;
  final String? initialRelayUrl;
  final bool hasLocalVault;

  @override
  State<_ResetAccountForm> createState() => _ResetAccountFormState();
}

class _ResetAccountFormState extends State<_ResetAccountForm> {
  late final TextEditingController _relayCtrl;
  late final TextEditingController _emailCtrl;
  final _otpCtrl = TextEditingController();

  late bool _resetCloud;
  bool _confirmed = false;
  bool _sendingCode = false;
  int _cooldownSec = 0;
  Timer? _cooldownTimer;
  String? _localError;
  String? _infoMsg;

  @override
  void initState() {
    super.initState();
    _relayCtrl = TextEditingController(
      text: (widget.initialRelayUrl?.trim().isNotEmpty == true)
          ? widget.initialRelayUrl!.trim()
          : (widget.controller.syncStatus.relayUrl ?? kDefaultRelayUrl),
    );
    _emailCtrl = TextEditingController(
      text: widget.initialEmail?.trim().isNotEmpty == true
          ? widget.initialEmail!.trim()
          : (widget.controller.status.email ??
              widget.controller.syncStatus.email ??
              ''),
    );
    final hasRelay = (widget.initialRelayUrl?.trim().isNotEmpty == true) ||
        (widget.controller.syncStatus.relayUrl?.isNotEmpty == true) ||
        !widget.hasLocalVault;
    _resetCloud = hasRelay;
  }

  @override
  void dispose() {
    _cooldownTimer?.cancel();
    _relayCtrl.dispose();
    _emailCtrl.dispose();
    _otpCtrl.dispose();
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

  Future<void> _sendResetCode() async {
    setState(() {
      _localError = null;
      _infoMsg = null;
    });
    final relay = _relayCtrl.text.trim();
    final email = _emailCtrl.text.trim();
    if (relay.isEmpty) {
      setState(() => _localError = '请填写同步服务器地址');
      return;
    }
    if (email.isEmpty || !email.contains('@')) {
      setState(() => _localError = '请输入有效的账户邮箱');
      return;
    }

    setState(() => _sendingCode = true);
    try {
      final res = await widget.controller.sendVerificationCode(
        relayUrl: relay,
        email: email,
        purpose: 'reset_account',
      );
      if (!mounted) return;
      final cd = (res['cooldown_sec'] as num?)?.toInt() ?? 60;
      _startCooldown(cd);
      setState(() => _infoMsg = '重置验证码已发送至 $email，10 分钟内有效');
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

  Future<void> _submit() async {
    setState(() => _localError = null);
    if (!_confirmed) {
      setState(() => _localError = '请先勾选确认永久清空原加密数据');
      return;
    }
    if (_resetCloud && _otpCtrl.text.trim().length != 6) {
      setState(() => _localError = '请输入 6 位邮箱重置验证码');
      return;
    }
    final ok = await widget.controller.resetAccount(
      resetCloud: _resetCloud,
      relayUrl: _relayCtrl.text.trim(),
      email: _emailCtrl.text.trim(),
      verificationCode: _otpCtrl.text.trim(),
    );
    if (!mounted) return;
    if (ok) {
      Navigator.of(context).pop();
    } else {
      setState(() => _localError = widget.controller.lastError ?? '重置失败');
    }
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);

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

    final canSubmit = !ctrl.busy &&
        _confirmed &&
        (!_resetCloud || _otpCtrl.text.trim().length == 6);

    return AnimatedBuilder(
      animation: ctrl,
      builder: (context, _) => SingleChildScrollView(
        padding: const EdgeInsets.all(22),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                const Icon(
                  Icons.warning_amber_rounded,
                  color: VeylColors.dangerFg,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    '忘记主密码 / 重置账号',
                    style: Theme.of(context)
                        .textTheme
                        .titleMedium
                        ?.copyWith(fontWeight: FontWeight.w700),
                  ),
                ),
                IconButton(
                  onPressed: ctrl.busy ? null : () => Navigator.of(context).pop(),
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: VeylColors.warnBg,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(
                  color: VeylColors.warnFg.withValues(alpha: 0.25),
                ),
              ),
              child: const Text(
                '零知识安全架构无法在服务端找回或解密您的主密码。重置账号将永久清除旧密文与本机凭据，以便您使用该邮箱重新注册。',
                style: TextStyle(
                  fontSize: 12.5,
                  color: VeylColors.warnFg,
                ),
              ),
            ),
            const SizedBox(height: 12),
            SwitchListTile(
              key: const Key('reset_cloud_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text(
                '同时重置云端同步账号（需邮箱验证码）',
                style: TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600),
              ),
              subtitle: Text(
                widget.hasLocalVault
                    ? '关闭则仅清空本机保险库，不删除云端同步数据'
                    : '将清空云端旧密文并释放邮箱以供重新注册',
                style: TextStyle(fontSize: 12, color: muted),
              ),
              value: _resetCloud,
              onChanged: widget.hasLocalVault
                  ? (v) => setState(() {
                        _resetCloud = v;
                        _localError = null;
                      })
                  : null,
            ),
            if (_resetCloud) ...[
              const SizedBox(height: 8),
              TextField(
                key: const Key('reset_relay_field'),
                controller: _relayCtrl,
                decoration: const InputDecoration(
                  labelText: '同步服务地址 (Relay URL)',
                  hintText: kDefaultRelayUrl,
                ),
              ),
              const SizedBox(height: 10),
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    child: TextField(
                      key: const Key('reset_email_field'),
                      controller: _emailCtrl,
                      keyboardType: TextInputType.emailAddress,
                      decoration: const InputDecoration(
                        labelText: '账户邮箱',
                        hintText: 'you@kuropass.com',
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Padding(
                    padding: const EdgeInsets.only(top: 6),
                    child: FilledButton.tonal(
                      key: const Key('reset_send_code_btn'),
                      onPressed:
                          (_sendingCode || _cooldownSec > 0 || ctrl.busy)
                              ? null
                              : _sendResetCode,
                      child: Text(
                        _cooldownSec > 0
                            ? '${_cooldownSec}s 后重发'
                            : (_sendingCode ? '发送中...' : '获取重置验证码'),
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 14),
              Text(
                '输入邮箱收到的 6 位重置验证码',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: muted,
                ),
              ),
              const SizedBox(height: 8),
              Center(
                child: Pinput(
                  key: const Key('reset_otp_pinput'),
                  controller: _otpCtrl,
                  length: 6,
                  defaultPinTheme: pinTheme,
                  focusedPinTheme: pinTheme.copyDecorationWith(
                    border: Border.all(color: VeylTheme.accentOf(context), width: 1.5),
                  ),
                  onChanged: (_) => setState(() {}),
                ),
              ),
            ],
            if (_infoMsg != null) ...[
              const SizedBox(height: 10),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: VeylColors.successBg,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Text(
                  _infoMsg!,
                  style: const TextStyle(
                    fontSize: 12.5,
                    color: VeylColors.successFg,
                  ),
                ),
              ),
            ],
            const SizedBox(height: 12),
            InkWell(
              borderRadius: BorderRadius.circular(8),
              onTap: () => setState(() => _confirmed = !_confirmed),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Row(
                  children: [
                    Checkbox(
                      key: const Key('reset_confirm_checkbox'),
                      value: _confirmed,
                      onChanged: (v) =>
                          setState(() => _confirmed = v ?? false),
                    ),
                    const Expanded(
                      child: Text(
                        '我已知晓：原加密数据将永久清空且不可恢复',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            if (_localError != null) ...[
              const SizedBox(height: 8),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: VeylColors.dangerBg,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Text(
                  _localError!,
                  style: const TextStyle(
                    fontSize: 12.5,
                    color: VeylColors.dangerFg,
                  ),
                ),
              ),
            ],
            const SizedBox(height: 14),
            FilledButton(
              key: const Key('reset_submit_btn'),
              style: FilledButton.styleFrom(
                backgroundColor: VeylColors.dangerFg,
                foregroundColor: Colors.white,
              ),
              onPressed: canSubmit ? _submit : null,
              child: ctrl.busy
                  ? const SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(
                        strokeWidth: 2,
                        color: Colors.white,
                      ),
                    )
                  : const Text('确认永久清空并重置账号'),
            ),
          ],
        ),
      ),
    );
  }
}
