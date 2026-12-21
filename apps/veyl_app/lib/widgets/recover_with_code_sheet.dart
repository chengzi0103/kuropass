import 'package:flutter/material.dart';
import '../models/vault_models.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import 'password_strength_meter.dart';

Future<void> showRecoverWithCodeSheet(
  BuildContext context,
  VaultController controller, {
  required bool hasLocalVault,
  String? initialEmail,
  String? initialRelayUrl,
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
          child: _RecoverWithCodeForm(
            controller: controller,
            hasLocalVault: hasLocalVault,
            initialEmail: initialEmail,
            initialRelayUrl: initialRelayUrl,
          ),
        ),
      ),
    ),
  );
}

class _RecoverWithCodeForm extends StatefulWidget {
  const _RecoverWithCodeForm({
    required this.controller,
    required this.hasLocalVault,
    this.initialEmail,
    this.initialRelayUrl,
  });

  final VaultController controller;
  final bool hasLocalVault;
  final String? initialEmail;
  final String? initialRelayUrl;

  @override
  State<_RecoverWithCodeForm> createState() => _RecoverWithCodeFormState();
}

class _RecoverWithCodeFormState extends State<_RecoverWithCodeForm> {
  late final TextEditingController _relayCtrl;
  late final TextEditingController _emailCtrl;
  final _codeCtrl = TextEditingController();
  final _newPwCtrl = TextEditingController();
  final _confirmCtrl = TextEditingController();
  final _hintCtrl = TextEditingController();

  bool _obscurePw = true;
  PasswordStrengthInfo? _strength;
  String? _localError;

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
  }

  @override
  void dispose() {
    _relayCtrl.dispose();
    _emailCtrl.dispose();
    _codeCtrl.dispose();
    _newPwCtrl.dispose();
    _confirmCtrl.dispose();
    _hintCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    setState(() => _localError = null);
    final ctrl = widget.controller;
    final code = _codeCtrl.text.trim();
    final newPw = _newPwCtrl.text;
    final confirmPw = _confirmCtrl.text;
    final hint = _hintCtrl.text.trim();
    final email = _emailCtrl.text.trim();
    final relay = _relayCtrl.text.trim();

    if (!widget.hasLocalVault) {
      if (relay.isEmpty) {
        setState(() => _localError = '请填写同步服务地址');
        return;
      }
      if (email.isEmpty || !email.contains('@')) {
        setState(() => _localError = '请输入有效的账户邮箱');
        return;
      }
    }
    if (code.isEmpty) {
      setState(() => _localError = '请输入离线恢复码 (KPR1-...)');
      return;
    }
    if (newPw.length < 8) {
      setState(() => _localError = '新主密码至少需要 8 位字符');
      return;
    }
    if (newPw != confirmPw) {
      setState(() => _localError = '两次输入的新主密码不一致');
      return;
    }
    if (hint.isNotEmpty && hint == newPw) {
      setState(() => _localError = '密码提示词不能与主密码相同');
      return;
    }

    final targetEmail = widget.hasLocalVault ? ctrl.status.email : email;
    final report = _strength ??
        await ctrl.checkPasswordStrength(newPw, email: targetEmail);
    if (!mounted) return;
    if (!report.meetsMasterPolicy) {
      setState(
        () => _localError = '新主密码强度不足（当前 ${report.label}），请混合大小写字母、数字或随机词组',
      );
      return;
    }

    final bool ok;
    if (widget.hasLocalVault) {
      ok = await ctrl.recoverLocalWithCode(
        recoveryCode: code,
        newPassword: newPw,
        passwordHint: hint.isEmpty ? null : hint,
      );
    } else {
      ok = await ctrl.recoverRemoteWithCode(
        relayUrl: relay,
        email: email,
        recoveryCode: code,
        newPassword: newPw,
        passwordHint: hint.isEmpty ? null : hint,
      );
    }
    if (!mounted) return;
    if (ok) {
      Navigator.of(context).pop();
    } else {
      setState(() => _localError = ctrl.lastError ?? '使用恢复码找回失败');
    }
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final muted = VeylTheme.mutedOf(context);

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
                  Icons.health_and_safety_outlined,
                  color: VeylColors.cobalt,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '使用恢复码无损找回主密码',
                        style: Theme.of(context)
                            .textTheme
                            .titleMedium
                            ?.copyWith(fontWeight: FontWeight.w700),
                      ),
                      Text(
                        '使用独立离线恢复码解密主密钥并重设新主密码，全部凭证完好保留',
                        style: TextStyle(fontSize: 12, color: muted),
                      ),
                    ],
                  ),
                ),
                IconButton(
                  onPressed: ctrl.busy ? null : () => Navigator.of(context).pop(),
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
            if (!widget.hasLocalVault) ...[
              const SizedBox(height: 12),
              TextField(
                key: const Key('recover_relay_field'),
                controller: _relayCtrl,
                decoration: const InputDecoration(
                  labelText: '同步服务地址 (Relay URL)',
                  hintText: kDefaultRelayUrl,
                ),
              ),
              const SizedBox(height: 10),
              TextField(
                key: const Key('recover_email_field'),
                controller: _emailCtrl,
                keyboardType: TextInputType.emailAddress,
                decoration: const InputDecoration(
                  labelText: '账户邮箱',
                  hintText: 'you@kuropass.com',
                ),
              ),
            ],
            const SizedBox(height: 14),
            TextField(
              key: const Key('recover_code_field'),
              controller: _codeCtrl,
              decoration: const InputDecoration(
                labelText: '离线恢复码 (KPR1-...)',
                hintText: 'KPR1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX',
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              key: const Key('recover_new_pw_field'),
              controller: _newPwCtrl,
              obscureText: _obscurePw,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                labelText: '设置新主密码（至少 8 位）',
                suffixIcon: IconButton(
                  icon: Icon(
                    _obscurePw
                        ? Icons.visibility_outlined
                        : Icons.visibility_off_outlined,
                    size: 19,
                  ),
                  onPressed: () => setState(() => _obscurePw = !_obscurePw),
                ),
              ),
            ),
            PasswordStrengthMeter(
              controller: ctrl,
              password: _newPwCtrl.text,
              email: widget.hasLocalVault ? ctrl.status.email : _emailCtrl.text,
              onChanged: (info) => _strength = info,
            ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('recover_confirm_pw_field'),
              controller: _confirmCtrl,
              obscureText: _obscurePw,
              onSubmitted: (_) => ctrl.busy ? null : _submit(),
              decoration: const InputDecoration(
                labelText: '确认新主密码',
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('recover_hint_field'),
              controller: _hintCtrl,
              decoration: const InputDecoration(
                labelText: '新密码提示词（可选）',
                hintText: '留空保持原提示，切勿直接填写主密码',
              ),
            ),
            if (_localError != null) ...[
              const SizedBox(height: 10),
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
            const SizedBox(height: 16),
            FilledButton(
              key: const Key('recover_submit_btn'),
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
                  : const Text('恢复并解锁保险库'),
            ),
          ],
        ),
      ),
    );
  }
}
