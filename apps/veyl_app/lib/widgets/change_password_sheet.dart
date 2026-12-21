import 'package:flutter/material.dart';
import '../models/vault_models.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import 'password_strength_meter.dart';

Future<void> showChangePasswordSheet(
  BuildContext context,
  VaultController controller,
) {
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
          child: _ChangePasswordForm(controller: controller),
        ),
      ),
    ),
  );
}

class _ChangePasswordForm extends StatefulWidget {
  const _ChangePasswordForm({required this.controller});
  final VaultController controller;

  @override
  State<_ChangePasswordForm> createState() => _ChangePasswordFormState();
}

class _ChangePasswordFormState extends State<_ChangePasswordForm> {
  final _oldCtrl = TextEditingController();
  final _newCtrl = TextEditingController();
  final _confirmCtrl = TextEditingController();
  final _hintCtrl = TextEditingController();

  bool _biometricResetMode = false;
  bool _obscureOld = true;
  bool _obscureNew = true;
  PasswordStrengthInfo? _strength;
  String? _localError;

  @override
  void initState() {
    super.initState();
    _hintCtrl.text = widget.controller.status.passwordHint ?? '';
  }

  @override
  void dispose() {
    _oldCtrl.dispose();
    _newCtrl.dispose();
    _confirmCtrl.dispose();
    _hintCtrl.dispose();
    super.dispose();
  }

  Future<void> _generateStrong() async {
    final pwd = await widget.controller.generatePassword(
      length: 20,
      symbols: true,
      domain: 'kuropass-master',
    );
    if (!mounted) return;
    setState(() {
      _newCtrl.text = pwd;
      _confirmCtrl.text = pwd;
      _obscureNew = false;
    });
  }

  Future<void> _submit() async {
    setState(() => _localError = null);
    final ctrl = widget.controller;
    final oldPw = _oldCtrl.text;
    final newPw = _newCtrl.text;
    final confirmPw = _confirmCtrl.text;
    final hint = _hintCtrl.text.trim();

    if (!_biometricResetMode) {
      if (oldPw.isEmpty) {
        setState(() => _localError = '请输入当前主密码');
        return;
      }
    }
    if (newPw.length < 8) {
      setState(() => _localError = '新主密码至少需要 8 位字符');
      return;
    }
    if (!_biometricResetMode && newPw == oldPw) {
      setState(() => _localError = '新主密码不能与当前主密码相同');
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

    final report = _strength ??
        await ctrl.checkPasswordStrength(newPw, email: ctrl.status.email);
    if (!mounted) return;
    if (!report.meetsMasterPolicy) {
      setState(
        () => _localError = '新主密码强度不足（当前 ${report.label}），请混合大小写字母、数字或随机词组',
      );
      return;
    }

    final bool ok;
    if (_biometricResetMode) {
      ok = await ctrl.resetMasterPasswordWithBiometrics(
        newPassword: newPw,
        passwordHint: hint.isEmpty ? null : hint,
      );
    } else {
      ok = await ctrl.changeMasterPassword(
        currentPassword: oldPw,
        newPassword: newPw,
      );
    }
    if (!mounted) return;
    if (ok) {
      Navigator.of(context).pop();
    } else {
      setState(() => _localError = ctrl.lastError ?? '修改主密码失败');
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
                const Icon(Icons.lock_reset_outlined, color: VeylColors.cobalt),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '修改主密码 (零知识轮换)',
                        style: Theme.of(context)
                            .textTheme
                            .titleMedium
                            ?.copyWith(fontWeight: FontWeight.w700),
                      ),
                      Text(
                        '生成新盐值并重新加密 AccountKeyset，原有密钥库与云端密文保持完整',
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
            const SizedBox(height: 14),
            if (ctrl.canUseBiometricUnlock) ...[
              SegmentedButton<bool>(
                key: const Key('chg_mode_segment'),
                segments: [
                  const ButtonSegment(value: false, label: Text('验证旧主密码')),
                  ButtonSegment(
                    value: true,
                    label: Text('忘记旧密码 · ${ctrl.biometricCapability.displayLabel}重设'),
                  ),
                ],
                selected: {_biometricResetMode},
                onSelectionChanged: (s) => setState(() {
                  _biometricResetMode = s.first;
                  _localError = null;
                }),
              ),
              const SizedBox(height: 12),
            ],
            if (_biometricResetMode) ...[
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: VeylColors.successBg,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Row(
                  children: [
                    const Icon(
                      Icons.verified_user_outlined,
                      size: 18,
                      color: VeylColors.successFg,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        '确认后将调起系统 ${ctrl.biometricCapability.displayLabel} 验证本人身份，无需旧主密码即可无损重设并保留全部凭证。',
                        style: const TextStyle(
                          fontSize: 12,
                          color: VeylColors.successFg,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ] else ...[
              TextField(
                key: const Key('chg_old_pw_field'),
                controller: _oldCtrl,
                obscureText: _obscureOld,
                decoration: InputDecoration(
                  labelText: '当前主密码',
                  suffixIcon: IconButton(
                    icon: Icon(
                      _obscureOld
                          ? Icons.visibility_outlined
                          : Icons.visibility_off_outlined,
                      size: 19,
                    ),
                    onPressed: () => setState(() => _obscureOld = !_obscureOld),
                  ),
                ),
              ),
            ],
            const SizedBox(height: 12),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('chg_new_pw_field'),
                    controller: _newCtrl,
                    obscureText: _obscureNew,
                    onChanged: (_) => setState(() {}),
                    decoration: InputDecoration(
                      labelText: '新主密码（至少 8 位）',
                      suffixIcon: IconButton(
                        icon: Icon(
                          _obscureNew
                              ? Icons.visibility_outlined
                              : Icons.visibility_off_outlined,
                          size: 19,
                        ),
                        onPressed: () =>
                            setState(() => _obscureNew = !_obscureNew),
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Padding(
                  padding: const EdgeInsets.only(top: 6),
                  child: FilledButton.tonalIcon(
                    onPressed: ctrl.busy ? null : _generateStrong,
                    icon: const Icon(Icons.casino_outlined, size: 17),
                    label: const Text('随机强密'),
                  ),
                ),
              ],
            ),
            PasswordStrengthMeter(
              controller: ctrl,
              password: _newCtrl.text,
              email: ctrl.status.email,
              onChanged: (info) => _strength = info,
            ),
            const SizedBox(height: 12),
            TextField(
              key: const Key('chg_confirm_pw_field'),
              controller: _confirmCtrl,
              obscureText: _obscureNew,
              onSubmitted: (_) => _submit(),
              decoration: const InputDecoration(
                labelText: '确认新主密码',
              ),
            ),
            if (_biometricResetMode) ...[
              const SizedBox(height: 10),
              TextField(
                key: const Key('chg_hint_field'),
                controller: _hintCtrl,
                decoration: const InputDecoration(
                  labelText: '密码提示词（可选）',
                  hintText: '切勿直接填写主密码',
                ),
              ),
            ],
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
              key: const Key('chg_submit_btn'),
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
                      _biometricResetMode ? '验证生物识别并重设主密码' : '确认修改主密码',
                    ),
            ),
          ],
        ),
      ),
    );
  }
}
