import 'package:flutter/material.dart';
import '../models/vault_models.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';

class PasswordStrengthMeter extends StatefulWidget {
  const PasswordStrengthMeter({
    super.key,
    required this.controller,
    required this.password,
    this.email,
    this.requireMasterPolicy = true,
    this.onChanged,
  });

  final VaultController controller;
  final String password;
  final String? email;
  final bool requireMasterPolicy;
  final ValueChanged<PasswordStrengthInfo?>? onChanged;

  @override
  State<PasswordStrengthMeter> createState() => _PasswordStrengthMeterState();
}

class _PasswordStrengthMeterState extends State<PasswordStrengthMeter> {
  PasswordStrengthInfo? _info;
  int _seq = 0;

  @override
  void initState() {
    super.initState();
    if (widget.password.isNotEmpty) {
      _evaluate();
    }
  }

  @override
  void didUpdateWidget(covariant PasswordStrengthMeter oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.password != widget.password || oldWidget.email != widget.email) {
      if (widget.password.isEmpty) {
        _seq++;
        setState(() => _info = null);
        widget.onChanged?.call(null);
      } else {
        _evaluate();
      }
    }
  }

  Future<void> _evaluate() async {
    final mySeq = ++_seq;
    final res = await widget.controller.checkPasswordStrength(
      widget.password,
      email: widget.email,
    );
    if (!mounted || mySeq != _seq) return;
    setState(() => _info = res);
    widget.onChanged?.call(res);
  }

  @override
  Widget build(BuildContext context) {
    if (widget.password.isEmpty || _info == null) {
      return const SizedBox.shrink();
    }
    final info = _info!;
    final muted = VeylTheme.mutedOf(context);
    final border = VeylTheme.borderOf(context);

    final Color barColor = switch (info.score) {
      0 || 1 => VeylTheme.dangerFgOf(context),
      2 => VeylTheme.warnFgOf(context),
      3 => VeylTheme.accentOf(context),
      _ => VeylTheme.successFgOf(context),
    };

    final int filledSegments = info.score == 0 ? 1 : info.score.clamp(1, 4);
    final hintText = info.warning ??
        (info.suggestions.isNotEmpty ? info.suggestions.first : null);

    return Container(
      key: const Key('password_strength_meter'),
      margin: const EdgeInsets.only(top: 8),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: Theme.of(context).brightness == Brightness.dark
            ? VeylColors.darkCanvas
            : VeylColors.lightCanvas,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: List.generate(4, (idx) {
              final active = idx < filledSegments;
              return Expanded(
                child: Container(
                  height: 5,
                  margin: EdgeInsets.only(right: idx < 3 ? 5 : 0),
                  decoration: BoxDecoration(
                    color: active ? barColor : border,
                    borderRadius: BorderRadius.circular(99),
                  ),
                ),
              );
            }),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 4,
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(
                '密码强度：${info.label} (${info.score}/4 · ${info.charCount} 位)',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: barColor,
                ),
              ),
              if (info.crackTimeDisplay.isNotEmpty)
                Text(
                  '离线破解耗时：${info.crackTimeDisplay}',
                  style: TextStyle(fontSize: 11.5, color: muted),
                ),
            ],
          ),
          if (widget.requireMasterPolicy && !info.meetsMasterPolicy) ...[
            const SizedBox(height: 4),
            const Text(
              '主密码至少需要 8 位字符且强度达到「一般」及以上（建议混合随机词组与符号）',
              style: TextStyle(
                fontSize: 11.5,
                color: VeylColors.dangerFg,
                fontWeight: FontWeight.w500,
              ),
            ),
          ] else if (hintText != null && hintText.isNotEmpty) ...[
            const SizedBox(height: 4),
            Text(
              hintText,
              style: TextStyle(fontSize: 11.5, color: muted),
            ),
          ],
        ],
      ),
    );
  }
}
