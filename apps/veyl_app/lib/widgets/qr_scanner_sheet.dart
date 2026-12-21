import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';

Future<String?> showQrScannerSheet(
  BuildContext context,
  VaultController controller, {
  String title = '扫描或导入二维码',
  String hint = '支持 otpauth://、Google 迁移码、或 kuropasssync:// 配对码',
}) {
  return showModalBottomSheet<String>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    backgroundColor: Colors.transparent,
    builder: (ctx) => Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 560),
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
          child: _QrScannerBody(
            controller: controller,
            title: title,
            hint: hint,
          ),
        ),
      ),
    ),
  );
}

class _QrScannerBody extends StatefulWidget {
  const _QrScannerBody({
    required this.controller,
    required this.title,
    required this.hint,
  });

  final VaultController controller;
  final String title;
  final String hint;

  @override
  State<_QrScannerBody> createState() => _QrScannerBodyState();
}

class _QrScannerBodyState extends State<_QrScannerBody> {
  final _manualCtrl = TextEditingController();
  late bool _cameraActive;
  bool _handled = false;
  bool _busy = false;
  String? _error;

  bool get _supportsCamera =>
      !kIsWeb && (Platform.isIOS || Platform.isAndroid || Platform.isMacOS);

  @override
  void initState() {
    super.initState();
    // Auto-start camera viewfinder on mobile hardware; on desktop default to file/screen snip with 1-tap camera toggle
    _cameraActive = !kIsWeb && (Platform.isIOS || Platform.isAndroid);
  }

  @override
  void dispose() {
    _manualCtrl.dispose();
    super.dispose();
  }

  void _complete(String raw) {
    if (_handled || raw.trim().isEmpty) return;
    _handled = true;
    if (mounted) Navigator.of(context).pop(raw.trim());
  }

  Future<void> _pickImageFile() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      const group = XTypeGroup(
        label: '二维码图片',
        extensions: ['png', 'jpg', 'jpeg', 'webp'],
      );
      final file = await openFile(acceptedTypeGroups: [group]);
      if (file == null) return;
      final codes = await widget.controller.decodeQrImageFile(file.path);
      if (codes.isNotEmpty) {
        _complete(codes.first);
      }
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _snipMacScreen() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final codes = await widget.controller.captureMacScreenAndDecodeQr();
      if (codes.isNotEmpty) {
        _complete(codes.first);
      } else if (mounted) {
        setState(() => _error = '已取消屏幕框选或未检测到二维码');
      }
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final muted = VeylTheme.mutedOf(context);
    final border = VeylTheme.borderOf(context);

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Row(
            children: [
              const Icon(Icons.qr_code_scanner, color: VeylColors.cobalt),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  widget.title,
                  style: Theme.of(context).textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
              ),
              IconButton(
                onPressed: () => Navigator.of(context).pop(),
                icon: const Icon(Icons.close, size: 20),
              ),
            ],
          ),
          Text(widget.hint, style: TextStyle(fontSize: 12.5, color: muted)),
          const SizedBox(height: 14),
          if (_cameraActive && _supportsCamera) ...[
            ClipRRect(
              borderRadius: BorderRadius.circular(14),
              child: Container(
                height: 240,
                decoration: BoxDecoration(
                  color: Colors.black,
                  border: Border.all(color: border),
                  borderRadius: BorderRadius.circular(14),
                ),
                child: MobileScanner(
                  onDetect: (capture) {
                    for (final barcode in capture.barcodes) {
                      final raw = barcode.rawValue;
                      if (raw != null && raw.trim().isNotEmpty) {
                        _complete(raw);
                        break;
                      }
                    }
                  },
                ),
              ),
            ),
            const SizedBox(height: 12),
          ],
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              if (_supportsCamera)
                OutlinedButton.icon(
                  onPressed: () =>
                      setState(() => _cameraActive = !_cameraActive),
                  icon: Icon(
                    _cameraActive
                        ? Icons.videocam_off_outlined
                        : Icons.videocam_outlined,
                    size: 18,
                  ),
                  label: Text(_cameraActive ? '关闭摄像头' : '打开摄像头扫码'),
                ),
              OutlinedButton.icon(
                onPressed: _busy ? null : _pickImageFile,
                icon: const Icon(Icons.image_outlined, size: 18),
                label: const Text('从图片识别二维码'),
              ),
              if (!kIsWeb &&
                  Platform.isMacOS &&
                  !widget.controller.isSandboxedMacAppStore)
                FilledButton.tonalIcon(
                  onPressed: _busy ? null : _snipMacScreen,
                  icon: const Icon(Icons.crop_free, size: 18),
                  label: const Text('框选屏幕二维码'),
                ),
            ],
          ),
          const SizedBox(height: 14),
          TextField(
            controller: _manualCtrl,
            maxLines: 2,
            decoration: const InputDecoration(
              labelText: '或直接粘贴链接 / 密钥',
              hintText: 'otpauth://totp/... · otpauth-migration://... · kuropasssync://pair?...',
            ),
          ),
          if (_error != null) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: VeylColors.dangerBg,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                _error!,
                style: const TextStyle(fontSize: 12, color: VeylColors.dangerFg),
              ),
            ),
          ],
          const SizedBox(height: 14),
          Row(
            children: [
              Expanded(
                child: OutlinedButton(
                  onPressed: () => Navigator.of(context).pop(),
                  child: const Text('取消'),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: FilledButton(
                  onPressed: _busy
                      ? null
                      : () {
                          final v = _manualCtrl.text.trim();
                          if (v.isEmpty) {
                            setState(() => _error = '请先扫码、选图或粘贴链接');
                            return;
                          }
                          _complete(v);
                        },
                  child: const Text('确认使用'),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
