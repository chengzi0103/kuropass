import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import '../models/vault_models.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';

class StorageQuotaBar extends StatelessWidget {
  const StorageQuotaBar({
    super.key,
    required this.usage,
    this.compact = false,
  });

  final StorageUsage usage;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final surface = VeylTheme.surfaceOf(context);
    final barColor = usage.ratio >= 0.9
        ? VeylTheme.dangerFgOf(context)
        : usage.ratio >= 0.7
            ? VeylTheme.warnFgOf(context)
            : VeylTheme.accentOf(context);

    return Container(
      key: const Key('storage_quota_bar'),
      padding: EdgeInsets.symmetric(
        horizontal: 12,
        vertical: compact ? 8 : 10,
      ),
      decoration: BoxDecoration(
        color: surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Icon(Icons.folder_zip_outlined, size: 15, color: barColor),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  '已用 ${usage.formattedUsed} / ${usage.formattedMaxTotal} · 单文件 ≤ ${usage.formattedMaxFile}',
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              const SizedBox(width: 8),
              Text(
                '${usage.fileCount} 个文件',
                style: TextStyle(fontSize: 11.5, color: muted),
              ),
            ],
          ),
          const SizedBox(height: 6),
          ClipRRect(
            borderRadius: BorderRadius.circular(99),
            child: LinearProgressIndicator(
              value: usage.ratio,
              minHeight: 5,
              backgroundColor: border.withValues(alpha: 0.45),
              valueColor: AlwaysStoppedAnimation<Color>(barColor),
            ),
          ),
        ],
      ),
    );
  }
}

class AttachmentListCard extends StatefulWidget {
  const AttachmentListCard({
    super.key,
    required this.ctrl,
    required this.itemId,
    required this.attachments,
    this.title = '加密附件',
  });

  final VaultController ctrl;
  final String itemId;
  final List<FileAttachmentInfo> attachments;
  final String title;

  @override
  State<AttachmentListCard> createState() => _AttachmentListCardState();
}

class _AttachmentListCardState extends State<AttachmentListCard> {
  bool _busy = false;
  String? _error;

  Future<void> _pickAndAttach() async {
    setState(() => _error = null);
    final picked = await widget.ctrl.pickLocalFile();
    if (picked == null) return;
    setState(() => _busy = true);
    try {
      await widget.ctrl.attachFileToItem(widget.itemId, picked);
    } catch (e) {
      if (mounted) {
        setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _confirmRemove(FileAttachmentInfo att) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('移除加密附件？'),
        content: Text('确定删除「${att.fileName}」吗？密文块将被清理并释放 ${att.formattedSize} 空间。'),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('移除'),
          ),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.ctrl.removeAttachmentFromItem(widget.itemId, att.blobId);
    } catch (e) {
      if (mounted) {
        setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _export(FileAttachmentInfo att) async {
    setState(() => _error = null);
    try {
      await widget.ctrl.exportFileBlob(att);
    } catch (e) {
      if (mounted) {
        setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
      }
    }
  }

  IconData _iconFor(FileAttachmentInfo att) {
    if (att.isImage) return Icons.image_outlined;
    if (att.isTextPreviewable) return Icons.description_outlined;
    return Icons.insert_drive_file_outlined;
  }

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final surface = VeylTheme.surfaceOf(context);
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);
    final usage = widget.ctrl.storageUsage;

    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Wrap(
            spacing: 8,
            runSpacing: 8,
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    '${widget.title} (${widget.attachments.length})',
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  Text(
                    '总存储 ${usage.formattedUsed} / ${usage.formattedMaxTotal} · 单文件 ≤ ${usage.formattedMaxFile}',
                    style: TextStyle(fontSize: 11, color: muted),
                  ),
                ],
              ),
              OutlinedButton.icon(
                key: const Key('detail_attach_file_btn'),
                onPressed: _busy ? null : _pickAndAttach,
                icon: const Icon(Icons.attach_file, size: 16),
                label: Text(_busy ? '加密中...' : '添加附件'),
              ),
            ],
          ),
          if (_error != null) ...[
            const SizedBox(height: 8),
            Container(
              padding: const EdgeInsets.all(8),
              decoration: BoxDecoration(
                color: VeylTheme.dangerBgOf(context),
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                _error!,
                style: TextStyle(
                  fontSize: 12,
                  color: VeylTheme.dangerFgOf(context),
                ),
              ),
            ),
          ],
          if (widget.attachments.isEmpty) ...[
            const SizedBox(height: 8),
            Text(
              '暂无附件。可附加密钥证书 (.pem/.p12)、恢复码或配置文件，按需懒解密读取。',
              style: TextStyle(fontSize: 12, color: muted),
            ),
          ] else ...[
            const SizedBox(height: 10),
            ...widget.attachments.map(
              (att) => Container(
                margin: const EdgeInsets.only(bottom: 8),
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 8,
                ),
                decoration: BoxDecoration(
                  color: accentSoft.withValues(alpha: 0.45),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: border),
                ),
                child: Row(
                  children: [
                    Icon(_iconFor(att), size: 19, color: accent),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            att.fileName,
                            style: const TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.w600,
                            ),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          Text(
                            '${att.formattedSize} · ${att.mimeType}',
                            style: TextStyle(fontSize: 11, color: muted),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ],
                      ),
                    ),
                    IconButton(
                      key: Key('att_preview_${att.blobId}'),
                      tooltip: '预览',
                      onPressed: () =>
                          showFilePreviewDialog(context, widget.ctrl, att),
                      icon: const Icon(Icons.visibility_outlined, size: 18),
                    ),
                    IconButton(
                      key: Key('att_export_${att.blobId}'),
                      tooltip: '导出保存',
                      onPressed: () => _export(att),
                      icon: const Icon(Icons.download_outlined, size: 18),
                    ),
                    IconButton(
                      key: Key('att_delete_${att.blobId}'),
                      tooltip: '移除附件',
                      onPressed: _busy ? null : () => _confirmRemove(att),
                      icon: Icon(
                        Icons.delete_outline,
                        size: 18,
                        color: VeylTheme.dangerFgOf(context),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

Future<void> showFilePreviewDialog(
  BuildContext context,
  VaultController ctrl,
  FileAttachmentInfo attachment,
) {
  return showDialog<void>(
    context: context,
    builder: (ctx) => _FilePreviewDialog(ctrl: ctrl, attachment: attachment),
  );
}

class _FilePreviewDialog extends StatefulWidget {
  const _FilePreviewDialog({
    required this.ctrl,
    required this.attachment,
  });

  final VaultController ctrl;
  final FileAttachmentInfo attachment;

  @override
  State<_FilePreviewDialog> createState() => _FilePreviewDialogState();
}

class _FilePreviewDialogState extends State<_FilePreviewDialog> {
  static const int _kMaxTextPreviewBytes = 256 * 1024;
  bool _loading = true;
  String? _error;
  Uint8List? _bytes;
  bool _truncated = false;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final att = widget.attachment;
    if (!att.isImage && !att.isTextPreviewable) {
      setState(() => _loading = false);
      return;
    }
    try {
      final res = await widget.ctrl.readFileBlobBytes(
        att.blobId,
        maxPreviewBytes: att.isImage ? null : _kMaxTextPreviewBytes,
      );
      if (!mounted) return;
      setState(() {
        _bytes = res.bytes;
        _truncated = res.truncated;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString().replaceFirst('Exception: ', '');
        _loading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final att = widget.attachment;
    final muted = VeylTheme.mutedOf(context);
    final border = VeylTheme.borderOf(context);
    final decodedText =
        (_bytes != null && att.isTextPreviewable)
            ? utf8.decode(_bytes!, allowMalformed: true)
            : null;

    return AlertDialog(
      title: Text(
        att.fileName,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
      content: SizedBox(
        width: 560,
        child: _loading
            ? const Padding(
                padding: EdgeInsets.all(24),
                child: Center(child: CircularProgressIndicator()),
              )
            : _error != null
                ? Text(
                    _error!,
                    style: TextStyle(color: VeylTheme.dangerFgOf(context)),
                  )
                : att.isImage && _bytes != null
                    ? ConstrainedBox(
                        constraints: const BoxConstraints(maxHeight: 420),
                        child: ClipRRect(
                          borderRadius: BorderRadius.circular(10),
                          child: InteractiveViewer(
                            child: Image.memory(_bytes!, fit: BoxFit.contain),
                          ),
                        ),
                      )
                    : decodedText != null
                        ? Column(
                            mainAxisSize: MainAxisSize.min,
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              if (_truncated)
                                Padding(
                                  padding: const EdgeInsets.only(bottom: 8),
                                  child: Text(
                                    '仅显示前 256 KB 内容（完整大小 ${att.formattedSize}），请点击「导出保存」查看全部。',
                                    style: TextStyle(
                                      fontSize: 11.5,
                                      color: VeylTheme.warnFgOf(context),
                                    ),
                                  ),
                                ),
                              ConstrainedBox(
                                constraints: const BoxConstraints(maxHeight: 360),
                                child: Container(
                                  padding: const EdgeInsets.all(12),
                                  decoration: BoxDecoration(
                                    borderRadius: BorderRadius.circular(10),
                                    border: Border.all(color: border),
                                  ),
                                  child: SingleChildScrollView(
                                    child: SelectableText(
                                      decodedText,
                                      style: const TextStyle(
                                        fontFamily: 'monospace',
                                        fontSize: 12.5,
                                      ),
                                    ),
                                  ),
                                ),
                              ),
                            ],
                          )
                        : Column(
                            mainAxisSize: MainAxisSize.min,
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text('大小: ${att.formattedSize}'),
                              const SizedBox(height: 4),
                              Text('MIME 类型: ${att.mimeType}'),
                              if (att.sha256Hex.isNotEmpty) ...[
                                const SizedBox(height: 4),
                                Text(
                                  'SHA-256: ${att.sha256Hex}',
                                  style: TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 11.5,
                                    color: muted,
                                  ),
                                ),
                              ],
                              const SizedBox(height: 10),
                              Text(
                                '此二进制文件不支持内联预览，可点击「导出保存」解密到本地查看。',
                                style: TextStyle(fontSize: 12.5, color: muted),
                              ),
                            ],
                          ),
      ),
      actions: [
        if (decodedText != null)
          TextButton(
            onPressed: () =>
                widget.ctrl.copySensitive(decodedText, label: att.fileName),
            child: const Text('复制内容'),
          ),
        FilledButton.icon(
          key: const Key('preview_export_btn'),
          onPressed: () async {
            await widget.ctrl.exportFileBlob(att);
          },
          icon: const Icon(Icons.download_outlined, size: 17),
          label: const Text('导出保存'),
        ),
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('关闭'),
        ),
      ],
    );
  }
}
