import 'dart:async';

import 'package:flutter/services.dart';

class DeepLinkService {
  static const MethodChannel _channel = MethodChannel('com.chenzi.kuropass/deeplink');

  final StreamController<String> _controller = StreamController<String>.broadcast();
  final String? _initialOverride;
  final bool disablePlatformChannel;
  bool _initialized = false;

  DeepLinkService({
    String? initialLinkOverride,
    this.disablePlatformChannel = false,
  }) : _initialOverride = initialLinkOverride;

  Stream<String> get links => _controller.stream;

  Future<String?> init() async {
    if (_initialized) return null;
    _initialized = true;
    if (_initialOverride != null && _initialOverride.trim().isNotEmpty) {
      return _initialOverride.trim();
    }
    if (disablePlatformChannel) {
      return null;
    }
    try {
      _channel.setMethodCallHandler((call) async {
        if (call.method == 'onDeepLink' && call.arguments is String) {
          final raw = (call.arguments as String).trim();
          if (raw.isNotEmpty && !_controller.isClosed) {
            _controller.add(raw);
          }
        }
      });
      final initial = await _channel.invokeMethod<String>('getInitialLink');
      final clean = initial?.trim();
      return (clean != null && clean.isNotEmpty) ? clean : null;
    } on MissingPluginException {
      return null;
    } catch (_) {
      return null;
    }
  }

  void emitLink(String uri) {
    final clean = uri.trim();
    if (clean.isNotEmpty && !_controller.isClosed) {
      _controller.add(clean);
    }
  }

  void dispose() {
    if (!_controller.isClosed) {
      _controller.close();
    }
  }
}
