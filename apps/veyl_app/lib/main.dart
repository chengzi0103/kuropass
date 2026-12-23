import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'ffi/veyl_bridge.dart';
import 'models/vault_models.dart';
import 'screens/home_shell.dart';
import 'screens/unlock_screen.dart';
import 'services/biometric_auth_service.dart';
import 'services/deep_link_service.dart';
import 'services/update_service.dart';
import 'state/vault_controller.dart';
import 'theme/veyl_theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const VeylApp());
}

class VeylApp extends StatefulWidget {
  const VeylApp({
    super.key,
    this.backend,
    this.biometricAuth,
    this.deepLinkService,
    this.initialDeepLink,
    this.httpClient,
    this.updateService,
    this.enableAutoUpdateCheck,
    this.enableEmbeddedDaemon,
    this.enableAutoSync,
    this.filePickerOverride,
    this.savePathOverride,
  });

  final VeylBackend? backend;
  final BiometricAuthService? biometricAuth;
  final DeepLinkService? deepLinkService;
  final String? initialDeepLink;
  final http.Client? httpClient;
  final UpdateService? updateService;
  final bool? enableAutoUpdateCheck;
  final bool? enableEmbeddedDaemon;
  final bool? enableAutoSync;
  final Future<PickedLocalFile?> Function()? filePickerOverride;
  final Future<String?> Function(String suggestedName)? savePathOverride;

  @override
  State<VeylApp> createState() => _VeylAppState();
}

class _VeylAppState extends State<VeylApp> with WidgetsBindingObserver {
  late final VaultController _controller;
  ThemeMode _themeMode = ThemeMode.system;
  bool _ready = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _controller = VaultController(
      backend: widget.backend,
      biometricAuth: widget.biometricAuth,
      deepLinkService: widget.deepLinkService,
      initialDeepLink: widget.initialDeepLink,
      httpClient: widget.httpClient,
      updateService: widget.updateService,
      enableAutoUpdateCheck: widget.enableAutoUpdateCheck,
      enableEmbeddedDaemon: widget.enableEmbeddedDaemon,
      enableAutoSync: widget.enableAutoSync,
      filePickerOverride: widget.filePickerOverride,
      savePathOverride: widget.savePathOverride,
    );
    _controller.initialize().whenComplete(() {
      if (mounted) {
        setState(() => _ready = true);
      }
    });
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _controller.setAppLifecycleState(state);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _controller.dispose();
    super.dispose();
  }

  void _toggleTheme() {
    setState(() {
      _themeMode = switch (_themeMode) {
        ThemeMode.system => ThemeMode.light,
        ThemeMode.light => ThemeMode.dark,
        ThemeMode.dark => ThemeMode.system,
      };
    });
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'KuroPass',
      debugShowCheckedModeBanner: false,
      theme: VeylTheme.light(),
      darkTheme: VeylTheme.dark(),
      themeMode: _themeMode,
      home: AnimatedBuilder(
        animation: _controller,
        builder: (context, _) {
          if (!_ready) {
            return const Scaffold(
              body: Center(child: CircularProgressIndicator()),
            );
          }
          if (!_controller.status.unlocked) {
            return UnlockScreen(controller: _controller);
          }
          return HomeShell(
            controller: _controller,
            themeMode: _themeMode,
            onToggleTheme: _toggleTheme,
          );
        },
      ),
    );
  }
}
