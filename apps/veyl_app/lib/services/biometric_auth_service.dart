import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';

import 'build_features.dart';

enum BiometricKind {
  none,
  faceId,
  touchId,
  biometric,
}

class BiometricCapability {
  const BiometricCapability({
    required this.supported,
    required this.enrolled,
    required this.kind,
  });

  final bool supported;
  final bool enrolled;
  final BiometricKind kind;

  String get displayLabel {
    switch (kind) {
      case BiometricKind.faceId:
        return 'Face ID 面容识别';
      case BiometricKind.touchId:
        return 'Touch ID 指纹';
      case BiometricKind.biometric:
        return '生物识别';
      case BiometricKind.none:
        return '生物识别';
    }
  }
}

abstract class BiometricAuthService {
  Future<BiometricCapability> checkCapability();
  Future<bool> authenticate({required String reason});
  Future<Map<String, dynamic>?> readUnlockBundle();
  Future<void> writeUnlockBundle(Map<String, dynamic> bundle);
  Future<void> deleteUnlockBundle();
}

class LocalBiometricAuthService implements BiometricAuthService {
  static const _storageKey = 'kuropass_biometric_unlock_bundle';

  final LocalAuthentication _auth = LocalAuthentication();
  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    mOptions: MacOsOptions(
      accountName: kAppBundleId,
      usesDataProtectionKeychain: kStoreDistribution,
      accessibility: KeychainAccessibility.unlocked_this_device,
    ),
    iOptions: IOSOptions(
      accountName: kAppBundleId,
      accessibility: KeychainAccessibility.unlocked_this_device,
    ),
  );

  @override
  Future<BiometricCapability> checkCapability() async {
    try {
      final deviceSupported = await _auth.isDeviceSupported();
      final canCheck = await _auth.canCheckBiometrics;
      final available = await _auth.getAvailableBiometrics();
      final enrolled = available.isNotEmpty;
      final supported = deviceSupported && (canCheck || enrolled);

      BiometricKind kind = BiometricKind.none;
      if (supported) {
        if (available.contains(BiometricType.face)) {
          kind = BiometricKind.faceId;
        } else if (available.contains(BiometricType.fingerprint)) {
          kind = BiometricKind.touchId;
        } else if (Platform.isIOS) {
          kind = BiometricKind.faceId;
        } else if (Platform.isMacOS) {
          kind = BiometricKind.touchId;
        } else {
          kind = BiometricKind.biometric;
        }
      }

      return BiometricCapability(
        supported: supported,
        enrolled: enrolled,
        kind: kind,
      );
    } on MissingPluginException {
      return const BiometricCapability(
        supported: false,
        enrolled: false,
        kind: BiometricKind.none,
      );
    } on PlatformException {
      return const BiometricCapability(
        supported: false,
        enrolled: false,
        kind: BiometricKind.none,
      );
    } catch (_) {
      return const BiometricCapability(
        supported: false,
        enrolled: false,
        kind: BiometricKind.none,
      );
    }
  }

  @override
  Future<bool> authenticate({required String reason}) async {
    try {
      return await _auth.authenticate(
        localizedReason: reason,
        options: const AuthenticationOptions(
          biometricOnly: false,
          stickyAuth: true,
          useErrorDialogs: true,
        ),
      );
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<Map<String, dynamic>?> readUnlockBundle() async {
    try {
      final raw = await _storage.read(key: _storageKey);
      if (raw == null || raw.trim().isEmpty) return null;
      final parsed = jsonDecode(raw);
      if (parsed is Map) {
        return Map<String, dynamic>.from(parsed);
      }
      return null;
    } catch (_) {
      return null;
    }
  }

  @override
  Future<void> writeUnlockBundle(Map<String, dynamic> bundle) async {
    try {
      await _storage.delete(key: _storageKey);
    } catch (_) {}
    await _storage.write(key: _storageKey, value: jsonEncode(bundle));
  }

  @override
  Future<void> deleteUnlockBundle() async {
    try {
      await _storage.delete(key: _storageKey);
    } catch (_) {}
  }
}

class FakeBiometricAuthService implements BiometricAuthService {
  FakeBiometricAuthService({
    this.supported = true,
    this.enrolled = true,
    this.kind = BiometricKind.faceId,
    this.nextAuthResult = true,
  });

  bool supported;
  bool enrolled;
  BiometricKind kind;
  bool nextAuthResult;
  int authenticateCalls = 0;
  int readBundleCalls = 0;
  Map<String, dynamic>? storedBundle;

  @override
  Future<BiometricCapability> checkCapability() async => BiometricCapability(
        supported: supported,
        enrolled: enrolled,
        kind: supported ? kind : BiometricKind.none,
      );

  @override
  Future<bool> authenticate({required String reason}) async {
    authenticateCalls++;
    return supported && nextAuthResult;
  }

  @override
  Future<Map<String, dynamic>?> readUnlockBundle() async {
    readBundleCalls++;
    return storedBundle;
  }

  @override
  Future<void> writeUnlockBundle(Map<String, dynamic> bundle) async {
    storedBundle = Map<String, dynamic>.from(bundle);
  }

  @override
  Future<void> deleteUnlockBundle() async {
    storedBundle = null;
  }
}
