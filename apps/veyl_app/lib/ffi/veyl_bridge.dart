import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

typedef _VeylOpenNative = Pointer<Void> Function(Pointer<Utf8>);
typedef _VeylOpenDart = Pointer<Void> Function(Pointer<Utf8>);

typedef _VeylCallNative = Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>);
typedef _VeylCallDart = Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>);

typedef _VeylFreeStrNative = Void Function(Pointer<Utf8>);
typedef _VeylFreeStrDart = void Function(Pointer<Utf8>);

typedef _VeylCloseNative = Void Function(Pointer<Void>);
typedef _VeylCloseDart = void Function(Pointer<Void>);

abstract class VeylBackend {
  Future<Map<String, dynamic>> call(String cmd, [Map<String, dynamic> args = const {}]);
  void close();
}

class VeylFfiException implements Exception {
  final String message;
  VeylFfiException(this.message);
  @override
  String toString() => message;
}

class _Bindings {
  final DynamicLibrary lib;
  late final _VeylOpenDart open;
  late final _VeylCallDart call;
  late final _VeylFreeStrDart freeStr;
  late final _VeylCloseDart close;

  _Bindings() : lib = _loadLibrary() {
    open = lib.lookupFunction<_VeylOpenNative, _VeylOpenDart>('veyl_open');
    call = lib.lookupFunction<_VeylCallNative, _VeylCallDart>('veyl_call');
    freeStr = lib.lookupFunction<_VeylFreeStrNative, _VeylFreeStrDart>('veyl_free_string');
    close = lib.lookupFunction<_VeylCloseNative, _VeylCloseDart>('veyl_close');
  }

  static DynamicLibrary _loadLibrary() {
    if (Platform.isIOS) {
      return DynamicLibrary.process();
    }
    if (Platform.isMacOS) {
      final exeDir = File(Platform.resolvedExecutable).parent;
      final candidates = <String>[
        '${exeDir.parent.path}/Frameworks/libveyl_ffi.dylib',
        '${exeDir.parent.parent.parent.path}/veyl_ffi_pod/libveyl_ffi.dylib',
        '${Directory.current.path}/target/release/libveyl_ffi.dylib',
        '${Directory.current.path}/../../target/release/libveyl_ffi.dylib',
      ];
      for (final p in candidates) {
        if (File(p).existsSync()) {
          return DynamicLibrary.open(p);
        }
      }
      return DynamicLibrary.open('libveyl_ffi.dylib');
    }
    if (Platform.isAndroid) {
      return DynamicLibrary.open('libveyl_ffi.so');
    }
    if (Platform.isLinux) {
      final exeDir = File(Platform.resolvedExecutable).parent;
      final candidates = <String>[
        '${exeDir.path}/lib/libveyl_ffi.so',
        '${exeDir.path}/libveyl_ffi.so',
        '${Directory.current.path}/target/release/libveyl_ffi.so',
        '${Directory.current.path}/../../target/release/libveyl_ffi.so',
      ];
      for (final p in candidates) {
        if (File(p).existsSync()) {
          return DynamicLibrary.open(p);
        }
      }
      return DynamicLibrary.open('libveyl_ffi.so');
    }
    if (Platform.isWindows) {
      final exeDir = File(Platform.resolvedExecutable).parent;
      final bundleDll = File('${exeDir.path}${Platform.pathSeparator}veyl_ffi.dll');
      if (bundleDll.existsSync()) {
        return DynamicLibrary.open(bundleDll.path);
      }
      return DynamicLibrary.open('veyl_ffi.dll');
    }
    throw UnsupportedError('Unsupported platform for Veyl FFI');
  }
}

class FfiVeylBackend implements VeylBackend {
  final String dbPath;
  final _Bindings _b = _Bindings();
  Pointer<Void>? _handle;

  FfiVeylBackend(this.dbPath) {
    final cPath = dbPath.toNativeUtf8();
    try {
      final ptr = _b.open(cPath);
      if (ptr == nullptr) {
        throw VeylFfiException('无法打开本地加密库: $dbPath');
      }
      _handle = ptr;
    } finally {
      calloc.free(cPath);
    }
  }

  static const Set<String> _heavyCmds = {
    'init_account',
    'unlock',
    'sync_derive_login_auth',
    'sync_import_account',
    'change_master_password',
    'prepare_password_change',
    'commit_password_change',
    'export_share_inline',
    'preview_share_inline',
    'accept_share_inline',
    'seal_direct_share',
    'preview_direct_share',
    'accept_direct_share',
  };

  @override
  Future<Map<String, dynamic>> call(String cmd, [Map<String, dynamic> args = const {}]) async {
    final handle = _handle;
    if (handle == null) {
      throw VeylFfiException('Veyl FFI handle closed');
    }
    final reqJson = jsonEncode({'cmd': cmd, 'args': args});

    // Run CPU-intensive Argon2id derivation in a background Isolate so UI stays 120fps.
    final rawResp = _heavyCmds.contains(cmd)
        ? await Isolate.run(() => _invokeInIsolate(handle.address, reqJson))
        : _invokeSync(handle, reqJson);

    final parsed = jsonDecode(rawResp) as Map<String, dynamic>;
    if (parsed['ok'] != true) {
      throw VeylFfiException(parsed['error']?.toString() ?? 'Unknown Rust FFI error');
    }
    return (parsed['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
  }

  String _invokeSync(Pointer<Void> handle, String reqJson) {
    final cReq = reqJson.toNativeUtf8();
    Pointer<Utf8> cResp = nullptr;
    try {
      cResp = _b.call(handle, cReq);
      return cResp.toDartString();
    } finally {
      calloc.free(cReq);
      if (cResp != nullptr) {
        _b.freeStr(cResp);
      }
    }
  }

  static String _invokeInIsolate(int handleAddress, String reqJson) {
    final b = _Bindings();
    final handle = Pointer<Void>.fromAddress(handleAddress);
    final cReq = reqJson.toNativeUtf8();
    Pointer<Utf8> cResp = nullptr;
    try {
      cResp = b.call(handle, cReq);
      return cResp.toDartString();
    } finally {
      calloc.free(cReq);
      if (cResp != nullptr) {
        b.freeStr(cResp);
      }
    }
  }

  @override
  void close() {
    final h = _handle;
    if (h != null) {
      _handle = null;
      _b.close(h);
    }
  }
}
