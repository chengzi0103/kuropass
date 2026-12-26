import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:veyl_app/ffi/veyl_bridge.dart';
import 'package:veyl_app/main.dart';
import 'package:veyl_app/models/vault_models.dart';
import 'package:veyl_app/screens/vault_view.dart';
import 'package:veyl_app/services/biometric_auth_service.dart';
import 'package:veyl_app/services/deep_link_service.dart';
import 'package:veyl_app/services/share_link_parser.dart';
import 'package:veyl_app/state/vault_controller.dart';

class _MockVeylBackend implements VeylBackend {
  _MockVeylBackend();

  bool _initialized = false;
  bool _unlocked = false;
  bool _hasRecoveryCode = false;
  String? _recoveryCode;
  String? _passwordHint;
  String? _email;
  String _masterPassword = '';
  String? _pendingNewPassword;
  int _keysetVersion = 1;
  String _relayUrl = '';
  int _cursor = 0;
  bool _sshImported = false;
  bool _hasDirty = false;
  final Map<String, Map<String, dynamic>> _items = {};
  int _seq = 1;
  int _dropSeq = 1;
  final Map<String, String> _directLockedKeys = {};
  final Map<String, Map<String, dynamic>> _exportedDrops = {
    'bW9ja19kZWVwX3NlYWxlZA==': {
      'share_key': 'KP-DEEP-2026',
      'requires_share_key': true,
      'title': 'DeepLink DB Password',
      'sender_email': 'alice@kuropass.com',
      'share_scope': 'item',
      'repo_id': '',
      'items': [
        {
          'kind': 'login',
          'title': 'DeepLink DB Password',
          'username': 'deep_user',
          'password': 'deep_pass_v1',
          'tags': <String>[],
          'git_repos': <Map<String, dynamic>>[],
          'allowed_hosts': <String>[],
        },
      ],
    },
  };

  static String _normalizeKey(String? raw) {
    final trimmed = (raw ?? '').trim();
    if (RegExp(r'^kp-[a-z0-9]{4}-[a-z0-9]{4}$', caseSensitive: false)
        .hasMatch(trimmed)) {
      return trimmed.toUpperCase();
    }
    return trimmed;
  }

  static Map<String, dynamic> _cloneItem(Map<String, dynamic> src) {
    final copy = jsonDecode(jsonEncode(src)) as Map<String, dynamic>;
    copy.remove('_vault_id');
    copy.remove('_vault_type');
    return copy;
  }

  final Map<String, Map<String, dynamic>> _blobs = {};
  int _blobSeq = 1;
  int embeddedStartCount = 0;
  int embeddedStopCount = 0;
  bool embeddedRunning = false;

  String _inferMime(String name) {
    final lower = name.toLowerCase();
    if (lower.endsWith('.pem') ||
        lower.endsWith('.crt') ||
        lower.endsWith('.key') ||
        lower.endsWith('.txt') ||
        lower.endsWith('.md') ||
        lower.endsWith('.env') ||
        lower.endsWith('.json') ||
        lower.endsWith('.yaml') ||
        lower.endsWith('.yml')) {
      return 'text/plain';
    }
    if (lower.endsWith('.png')) return 'image/png';
    if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg';
    if (lower.endsWith('.pdf')) return 'application/pdf';
    return 'application/octet-stream';
  }

  Map<String, dynamic> _storageUsageJson() {
    var used = 0;
    var count = 0;
    for (final b in _blobs.values) {
      if (b['deleted'] == true) continue;
      used += b['size_bytes'] as int;
      count++;
    }
    return {
      'used_bytes': used,
      'max_total_bytes': kMaxTotalFileBytes,
      'max_file_bytes': kMaxFileBytes,
      'file_count': count,
    };
  }

  Map<String, dynamic> _attachmentJson(Map<String, dynamic> b) => {
        'blob_id': b['blob_id'],
        'file_name': b['file_name'],
        'mime_type': b['mime_type'],
        'size_bytes': b['size_bytes'],
        'sha256_hex': b['sha256_hex'],
        'created_at': b['created_at'],
      };

  Map<String, dynamic> _storeBlobFromArgs(Map<String, dynamic> args) {
    late final Uint8List bytes;
    late final String fileName;
    final path = (args['path'] as String?)?.trim();
    if (path != null && path.isNotEmpty) {
      final f = File(path);
      bytes = f.readAsBytesSync();
      fileName = ((args['file_name'] as String?)?.trim().isNotEmpty ?? false)
          ? (args['file_name'] as String).trim()
          : f.uri.pathSegments.last;
    } else {
      fileName = args['file_name'] as String;
      bytes = base64Decode((args['data_b64'] as String).trim());
    }
    if (bytes.length > kMaxFileBytes) {
      throw Exception('单个文件大小超过 10 MB 上限');
    }
    final used = _storageUsageJson()['used_bytes'] as int;
    if (used + bytes.length > kMaxTotalFileBytes) {
      throw Exception('文件总存储空间超过 50 MB 上限');
    }
    final blobId = 'blob-${_blobSeq++}';
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final mime = (args['mime_type'] as String?) ?? _inferMime(fileName);
    final rec = <String, dynamic>{
      'blob_id': blobId,
      'vault_id': 'personal',
      'file_name': fileName,
      'mime_type': mime,
      'bytes': bytes,
      'size_bytes': bytes.length,
      'sha256_hex': 'mocksha_$blobId',
      'created_at': now,
      'updated_at': now,
      'deleted': false,
      'dirty': true,
    };
    _blobs[blobId] = rec;
    return rec;
  }

  void _pruneOrphanBlobs() {
    final referenced = <String>{};
    for (final item in _items.values) {
      final fileMap = item['file'];
      if (fileMap is Map && fileMap['blob_id'] is String) {
        referenced.add(fileMap['blob_id'] as String);
      }
      final atts = item['attachments'];
      if (atts is List) {
        for (final a in atts) {
          if (a is Map && a['blob_id'] is String) {
            referenced.add(a['blob_id'] as String);
          }
        }
      }
    }
    _blobs.removeWhere((id, _) => !referenced.contains(id));
  }

  Map<String, dynamic> _evalStrength(String password, String? email) {
    final len = password.length;
    final lower = password.toLowerCase();
    final emailLower = (email ?? '').toLowerCase();
    final isCommon = lower == 'password' ||
        lower == 'password123' ||
        lower == '12345678' ||
        (emailLower.isNotEmpty && lower.contains(emailLower));
    final hasUpper = RegExp(r'[A-Z]').hasMatch(password);
    final hasLower = RegExp(r'[a-z]').hasMatch(password);
    final hasDigit = RegExp(r'[0-9]').hasMatch(password);
    final hasSym = RegExp(r'[^A-Za-z0-9]').hasMatch(password);
    final classes =
        (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSym ? 1 : 0);

    int score;
    if (len == 0 || isCommon || len < 6) {
      score = 0;
    } else if (len < 8 || classes <= 1) {
      score = 1;
    } else if (len < 12 || classes == 2) {
      score = 2;
    } else if (len < 16 || classes == 3) {
      score = 3;
    } else {
      score = 4;
    }

    final label = switch (score) {
      0 => '极弱',
      1 => '较弱',
      2 => '一般',
      3 => '强',
      _ => '极强',
    };

    return {
      'score': score,
      'label': label,
      'guesses_log10': (score * 3.0 + 1.0),
      'crack_time_display': score >= 3 ? 'centuries' : 'less than a second',
      'warning': score < 2 ? '密码过于简单，容易被字典破解' : null,
      'suggestions': score < 2 ? <String>['请使用更长的随机词组并混合符号'] : <String>[],
      'char_count': len,
      'meets_master_policy': len >= 8 && score >= 2,
    };
  }

  @override
  Future<Map<String, dynamic>> call(
    String cmd, [
    Map<String, dynamic> args = const {},
  ]) async {
    switch (cmd) {
      case 'status':
        return {
          'initialized': _initialized,
          'unlocked': _unlocked,
          'email': _email,
          'item_count': _items.length,
          'db_path': '/mock/kuropass.db',
          'has_recovery_code': _hasRecoveryCode,
          'password_hint': _passwordHint,
        };
      case 'check_password_strength':
        return _evalStrength(
          args['password'] as String? ?? '',
          args['email'] as String?,
        );
      case 'validate_email':
        final raw = (args['email'] as String? ?? '').trim().toLowerCase();
        return {
          'valid': raw.contains('@') && raw.contains('.'),
          'normalized': raw,
        };
      case 'init_account':
        _initialized = true;
        _unlocked = true;
        _email = args['email'] as String?;
        _masterPassword = args['master_password'] as String? ?? '';
        _passwordHint = (args['password_hint'] as String?)?.trim();
        if (_passwordHint?.isEmpty == true) _passwordHint = null;
        _keysetVersion = 1;
        return {
          'account_id': 'acct-mock',
          'password_hint': _passwordHint,
        };
      case 'unlock':
        if (args['master_password'] != _masterPassword) {
          throw VeylFfiException(
            'crypto error: AEAD authentication failed (tampered ciphertext or AAD mismatch)',
          );
        }
        _unlocked = true;
        return {'unlocked': true};
      case 'export_biometric_key':
        if (!_unlocked) {
          throw VeylFfiException('vault locked');
        }
        return {
          'account_id': 'acct-mock',
          'email': _email ?? 'user@kuropass.com',
          'keyset_version': _keysetVersion,
          'auk_b64': 'bW9jay1hdWstMzItYnl0ZXM=',
          'server_auth_key_b64': 'bW9jay1hdXRoLTMyLWJ5dGVz',
        };
      case 'unlock_biometric':
        final ver = (args['keyset_version'] as num?)?.toInt();
        if (ver != null && ver != _keysetVersion) {
          throw VeylFfiException('authentication failed');
        }
        _unlocked = true;
        return {'unlocked': true};
      case 'lock':
        _unlocked = false;
        return {'locked': true};
      case 'prepare_password_change':
        if (args['current_password'] != _masterPassword) {
          throw VeylFfiException('当前主密码不正确');
        }
        final nextPw = args['new_password'] as String? ?? '';
        if (nextPw.isEmpty || nextPw == _masterPassword) {
          throw VeylFfiException('新主密码不能与当前主密码相同');
        }
        _pendingNewPassword = nextPw;
        final nextVer = _keysetVersion + 1;
        return {
          'account_id': 'acct-mock',
          'email': _email ?? 'user@kuropass.com',
          'keyset_version': nextVer,
          'old_auth_token_b64': 'b2xkLXRva2VuLTMxLTMy',
          'new_auth_token_b64': 'bmV3LXRva2VuLTMxLTMy',
          'bundle': {
            'account_id': 'acct-mock',
            'email': _email ?? 'user@kuropass.com',
            'account_salt_b64': 'c2FsdA==',
            'kdf_params_json': jsonEncode({
              'alg': 'argon2id-v19',
              'mem_kib': 65536,
              'iterations': 3,
              'parallelism': 4,
            }),
            'keyset_version': nextVer,
            'encrypted_keyset_b64': 'ZW5jLWtz',
          },
        };
      case 'prepare_password_only_migration':
        if (args['current_password'] != _masterPassword) {
          throw VeylFfiException('当前主密码不正确');
        }
        _pendingNewPassword = _masterPassword;
        final nextVer = _keysetVersion + 1;
        return {
          'account_id': 'acct-mock',
          'email': _email ?? 'user@kuropass.com',
          'keyset_version': nextVer,
          'old_auth_token_b64': 'b2xkLXRva2VuLTMxLTMy',
          'new_auth_token_b64': 'bmV3LXRva2VuLTMxLTMy',
          'bundle': {
            'account_id': 'acct-mock',
            'email': _email ?? 'user@kuropass.com',
            'account_salt_b64': 'c2FsdA==',
            'kdf_params_json':
                '{"alg":"argon2id-v19-pw","mem_kib":65536,"iterations":3,"parallelism":4}',
            'keyset_version': nextVer,
            'encrypted_keyset_b64': 'ZW5jLWtz',
          },
        };
      case 'commit_password_change':
        if (_pendingNewPassword == null) {
          throw VeylFfiException('no pending password change');
        }
        _masterPassword = _pendingNewPassword!;
        _pendingNewPassword = null;
        _keysetVersion += 1;
        return {
          'keyset_version': _keysetVersion,
        };
      case 'cancel_password_change':
        _pendingNewPassword = null;
        return {'cancelled': true};
      case 'change_master_password':
        if (args['current_password'] != _masterPassword) {
          throw VeylFfiException('当前主密码不正确');
        }
        _masterPassword = args['new_password'] as String? ?? _masterPassword;
        _keysetVersion += 1;
        return {'keyset_version': _keysetVersion};
      case 'set_password_hint':
        final h = (args['hint'] as String?)?.trim() ?? '';
        _passwordHint = h.isEmpty ? null : h;
        return {'password_hint': _passwordHint};
      case 'setup_recovery_code':
        if (!_unlocked) {
          throw VeylFfiException('vault locked');
        }
        _hasRecoveryCode = true;
        _recoveryCode = 'KPR1-MOCKED-RECVRY-CODE1-TEST1-CRC7A';
        return {
          'account_id': 'acct-mock',
          'email': _email ?? 'user@kuropass.com',
          'recovery_code': _recoveryCode,
          'recovery_version': 1,
          'recovery_salt_b64': 'cmVjLXNhbHQtMzItYnl0ZXM=',
          'recovery_encrypted_keyset_b64': 'cmVjLWVuYy1rcw==',
          'recovery_auth_token_b64': 'cmVjLWF1dGgtdG9rZW4=',
        };
      case 'prepare_biometric_password_reset':
        if (!_unlocked) {
          throw VeylFfiException('vault locked');
        }
        final nextBioPw = args['new_password'] as String;
        _pendingNewPassword = nextBioPw;
        final bioVer = _keysetVersion + 1;
        return {
          'account_id': 'acct-mock',
          'email': _email ?? 'user@kuropass.com',
          'keyset_version': bioVer,
          'old_auth_token_b64': 'b2xkLXRva2VuLTMxLTMy',
          'new_auth_token_b64': 'bmV3LXRva2VuLTMxLTMy',
          'bundle': {
            'account_id': 'acct-mock',
            'email': _email ?? 'user@kuropass.com',
            'account_salt_b64': 'c2FsdA==',
            'kdf_params_json': jsonEncode({
              'alg': 'argon2id-v19',
              'mem_kib': 65536,
              'iterations': 3,
              'parallelism': 4,
            }),
            'keyset_version': bioVer,
            'encrypted_keyset_b64': 'ZW5jLWtz',
          },
        };
      case 'prepare_recovery_with_code':
        if (!_hasRecoveryCode || _recoveryCode == null) {
          throw VeylFfiException('此账号尚未配置离线恢复码');
        }
        if ((args['recovery_code'] as String?)?.trim() != _recoveryCode) {
          throw VeylFfiException(
            'crypto error: AEAD authentication failed (tampered ciphertext or AAD mismatch)',
          );
        }
        _pendingNewPassword = args['new_password'] as String;
        final recVer = _keysetVersion + 1;
        return {
          'account_id': 'acct-mock',
          'email': _email ?? 'user@kuropass.com',
          'keyset_version': recVer,
          'old_auth_token_b64': '',
          'new_auth_token_b64': 'bmV3LXJlY292ZXJ5LWF1dGg=',
          'recovery_auth_token_b64': 'cmVjLWF1dGgtdG9rZW4=',
          'bundle': {
            'account_id': 'acct-mock',
            'email': _email ?? 'user@kuropass.com',
            'account_salt_b64': 'c2FsdA==',
            'kdf_params_json': jsonEncode({
              'alg': 'argon2id-v19',
              'mem_kib': 65536,
              'iterations': 3,
              'parallelism': 4,
            }),
            'keyset_version': recVer,
            'encrypted_keyset_b64': 'ZW5jLWtz',
          },
        };
      case 'commit_recovery_password_change':
        if (_pendingNewPassword == null) {
          throw VeylFfiException('no pending recovery password change');
        }
        _masterPassword = _pendingNewPassword!;
        _pendingNewPassword = null;
        _keysetVersion += 1;
        _unlocked = true;
        return {
          'keyset_version': _keysetVersion,
        };
      case 'reset_local_vault':
        _initialized = false;
        _unlocked = false;
        _hasRecoveryCode = false;
        _recoveryCode = null;
        _passwordHint = null;
        _email = null;
        _masterPassword = '';
        _pendingNewPassword = null;
        _relayUrl = '';
        _cursor = 0;
        _items.clear();
        _blobs.clear();
        _blobSeq = 1;
        return {'reset': true};
      case 'list_items':
        final queryF = (args['query'] as String?)?.trim().toLowerCase() ?? '';
        final kindF = args['kind'] as String?;
        final filtered = _items.entries.where((e) {
          final p = e.value;
          final tags = List<String>.from(p['tags'] ?? const []);
          final isSshHost = tags.contains('ssh-host');
          if (kindF != null && kindF.isNotEmpty) {
            if (kindF == 'ssh_key') {
              if (p['kind'] != 'ssh_key' && !isSshHost) return false;
            } else if (kindF == 'login') {
              if (p['kind'] != 'login' || isSshHost) return false;
            } else if (p['kind'] != kindF) {
              return false;
            }
          }
          if (queryF.isNotEmpty) {
            final title = (p['title'] as String? ?? '').toLowerCase();
            final username = (p['username'] as String? ?? '').toLowerCase();
            final tagMatch = tags.any((t) => t.toLowerCase().contains(queryF));
            if (!title.contains(queryF) &&
                !username.contains(queryF) &&
                !tagMatch) {
              return false;
            }
          }
          return true;
        });
        return {
          'items': filtered.map((e) {
            final p = e.value;
            final atts = (p['attachments'] as List?) ?? const [];
            final fileMap = p['file'] is Map ? (p['file'] as Map) : null;
            return {
              'item_id': e.key,
              'vault_id': (p['_vault_id'] as String?) ?? 'personal',
              'vault_type': (p['_vault_type'] as String?) ?? 'Personal',
              'revision': 1,
              'kind': p['kind'],
              'title': p['title'],
              'project': p['project'],
              'env': p['env'],
              'allowed_hosts': p['allowed_hosts'] ?? <String>[],
              'git_repos': ((p['git_repos'] as List?) ?? const [])
                  .map((r) => (r as Map)['repo_id'] as String)
                  .toList(),
              'tags': p['tags'] ?? <String>[],
              'has_totp': p['kind'] == 'login' && p['totp'] != null,
              'username': p['username'],
              'attachment_count': (fileMap != null ? 1 : 0) + atts.length,
              if (fileMap != null) 'file_name': fileMap['file_name'],
              if (fileMap != null) 'file_size': fileMap['size_bytes'],
              if (fileMap != null) 'mime_type': fileMap['mime_type'],
            };
          }).toList(),
        };
      case 'get_item':
        final raw = _items[args['item_id'] as String];
        return {'payload': raw == null ? null : _cloneItem(raw)};
      case 'put_item':
        final id = (args['item_id'] as String?) ?? 'item-${_seq++}';
        _items[id] = Map<String, dynamic>.from(args['payload'] as Map);
        _pruneOrphanBlobs();
        return {'item_id': id};
      case 'delete_item':
        _items.remove(args['item_id'] as String);
        _pruneOrphanBlobs();
        return {'deleted': true};
      case 'list_audit':
        return {
          'entries': [
            {
              'seq': 1,
              'event_id': 'ev-1',
              'ts': 1700000000,
              'actor': 'app',
              'event_type': 'vault_unlocked',
              'detail_json': '{}',
            }
          ],
        };
      case 'verify_audit':
        return {'valid': true, 'count': 1};
      case 'inspect_raw_blobs':
        return {
          'blobs': [
            {
              'item_id': 'item-1',
              'vault_id': 'personal',
              'revision': 1,
              'nonce_hex': '00112233445566778899aabbccddeeff0011223344556677',
              'ciphertext_prefix_hex': 'deadbeefcafebabe',
              'ciphertext_bytes': 128,
            }
          ],
        };
      case 'list_generator_drafts':
        return {'drafts': <Map<String, dynamic>>[]};
      case 'generate_password':
        return {'password': 'MockStrong#Pass2026!'};
      case 'compute_totp':
        return {
          'code': '123456',
          'remaining_sec': 18,
          'period': 30,
          'algorithm': 'SHA1',
        };
      case 'list_totp_items':
        return {
          'items': _items.entries
              .where((e) => e.value['kind'] == 'login' && e.value['totp'] != null)
              .map((e) {
            final p = e.value;
            final t = p['totp'] as Map;
            return {
              'item_id': e.key,
              'title': p['title'],
              'username': p['username'] ?? '',
              'issuer': t['issuer'],
              'account': t['account'],
              'secret_b32': t['secret_b32'],
              'digits': t['digits'] ?? 6,
              'period': t['period'] ?? 30,
              'algorithm': t['algorithm'] ?? 'SHA1',
              'tags': p['tags'] ?? const <String>[],
              'code': '123456',
              'remaining_sec': 18,
            };
          }).toList(),
        };
      case 'parse_otpauth':
        return {
          'entries': [
            {
              'title': 'GitHub (chenzi)',
              'issuer': 'GitHub',
              'account': 'chenzi',
              'secret_b32': 'JBSWY3DPEHPK3PXP',
              'digits': 6,
              'period': 30,
              'algorithm': 'SHA1',
            }
          ],
        };
      case 'build_otpauth':
        return {
          'uri': 'otpauth://totp/GitHub:chenzi?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
        };
      case 'preview_bitwarden':
        return {
          'format': 'json',
          'encrypted': false,
          'needs_password': false,
          'total_items': 2,
          'login_count': 1,
          'totp_count': 1,
          'note_count': 1,
          'ssh_count': 0,
          'card_count': 0,
          'identity_count': 0,
        };
      case 'import_bitwarden':
        return {
          'preview': {
            'format': 'json',
            'encrypted': false,
            'needs_password': false,
            'total_items': 2,
            'login_count': 1,
            'totp_count': 1,
            'note_count': 1,
            'ssh_count': 0,
            'card_count': 0,
            'identity_count': 0,
          },
          'imported_count': 2,
        };
      case 'preview_local_ssh':
        return {
          'ssh_dir': '/mock/.ssh',
          'exists': true,
          'keys': [
            {
              'filename': 'id_ed25519',
              'title': 'SSH 密钥 · id_ed25519',
              'algorithm': 'ed25519',
              'fingerprint': 'SHA256:mockfp',
              'comment': 'mac',
              'encrypted': false,
              'has_public_key': true,
              'bound_hosts': ['prod-box'],
              'already_imported': _sshImported,
            },
          ],
          'hosts': [
            {
              'alias': 'prod-box',
              'hostname': '203.0.113.10',
              'user': 'root',
              'port': 22,
              'identity_file': '~/.ssh/id_ed25519',
              'ssh_command': 'ssh root@203.0.113.10',
              'already_imported': _sshImported,
            },
          ],
          'total_keys': 1,
          'total_hosts': 1,
          'new_keys': _sshImported ? 0 : 1,
          'new_hosts': _sshImported ? 0 : 1,
          'skipped_keys': _sshImported ? 1 : 0,
          'skipped_hosts': _sshImported ? 1 : 0,
        };
      case 'import_local_ssh':
        if (_sshImported) {
          return {
            'ssh_dir': '/mock/.ssh',
            'imported_keys': 0,
            'imported_hosts': 0,
            'skipped_keys': 1,
            'skipped_hosts': 1,
            'key_titles': <String>[],
            'host_aliases': <String>[],
          };
        }
        _sshImported = true;
        _hasDirty = true;
        _items['item-${_seq++}'] = {
          'kind': 'ssh_key',
          'title': 'SSH 密钥 · id_ed25519',
          'tags': ['ssh', 'ssh-key', 'prod-box'],
          'algorithm': 'ed25519',
          'fingerprint': 'SHA256:mockfp',
          'source_path': '~/.ssh/id_ed25519',
          'hosts': [
            {
              'alias': 'prod-box',
              'hostname': '203.0.113.10',
              'user': 'root',
              'port': 22,
            }
          ],
        };
        _items['item-${_seq++}'] = {
          'kind': 'login',
          'title': 'SSH 账户 · prod-box',
          'username': 'root',
          'password': '',
          'tags': ['ssh', 'ssh-host', 'prod-box', 'ssh-host:prod-box'],
        };
        return {
          'ssh_dir': '/mock/.ssh',
          'imported_keys': 1,
          'imported_hosts': 1,
          'skipped_keys': 0,
          'skipped_hosts': 0,
          'key_titles': ['SSH 密钥 · id_ed25519'],
          'host_aliases': ['prod-box'],
        };
      case 'sync_status':
        return {
          'initialized': _initialized,
          'unlocked': _unlocked,
          'relay_url': _relayUrl.isEmpty ? null : _relayUrl,
          'cursor': _cursor,
          'last_sync_at': null,
          'dirty_count': _items.length,
          'account_id': 'acct-mock',
          'email': _email,
        };
      case 'sync_export':
        return {
          'account_id': 'acct-mock',
          'email': _email ?? 'user@kuropass.com',
          'auth_token_b64': 'b2xkLXRva2VuLTMxLTMy',
          'bundle': {
            'account_id': 'acct-mock',
            'email': _email ?? 'user@kuropass.com',
            'account_salt_b64': 'c2FsdA==',
            'kdf_params_json':
                '{"alg":"argon2id-v19-pw","mem_kib":65536,"iterations":3,"parallelism":4}',
            'keyset_version': _keysetVersion,
            'encrypted_keyset_b64': 'ZW5jLWtz',
          },
          'vaults': <Map<String, dynamic>>[],
          'items': (_hasDirty || args['include_all'] == true) && _items.isNotEmpty
              ? [
                  {
                    'item_id': _items.keys.first,
                    'vault_id': 'personal',
                    'revision': 1,
                    'crypto_version': 1,
                    'nonce_b64': 'bm9uY2U=',
                    'ciphertext_b64': 'Y3Q=',
                    'deleted': false,
                    'updated_at': 1700000000,
                  }
                ]
              : <Map<String, dynamic>>[],
        };
      case 'sync_mark_pushed':
        _cursor = (args['cursor'] as num?)?.toInt() ?? _cursor;
        _hasDirty = false;
        return {'marked': 0};
      case 'sync_derive_login_auth':
        return {'auth_token_b64': 'bW9jay1hdXRoLTMyLWJ5dGVz'};
      case 'sync_import_account':
        _initialized = true;
        _unlocked = true;
        _email = args['bundle']?['email'] as String?;
        _masterPassword = args['master_password'] as String? ?? '';
        _relayUrl = args['relay_url'] as String? ?? 'https://sync.kuropass.com';
        _cursor = (args['cursor'] as num?)?.toInt() ?? 1;
        return {'imported_count': 3};
      case 'sync_set_relay':
        _relayUrl = args['relay_url'] as String? ?? '';
        return {'relay_url': _relayUrl};
      case 'sync_build_pairing_uri':
        return {
          'uri': 'kuropasssync://pair?relay=http%3A%2F%2F127.0.0.1%3A4789&email=demo%40kuropass.com',
          'email': _email ?? 'demo@kuropass.com',
          'relay_url': args['relay_url'],
        };
      case 'sync_parse_pairing_uri':
        return {
          'relay_url': 'http://192.168.31.210:4789',
          'email': 'demo@kuropass.com',
        };
      case 'import_env':
        final proj = args['project'] as String?;
        final envName = args['env'] as String? ?? 'dev';
        final repo = args['repo_id'] as String?;
        final repos = (repo != null && repo.trim().isNotEmpty)
            ? [
                {'repo_id': repo.trim()}
              ]
            : <Map<String, dynamic>>[];
        _items['item-${_seq++}'] = {
          'kind': 'api_secret',
          'title': 'OpenAI (OPENAI_API_KEY)',
          if (proj != null && proj.trim().isNotEmpty) 'project': proj.trim(),
          'env': envName,
          'value': 'sk-proj-sample-key-987654',
          'env_var': 'OPENAI_API_KEY',
          'allowed_hosts': ['api.openai.com'],
          'git_repos': repos,
          'tags': ['imported-env', 'openai'],
          'risk_tier': 'medium',
          'rules': <Map<String, dynamic>>[],
        };
        _items['item-${_seq++}'] = {
          'kind': 'env_bundle',
          'title': '${proj ?? 'imported-env'} ($envName)',
          'project': proj ?? 'imported-env',
          'env': envName,
          'git_repos': repos,
          'tags': ['imported-env'],
          'entries': [
            {'key': 'DATABASE_URL', 'value': 'postgres://...', 'secret': true},
            {'key': 'LOG_LEVEL', 'value': 'debug', 'secret': false},
          ],
        };
        return {'api_secrets': 1, 'bundle_entries': 2};
      case 'generate_share_key':
        return {'share_key': 'KP-TEST-2026'};
      case 'export_share_inline':
        final reqItemIds = (args['item_ids'] as List?)
                ?.map((e) => e.toString())
                .where((e) => e.isNotEmpty)
                .toList() ??
            (args['item_id'] != null ? [args['item_id'].toString()] : <String>[]);
        final reqRepo = (args['repo_id'] as String?)?.trim() ?? '';
        final copied = <Map<String, dynamic>>[];
        if (reqItemIds.isNotEmpty) {
          for (final id in reqItemIds) {
            final found = _items[id];
            if (found != null) copied.add(_cloneItem(found));
          }
        } else if (reqRepo.isNotEmpty) {
          for (final v in _items.values) {
            final repos = (v['git_repos'] as List? ?? const []);
            if (repos.any((r) => (r as Map)['repo_id'] == reqRepo)) {
              copied.add(_cloneItem(v));
            }
          }
        }
        if (copied.isEmpty && reqRepo.isNotEmpty) {
          copied.add({
            'kind': 'api_secret',
            'title': 'Repo Secret ($reqRepo)',
            'env': 'dev',
            'env_var': 'REPO_TOKEN',
            'value': 'mock_repo_val',
            'allowed_hosts': ['api.github.com'],
            'git_repos': [
              {'repo_id': reqRepo}
            ],
            'tags': <String>[],
          });
        }
        final rawShareKey = (args['share_key'] as String?)?.trim() ?? '';
        final reqShareKey = args['require_share_key'] == true || rawShareKey.isNotEmpty;
        final resolvedKey = reqShareKey
            ? _normalizeKey(rawShareKey.isEmpty ? 'KP-TEST-2026' : rawShareKey)
            : '';
        final sealedB64 =
            base64Encode(utf8.encode('mocksealed-${_dropSeq++}'));
        final title = ((args['title'] as String?)?.trim().isNotEmpty == true)
            ? (args['title'] as String).trim()
            : (copied.isNotEmpty
                ? (copied.first['title'] as String? ?? '加密分享快照')
                : reqRepo);
        final scope = reqItemIds.isNotEmpty ? 'item' : 'repo';
        _exportedDrops[sealedB64] = {
          'share_key': resolvedKey,
          'requires_share_key': reqShareKey,
          'title': title,
          'sender_email': _email ?? 'user@kuropass.com',
          'share_scope': scope,
          'repo_id': reqRepo,
          'items': copied,
          'expires_at': args['expires_at'],
        };
        return {
          'count': copied.length,
          'share_scope': scope,
          'repo_id': reqRepo,
          'title': title,
          'sealed_b64': sealedB64,
          'fragment_key': 'mockfragkey',
          'requires_share_key': reqShareKey,
          'share_key': resolvedKey.isEmpty ? null : resolvedKey,
          'expires_at': args['expires_at'],
        };
      case 'preview_share_inline':
        final sb64 = args['sealed_b64'] as String? ?? '';
        final drop = _exportedDrops[sb64];
        if (drop == null) {
          throw VeylFfiException('无效或已损坏的分享密文包');
        }
        final reqKey = drop['requires_share_key'] == true;
        final expectedKey = _normalizeKey(drop['share_key'] as String?);
        final providedKey = _normalizeKey(args['share_key'] as String?);
        final dropItems =
            (drop['items'] as List).cast<Map<String, dynamic>>();
        if (reqKey && providedKey.isEmpty) {
          return {
            'unlocked': false,
            'requires_share_key': true,
            'title': drop['title'],
            'sender_email': drop['sender_email'],
            'share_scope': drop['share_scope'],
            'repo_id': drop['repo_id'],
            'item_count': dropItems.length,
            'items': <Map<String, dynamic>>[],
            'has_higher_trust_conflict': false,
            'warning': null,
          };
        }
        if (reqKey && providedKey != expectedKey) {
          throw VeylFfiException('提取密钥错误或分享密文认证失败');
        }
        return {
          'unlocked': true,
          'requires_share_key': reqKey,
          'title': drop['title'],
          'sender_email': drop['sender_email'],
          'share_scope': drop['share_scope'],
          'repo_id': drop['repo_id'],
          'item_count': dropItems.length,
          'items': dropItems
              .map((it) => {
                    'title': it['title'],
                    'kind': it['kind'],
                    'username': it['username'],
                    'env_var': it['env_var'],
                  })
              .toList(),
          'has_higher_trust_conflict': false,
          'warning': null,
        };
      case 'accept_share_inline':
        final sb64 = args['sealed_b64'] as String? ?? '';
        final drop = _exportedDrops[sb64];
        if (drop == null) {
          return {
            'vault_id': 'shared-1',
            'repo_id': 'github.com/example/my-app',
            'imported_count': 1,
            'imported_item_ids': <String>[],
            'has_higher_trust_conflict': false,
            'warning': null,
          };
        }
        final reqKey = drop['requires_share_key'] == true;
        final expectedKey = _normalizeKey(drop['share_key'] as String?);
        final providedKey = _normalizeKey(args['share_key'] as String?);
        if (reqKey && providedKey != expectedKey) {
          throw VeylFfiException('提取密钥错误，无法解密写入 SharedIn');
        }
        final sharedVaultId = 'shared-in-$_seq';
        final importedIds = <String>[];
        for (final it in (drop['items'] as List).cast<Map<String, dynamic>>()) {
          final nid = 'item-${_seq++}';
          final cloned = _cloneItem(it);
          cloned['_vault_id'] = sharedVaultId;
          cloned['_vault_type'] = 'SharedIn';
          _items[nid] = cloned;
          importedIds.add(nid);
        }
        return {
          'vault_id': sharedVaultId,
          'repo_id': drop['repo_id'] ?? '',
          'imported_count': importedIds.length,
          'imported_item_ids': importedIds,
          'has_higher_trust_conflict': false,
          'warning': null,
        };
      case 'account_share_pubkey':
        return {
          'pubkey': {
            'account_id': 'acct-mock',
            'email': _email ?? 'user@kuropass.com',
            'enc_public_key_b64': 'bW9jay1lbmMtcGstMzItYnl0ZXM=',
            'sign_public_key_b64': 'bW9jay1zaWduLXBrLTMyLWJ5dGVz',
            'key_proof_sig_b64': 'bW9jay1zaWctNjQtYnl0ZXM=',
          },
          'auth_token_b64': 'b2xkLXRva2VuLTMxLTMy',
        };
      case 'seal_direct_share':
        final titleArg = (args['title'] as String?)?.trim() ?? '';
        final isLockedV2 = titleArg == 'Protected Direct V2';
        final rawDirectKey = (args['share_key'] as String?)?.trim() ?? '';
        final directKey = _normalizeKey(
            rawDirectKey.isEmpty ? 'KP-LOCK-9999' : rawDirectKey);
        final sid = isLockedV2 ? 'share-locked-v2' : 'share-mock-1';
        if (isLockedV2) {
          _directLockedKeys[sid] = directKey;
        }
        final directSealed = isLockedV2
            ? 'locked_v2:${base64Encode(utf8.encode(directKey))}'
            : 'bW9ja19kaXJlY3Rfc2VhbGVkX2JveA==';
        return {
          'share_id': sid,
          'share_scope': (args['item_ids'] as List?)?.isNotEmpty == true
              ? 'item'
              : 'repo',
          'sender_account_id': 'acct-mock',
          'sender_email': _email ?? 'user@kuropass.com',
          'sender_sign_pk_b64': 'bW9jay1zaWduLXBrLTMyLWJ5dGVz',
          'recipient_account_id':
              args['recipient_pubkey']?['account_id'] ?? 'acct-target',
          'recipient_email':
              args['recipient_pubkey']?['email'] ?? 'target@kuropass.com',
          'repo_id': args['repo_id'] ?? '',
          'title': titleArg.isNotEmpty ? titleArg : (args['repo_id'] ?? ''),
          'item_count': isLockedV2 ? 1 : 2,
          'expires_at': args['expires_at'],
          'requires_share_key': true,
          'share_key': directKey,
          'sealed_b64': directSealed,
          'sender_sig_b64': 'bW9ja19zZW5kZXJfc2ln',
        };
      case 'preview_direct_share':
        final sid = args['share_id'] as String? ?? '';
        final sb64 = args['sealed_b64'] as String? ?? '';
        if (sid == 'share-locked-v2' || sb64.startsWith('locked_v2:')) {
          var expected = _directLockedKeys[sid] ?? '';
          if (expected.isEmpty && sb64.startsWith('locked_v2:')) {
            expected = utf8
                .decode(base64Decode(sb64.substring('locked_v2:'.length)));
          }
          final provided = _normalizeKey(args['share_key'] as String?);
          if (provided.isEmpty) {
            return {
              'share_id': sid,
              'sender_account_id': args['sender_account_id'],
              'sender_email': args['sender_email'],
              'repo_id': 'github.com/acme/locked-repo',
              'title': 'Protected Direct V2',
              'created_at': 1797000000,
              'expires_at': null,
              'item_count': 1,
              'env_vars': <String>[],
              'allowed_hosts': <String>[],
              'has_higher_trust_conflict': false,
              'warning': null,
              'requires_share_key': true,
              'unlocked': false,
            };
          }
          if (provided != expected) {
            throw VeylFfiException('提取密钥错误或信封解密失败');
          }
          return {
            'share_id': sid,
            'sender_account_id': args['sender_account_id'],
            'sender_email': args['sender_email'],
            'repo_id': 'github.com/acme/locked-repo',
            'title': 'Protected Direct V2',
            'created_at': 1797000000,
            'expires_at': null,
            'item_count': 1,
            'env_vars': ['LOCKED_V2_SECRET'],
            'allowed_hosts': ['api.acme.dev'],
            'has_higher_trust_conflict': false,
            'warning': null,
            'requires_share_key': true,
            'unlocked': true,
          };
        }
        return {
          'share_id': sid,
          'sender_account_id': args['sender_account_id'],
          'sender_email': args['sender_email'],
          'repo_id': 'github.com/stripe-samples/accept-a-payment',
          'title': 'Stripe Payment Sample',
          'created_at': 1797000000,
          'expires_at': null,
          'item_count': 2,
          'env_vars': ['STRIPE_PUBLISHABLE_KEY', 'STRIPE_SECRET_KEY'],
          'allowed_hosts': ['api.stripe.com'],
          'file_count': 1,
          'file_names': ['vpn.ovpn'],
          'has_higher_trust_conflict': false,
          'warning': null,
          'requires_share_key': false,
          'unlocked': true,
        };
      case 'accept_direct_share':
        final sid = args['share_id'] as String? ?? '';
        final sb64 = args['sealed_b64'] as String? ?? '';
        if (sid == 'share-locked-v2' || sb64.startsWith('locked_v2:')) {
          var expected = _directLockedKeys[sid] ?? '';
          if (expected.isEmpty && sb64.startsWith('locked_v2:')) {
            expected = utf8
                .decode(base64Decode(sb64.substring('locked_v2:'.length)));
          }
          final provided = _normalizeKey(args['share_key'] as String?);
          if (provided != expected) {
            throw VeylFfiException('提取密钥错误，无法接受此直接分享');
          }
          final nid = 'item-${_seq++}';
          _items[nid] = {
            '_vault_id': 'shared-inbox-v2',
            '_vault_type': 'SharedIn',
            'kind': 'api_secret',
            'title': 'Locked V2 API Key',
            'env': 'prod',
            'env_var': 'LOCKED_V2_SECRET',
            'value': 'sk_locked_v2_secret',
            'allowed_hosts': ['api.acme.dev'],
            'git_repos': [
              {'repo_id': 'github.com/acme/locked-repo'}
            ],
            'tags': ['shared'],
          };
          return {
            'vault_id': 'shared-inbox-v2',
            'repo_id': 'github.com/acme/locked-repo',
            'imported_count': 1,
            'imported_item_ids': [nid],
            'has_higher_trust_conflict': false,
            'warning': null,
          };
        }
        final nid = 'item-${_seq++}';
        _items[nid] = {
          '_vault_id': 'shared-inbox-1',
          '_vault_type': 'SharedIn',
          'kind': 'api_secret',
          'title': 'Stripe Secret (Shared)',
          'env': 'dev',
          'allowed_hosts': ['api.stripe.com'],
          'git_repos': [
            {'repo_id': 'github.com/stripe-samples/accept-a-payment'}
          ],
          'tags': ['shared'],
        };
        return {
          'vault_id': 'shared-inbox-1',
          'repo_id': 'github.com/stripe-samples/accept-a-payment',
          'imported_count': 2,
          'imported_item_ids': [nid],
          'imported_blobs': 1,
          'has_higher_trust_conflict': false,
          'warning': null,
        };
      case 'storage_usage':
        return _storageUsageJson();
      case 'store_file_blob':
        final stored = _storeBlobFromArgs(args);
        return {'attachment': _attachmentJson(stored)};
      case 'delete_file_blob':
        _blobs.remove(args['blob_id'] as String);
        return {'deleted': true};
      case 'attach_file':
        final attachItemId = args['item_id'] as String;
        final attachPayload = _items[attachItemId];
        if (attachPayload == null) {
          throw Exception('条目不存在: $attachItemId');
        }
        final storedAttBlob = _storeBlobFromArgs(args);
        final attJson = _attachmentJson(storedAttBlob);
        final list = List<dynamic>.from(
          (attachPayload['attachments'] as List?) ?? const [],
        )..add(attJson);
        attachPayload['attachments'] = list;
        return {'attachment': attJson, 'payload': attachPayload};
      case 'remove_attachment':
        final remItemId = args['item_id'] as String;
        final remBlobId = args['blob_id'] as String;
        final remPayload = _items[remItemId];
        if (remPayload == null) {
          throw Exception('条目不存在: $remItemId');
        }
        final list = List<dynamic>.from(
          (remPayload['attachments'] as List?) ?? const [],
        )..removeWhere((a) => a is Map && a['blob_id'] == remBlobId);
        remPayload['attachments'] = list;
        _pruneOrphanBlobs();
        return {'payload': remPayload};
      case 'read_file_blob':
        final readBlobId = args['blob_id'] as String;
        final b = _blobs[readBlobId];
        if (b == null || b['deleted'] == true) {
          throw Exception('文件数据不存在: $readBlobId');
        }
        final raw = b['bytes'] as Uint8List;
        final maxPreview = args['max_preview_bytes'] as int?;
        final truncated = maxPreview != null && raw.length > maxPreview;
        final slice = truncated ? raw.sublist(0, maxPreview) : raw;
        return {
          'data_b64': base64Encode(slice),
          'size_bytes': raw.length,
          'truncated': truncated,
        };
      case 'export_file_blob':
        final expBlobId = args['blob_id'] as String;
        final destPath = args['dest_path'] as String;
        final expBlob = _blobs[expBlobId];
        if (expBlob == null || expBlob['deleted'] == true) {
          throw Exception('文件数据不存在: $expBlobId');
        }
        final expRaw = expBlob['bytes'] as Uint8List;
        final outFile = File(destPath);
        outFile.parent.createSync(recursive: true);
        outFile.writeAsBytesSync(expRaw);
        return {'exported_bytes': expRaw.length, 'dest_path': destPath};
      case 'sync_dirty_blobs':
        final includeAll = args['include_all'] == true;
        final dirty = _blobs.values
            .where((b) => includeAll || b['dirty'] == true)
            .map((b) => {
                  'blob_id': b['blob_id'],
                  'vault_id': b['vault_id'],
                  'crypto_version': 1,
                  'nonce_b64': base64Encode(List.filled(24, 1)),
                  'ciphertext_b64': base64Encode(b['bytes'] as Uint8List),
                  'size_bytes': b['size_bytes'],
                  'deleted': b['deleted'] == true,
                  'updated_at': b['updated_at'],
                })
            .toList();
        return {'blobs': dirty};
      case 'sync_mark_blob_synced':
        final b = _blobs[args['blob_id'] as String];
        if (b != null) b['dirty'] = false;
        return {'marked': true};
      case 'sync_missing_blobs':
        final referenced = <String>{};
        for (final item in _items.values) {
          final fileMap = item['file'];
          if (fileMap is Map && fileMap['blob_id'] is String) {
            referenced.add(fileMap['blob_id'] as String);
          }
          final atts = item['attachments'];
          if (atts is List) {
            for (final a in atts) {
              if (a is Map && a['blob_id'] is String) {
                referenced.add(a['blob_id'] as String);
              }
            }
          }
        }
        final missing = referenced.where((id) => !_blobs.containsKey(id)).toList();
        return {'blob_ids': missing};
      case 'sync_apply_blob':
        final rec = Map<String, dynamic>.from(args['blob'] as Map);
        final raw = base64Decode(rec['ciphertext_b64'] as String);
        final id = rec['blob_id'] as String;
        _blobs[id] = {
          'blob_id': id,
          'vault_id': rec['vault_id'] ?? 'personal',
          'file_name': id,
          'mime_type': 'application/octet-stream',
          'bytes': raw,
          'size_bytes': raw.length,
          'sha256_hex': 'mocksha_$id',
          'created_at': rec['updated_at'] ?? 0,
          'updated_at': rec['updated_at'] ?? 0,
          'deleted': rec['deleted'] == true,
          'dirty': false,
        };
        return {'applied': true};
      case 'embedded_daemon_start':
        embeddedStartCount++;
        embeddedRunning = true;
        return {
          'supported': true,
          'running': true,
          'mode': 'embedded',
          'source': 'kuropass-app',
          'bind_addr': args['bind_addr'] ?? '127.0.0.1:4789',
          'url': 'http://${args['bind_addr'] ?? '127.0.0.1:4789'}',
          'routes_count': 0,
        };
      case 'embedded_daemon_stop':
        embeddedStopCount++;
        embeddedRunning = false;
        return {
          'supported': true,
          'running': false,
          'stopped': true,
        };
      case 'embedded_daemon_status':
        return {
          'supported': true,
          'running': embeddedRunning,
          'mode': embeddedRunning ? 'embedded' : 'stopped',
          if (embeddedRunning) 'source': 'kuropass-app',
        };
      default:
        return {};
    }
  }

  @override
  void close() {}
}

http.Client _createMockRelayClient(
  List<String> calls, {
  void Function(http.Request)? onRequest,
  String relayTier = 'free',
  String Function()? relayTierProvider,
  bool Function()? failDevices,
  http.Response? Function(http.Request)? onDropRequest,
}) {
  final mockInbox = <Map<String, dynamic>>[];
  final mockDrops = <String, Map<String, dynamic>>{
    'drop-deep-1': {
      'share_id': 'drop-deep-1',
      'sealed_b64': 'bW9ja19kZWVwX3NlYWxlZA==',
      'remaining_claims': 3,
      'created_at': 1797000000,
      'expires_at': 4102444800,
    },
  };
  var dropCounter = 1;
  final mockPubkeys = <String, Map<String, dynamic>>{
    'main@kuropass.com': {
      'account_id': 'acct-main',
      'email': 'main@kuropass.com',
      'enc_public_key_b64': 'bWFpbi1lbmMtcGstMzItYnl0ZXM=',
      'sign_public_key_b64': 'bWFpbi1zaWduLXBrLTMyLWJ5dGVz',
      'key_proof_sig_b64': 'bWFpbi1zaWctNjQtYnl0ZXM=',
    },
  };

  return MockClient((request) async {
    onRequest?.call(request);
    final path = request.url.path;
    calls.add('${request.method} $path');
    if (path.endsWith('/_veyl/sync/health')) {
      return http.Response(
        jsonEncode({
          'ok': true,
          'service': 'kuropass-relay',
          'zero_knowledge': true,
          'email_notifications': true,
          'email_verification_required': true,
          'supports_password_change': true,
          'supports_account_reset': true,
          'supports_shares': true,
        }),
        200,
      );
    }
    if (path.endsWith('/_veyl/devices')) {
      if (failDevices?.call() ?? false) {
        return http.Response('Internal Server Error', 500);
      }
      final activeTier = relayTierProvider?.call() ?? relayTier;
      return http.Response(
        jsonEncode({
          'ok': true,
          'tier': activeTier,
          'devices': <Map<String, dynamic>>[],
          'max_devices': activeTier == 'free' ? 3 : null,
          'storage_bytes': 0,
          'max_storage_bytes': activeTier == 'free'
              ? 100 * 1024 * 1024
              : 1024 * 1024 * 1024,
        }),
        200,
      );
    }
    if (path.endsWith('/_veyl/shares/pubkey')) {
      if (request.method == 'POST') {
        final body = jsonDecode(request.body) as Map<String, dynamic>;
        final em = (body['email'] as String).trim().toLowerCase();
        mockPubkeys[em] = body;
        return http.Response(jsonEncode({'ok': true, 'email': em}), 200);
      }
      final em = (request.url.queryParameters['email'] ?? '').trim().toLowerCase();
      final found = mockPubkeys[em];
      if (found == null) {
        return http.Response(jsonEncode({'ok': false, 'error': '未找到公钥'}), 404);
      }
      return http.Response(jsonEncode({'ok': true, 'pubkey': found}), 200);
    }
    if (path.endsWith('/_veyl/shares/send')) {
      final body = jsonDecode(request.body) as Map<String, dynamic>;
      mockInbox.add({
        'share_id': body['share_id'],
        'sender_account_id': 'acct-mock',
        'sender_email': 'sharer@kuropass.com',
        'sender_sign_pk_b64': 'bW9jay1zaWduLXBrLTMyLWJ5dGVz',
        'sealed_b64': body['sealed_b64'],
        'sender_sig_b64': body['sender_sig_b64'],
        'created_at': 1797000000,
        'expires_at': body['expires_at'],
      });
      return http.Response(
        jsonEncode({'ok': true, 'share_id': body['share_id']}),
        200,
      );
    }
    if (path.endsWith('/_veyl/shares/inbox')) {
      return http.Response(
        jsonEncode({'ok': true, 'shares': mockInbox}),
        200,
      );
    }
    if (path.contains('/_veyl/shares/inbox/') && path.endsWith('/ack')) {
      final segs = path.split('/');
      final shareId = segs[segs.length - 2];
      mockInbox.removeWhere((e) => e['share_id'] == shareId);
      return http.Response(
        jsonEncode({'ok': true, 'share_id': shareId}),
        200,
      );
    }
    if (path.endsWith('/_veyl/shares/drop') && request.method == 'POST') {
      final override = onDropRequest?.call(request);
      if (override != null) return override;
      final body = jsonDecode(request.body) as Map<String, dynamic>;
      final shareId = 'drop-mock-${dropCounter++}';
      final ttlSec = (body['ttl_sec'] as num?)?.toInt() ?? 604800;
      final maxClaims = (body['max_claims'] as num?)?.toInt() ?? 5;
      final nowSec = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final drop = {
        'share_id': shareId,
        'sealed_b64': body['sealed_b64'],
        'remaining_claims': maxClaims,
        'created_at': nowSec,
        'expires_at': nowSec + ttlSec,
      };
      mockDrops[shareId] = drop;
      return http.Response(
        jsonEncode({
          'ok': true,
          'share_id': shareId,
          'created_at': drop['created_at'],
          'expires_at': drop['expires_at'],
          'max_claims': maxClaims,
        }),
        200,
      );
    }
    if (path.contains('/_veyl/shares/drop/') && path.endsWith('/meta')) {
      final segs = path.split('/');
      final shareId = segs[segs.length - 2];
      final drop = mockDrops[shareId];
      if (drop == null) {
        return http.Response(jsonEncode({'ok': false, 'error': '不存在'}), 404);
      }
      if ((drop['remaining_claims'] as int) <= 0) {
        return http.Response(jsonEncode({'ok': false, 'error': '已领完'}), 410);
      }
      return http.Response(
        jsonEncode({
          'ok': true,
          'share_id': shareId,
          'remaining_claims': drop['remaining_claims'],
          'created_at': drop['created_at'],
          'expires_at': drop['expires_at'],
        }),
        200,
      );
    }
    if (path.contains('/_veyl/shares/drop/') &&
        path.endsWith('/claim') &&
        request.method == 'POST') {
      final segs = path.split('/');
      final shareId = segs[segs.length - 2];
      final drop = mockDrops[shareId];
      if (drop == null) {
        return http.Response(jsonEncode({'ok': false, 'error': '不存在'}), 404);
      }
      final left = drop['remaining_claims'] as int;
      if (left <= 0) {
        return http.Response(jsonEncode({'ok': false, 'error': '已领完'}), 410);
      }
      drop['remaining_claims'] = left - 1;
      return http.Response(
        jsonEncode({
          'ok': true,
          'share_id': shareId,
          'sealed_b64': drop['sealed_b64'],
          'remaining_claims': drop['remaining_claims'],
          'created_at': drop['created_at'],
          'expires_at': drop['expires_at'],
        }),
        200,
      );
    }
    if (path.endsWith('/_veyl/sync/prelogin')) {
      final body = jsonDecode(request.body) as Map<String, dynamic>;
      final em = (body['email'] as String? ?? '').trim().toLowerCase();
      return http.Response(
        jsonEncode({
          'ok': true,
          'account_id': 'acct-remote',
          'email': em,
          'account_salt_b64': 'c2FsdC0zMi1ieXRlcy0xMjM0NTY3ODkwMTIzNDU2',
          'kdf_params_json': jsonEncode({
            'alg': 'argon2id-v19',
            'mem_kib': 65536,
            'iterations': 3,
            'parallelism': 4,
          }),
        }),
        200,
      );
    }
    if (path.endsWith('/_veyl/sync/login')) {
      final body = jsonDecode(request.body) as Map<String, dynamic>;
      final em = (body['email'] as String? ?? '').trim().toLowerCase();
      return http.Response(
        jsonEncode({
          'ok': true,
          'account': {
            'account_id': 'acct-remote',
            'email': em,
            'account_salt_b64': 'c2FsdC0zMi1ieXRlcy0xMjM0NTY3ODkwMTIzNDU2',
            'kdf_params_json': jsonEncode({
              'alg': 'argon2id-v19',
              'mem_kib': 65536,
              'iterations': 3,
              'parallelism': 4,
            }),
            'keyset_version': 1,
            'encrypted_keyset_b64': 'ZW5jLWtz',
          },
          'vaults': <Map<String, dynamic>>[],
          'items': <Map<String, dynamic>>[],
          'cursor': 1,
        }),
        200,
      );
    }
    if (path.endsWith('/_veyl/auth/send-code')) {
      return http.Response(
        jsonEncode({'ok': true, 'expires_in_sec': 600, 'cooldown_sec': 60}),
        200,
      );
    }
    if (path.endsWith('/_veyl/auth/register')) {
      final body = jsonDecode(request.body) as Map<String, dynamic>;
      if (body['verification_code'] != '123456') {
        return http.Response(
          jsonEncode({'ok': false, 'error': '邮箱验证码不正确'}),
          400,
        );
      }
      return http.Response(
        jsonEncode({
          'ok': true,
          'account_id': 'acct-mock',
          'accepted': <List<dynamic>>[],
          'cursor': 1,
        }),
        200,
      );
    }
    if (path.endsWith('/_veyl/sync/change-password') ||
        path.endsWith('/_veyl/sync/recover')) {
      return http.Response(
        jsonEncode({
          'ok': true,
          'account_id': 'acct-mock',
          'keyset_version': 2,
        }),
        200,
      );
    }
    if (path.endsWith('/_veyl/sync/recovery/setup')) {
      return http.Response(
        jsonEncode({'ok': true, 'account_id': 'acct-mock', 'recovery_version': 1}),
        200,
      );
    }
    if (path.endsWith('/_veyl/sync/hint')) {
      return http.Response(jsonEncode({'ok': true}), 200);
    }
    if (path.endsWith('/_veyl/sync/bootstrap')) {
      return http.Response(
        jsonEncode({'ok': true, 'accepted': <dynamic>[], 'cursor': 1}),
        200,
      );
    }
    if (path.endsWith('/_veyl/sync/push')) {
      return http.Response(
        jsonEncode({
          'ok': true,
          'accepted': <dynamic>[],
          'conflicts': <dynamic>[],
          'cursor': 2,
        }),
        200,
      );
    }
    if (path.endsWith('/_veyl/sync/pull')) {
      return http.Response(
        jsonEncode({
          'ok': true,
          'vaults': <dynamic>[],
          'items': <dynamic>[],
          'cursor': 2,
        }),
        200,
      );
    }
    if (path.endsWith('/_veyl/shares/pubkey')) {
      return http.Response(jsonEncode({'ok': true}), 200);
    }
    if (path.endsWith('/_veyl/auth/reset-account')) {
      final body = jsonDecode(request.body) as Map<String, dynamic>;
      if (body['verification_code'] != '654321' || body['confirm_erase'] != true) {
        return http.Response(
          jsonEncode({'ok': false, 'error': '重置验证码不正确'}),
          400,
        );
      }
      return http.Response(
        jsonEncode({'ok': true, 'reset': true}),
        200,
      );
    }
    return http.Response(jsonEncode({'ok': false, 'error': 'not found'}), 404);
  });
}

Future<void> _enterPinput(WidgetTester tester, Key key, String code) async {
  final pinputFinder = find.byKey(key);
  await tester.ensureVisible(pinputFinder);
  final editable = find.descendant(
    of: pinputFinder,
    matching: find.byType(EditableText),
  );
  await tester.enterText(editable, code);
  await tester.pumpAndSettle();
}

void main() {
  Future<void> verifySize(
    WidgetTester tester,
    Size size,
    String expectedEmail,
  ) async {
    await tester.binding.setSurfaceSize(size);
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);

    await tester.pumpWidget(
      VeylApp(
        key: ValueKey(expectedEmail),
        backend: backend,
        httpClient: httpClient,
      ),
    );
    await tester.pumpAndSettle();

    // Uninitialized screen defaults to offline-first local vault creation (no OTP wall, no SecretKey, no DB path)
    expect(find.byKey(const Key('unlock_mode_segment')), findsOneWidget);
    expect(find.byKey(const Key('register_otp_pinput')), findsNothing);
    expect(find.byKey(const Key('register_send_code_btn')), findsNothing);
    expect(find.byKey(const Key('join_secret_key_field')), findsNothing);
    expect(find.textContaining('kuropass.db'), findsNothing);
    expect(httpCalls.any((c) => c.contains('/_veyl/sync/health')), isFalse);

    // Default is offline-first local vault creation (no upfront network/OTP wall).
    expect(find.text('创建本地保险库'), findsOneWidget);

    // Toggle cloud switch on to verify optional cloud registration flow
    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('register_send_code_btn')), findsOneWidget);
    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();
    expect(find.text('创建本地保险库'), findsOneWidget);
    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();

    // Enter email, request OTP, verify weak password indicator, then register with strong password
    await tester.ensureVisible(find.byKey(const Key('unlock_email_field')));
    await tester.enterText(
      find.byKey(const Key('unlock_email_field')),
      expectedEmail,
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('register_send_code_btn')));
    await tester.tap(find.byKey(const Key('register_send_code_btn')));
    await tester.pumpAndSettle();
    expect(httpCalls.any((c) => c.contains('/_veyl/auth/send-code')), isTrue);

    await _enterPinput(tester, const Key('register_otp_pinput'), '123456');

    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'password',
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('password_strength_meter')), findsOneWidget);
    expect(find.textContaining('极弱'), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_confirm_field')),
      'StrongPass#2026',
    );
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();

    expect(find.text('KuroPass'), findsOneWidget);
    expect(httpCalls.any((c) => c.contains('/_veyl/auth/register')), isTrue);

    await tester.tap(find.text('一键导入 4 条演示凭证'));
    await tester.pumpAndSettle();
    expect(find.text('Stripe Live Production'), findsOneWidget);

    await tester.pump(const Duration(seconds: 4));

    // Switch through all 5 tabs: 2FA -> 同步与迁移 (+ sub-tabs) -> Agent 审批 -> 设置 -> 凭证库
    await tester.tap(find.text('2FA').last);
    await tester.pumpAndSettle();
    expect(find.text('GitHub Enterprise'), findsOneWidget);

    await tester.tap(find.text('同步与迁移').last);
    await tester.pumpAndSettle();
    expect(find.text('后台自动同步已开启'), findsOneWidget);
    expect(find.text('立即零知识同步'), findsNothing);
    await tester.ensureVisible(
      find.byKey(const Key('sync_toggle_advanced_relay_btn')),
    );
    await tester.tap(find.byKey(const Key('sync_toggle_advanced_relay_btn')));
    await tester.pumpAndSettle();
    expect(find.text('使用官方云中继'), findsOneWidget);
    expect(find.text('https://sync.kuropass.com'), findsAtLeastNWidgets(1));
    await tester.ensureVisible(find.text('生成新设备配对二维码'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('生成新设备配对二维码'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Bitwarden 迁移'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('填入演示 Bitwarden JSON'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('填入演示 Bitwarden JSON'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Git / 分享'));
    await tester.pumpAndSettle();

    await tester.tap(find.text('Agent 审批').last);
    await tester.pumpAndSettle();
    expect(find.textContaining('本地防外泄与策略沙盒模拟'), findsNothing);
    expect(find.text('执行策略模拟并写入审计链'), findsNothing);
    expect(find.text('触发模拟高危请求挑战'), findsNothing);

    await tester.tap(find.text('设置').last);
    await tester.pumpAndSettle();
    expect(find.text('零明文审计透视'), findsNothing);
    expect(find.textContaining('kuropass.db'), findsNothing);

    // Test Change Master Password sheet (weak blocked -> strong + cloud rotation)
    await tester.ensureVisible(find.byKey(const Key('open_change_password_btn')));
    await tester.tap(find.byKey(const Key('open_change_password_btn')));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('chg_old_pw_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('chg_new_pw_field')),
      'weak',
    );
    await tester.enterText(
      find.byKey(const Key('chg_confirm_pw_field')),
      'weak',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('chg_submit_btn')));
    await tester.tap(find.byKey(const Key('chg_submit_btn')));
    await tester.pumpAndSettle();
    expect(find.text('新主密码至少需要 8 位字符'), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('chg_new_pw_field')),
      'VioletFalcon#2027!',
    );
    await tester.enterText(
      find.byKey(const Key('chg_confirm_pw_field')),
      'VioletFalcon#2027!',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('chg_submit_btn')));
    await tester.tap(find.byKey(const Key('chg_submit_btn')));
    await tester.pumpAndSettle();
    expect(httpCalls.any((c) => c.contains('/_veyl/sync/change-password')), isTrue);
    expect(find.byKey(const Key('chg_submit_btn')), findsNothing);

    await tester.tap(find.text('凭证库').last);
    await tester.pumpAndSettle();

    // Test Forgot Password / Account Reset sheet from Settings view
    await tester.tap(find.text('设置').last);
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const Key('open_reset_account_btn')));
    await tester.tap(find.byKey(const Key('open_reset_account_btn')));
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const Key('reset_send_code_btn')));
    await tester.tap(find.byKey(const Key('reset_send_code_btn')));
    await tester.pumpAndSettle();

    await _enterPinput(tester, const Key('reset_otp_pinput'), '654321');
    await tester.ensureVisible(find.byKey(const Key('reset_confirm_checkbox')));
    await tester.tap(find.byKey(const Key('reset_confirm_checkbox')));
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const Key('reset_submit_btn')));
    await tester.tap(find.byKey(const Key('reset_submit_btn')));
    await tester.pumpAndSettle();

    expect(httpCalls.any((c) => c.contains('/_veyl/auth/reset-account')), isTrue);
    expect(find.byKey(const Key('unlock_submit_button')), findsOneWidget);

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  }

  testWidgets('macOS landscape responsive register/2FA/password/reset flow',
      (WidgetTester tester) async {
    await verifySize(tester, const Size(1280, 800), 'mac@kuropass.com');
  });

  testWidgets('iPad landscape responsive register/2FA/password/reset flow',
      (WidgetTester tester) async {
    await verifySize(tester, const Size(1024, 768), 'ipad@kuropass.com');
  });

  testWidgets('iPhone portrait responsive register/2FA/password/reset flow',
      (WidgetTester tester) async {
    await verifySize(tester, const Size(390, 844), 'iphone@kuropass.com');
  });

  testWidgets('online E2EE direct share send, inbox preview, and accept flow',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);

    await tester.pumpWidget(
      VeylApp(
        key: const ValueKey('online_share_ui_test'),
        backend: backend,
        httpClient: httpClient,
      ),
    );
    await tester.pumpAndSettle();

    // Register cloud account
    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('unlock_email_field')),
      'sharer@kuropass.com',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('register_send_code_btn')));
    await tester.pumpAndSettle();
    await _enterPinput(tester, const Key('register_otp_pinput'), '123456');
    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_confirm_field')),
      'StrongPass#2026',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));

    // Open Git / Share tab and verify pubkey auto-published on registration
    expect(httpCalls.any((c) => c.contains('POST /_veyl/shares/pubkey')), isTrue);
    await tester.tap(find.text('同步与迁移').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Git / 分享'));
    await tester.pumpAndSettle();

    // Send direct E2EE share
    await tester.enterText(
      find.byKey(const Key('direct_send_email_field')),
      'main@kuropass.com',
    );
    await tester.enterText(
      find.byKey(const Key('direct_send_repo_field')),
      'github.com/stripe-samples/accept-a-payment',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('direct_send_btn')));
    await tester.tap(find.byKey(const Key('direct_send_btn')));
    await tester.pumpAndSettle();
    expect(httpCalls.any((c) => c.contains('POST /_veyl/shares/send')), isTrue);
    expect(find.textContaining('已通过 X25519 发送 2 条'), findsOneWidget);

    // Refresh inbox, verify decrypted preview appears, and accept into SharedIn
    await tester.ensureVisible(find.byKey(const Key('refresh_inbox_btn')));
    await tester.tap(find.byKey(const Key('refresh_inbox_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('github.com/stripe-samples/accept-a-payment'), findsWidgets);
    expect(find.text('STRIPE_SECRET_KEY'), findsOneWidget);
    expect(find.text('vpn.ovpn'), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('accept_inbox_btn_share-mock-1')));
    await tester.tap(find.byKey(const Key('accept_inbox_btn_share-mock-1')));
    await tester.pumpAndSettle();
    expect(
      httpCalls.any((c) => c.contains('POST /_veyl/shares/inbox/share-mock-1/ack')),
      isTrue,
    );
    expect(find.byKey(const Key('accept_inbox_btn_share-mock-1')), findsNothing);

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Device B password-only join and no SecretKey UI anywhere',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final joinBackend = _MockVeylBackend();
    final joinCalls = <String>[];
    final joinHttp = _createMockRelayClient(joinCalls);
    await tester.pumpWidget(
      VeylApp(
        key: const ValueKey('device_b_join_test'),
        backend: joinBackend,
        httpClient: joinHttp,
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('register_secret_key_switch')), findsNothing);

    await tester.tap(find.text('从其他设备登录'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('join_secret_key_field')), findsNothing);
    expect(find.byKey(const Key('join_toggle_secret_key_btn')), findsNothing);

    await tester.enterText(
      find.byKey(const Key('unlock_email_field')),
      'pwonly@kuropass.com',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'StrongPass#2026',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();
    expect(find.text('KuroPass'), findsOneWidget);
    await tester.pump(const Duration(seconds: 4));

    await tester.tap(find.text('设置').last);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('toggle_secret_key_mode_btn')), findsNothing);
    expect(find.text('复制账户恢复信息'), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('open_change_password_btn')));
    await tester.tap(find.byKey(const Key('open_change_password_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('chg_secret_key_field')), findsNothing);
    await tester.tap(find.byIcon(Icons.close).last);
    await tester.pumpAndSettle();

  });

  Future<void> initLocalVaultAndSeed(
    WidgetTester tester,
    String email, {
    Future<PickedLocalFile?> Function()? filePickerOverride,
    Future<String?> Function(String)? savePathOverride,
  }) async {
    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);

    await tester.pumpWidget(
      VeylApp(
        key: ValueKey('proj_test_$email'),
        backend: backend,
        httpClient: httpClient,
        filePickerOverride: filePickerOverride,
        savePathOverride: savePathOverride,
      ),
    );
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('unlock_email_field')), email);
    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_confirm_field')),
      'StrongPass#2026',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();

    await tester.tap(find.text('一键导入 4 条演示凭证'));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));
  }

  testWidgets(
      'project view, env filtering, add secret to project, import env, and share sheet on desktop',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await initLocalVaultAndSeed(tester, 'proj-mac@kuropass.com');

    // Verify filter chip live counts and env filtering in "全部凭证" mode
    expect(find.text('全部凭证 (4)'), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('kind_filter_all')),
        matching: find.text('4'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('kind_filter_login')),
        matching: find.text('1'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('kind_filter_api_secret')),
        matching: find.text('2'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('kind_filter_env_bundle')),
        matching: find.text('1'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('kind_filter_ssh_key')),
        matching: find.text('0'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('kind_filter_secure_note')),
        matching: find.text('0'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('kind_filter_secure_file')),
        matching: find.text('0'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('env_filter_prod')),
        matching: find.text('1'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('env_filter_dev')),
        matching: find.text('2'),
      ),
      findsOneWidget,
    );

    expect(find.text('Stripe Live Production'), findsOneWidget);
    expect(find.text('OpenAI Dev Sandbox'), findsOneWidget);
    await tester.tap(find.byKey(const Key('env_filter_prod')));
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byKey(const Key('kind_filter_all')),
        matching: find.text('1'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('kind_filter_api_secret')),
        matching: find.text('1'),
      ),
      findsOneWidget,
    );
    expect(find.text('Stripe Live Production'), findsOneWidget);
    expect(find.text('OpenAI Dev Sandbox'), findsNothing);
    await tester.tap(find.byKey(const Key('env_filter_prod')));
    await tester.pumpAndSettle();
    expect(find.text('OpenAI Dev Sandbox'), findsOneWidget);

    // Switch to "按项目" mode
    await tester.tap(find.byKey(const Key('vault_mode_projects')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('project_card_my-app')), findsOneWidget);
    expect(find.byKey(const Key('project_card___unassigned__')), findsOneWidget);
    final projectListScrollable = find.descendant(
      of: find.byType(ListView).last,
      matching: find.byType(Scrollable),
    );
    expect(find.text('Stripe Live Production'), findsOneWidget);
    expect(find.text('OpenAI Dev Sandbox'), findsOneWidget);
    await tester.scrollUntilVisible(
      find.text('Sample Backend Dev Env'),
      120,
      scrollable: projectListScrollable,
    );
    expect(find.text('Sample Backend Dev Env'), findsOneWidget);

    // Filter inside project by env
    await tester.tap(find.byKey(const Key('proj_env_prod')));
    await tester.pumpAndSettle();
    expect(find.text('Stripe Live Production'), findsOneWidget);
    expect(find.text('OpenAI Dev Sandbox'), findsNothing);
    await tester.tap(find.byKey(const Key('proj_env_all')));
    await tester.pumpAndSettle();
    expect(find.text('OpenAI Dev Sandbox'), findsOneWidget);

    // Open secret detail from project & verify project chip, then go back
    await tester.tap(find.text('Stripe Live Production'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('detail_project_chip')), findsOneWidget);
    await tester.tap(find.byKey(const Key('project_back_to_list_btn')));
    await tester.pumpAndSettle();

    // Add a new secret directly into my-app (project field pre-filled)
    await tester.tap(find.byKey(const Key('project_add_secret_btn')));
    await tester.pumpAndSettle();
    final projField = tester.widget<TextField>(
      find.byKey(const Key('add_item_project_field')),
    );
    expect(projField.controller?.text, 'my-app');
    await tester.enterText(
      find.byKey(const Key('add_item_title_field')),
      'Resend Prod Key',
    );
    await tester.ensureVisible(find.byKey(const Key('add_item_save_btn')));
    await tester.tap(find.byKey(const Key('add_item_save_btn')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.text('Resend Prod Key'),
      120,
      scrollable: projectListScrollable,
    );
    expect(find.text('Resend Prod Key'), findsOneWidget);

    // Import .env directly into outuo-global
    await tester.tap(find.byKey(const Key('project_import_env_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('project_import_sample_btn')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('project_import_submit_btn')));
    await tester.tap(find.byKey(const Key('project_import_submit_btn')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.text('OpenAI (OPENAI_API_KEY)'),
      120,
      scrollable: projectListScrollable,
    );
    expect(find.text('OpenAI (OPENAI_API_KEY)'), findsOneWidget);

    // Share project via offline .kuroshare sheet
    await tester.tap(find.byKey(const Key('project_share_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('离线分享包 (.kuroshare)'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('project_share_export_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('已打包 6 条项目凭证'), findsOneWidget);
    await tester.tap(find.byIcon(Icons.close).last);
    await tester.pumpAndSettle();

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  testWidgets('project view drill-down and env filtering on mobile',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(390, 844));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await initLocalVaultAndSeed(tester, 'proj-mobile@kuropass.com');

    await tester.tap(find.byKey(const Key('vault_mode_projects')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('project_card_my-app')), findsOneWidget);

    await tester.tap(find.byKey(const Key('project_card_my-app')));
    await tester.pumpAndSettle();
    expect(find.text('Stripe Live Production'), findsOneWidget);
    expect(find.text('OpenAI Dev Sandbox'), findsOneWidget);

    await tester.tap(find.byKey(const Key('proj_env_dev')));
    await tester.pumpAndSettle();
    expect(find.text('Stripe Live Production'), findsNothing);
    expect(find.text('OpenAI Dev Sandbox'), findsOneWidget);

    await tester.tap(find.byKey(const Key('proj_env_all')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Stripe Live Production'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('detail_project_chip')), findsOneWidget);

    await tester.tap(find.byKey(const Key('detail_project_chip')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('project_add_secret_btn')), findsOneWidget);

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'encrypted file storage, 10MB/50MB quotas, lazy preview, export, and attachments on desktop',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final tempDir = Directory.systemTemp.createTempSync('kuropass_file_desk_');
    addTearDown(() {
      if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
    });

    PickedLocalFile? nextPickedFile;
    String? lastExportPath;
    await initLocalVaultAndSeed(
      tester,
      'files-mac@kuropass.com',
      filePickerOverride: () async => nextPickedFile,
      savePathOverride: (suggestedName) async {
        lastExportPath = '${tempDir.path}/$suggestedName';
        return lastExportPath;
      },
    );

    // 1. Open Add Item sheet -> choose standalone "安全文件"
    await tester.tap(find.byKey(const Key('vault_add_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(ChoiceChip, '安全文件').last);
    await tester.pumpAndSettle();

    // 2. Reject single file > 10 MB
    nextPickedFile = PickedLocalFile(
      fileName: 'oversize_backup.bin',
      bytes: Uint8List(32),
      sizeBytes: kMaxFileBytes + 2048,
      mimeType: 'application/octet-stream',
    );
    await tester.ensureVisible(find.byKey(const Key('add_file_pick_btn')));
    await tester.tap(find.byKey(const Key('add_file_pick_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('10 MB'), findsWidgets);

    // 3. Pick valid PEM certificate and save under outuo-global
    const certText =
        '-----BEGIN CERTIFICATE-----\nKUROPASS-E2EE-CERT\n-----END CERTIFICATE-----\n';
    final certBytes = Uint8List.fromList(utf8.encode(certText));
    nextPickedFile = PickedLocalFile(
      fileName: 'prod_ca.pem',
      bytes: certBytes,
      sizeBytes: certBytes.length,
      mimeType: 'text/plain',
    );
    await tester.tap(find.byKey(const Key('add_file_pick_btn')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('add_item_project_field')));
    await tester.enterText(
      find.byKey(const Key('add_item_project_field')),
      'outuo-global',
    );
    await tester.ensureVisible(find.byKey(const Key('add_item_save_btn')));
    await tester.tap(find.byKey(const Key('add_item_save_btn')));
    await tester.pumpAndSettle();

    // 4. Filter by "安全文件" -> quota bar appears -> preview & export plaintext check
    await tester.ensureVisible(find.widgetWithText(ChoiceChip, '安全文件'));
    await tester.tap(find.widgetWithText(ChoiceChip, '安全文件'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('storage_quota_bar')), findsOneWidget);
    expect(find.text('prod_ca.pem'), findsWidgets);

    await tester.tap(find.text('prod_ca.pem').first);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('file_preview_btn')), findsOneWidget);
    expect(find.byKey(const Key('file_export_btn')), findsOneWidget);

    await tester.tap(find.byKey(const Key('file_preview_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('KUROPASS-E2EE-CERT'), findsOneWidget);

    await tester.tap(find.byKey(const Key('preview_export_btn')));
    await tester.pumpAndSettle();
    expect(lastExportPath, isNotNull);
    expect(File(lastExportPath!).existsSync(), isTrue);
    expect(File(lastExportPath!).readAsStringSync(), equals(certText));

    await tester.tap(find.text('关闭'));
    await tester.pumpAndSettle();

    // 5. Clear filter -> open Stripe Live Production -> attach file & preview
    await tester.ensureVisible(find.widgetWithText(ChoiceChip, '全部'));
    await tester.tap(find.widgetWithText(ChoiceChip, '全部'));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.text('Stripe Live Production'),
      200,
      scrollable: find.descendant(
        of: find.byType(ListView).first,
        matching: find.byType(Scrollable),
      ),
    );
    await tester.tap(find.text('Stripe Live Production').first);
    await tester.pumpAndSettle();

    final attBytes = Uint8List.fromList(utf8.encode('whsec_e2ee_webhook_999'));
    nextPickedFile = PickedLocalFile(
      fileName: 'stripe_webhook.txt',
      bytes: attBytes,
      sizeBytes: attBytes.length,
      mimeType: 'text/plain',
    );
    await tester.ensureVisible(find.byKey(const Key('detail_attach_file_btn')));
    await tester.tap(find.byKey(const Key('detail_attach_file_btn')));
    await tester.pumpAndSettle();
    expect(find.text('stripe_webhook.txt'), findsOneWidget);

    final previewBtnFinder = find.byWidgetPredicate(
      (w) =>
          w.key is ValueKey<String> &&
          (w.key as ValueKey<String>).value.startsWith('att_preview_'),
    );
    await tester.ensureVisible(previewBtnFinder.first);
    await tester.tap(previewBtnFinder.first);
    await tester.pumpAndSettle();
    expect(find.textContaining('whsec_e2ee_webhook_999'), findsOneWidget);
    await tester.tap(find.text('关闭'));
    await tester.pumpAndSettle();

    // 6. Enforce cumulative 50 MB quota and reclaim space on attachment removal
    final ctrl = tester.widget<VaultView>(find.byType(VaultView)).controller;
    for (var i = 0; i < 5; i++) {
      await ctrl.attachFileToItem(
        ctrl.selectedItemId!,
        PickedLocalFile(
          fileName: 'filler_$i.bin',
          bytes: Uint8List(9 * 1024 * 1024),
          sizeBytes: 9 * 1024 * 1024,
          mimeType: 'application/octet-stream',
        ),
      );
    }
    await tester.pumpAndSettle();
    expect(ctrl.storageUsage.usedBytes, greaterThan(45 * 1024 * 1024));

    nextPickedFile = PickedLocalFile(
      fileName: 'over_quota_6mb.bin',
      bytes: Uint8List(6 * 1024 * 1024),
      sizeBytes: 6 * 1024 * 1024,
      mimeType: 'application/octet-stream',
    );
    await tester.ensureVisible(find.byKey(const Key('detail_attach_file_btn')));
    await tester.tap(find.byKey(const Key('detail_attach_file_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('50 MB'), findsWidgets);

    final deleteBtnFinder = find.byWidgetPredicate(
      (w) =>
          w.key is ValueKey<String> &&
          (w.key as ValueKey<String>).value.startsWith('att_delete_'),
    );
    final usedBeforeDelete = ctrl.storageUsage.usedBytes;
    await tester.ensureVisible(deleteBtnFinder.last);
    await tester.tap(deleteBtnFinder.last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('移除'));
    await tester.pumpAndSettle();
    expect(ctrl.storageUsage.usedBytes, lessThan(usedBeforeDelete));

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'mobile encrypted file creation, preview, and item attachment add/remove without overflow',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(390, 844));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final tempDir = Directory.systemTemp.createTempSync('kuropass_file_mob_');
    addTearDown(() {
      if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
    });

    PickedLocalFile? nextPickedFile;
    await initLocalVaultAndSeed(
      tester,
      'files-mobile@kuropass.com',
      filePickerOverride: () async => nextPickedFile,
      savePathOverride: (name) async => '${tempDir.path}/$name',
    );

    await tester.tap(find.byKey(const Key('vault_add_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(ChoiceChip, '安全文件').last);
    await tester.pumpAndSettle();

    final primaryBytes = Uint8List.fromList(utf8.encode('MOBILE-RECOVERY-9988'));
    nextPickedFile = PickedLocalFile(
      fileName: 'mobile_recovery.txt',
      bytes: primaryBytes,
      sizeBytes: primaryBytes.length,
      mimeType: 'text/plain',
    );
    await tester.ensureVisible(find.byKey(const Key('add_file_pick_btn')));
    await tester.tap(find.byKey(const Key('add_file_pick_btn')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('add_item_save_btn')));
    await tester.tap(find.byKey(const Key('add_item_save_btn')));
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      find.text('mobile_recovery.txt'),
      200,
      scrollable: find.descendant(
        of: find.byType(ListView).first,
        matching: find.byType(Scrollable),
      ),
    );
    await tester.tap(find.text('mobile_recovery.txt').first);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('file_preview_btn')), findsOneWidget);
    expect(find.byKey(const Key('file_export_btn')), findsOneWidget);

    final secondBytes = Uint8List.fromList(utf8.encode('BACKUP-CODE-AABBCC'));
    nextPickedFile = PickedLocalFile(
      fileName: 'backup_codes.txt',
      bytes: secondBytes,
      sizeBytes: secondBytes.length,
      mimeType: 'text/plain',
    );
    await tester.ensureVisible(find.byKey(const Key('detail_attach_file_btn')));
    await tester.tap(find.byKey(const Key('detail_attach_file_btn')));
    await tester.pumpAndSettle();
    expect(find.text('backup_codes.txt'), findsOneWidget);

    final previewBtnFinder = find.byWidgetPredicate(
      (w) =>
          w.key is ValueKey<String> &&
          (w.key as ValueKey<String>).value.startsWith('att_preview_'),
    );
    await tester.ensureVisible(previewBtnFinder.first);
    await tester.tap(previewBtnFinder.first);
    await tester.pumpAndSettle();
    expect(find.textContaining('BACKUP-CODE-AABBCC'), findsOneWidget);
    await tester.tap(find.text('关闭'));
    await tester.pumpAndSettle();

    final deleteBtnFinder = find.byWidgetPredicate(
      (w) =>
          w.key is ValueKey<String> &&
          (w.key as ValueKey<String>).value.startsWith('att_delete_'),
    );
    await tester.ensureVisible(deleteBtnFinder.first);
    await tester.tap(deleteBtnFinder.first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('移除'));
    await tester.pumpAndSettle();
    expect(find.text('backup_codes.txt'), findsNothing);

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'unlock auto-starts embedded MCP, triggers auto cloud sync, and lock stops embedded MCP',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final backend = _MockVeylBackend();
    await backend.call('init_account', {
      'email': 'auto@kuropass.com',
      'master_password': 'CloudAutoPass#2026',
    });
    await backend.call('sync_set_relay', {'relay_url': 'https://sync.kuropass.com'});
    await backend.call('sync_mark_pushed', {'cursor': 5, 'accepted': <List<dynamic>>[]});
    await backend.call('lock');

    var reloadSeq = 0;
    final httpCalls = <String>[];
    final httpClient = MockClient((request) async {
      final path = request.url.path;
      httpCalls.add('${request.method} $path');
      if (path.endsWith('/_veyl/health')) {
        if (!backend.embeddedRunning) {
          return http.Response('offline', 503);
        }
        return http.Response(
          jsonEncode({
            'status': 'ok',
            'source': 'kuropass-app',
            'unlocked': true,
            'routes_count': 2,
            'pending_approvals': 0,
            'active_leases': 0,
            'total_requests': 0,
            'blocked_exfils': 0,
            'reload_seq': reloadSeq,
          }),
          200,
        );
      }
      if (path.endsWith('/_veyl/approvals')) {
        return http.Response(jsonEncode({'approvals': const <dynamic>[]}), 200);
      }
      if (path.endsWith('/_veyl/sync/push')) {
        return http.Response(
          jsonEncode({'accepted': const <dynamic>[], 'conflicts': const <dynamic>[], 'cursor': 5}),
          200,
        );
      }
      if (path.endsWith('/_veyl/sync/pull')) {
        return http.Response(
          jsonEncode({
            'vaults': const <dynamic>[],
            'items': const <dynamic>[],
            'cursor': 6,
          }),
          200,
        );
      }
      if (path.endsWith('/_veyl/shares/pubkey')) {
        return http.Response(jsonEncode({'ok': true}), 200);
      }
      return http.Response(jsonEncode({'ok': false}), 404);
    });

    await tester.pumpWidget(
      VeylApp(
        key: const ValueKey('embedded-auto-test'),
        backend: backend,
        httpClient: httpClient,
        enableEmbeddedDaemon: true,
        enableAutoSync: true,
      ),
    );
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'CloudAutoPass#2026',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();

    expect(backend.embeddedStartCount, greaterThanOrEqualTo(1));
    expect(backend.embeddedRunning, isTrue);
    expect(httpCalls.any((c) => c.contains('/_veyl/sync/pull')), isTrue);
    expect(find.text('内置 MCP 在线'), findsOneWidget);
    expect(find.text('云端同步'), findsOneWidget);

    // Simulate an external CLI write + /_veyl/reload bumping reload_seq -> UI refreshes automatically.
    await backend.call('put_item', {
      'payload': {
        'kind': 'secure_note',
        'title': 'CLI Added Note',
        'project': 'cli-proj',
        'tags': <String>[],
        'markdown': 'secret',
      },
    });
    reloadSeq = 1;
    await tester.pump(const Duration(seconds: 3));
    await tester.pumpAndSettle();
    expect(find.text('CLI Added Note'), findsOneWidget);

    await tester.tap(find.byTooltip('锁定保险库'));
    await tester.pumpAndSettle();
    expect(backend.embeddedStopCount, greaterThanOrEqualTo(1));
    expect(backend.embeddedRunning, isFalse);

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });


  testWidgets(
      'iPhone Face ID biometric login enable, instant unlock, failure fallback, and rotation refresh',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(390, 844));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final backend = _MockVeylBackend();
    final bioService = FakeBiometricAuthService(
      supported: true,
      enrolled: true,
      kind: BiometricKind.faceId,
    );
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);

    await tester.pumpWidget(
      VeylApp(
        key: const ValueKey('iphone_faceid_test'),
        backend: backend,
        biometricAuth: bioService,
        httpClient: httpClient,
      ),
    );
    await tester.pumpAndSettle();

    // Register cloud password-only account on iPhone viewport
    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('unlock_email_field')),
      'faceid@kuropass.com',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('register_send_code_btn')));
    await tester.pumpAndSettle();
    await _enterPinput(tester, const Key('register_otp_pinput'), '123456');
    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_confirm_field')),
      'StrongPass#2026',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();
    expect(find.text('KuroPass'), findsOneWidget);
    await tester.pump(const Duration(seconds: 4));

    // Enable Face ID inside 设置
    await tester.tap(find.text('设置').last);
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const Key('biometric_unlock_switch')));
    await tester.tap(find.byKey(const Key('biometric_unlock_switch')));
    await tester.pumpAndSettle();
    expect(bioService.authenticateCalls, 1);
    expect(bioService.storedBundle?['keyset_version'], 1);

    // Lock vault -> Face ID unlock button should appear on UnlockScreen
    await tester.tap(find.byTooltip('锁定保险库'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('unlock_biometric_btn')), findsOneWidget);
    expect(find.textContaining('Face ID'), findsWidgets);
    // SecretKey input must stay completely absent for Password-Only account
    expect(find.byKey(const Key('unlock_secret_key_field')), findsNothing);

    // Failed Face ID stays on UnlockScreen so Master Password fallback works,
    // and must NOT touch Keychain before biometric authentication passes.
    final readsBeforeFailedAuth = bioService.readBundleCalls;
    bioService.nextAuthResult = false;
    await tester.tap(find.byKey(const Key('unlock_biometric_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('unlock_submit_button')), findsOneWidget);
    expect(bioService.readBundleCalls, readsBeforeFailedAuth);

    // Successful Face ID unlocks immediately and reads Keychain once
    bioService.nextAuthResult = true;
    await tester.tap(find.byKey(const Key('unlock_biometric_btn')));
    await tester.pumpAndSettle();
    expect(find.text('KuroPass'), findsOneWidget);
    expect(bioService.readBundleCalls, readsBeforeFailedAuth + 1);

    // Rotating master password automatically updates biometric bundle to v2
    await tester.tap(find.text('设置').last);
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('open_change_password_btn')));
    await tester.tap(find.byKey(const Key('open_change_password_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('chg_secret_key_field')), findsNothing);
    await tester.enterText(
      find.byKey(const Key('chg_old_pw_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('chg_new_pw_field')),
      'VioletFalcon#2027!',
    );
    await tester.enterText(
      find.byKey(const Key('chg_confirm_pw_field')),
      'VioletFalcon#2027!',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('chg_submit_btn')));
    await tester.tap(find.byKey(const Key('chg_submit_btn')));
    await tester.pumpAndSettle();
    expect(bioService.storedBundle?['keyset_version'], 2);

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'wrong password shows friendly Chinese error, biometric reset & recovery code preserve items',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final backend = _MockVeylBackend();
    final bioService = FakeBiometricAuthService(
      supported: true,
      enrolled: true,
      kind: BiometricKind.touchId,
    );
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);

    await tester.pumpWidget(
      VeylApp(
        key: const ValueKey('recovery_suite_test'),
        backend: backend,
        biometricAuth: bioService,
        httpClient: httpClient,
      ),
    );
    await tester.pumpAndSettle();

    // 1. Register cloud account with password hint + auto recovery code + Touch ID enabled
    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('unlock_email_field')),
      'recovery@kuropass.com',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('register_send_code_btn')));
    await tester.pumpAndSettle();
    await _enterPinput(tester, const Key('register_otp_pinput'), '123456');
    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'InitialStrong#2026!',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_confirm_field')),
      'InitialStrong#2026!',
    );
    await tester.enterText(
      find.byKey(const Key('register_hint_field')),
      'cat + birth year',
    );
    await tester.ensureVisible(find.byKey(const Key('unlock_enable_biometric_checkbox')));
    await tester.tap(find.byKey(const Key('unlock_enable_biometric_checkbox')));
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));

    // Dismiss the new recovery code banner after verifying it appears
    expect(find.textContaining('KPR1-MOCKED-RECVRY-CODE1-TEST1-CRC7A'), findsOneWidget);
    await tester.tap(find.byKey(const Key('banner_dismiss_recovery_btn')));
    await tester.pumpAndSettle();

    // Seed 4 items so we verify zero data loss across both reset flows
    await tester.tap(find.text('一键导入 4 条演示凭证'));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));
    expect(find.text('Stripe Live Production'), findsOneWidget);

    // 2. Lock -> test friendly Chinese error on wrong password & password hint reveal
    await tester.tap(find.byTooltip('锁定保险库'));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('unlock_toggle_hint_btn')), findsOneWidget);
    await tester.tap(find.byKey(const Key('unlock_toggle_hint_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('cat + birth year'), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'WrongPass#999',
    );
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('AEAD authentication failed'), findsNothing);
    expect(find.text('主密码不正确，请检查大小写或符号后重试'), findsOneWidget);

    // 3. Unlock with Touch ID -> perform Biometric Forgot-Password Reset without old password
    await tester.tap(find.byKey(const Key('unlock_biometric_btn')));
    await tester.pumpAndSettle();
    expect(find.text('Stripe Live Production'), findsOneWidget);

    await tester.tap(find.text('设置').last);
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const Key('open_change_password_btn')));
    await tester.tap(find.byKey(const Key('open_change_password_btn')));
    await tester.pumpAndSettle();

    await tester.tap(find.textContaining('忘记旧密码'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('chg_old_pw_field')), findsNothing);

    await tester.enterText(
      find.byKey(const Key('chg_new_pw_field')),
      'BiometricNewPass#2027!',
    );
    await tester.enterText(
      find.byKey(const Key('chg_confirm_pw_field')),
      'BiometricNewPass#2027!',
    );
    await tester.ensureVisible(find.byKey(const Key('chg_submit_btn')));
    await tester.tap(find.byKey(const Key('chg_submit_btn')));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));

    // 4. Lock -> Recover using offline KPR1 recovery code -> confirm items preserved
    await tester.tap(find.byTooltip('锁定保险库'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('unlock_recover_with_code_btn')));
    await tester.tap(find.byKey(const Key('unlock_recover_with_code_btn')));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('recover_code_field')),
      'KPR1-MOCKED-RECVRY-CODE1-TEST1-CRC7A',
    );
    await tester.enterText(
      find.byKey(const Key('recover_new_pw_field')),
      'RecoveryReset#2028!',
    );
    await tester.enterText(
      find.byKey(const Key('recover_confirm_pw_field')),
      'RecoveryReset#2028!',
    );
    await tester.ensureVisible(find.byKey(const Key('recover_submit_btn')));
    await tester.tap(find.byKey(const Key('recover_submit_btn')));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));

    expect(httpCalls.any((c) => c.contains('/_veyl/sync/recover')), isTrue);
    expect(find.text('Stripe Live Production'), findsOneWidget);

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  test('30-second auto-sync runs on unlock, periodic ticks, pause/resume lifecycle, and stops on lock', () async {
    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);
    final ctrl = VaultController(
      backend: backend,
      httpClient: httpClient,
      enableAutoSync: true,
      autoSyncInterval: const Duration(milliseconds: 60),
    );
    addTearDown(ctrl.dispose);

    await ctrl.initialize();
    await ctrl.initAccount(
      email: 'autosync@kuropass.com',
      masterPassword: 'AutoSyncPass#2026!',
      autoSetupRecoveryCode: false,
    );
    await ctrl.setSyncRelayUrl('https://sync.kuropass.com');
    await ctrl.syncNow();
    expect(ctrl.syncStatus.cursor, greaterThanOrEqualTo(1));
    expect(ctrl.isAutoSyncActive, isTrue);

    await ctrl.lock();
    expect(ctrl.isAutoSyncActive, isFalse);
    httpCalls.clear();

    // Unlock must start periodic timer & trigger immediate background pull (without redundant push)
    final ok = await ctrl.unlock(masterPassword: 'AutoSyncPass#2026!');
    expect(ok, isTrue);
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(ctrl.isAutoSyncActive, isTrue);
    expect(httpCalls.where((c) => c.contains('/_veyl/sync/pull')).length, 1);
    expect(httpCalls.where((c) => c.contains('/_veyl/sync/push')).length, 0);

    // Wait for >= 2 periodic timer ticks (~60ms interval), bounded for slow CI runners
    var pullsAfterTicks = 0;
    for (var i = 0; i < 30; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 25));
      pullsAfterTicks =
          httpCalls.where((c) => c.contains('/_veyl/sync/pull')).length;
      if (pullsAfterTicks >= 3) break;
    }
    expect(pullsAfterTicks, greaterThanOrEqualTo(3));

    // Pause stops auto-sync timer & prevents background pulls
    ctrl.setAppLifecycleState(AppLifecycleState.paused);
    expect(ctrl.isAutoSyncActive, isFalse);
    await Future<void>.delayed(const Duration(milliseconds: 25));
    final pullsWhenPaused =
        httpCalls.where((c) => c.contains('/_veyl/sync/pull')).length;
    await Future<void>.delayed(const Duration(milliseconds: 140));
    expect(
      httpCalls.where((c) => c.contains('/_veyl/sync/pull')).length,
      pullsWhenPaused,
    );

    // Resume triggers immediate pull and restarts timer
    ctrl.setAppLifecycleState(AppLifecycleState.resumed);
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(ctrl.isAutoSyncActive, isTrue);
    expect(
      httpCalls.where((c) => c.contains('/_veyl/sync/pull')).length,
      greaterThan(pullsWhenPaused),
    );

    await ctrl.lock();
    expect(ctrl.isAutoSyncActive, isFalse);
  });

  test('local SSH preview and import encrypts keys and hosts and syncs to relay', () async {
    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);
    final ctrl = VaultController(
      backend: backend,
      httpClient: httpClient,
      enableAutoSync: false,
    );
    addTearDown(ctrl.dispose);

    await ctrl.initialize();
    await ctrl.initAccount(
      email: 'ssh-ui@kuropass.com',
      masterPassword: 'SshImportPass#2026!',
      autoSetupRecoveryCode: false,
    );
    await ctrl.setSyncRelayUrl('https://sync.kuropass.com');
    await ctrl.syncNow();
    httpCalls.clear();

    final prev1 = await ctrl.previewLocalSsh();
    expect(prev1.exists, isTrue);
    expect(prev1.newKeys, 1);
    expect(prev1.newHosts, 1);

    final res = await ctrl.importLocalSsh(syncAfter: true);
    expect(res.importedKeys, 1);
    expect(res.importedHosts, 1);
    expect(res.skippedKeys, 0);
    expect(ctrl.items.any((i) => i.title == 'SSH 密钥 · id_ed25519'), isTrue);
    expect(ctrl.items.any((i) => i.title == 'SSH 账户 · prod-box'), isTrue);
    expect(httpCalls.any((c) => c.contains('/_veyl/sync/push')), isTrue);
    expect(httpCalls.any((c) => c.contains('/_veyl/sync/pull')), isTrue);

    final prev2 = await ctrl.previewLocalSsh();
    expect(prev2.newKeys, 0);
    expect(prev2.newHosts, 0);
    expect(prev2.skippedKeys, 1);
    expect(prev2.skippedHosts, 1);
  });

  test('SSH filter persists across import and sync without leaking website logins', () async {
    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);
    final ctrl = VaultController(
      backend: backend,
      httpClient: httpClient,
      enableAutoSync: false,
    );
    addTearDown(ctrl.dispose);

    await ctrl.initialize();
    await ctrl.initAccount(
      email: 'filter-test@kuropass.com',
      masterPassword: 'FilterTestPass#2026!',
      autoSetupRecoveryCode: false,
    );
    await ctrl.setSyncRelayUrl('https://sync.kuropass.com');

    // Add a website login & API secret alongside future SSH items
    await ctrl.putItem({
      'kind': 'login',
      'title': 'Bitwarden Site Login',
      'username': 'web@example.com',
      'password': 'secret',
      'tags': <String>[],
    });
    await ctrl.putItem({
      'kind': 'api_secret',
      'title': 'Stripe Live Key',
      'env': 'prod',
      'value': 'sk_live_test',
      'env_var': 'STRIPE_KEY',
      'inject_mode': 'header',
      'allowed_hosts': ['api.stripe.com'],
      'risk_tier': 'high',
      'tags': <String>[],
      'git_repos': <Map<String, dynamic>>[],
      'rules': <Map<String, dynamic>>[],
    });

    // Switch filter to SSH chip BEFORE importing SSH
    await ctrl.setItemFilter(kind: 'ssh_key', updateKind: true);
    expect(ctrl.items, isEmpty);

    // Import local SSH + sync; active SSH filter MUST persist
    await ctrl.importLocalSsh(syncAfter: true);
    expect(ctrl.activeKindFilter, 'ssh_key');
    expect(ctrl.items.length, 2);
    expect(ctrl.items.any((i) => i.title == 'SSH 密钥 · id_ed25519'), isTrue);
    expect(ctrl.items.any((i) => i.title == 'SSH 账户 · prod-box'), isTrue);
    expect(ctrl.items.any((i) => i.title == 'Bitwarden Site Login'), isFalse);

    // Triggering background sync must NOT clear the SSH filter
    await ctrl.syncNow(silent: true);
    expect(ctrl.items.length, 2);
    expect(ctrl.items.any((i) => i.title == 'Bitwarden Site Login'), isFalse);

    // Switching to 'login' must show ONLY website logins (not SSH host account)
    await ctrl.setItemFilter(kind: 'login', updateKind: true);
    expect(ctrl.items.length, 1);
    expect(ctrl.items.first.title, 'Bitwarden Site Login');

    // Clearing kind filter shows all 4 items
    await ctrl.setItemFilter(kind: null, updateKind: true);
    expect(ctrl.items.length, 4);
  });

  test('ShareLinkParser parses web URL, kuropass deep link, inline archive, and multi-line snippet', () {
    final web = ShareLinkParser.parse(
      'https://kuropass.com/share.html?id=drop_abc&k=kp-ab12-cd34#FragKey987',
    );
    expect(web.kind, ShareInputKind.relayDrop);
    expect(web.isValid, isTrue);
    expect(web.shareId, 'drop_abc');
    expect(web.relayUrl, 'https://sync.kuropass.com');
    expect(web.fragmentKey, 'FragKey987');
    expect(web.shareKey, 'KP-AB12-CD34');

    final deep = ShareLinkParser.parse(
      'kuropass://share/drop_xyz?relay=http%3A%2F%2F127.0.0.1%3A8080#FragDeep1',
    );
    expect(deep.kind, ShareInputKind.relayDrop);
    expect(deep.isValid, isTrue);
    expect(deep.shareId, 'drop_xyz');
    expect(deep.relayUrl, 'http://127.0.0.1:8080');
    expect(deep.fragmentKey, 'FragDeep1');

    final inline = ShareLinkParser.parse(
      'kuropass://share-inline#AQID.FragInline1\n提取密钥：kp-9876-wxyz',
    );
    expect(inline.kind, ShareInputKind.inlineArchive);
    expect(inline.isValid, isTrue);
    expect(inline.sealedB64, 'AQID');
    expect(inline.fragmentKey, 'FragInline1');
    expect(inline.shareKey, 'KP-9876-WXYZ');

    final snippet = ShareLinkParser.formatShareSnippet(
      title: 'Prod DB',
      primaryUrl: 'https://kuropass.com/share.html?id=drop_123#FragSnippet1',
      deepLink: 'kuropass://share/drop_123#FragSnippet1',
      shareKey: 'KP-SNIP-5678',
    );
    final parsedSnippet = ShareLinkParser.parse(snippet);
    expect(parsedSnippet.kind, ShareInputKind.relayDrop);
    expect(parsedSnippet.shareId, 'drop_123');
    expect(parsedSnippet.fragmentKey, 'FragSnippet1');
    expect(parsedSnippet.shareKey, 'KP-SNIP-5678');
  });

  testWidgets('single-item share with access key, snapshot isolation after source edit, and quick import into SharedIn',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 860));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);

    await backend.call('put_item', {
      'item_id': 'orig-login-1',
      'payload': {
        'kind': 'login',
        'title': 'Production Admin',
        'username': 'admin@acme.dev',
        'password': 'v1-snapshot-password',
        'tags': <String>[],
        'git_repos': <Map<String, dynamic>>[],
      },
    });

    await tester.pumpWidget(
      VeylApp(
        key: const ValueKey('single_item_share_isolation_test'),
        backend: backend,
        httpClient: httpClient,
      ),
    );
    await tester.pumpAndSettle();

    // Register cloud account so relay drops are active
    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('unlock_email_field')),
      'owner@kuropass.com',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('register_send_code_btn')));
    await tester.pumpAndSettle();
    await _enterPinput(tester, const Key('register_otp_pinput'), '123456');
    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_confirm_field')),
      'StrongPass#2026',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));

    // Select item and open single-item share sheet
    await tester.tap(find.text('Production Admin').first);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('vault_share_item_btn')));
    await tester.pumpAndSettle();

    // Free tier must hide share options beyond the relay quota limits.
    expect(
      find.text('当前套餐（Free）分享上限：有效期最长 7 天 · 最多提取 5 次 · 单次密文 ≤ 5 MB'),
      findsOneWidget,
    );
    final ttlDropdown = tester.widget<DropdownButton<int>>(
      find.descendant(
        of: find.byKey(const ValueKey('share_ttl_604800')),
        matching: find.byType(DropdownButton<int>),
      ),
    );
    expect(
      ttlDropdown.items!.map((e) => e.value).toList(),
      [3600, 86400, 604800],
    );
    final claimsDropdown = tester.widget<DropdownButton<int>>(
      find.descendant(
        of: find.byKey(const ValueKey('share_claims_5')),
        matching: find.byType(DropdownButton<int>),
      ),
    );
    expect(
      claimsDropdown.items!.map((e) => e.value).toList(),
      [1, 5],
    );

    await tester.enterText(
      find.byKey(const Key('share_access_key_field')),
      'KP-ITEM-2026',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('share_generate_link_btn')));
    await tester.pumpAndSettle();

    expect(httpCalls.any((c) => c.contains('POST /_veyl/shares/drop')), isTrue);
    expect(find.text('KP-ITEM-2026'), findsWidgets);

    // Close share sheet
    await tester.tap(find.byIcon(Icons.close).last);
    await tester.pumpAndSettle();

    // Mutate source item AFTER sharing -> snapshot must remain v1-snapshot-password
    await backend.call('put_item', {
      'item_id': 'orig-login-1',
      'payload': {
        'kind': 'login',
        'title': 'Production Admin',
        'username': 'admin@acme.dev',
        'password': 'v2-mutated-password',
        'tags': <String>[],
        'git_repos': <Map<String, dynamic>>[],
      },
    });

    // Open AcceptShareSheet from top button, test wrong key first, then correct key
    await tester.tap(find.byKey(const Key('vault_accept_share_btn')));
    await tester.pumpAndSettle();

    final snippet = ShareLinkParser.formatShareSnippet(
      title: 'Production Admin',
      primaryUrl: 'https://kuropass.com/share.html?id=drop-mock-1#mockfragkey',
      shareKey: 'KP-ITEM-2026',
    );
    await tester.enterText(
      find.byKey(const Key('accept_share_input_field')),
      snippet,
    );
    await tester.pumpAndSettle();
    // Auto-extracted key should populate; overwrite with wrong key to verify failure
    await tester.enterText(
      find.byKey(const Key('accept_share_key_field')),
      'KP-WRONG-0000',
    );
    await tester.tap(find.byKey(const Key('accept_preview_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('提取密钥错误'), findsOneWidget);

    // Claim was cached so retrying with right key works without extra claim call
    final claimCallsBeforeRetry =
        httpCalls.where((c) => c.contains('/_veyl/shares/drop/drop-mock-1/claim')).length;
    await tester.enterText(
      find.byKey(const Key('accept_share_key_field')),
      'KP-ITEM-2026',
    );
    await tester.tap(find.byKey(const Key('accept_preview_btn')));
    await tester.pumpAndSettle();
    final claimCallsAfterRetry =
        httpCalls.where((c) => c.contains('/_veyl/shares/drop/drop-mock-1/claim')).length;
    expect(claimCallsAfterRetry, claimCallsBeforeRetry);

    expect(find.byKey(const Key('accept_confirm_import_btn')), findsOneWidget);
    await tester.ensureVisible(find.byKey(const Key('accept_confirm_import_btn')));
    await tester.tap(find.byKey(const Key('accept_confirm_import_btn')));
    await tester.pumpAndSettle();

    // SharedIn snapshot banner is shown on the imported copy
    expect(
      find.text('来自他人分享的独立快照（SharedIn 隔离层）· 原密钥更新不会同步至此副本'),
      findsOneWidget,
    );

    // Verify source kept v2-mutated-password while imported SharedIn snapshot kept v1-snapshot-password
    final orig = await backend.call('get_item', {'item_id': 'orig-login-1'});
    expect(orig['payload']['password'], 'v2-mutated-password');
    final listed = await backend.call('list_items');
    final sharedSummary = (listed['items'] as List).cast<Map>().firstWhere(
          (it) => it['vault_type'] == 'SharedIn',
        );
    final imported =
        await backend.call('get_item', {'item_id': sharedSummary['item_id']});
    expect(imported['payload']['password'], 'v1-snapshot-password');

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  testWidgets('locked E2EE direct share v2 requires access key before preview and ack',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 860));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);

    await tester.pumpWidget(
      VeylApp(
        key: const ValueKey('locked_direct_share_v2_test'),
        backend: backend,
        httpClient: httpClient,
      ),
    );
    await tester.pumpAndSettle();

    // Register cloud account
    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('unlock_email_field')),
      'sharer-v2@kuropass.com',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('register_send_code_btn')));
    await tester.pumpAndSettle();
    await _enterPinput(tester, const Key('register_otp_pinput'), '123456');
    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_confirm_field')),
      'StrongPass#2026',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));

    await tester.tap(find.text('同步与迁移').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Git / 分享'));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('direct_send_email_field')),
      'main@kuropass.com',
    );
    await tester.enterText(
      find.byKey(const Key('direct_send_repo_field')),
      'github.com/acme/locked-repo',
    );
    await tester.enterText(
      find.byKey(const Key('direct_send_title_field')),
      'Protected Direct V2',
    );
    await tester.enterText(
      find.byKey(const Key('direct_send_key_field')),
      'KP-LOCK-9999',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('direct_send_btn')));
    await tester.tap(find.byKey(const Key('direct_send_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('提取密钥（请一起发给对方）: KP-LOCK-9999'), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('refresh_inbox_btn')));
    await tester.tap(find.byKey(const Key('refresh_inbox_btn')));
    await tester.pumpAndSettle();

    expect(find.text('🔒 需输入提取密钥'), findsOneWidget);
    expect(find.text('LOCKED_V2_SECRET'), findsNothing);

    // Wrong key fails without acking the inbox item
    await tester.enterText(
      find.byKey(const Key('inbox_share_key_field_share-locked-v2')),
      'KP-BAD-0000',
    );
    await tester.ensureVisible(find.byKey(const Key('unlock_inbox_btn_share-locked-v2')));
    await tester.tap(find.byKey(const Key('unlock_inbox_btn_share-locked-v2')));
    await tester.pumpAndSettle();
    expect(
      httpCalls.any((c) => c.contains('/_veyl/shares/inbox/share-locked-v2/ack')),
      isFalse,
    );

    // Correct key unlocks preview, then accept acks and imports into SharedIn
    await tester.enterText(
      find.byKey(const Key('inbox_share_key_field_share-locked-v2')),
      'KP-LOCK-9999',
    );
    await tester.tap(find.byKey(const Key('unlock_inbox_btn_share-locked-v2')));
    await tester.pumpAndSettle();
    expect(find.text('LOCKED_V2_SECRET'), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('accept_inbox_btn_share-locked-v2')));
    await tester.tap(find.byKey(const Key('accept_inbox_btn_share-locked-v2')));
    await tester.pumpAndSettle();
    expect(
      httpCalls.any((c) => c.contains('/_veyl/shares/inbox/share-locked-v2/ack')),
      isTrue,
    );

    final listed = await backend.call('list_items');
    expect(
      (listed['items'] as List).any(
        (it) => it['vault_type'] == 'SharedIn' && it['title'] == 'Locked V2 API Key',
      ),
      isTrue,
    );

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  testWidgets('kuropass:// deep link auto-opens AcceptShareSheet and imports into SharedIn',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 860));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);
    final deepLinkService = DeepLinkService(
      initialLinkOverride:
          'kuropass://share/drop-deep-1?relay=https%3A%2F%2Fsync.kuropass.com&k=KP-DEEP-2026#mockfragkey',
    );

    await tester.pumpWidget(
      VeylApp(
        key: const ValueKey('deeplink_auto_accept_test'),
        backend: backend,
        httpClient: httpClient,
        deepLinkService: deepLinkService,
      ),
    );
    await tester.pumpAndSettle();

    // Register & unlock triggers pending deep-link sheet automatically
    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('unlock_email_field')),
      'receiver@kuropass.com',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('register_send_code_btn')));
    await tester.pumpAndSettle();
    await _enterPinput(tester, const Key('register_otp_pinput'), '123456');
    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_confirm_field')),
      'StrongPass#2026',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();

    expect(find.text('接收并快捷添加到 KuroPass'), findsOneWidget);
    expect(find.textContaining('DeepLink DB Password'), findsWidgets);
    expect(find.byKey(const Key('accept_confirm_import_btn')), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('accept_confirm_import_btn')));
    await tester.tap(find.byKey(const Key('accept_confirm_import_btn')));
    await tester.pumpAndSettle();

    expect(
      find.text('来自他人分享的独立快照（SharedIn 隔离层）· 原密钥更新不会同步至此副本'),
      findsOneWidget,
    );
    final listed = await backend.call('list_items');
    expect(
      (listed['items'] as List).any(
        (it) => it['vault_type'] == 'SharedIn' && it['title'] == 'DeepLink DB Password',
      ),
      isTrue,
    );

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'share sheet stays fail-safe when quota lookup fails and retries to Pro limits',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 860));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    var shouldFailDevices = true;
    var activeTier = 'free';
    final httpClient = _createMockRelayClient(
      httpCalls,
      relayTierProvider: () => activeTier,
      failDevices: () => shouldFailDevices,
    );

    await backend.call('put_item', {
      'item_id': 'quota-item-1',
      'payload': {
        'kind': 'login',
        'title': 'Quota Test Login',
        'username': 'admin@acme.dev',
        'password': 'secret-password',
        'tags': <String>[],
        'git_repos': <Map<String, dynamic>>[],
      },
    });

    await tester.pumpWidget(
      VeylApp(
        key: const ValueKey('share_quota_failsafe_test'),
        backend: backend,
        httpClient: httpClient,
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('unlock_email_field')),
      'quota@kuropass.com',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('register_send_code_btn')));
    await tester.pumpAndSettle();
    await _enterPinput(tester, const Key('register_otp_pinput'), '123456');
    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_confirm_field')),
      'StrongPass#2026',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));

    await tester.tap(find.text('Quota Test Login').first);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('vault_share_item_btn')));
    await tester.pumpAndSettle();

    expect(
      find.text('未能读取套餐配额，当前按默认安全上限显示（最长 7 天 · 最多 5 次）'),
      findsOneWidget,
    );
    expect(find.byKey(const Key('share_retry_limits_btn')), findsOneWidget);
    final safeTtlDropdown = tester.widget<DropdownButton<int>>(
      find.descendant(
        of: find.byKey(const ValueKey('share_ttl_604800')),
        matching: find.byType(DropdownButton<int>),
      ),
    );
    expect(
      safeTtlDropdown.items!.map((e) => e.value).toList(),
      [3600, 86400, 604800],
    );
    final safeClaimsDropdown = tester.widget<DropdownButton<int>>(
      find.descendant(
        of: find.byKey(const ValueKey('share_claims_5')),
        matching: find.byType(DropdownButton<int>),
      ),
    );
    expect(
      safeClaimsDropdown.items!.map((e) => e.value).toList(),
      [1, 5],
    );

    shouldFailDevices = false;
    activeTier = 'pro';
    await tester.tap(find.byKey(const Key('share_retry_limits_btn')));
    await tester.pumpAndSettle();

    expect(
      find.text('当前套餐（Pro）分享上限：有效期最长 30 天 · 最多提取 100 次 · 单次密文 ≤ 64 MB'),
      findsOneWidget,
    );
    final proTtlDropdown = tester.widget<DropdownButton<int>>(
      find.descendant(
        of: find.byKey(const ValueKey('share_ttl_2592000')),
        matching: find.byType(DropdownButton<int>),
      ),
    );
    expect(
      proTtlDropdown.items!.map((e) => e.value).toList(),
      [3600, 86400, 604800, 2592000],
    );
    final proClaimsDropdown = tester.widget<DropdownButton<int>>(
      find.descendant(
        of: find.byKey(const ValueKey('share_claims_100')),
        matching: find.byType(DropdownButton<int>),
      ),
    );
    expect(
      proClaimsDropdown.items!.map((e) => e.value).toList(),
      [1, 5, 20, 100],
    );

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'share drop maps plain-text HTTP 413 body limit error to Chinese message',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 860));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(
      httpCalls,
      onDropRequest: (_) => http.Response(
        'Failed to buffer the request body: length limit exceeded',
        413,
      ),
    );

    await backend.call('put_item', {
      'item_id': 'big-item-1',
      'payload': {
        'kind': 'login',
        'title': 'Large Payload Item',
        'username': 'admin@acme.dev',
        'password': 'secret-password',
        'tags': <String>[],
        'git_repos': <Map<String, dynamic>>[],
      },
    });

    await tester.pumpWidget(
      VeylApp(
        key: const ValueKey('share_drop_plain_413_test'),
        backend: backend,
        httpClient: httpClient,
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('unlock_email_field')),
      'size413@kuropass.com',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('register_send_code_btn')));
    await tester.pumpAndSettle();
    await _enterPinput(tester, const Key('register_otp_pinput'), '123456');
    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_confirm_field')),
      'StrongPass#2026',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));

    await tester.tap(find.text('Large Payload Item').first);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('vault_share_item_btn')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('share_access_key_field')),
      'KP-SIZE-0413',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('share_generate_link_btn')));
    await tester.pumpAndSettle();

    expect(
      find.text('分享或上传内容过大，超出服务端载荷上限，请缩减内容或附件后重试'),
      findsOneWidget,
    );

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'project direct E2EE share displays and exposes copy button for access key',
      (WidgetTester tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 860));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final backend = _MockVeylBackend();
    final httpCalls = <String>[];
    final httpClient = _createMockRelayClient(httpCalls);

    await tester.pumpWidget(
      VeylApp(
        key: const ValueKey('project_direct_share_key_test'),
        backend: backend,
        httpClient: httpClient,
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('register_cloud_switch')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('unlock_email_field')),
      'projshare@kuropass.com',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('register_send_code_btn')));
    await tester.pumpAndSettle();
    await _enterPinput(tester, const Key('register_otp_pinput'), '123456');
    await tester.enterText(
      find.byKey(const Key('unlock_master_field')),
      'StrongPass#2026',
    );
    await tester.enterText(
      find.byKey(const Key('unlock_confirm_field')),
      'StrongPass#2026',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('unlock_submit_button')));
    await tester.tap(find.byKey(const Key('unlock_submit_button')));
    await tester.pumpAndSettle();

    await tester.tap(find.text('一键导入 4 条演示凭证'));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));

    await tester.tap(find.byKey(const Key('vault_mode_projects')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('project_card_my-app')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('project_share_btn')));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('project_share_email_field')),
      'main@kuropass.com',
    );
    await tester.enterText(
      find.byKey(const Key('project_share_key_field')),
      'KP-PROJ-2026',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('project_share_send_btn')));
    await tester.pumpAndSettle();

    expect(httpCalls.any((c) => c.contains('POST /_veyl/shares/send')), isTrue);
    final resultKey = tester.widget<SelectableText>(
      find.byKey(const Key('project_share_direct_result_key')),
    );
    expect(resultKey.data, contains('KP-PROJ-2026'));
    expect(find.byKey(const Key('project_share_copy_key_btn')), findsOneWidget);

    await tester.pump(const Duration(seconds: 4));
    expect(tester.takeException(), isNull);
  });
}
