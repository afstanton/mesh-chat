import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

/// Secure key storage abstraction for `masterKey`, `personaSeed`, and `p2pSeed`.
///
/// `personaSeed` is stored in a dedicated slot (`mesh_chat_persona_seed`) and is
/// only loaded transiently during first-run setup or explicit persona-signed
/// actions (such as generating a `ContactCard` invite), then zeroized.
abstract class KeystoreService {
  Future<Uint8List?> readMasterKey();
  Future<void> writeMasterKey(Uint8List key);

  Future<Uint8List?> readPersonaSeed();
  Future<void> writePersonaSeed(Uint8List seed);

  Future<Uint8List?> readP2pSeed();
  Future<void> writeP2pSeed(Uint8List seed);

  Future<Uint8List?> readWrappedMasterKey();
  Future<void> writeWrappedMasterKey(Uint8List wrapped);
  Future<void> clearWrappedMasterKey();

  Future<int?> readCommitSeqAnchor();
  Future<void> writeCommitSeqAnchor(int seq);

  bool get isUsingDevFallback;
  String? get fallbackDiagnostics;

  Future<void> clearAll();
}

/// OS Keychain/Keystore-backed [KeystoreService] with a clearly labeled
/// dev-only local file fallback for unsigned desktop dev builds.
class PlatformKeystoreService implements KeystoreService {
  static const String _masterKeySlot = 'mesh_chat_master_key';
  static const String _personaSeedSlot = 'mesh_chat_persona_seed';
  static const String _p2pSeedSlot = 'mesh_chat_p2p_seed';
  static const String _commitSeqAnchorSlot = 'mesh_chat_commit_seq_anchor';
  static const String _devFallbackFileName = 'dev_keystore.json';
  static const String _wrappedMasterKeyFileName = 'wrapped_master_key.bin';

  PlatformKeystoreService({
    FlutterSecureStorage? storage,
    Future<Directory> Function()? supportDirProvider,
    this._allowDevFallback = kDebugMode,
  }) : _storage =
           storage ??
           const FlutterSecureStorage(
             aOptions: AndroidOptions(),
             mOptions: MacOsOptions(
               accessibility: KeychainAccessibility.first_unlock_this_device,
               usesDataProtectionKeychain: true,
             ),
             iOptions: IOSOptions(
               accessibility: KeychainAccessibility.first_unlock_this_device,
             ),
           ),
       _supportDirProvider =
           supportDirProvider ?? getApplicationSupportDirectory;

  final FlutterSecureStorage _storage;
  final Future<Directory> Function() _supportDirProvider;
  final bool _allowDevFallback;
  bool _isUsingDevFallback = false;
  String? _fallbackDiagnostics;

  @override
  bool get isUsingDevFallback => _isUsingDevFallback;

  @override
  String? get fallbackDiagnostics => _fallbackDiagnostics;

  Future<File> _fallbackFile() async {
    final dir = await _supportDirProvider();
    if (!await dir.exists()) {
      await dir.create(recursive: true);
    }
    return File(p.join(dir.path, _devFallbackFileName));
  }

  Future<Map<String, String>> _readFallbackMap() async {
    final file = await _fallbackFile();
    if (!await file.exists()) return {};
    final decoded = jsonDecode(await file.readAsString());
    if (decoded is! Map<String, Object?>) return {};
    return decoded.map((k, v) => MapEntry(k, v as String));
  }

  Future<void> _writeFallbackMap(Map<String, String> map) async {
    final file = await _fallbackFile();
    final tmp = File('${file.path}.tmp');
    await tmp.create();
    if (Platform.isMacOS || Platform.isLinux) {
      try {
        Process.runSync('chmod', ['600', tmp.path]);
      } catch (_) {}
    }
    await tmp.writeAsString(jsonEncode(map), flush: true);
    await tmp.rename(file.path);
  }

  bool _canUseDevFallback(Object error) {
    return _allowDevFallback &&
        kDebugMode &&
        (error is PlatformException || error is MissingPluginException);
  }

  void _activateFallback(Object error) {
    _isUsingDevFallback = true;
    _fallbackDiagnostics =
        'Keychain/Keystore unavailable in this unsigned/dev build; using '
        'local dev-only key file.\nDetails: $error';
  }

  Future<Uint8List?> _readSlot(String slot) async {
    if (_isUsingDevFallback) {
      final map = await _readFallbackMap();
      final b64 = map[slot];
      if (b64 == null) return null;
      final bytes = Uint8List.fromList(base64Decode(b64));
      return bytes.length == 32 ? bytes : null;
    }
    try {
      final b64 = await _storage.read(key: slot);
      return b64 == null ? null : Uint8List.fromList(base64Decode(b64));
    } catch (e) {
      if (_canUseDevFallback(e)) {
        _activateFallback(e);
        final map = await _readFallbackMap();
        final b64 = map[slot];
        return b64 == null ? null : Uint8List.fromList(base64Decode(b64));
      }
      rethrow;
    }
  }

  Future<void> _writeSlot(String slot, Uint8List bytes) async {
    if (bytes.length != 32) {
      throw ArgumentError('Key slot $slot requires exactly 32 bytes');
    }
    final b64 = base64Encode(bytes);
    if (_isUsingDevFallback) {
      final map = await _readFallbackMap();
      map[slot] = b64;
      await _writeFallbackMap(map);
      return;
    }
    try {
      await _storage.write(key: slot, value: b64);
    } catch (e) {
      if (_canUseDevFallback(e)) {
        _activateFallback(e);
        final map = await _readFallbackMap();
        map[slot] = b64;
        await _writeFallbackMap(map);
        return;
      }
      rethrow;
    }
  }

  @override
  Future<Uint8List?> readMasterKey() => _readSlot(_masterKeySlot);

  @override
  Future<void> writeMasterKey(Uint8List key) => _writeSlot(_masterKeySlot, key);

  @override
  Future<Uint8List?> readPersonaSeed() => _readSlot(_personaSeedSlot);

  @override
  Future<void> writePersonaSeed(Uint8List seed) =>
      _writeSlot(_personaSeedSlot, seed);

  @override
  Future<Uint8List?> readP2pSeed() => _readSlot(_p2pSeedSlot);

  @override
  Future<void> writeP2pSeed(Uint8List seed) => _writeSlot(_p2pSeedSlot, seed);

  @override
  Future<int?> readCommitSeqAnchor() async {
    String? raw;
    if (_isUsingDevFallback) {
      raw = (await _readFallbackMap())[_commitSeqAnchorSlot];
    } else {
      try {
        raw = await _storage.read(key: _commitSeqAnchorSlot);
      } catch (e) {
        if (!_canUseDevFallback(e)) rethrow;
        _activateFallback(e);
        raw = (await _readFallbackMap())[_commitSeqAnchorSlot];
      }
    }
    return raw == null ? null : int.tryParse(raw);
  }

  @override
  Future<void> writeCommitSeqAnchor(int seq) async {
    final value = seq.toString();
    if (_isUsingDevFallback) {
      final map = await _readFallbackMap();
      map[_commitSeqAnchorSlot] = value;
      await _writeFallbackMap(map);
      return;
    }
    try {
      await _storage.write(key: _commitSeqAnchorSlot, value: value);
    } catch (e) {
      if (!_canUseDevFallback(e)) rethrow;
      _activateFallback(e);
      final map = await _readFallbackMap();
      map[_commitSeqAnchorSlot] = value;
      await _writeFallbackMap(map);
    }
  }

  Future<File> _wrappedMasterKeyFile() async {
    final dir = await _supportDirProvider();
    if (!await dir.exists()) {
      await dir.create(recursive: true);
    }
    return File(p.join(dir.path, _wrappedMasterKeyFileName));
  }

  @override
  Future<Uint8List?> readWrappedMasterKey() async {
    final file = await _wrappedMasterKeyFile();
    if (!await file.exists()) return null;
    return Uint8List.fromList(await file.readAsBytes());
  }

  @override
  Future<void> writeWrappedMasterKey(Uint8List wrapped) async {
    final file = await _wrappedMasterKeyFile();
    final tmp = File('${file.path}.tmp');
    await tmp.writeAsBytes(wrapped, flush: true);
    if (!Platform.isWindows) {
      try {
        Process.runSync('chmod', ['600', tmp.path]);
      } catch (_) {}
    }
    await tmp.rename(file.path);
  }

  @override
  Future<void> clearWrappedMasterKey() async {
    final file = await _wrappedMasterKeyFile();
    if (await file.exists()) {
      await file.delete();
    }
  }

  @override
  Future<void> clearAll() async {
    if (!_isUsingDevFallback) {
      try {
        await _storage.delete(key: _masterKeySlot);
        await _storage.delete(key: _personaSeedSlot);
        await _storage.delete(key: _p2pSeedSlot);
        await _storage.delete(key: _commitSeqAnchorSlot);
      } catch (e) {
        if (!_canUseDevFallback(e)) rethrow;
        _activateFallback(e);
      }
    }
    final file = await _fallbackFile();
    if (await file.exists()) {
      await file.delete();
    }
    await clearWrappedMasterKey();
  }
}

/// In-memory [KeystoreService] for unit, widget, and headless integration tests.
class InMemoryKeystoreService implements KeystoreService {
  Uint8List? _masterKey;
  Uint8List? _personaSeed;
  Uint8List? _p2pSeed;
  Uint8List? _wrappedMasterKey;
  int? _commitSeqAnchor;

  @override
  bool get isUsingDevFallback => false;

  @override
  String? get fallbackDiagnostics => null;

  @override
  Future<Uint8List?> readMasterKey() async =>
      _masterKey == null ? null : Uint8List.fromList(_masterKey!);

  @override
  Future<void> writeMasterKey(Uint8List key) async {
    if (key.length != 32) {
      throw ArgumentError('masterKey must be 32 bytes');
    }
    _masterKey = Uint8List.fromList(key);
  }

  @override
  Future<Uint8List?> readPersonaSeed() async =>
      _personaSeed == null ? null : Uint8List.fromList(_personaSeed!);

  @override
  Future<void> writePersonaSeed(Uint8List seed) async {
    if (seed.length != 32) {
      throw ArgumentError('personaSeed must be 32 bytes');
    }
    _personaSeed = Uint8List.fromList(seed);
  }

  @override
  Future<Uint8List?> readP2pSeed() async =>
      _p2pSeed == null ? null : Uint8List.fromList(_p2pSeed!);

  @override
  Future<void> writeP2pSeed(Uint8List seed) async {
    if (seed.length != 32) {
      throw ArgumentError('p2pSeed must be 32 bytes');
    }
    _p2pSeed = Uint8List.fromList(seed);
  }

  @override
  Future<Uint8List?> readWrappedMasterKey() async =>
      _wrappedMasterKey == null ? null : Uint8List.fromList(_wrappedMasterKey!);

  @override
  Future<void> writeWrappedMasterKey(Uint8List wrapped) async {
    _wrappedMasterKey = Uint8List.fromList(wrapped);
  }

  @override
  Future<void> clearWrappedMasterKey() async {
    _wrappedMasterKey?.fillRange(0, _wrappedMasterKey!.length, 0);
    _wrappedMasterKey = null;
  }

  @override
  Future<int?> readCommitSeqAnchor() async => _commitSeqAnchor;

  @override
  Future<void> writeCommitSeqAnchor(int seq) async {
    _commitSeqAnchor = seq;
  }

  @override
  Future<void> clearAll() async {
    _masterKey?.fillRange(0, _masterKey!.length, 0);
    _personaSeed?.fillRange(0, _personaSeed!.length, 0);
    _p2pSeed?.fillRange(0, _p2pSeed!.length, 0);
    _wrappedMasterKey?.fillRange(0, _wrappedMasterKey!.length, 0);
    _masterKey = null;
    _personaSeed = null;
    _p2pSeed = null;
    _wrappedMasterKey = null;
    _commitSeqAnchor = null;
  }
}
