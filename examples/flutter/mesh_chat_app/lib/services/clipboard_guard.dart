import 'dart:async';

import 'package:flutter/services.dart';

/// Copies sensitive secrets (recovery keys, enrollment/authorization tokens)
/// to the system clipboard and best-effort clears them after [defaultTtl] if
/// the clipboard still holds the same value.
class SensitiveClipboard {
  SensitiveClipboard({
    Future<void> Function(String text)? writeClipboard,
    Future<String?> Function()? readClipboard,
  }) : _writeClipboard = writeClipboard ?? _defaultWrite,
       _readClipboard = readClipboard ?? _defaultRead;

  static const Duration defaultTtl = Duration(seconds: 60);

  final Future<void> Function(String text) _writeClipboard;
  final Future<String?> Function() _readClipboard;

  Timer? _clearTimer;
  String? _pendingSecret;

  static Future<void> _defaultWrite(String text) =>
      Clipboard.setData(ClipboardData(text: text));

  static Future<String?> _defaultRead() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    return data?.text;
  }

  /// Copies [secret] to the clipboard and schedules automatic clearing after
  /// [ttl] if the clipboard still contains [secret].
  Future<void> copySensitive(String secret, {Duration ttl = defaultTtl}) async {
    _clearTimer?.cancel();
    _pendingSecret = secret;
    await _writeClipboard(secret);
    _clearTimer = Timer(ttl, () {
      unawaited(_clearIfUnchanged(secret));
    });
  }

  Future<void> _clearIfUnchanged(String secret) async {
    if (_pendingSecret != secret) return;
    _pendingSecret = null;
    await _clearMatchingSecret(secret);
  }

  Future<void> _clearMatchingSecret(String secret) async {
    try {
      final current = await _readClipboard();
      if (current == secret) {
        await _writeClipboard('');
      }
    } catch (_) {
      // Best-effort clipboard clear; ignore platform read/write errors.
    }
  }

  /// Cancels any pending timer and immediately clears the clipboard if it still
  /// holds the last copied secret.
  void dispose() {
    _clearTimer?.cancel();
    _clearTimer = null;
    final pending = _pendingSecret;
    _pendingSecret = null;
    if (pending != null) {
      unawaited(_clearMatchingSecret(pending));
    }
  }
}
