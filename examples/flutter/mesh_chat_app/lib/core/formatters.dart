import 'dart:math';
import 'dart:typed_data';

/// Returns a short lowercase hex prefix for display in compact UI badges.
String shortHex(Uint8List bytes, {int prefixBytes = 4}) {
  final count = bytes.length < prefixBytes ? bytes.length : prefixBytes;
  final sb = StringBuffer();
  for (var i = 0; i < count; i++) {
    sb.write(bytes[i].toRadixString(16).padLeft(2, '0'));
  }
  return sb.toString();
}

/// Encodes [bytes] as lowercase hex.
String encodeHex(Uint8List bytes) {
  final sb = StringBuffer();
  for (final b in bytes) {
    sb.write(b.toRadixString(16).padLeft(2, '0'));
  }
  return sb.toString();
}

int _hexNibble(int codeUnit) {
  if (codeUnit >= 0x30 && codeUnit <= 0x39) return codeUnit - 0x30;
  if (codeUnit >= 0x61 && codeUnit <= 0x66) return codeUnit - 0x61 + 10;
  if (codeUnit >= 0x41 && codeUnit <= 0x46) return codeUnit - 0x41 + 10;
  throw FormatException(
    'Invalid hex character: 0x${codeUnit.toRadixString(16)}',
  );
}

/// Decodes a strict hex string into bytes. Throws [FormatException] on invalid input.
Uint8List decodeHex(String hex) {
  if (hex.length.isOdd) {
    throw const FormatException('Hex string must have even length');
  }
  final out = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    final hi = _hexNibble(hex.codeUnitAt(i * 2));
    final lo = _hexNibble(hex.codeUnitAt(i * 2 + 1));
    out[i] = (hi << 4) | lo;
  }
  return out;
}

/// Canonical transport-bound origin string tying both endpoints' peer IDs.
String canonicalLanOrigin(
  Uint8List initiatorPeerId,
  Uint8List responderPeerId,
) => 'mesh-lan://${encodeHex(initiatorPeerId)}->${encodeHex(responderPeerId)}';

/// Formats a 60-digit safety number into 12 groups of 5 across 3 lines.
String formatSafetyNumber(String numeric) {
  final digits = numeric.replaceAll(RegExp(r'\s+'), '');
  if (digits.isEmpty) return '';
  final groups = <String>[];
  for (var i = 0; i < digits.length; i += 5) {
    final end = (i + 5 <= digits.length) ? i + 5 : digits.length;
    groups.add(digits.substring(i, end));
  }
  final lines = <String>[];
  for (var i = 0; i < groups.length; i += 4) {
    final end = (i + 4 <= groups.length) ? i + 4 : groups.length;
    lines.add(groups.sublist(i, end).join(' '));
  }
  return lines.join('\n');
}

const List<String> _monthNames = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
];

/// Formats [dt] into a human-readable local timestamp (`14:32` or `Nov 30, 14:32`).
String formatLocalTimestamp(DateTime dt, {DateTime? now}) {
  final local = dt.toLocal();
  final ref = (now ?? DateTime.now()).toLocal();
  final hh = local.hour.toString().padLeft(2, '0');
  final mm = local.minute.toString().padLeft(2, '0');
  if (local.year == ref.year &&
      local.month == ref.month &&
      local.day == ref.day) {
    return '$hh:$mm';
  }
  final mon = _monthNames[local.month - 1];
  return '$mon ${local.day}, $hh:$mm';
}

/// Formats a byte count into a human-readable label (B, KiB, MiB).
String formatByteSize(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) {
    return '${(bytes / 1024).toStringAsFixed(1)} KiB';
  }
  return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MiB';
}

/// Overwrites [bytes] with zeros in place.
void zeroizeBytes(Uint8List bytes) {
  bytes.fillRange(0, bytes.length, 0);
}

/// Constant-time equality comparison for equal-length byte buffers.
bool constantTimeEquals(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

/// Generates [length] cryptographically secure random bytes.
Uint8List generateRandomBytes(int length) {
  final rng = Random.secure();
  final out = Uint8List(length);
  for (var i = 0; i < length; i++) {
    out[i] = rng.nextInt(256);
  }
  return out;
}

final RegExp _displayUnsafeSingleLine = RegExp(
  r'[\u0000-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]',
);
final RegExp _displayUnsafeMultiLine = RegExp(
  r'[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]',
);

/// Strips control, bidi-override, zero-width, and line/paragraph separator
/// characters from untrusted display text and enforces [maxLen].
String sanitizeDisplayText(
  String raw, {
  required int maxLen,
  bool allowNewlines = false,
}) {
  final cleaned = raw.replaceAll(
    allowNewlines ? _displayUnsafeMultiLine : _displayUnsafeSingleLine,
    '',
  );
  final normalized = allowNewlines ? cleaned : cleaned.trim();
  if (normalized.length <= maxLen) return normalized;
  return normalized.substring(0, maxLen);
}
