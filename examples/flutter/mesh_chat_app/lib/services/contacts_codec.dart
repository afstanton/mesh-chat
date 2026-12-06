import 'dart:convert';
import 'dart:typed_data';

import 'package:mesh_chat_dart/mesh_chat_dart.dart';

import '../core/formatters.dart';

/// One-way VCF (vCard 3.0/4.0) and RFC 4180 CSV import/export codec for
/// [ContactProfile]s.
///
/// Imported contacts always start at [TrustLevel.unverifiedTofu].
abstract final class ContactsCodec {
  static const int maxImportBytes = 1024 * 1024;
  static const int maxImportContacts = ChatDevice.maxContacts;
  static const int maxDisplayNameLength = 128;
  static const int maxNicknameLength = 128;
  static const int maxNotesLength = 2048;

  static String _sanitizeField(
    String raw, {
    required int maxLen,
    bool allowNewlines = false,
  }) => sanitizeDisplayText(raw, maxLen: maxLen, allowNewlines: allowNewlines);

  static String _unescapeCsvFormulaPrefix(String value) {
    if (value.length >= 2 && value[0] == "'") {
      final second = value[1];
      if (second == '=' ||
          second == '+' ||
          second == '-' ||
          second == '@' ||
          second == '\t' ||
          second == '\r') {
        return value.substring(1);
      }
    }
    return value;
  }

  static void _checkSize(String input) {
    final byteLen = utf8.encode(input).length;
    if (byteLen > maxImportBytes) {
      throw const TooLargeException('Contacts import exceeds 1 MiB limit');
    }
  }

  static String _unescapeVcardValue(String raw) {
    final buf = StringBuffer();
    for (var i = 0; i < raw.length; i++) {
      final ch = raw[i];
      if (ch == r'\' && i + 1 < raw.length) {
        final next = raw[i + 1];
        switch (next) {
          case 'n':
          case 'N':
            buf.write('\n');
            i++;
            continue;
          case ',':
          case ';':
          case r'\':
            buf.write(next);
            i++;
            continue;
        }
      }
      buf.write(ch);
    }
    return buf.toString();
  }

  static String _escapeVcardValue(String raw) {
    return raw
        .replaceAll(r'\', r'\\')
        .replaceAll(';', r'\;')
        .replaceAll(',', r'\,')
        .replaceAll('\n', r'\n');
  }

  static List<ContactProfile> parseVcf(String input) {
    _checkSize(input);
    final normalized = input.replaceAll('\r\n', '\n').replaceAll('\r', '\n');
    // Unfold RFC 6350 folded lines (CRLF + single space or tab).
    final unfolded = normalized.replaceAll(RegExp(r'\n[ \t]'), '');
    final lines = unfolded.split('\n');

    final out = <ContactProfile>[];
    var inCard = false;
    String? fn;
    String? nickname;
    String notes = '';
    Uint8List? personaPk;

    for (final rawLine in lines) {
      final line = rawLine.trim();
      if (line.isEmpty) continue;
      final upper = line.toUpperCase();
      if (upper == 'BEGIN:VCARD') {
        inCard = true;
        fn = null;
        nickname = null;
        notes = '';
        personaPk = null;
        continue;
      }
      if (upper == 'END:VCARD') {
        if (inCard && personaPk != null) {
          final cleanName = _sanitizeField(
            fn ?? '',
            maxLen: maxDisplayNameLength,
          );
          final cleanNick = _sanitizeField(
            nickname ?? '',
            maxLen: maxNicknameLength,
          );
          final cleanNotes = _sanitizeField(
            notes,
            maxLen: maxNotesLength,
            allowNewlines: true,
          );
          out.add(
            ContactProfile(
              personaPk: personaPk,
              displayName: cleanName.isEmpty
                  ? 'Peer ${shortHex(personaPk)}'
                  : cleanName,
              nickname: cleanNick.isEmpty ? null : cleanNick,
              notes: cleanNotes,
              trustLevel: TrustLevel.unverifiedTofu,
            ),
          );
          if (out.length >= maxImportContacts) break;
        }
        inCard = false;
        continue;
      }
      if (!inCard) continue;

      final colon = line.indexOf(':');
      if (colon <= 0) continue;
      final propPart = line.substring(0, colon);
      final semi = propPart.indexOf(';');
      final propName = (semi >= 0 ? propPart.substring(0, semi) : propPart)
          .trim()
          .toUpperCase();
      final value = _unescapeVcardValue(line.substring(colon + 1));

      switch (propName) {
        case 'FN':
          fn = value;
        case 'NICKNAME':
          nickname = value;
        case 'NOTE':
          notes = value;
        case 'X-MESH-PERSONA':
          final cleaned = value.trim();
          if (cleaned.length == 64) {
            try {
              personaPk = decodeHex(cleaned);
            } catch (_) {
              personaPk = null;
            }
          }
      }
    }
    return out;
  }

  static String exportVcf(List<ContactProfile> contacts) {
    final buf = StringBuffer();
    for (final c in contacts) {
      buf.writeln('BEGIN:VCARD');
      buf.writeln('VERSION:3.0');
      buf.writeln('FN:${_escapeVcardValue(c.displayName)}');
      if (c.nickname != null && c.nickname!.isNotEmpty) {
        buf.writeln('NICKNAME:${_escapeVcardValue(c.nickname!)}');
      }
      if (c.notes.isNotEmpty) {
        buf.writeln('NOTE:${_escapeVcardValue(c.notes)}');
      }
      buf.writeln('X-MESH-PERSONA:${encodeHex(c.personaPk)}');
      buf.writeln('END:VCARD');
    }
    return buf.toString();
  }

  static List<List<String>> _parseCsvRows(String input) {
    final rows = <List<String>>[];
    var row = <String>[];
    final field = StringBuffer();
    var inQuotes = false;

    for (var i = 0; i < input.length; i++) {
      final ch = input[i];
      if (inQuotes) {
        if (ch == '"') {
          if (i + 1 < input.length && input[i + 1] == '"') {
            field.write('"');
            i++;
          } else {
            inQuotes = false;
          }
        } else {
          field.write(ch);
        }
      } else {
        if (ch == '"') {
          inQuotes = true;
        } else if (ch == ',') {
          row.add(field.toString());
          field.clear();
        } else if (ch == '\r' || ch == '\n') {
          if (ch == '\r' && i + 1 < input.length && input[i + 1] == '\n') {
            i++;
          }
          row.add(field.toString());
          field.clear();
          if (row.any((cell) => cell.isNotEmpty)) {
            rows.add(row);
          }
          row = <String>[];
        } else {
          field.write(ch);
        }
      }
    }
    row.add(field.toString());
    if (row.any((cell) => cell.isNotEmpty)) {
      rows.add(row);
    }
    return rows;
  }

  static String _csvCell(String value) {
    var safe = value;
    if (safe.isNotEmpty) {
      final first = safe[0];
      if (first == '=' ||
          first == '+' ||
          first == '-' ||
          first == '@' ||
          first == '\t' ||
          first == '\r') {
        safe = "'$safe";
      }
    }
    if (safe.contains(',') ||
        safe.contains('"') ||
        safe.contains('\n') ||
        safe.contains('\r')) {
      return '"${safe.replaceAll('"', '""')}"';
    }
    return safe;
  }

  static List<ContactProfile> parseCsv(String input) {
    _checkSize(input);
    final rows = _parseCsvRows(input);
    if (rows.isEmpty) return const [];

    final header = rows.first.map((h) => h.trim().toLowerCase()).toList();
    final nameIdx = header.indexOf('display_name');
    final pkIdx = header.indexOf('persona_pk_hex');
    final nickIdx = header.indexOf('nickname');
    final notesIdx = header.indexOf('notes');
    if (pkIdx < 0) {
      throw const FormatException(
        'CSV header must contain a "persona_pk_hex" column',
      );
    }

    final out = <ContactProfile>[];
    for (var i = 1; i < rows.length && out.length < maxImportContacts; i++) {
      final r = rows[i];
      if (pkIdx >= r.length) continue;
      final pkHex = r[pkIdx].trim();
      if (pkHex.length != 64) continue;
      final Uint8List pk;
      try {
        pk = decodeHex(pkHex);
      } catch (_) {
        continue;
      }
      final rawName = (nameIdx >= 0 && nameIdx < r.length)
          ? _unescapeCsvFormulaPrefix(r[nameIdx])
          : '';
      final rawNick = (nickIdx >= 0 && nickIdx < r.length)
          ? _unescapeCsvFormulaPrefix(r[nickIdx])
          : '';
      final rawNotes = (notesIdx >= 0 && notesIdx < r.length)
          ? _unescapeCsvFormulaPrefix(r[notesIdx])
          : '';
      final cleanName = _sanitizeField(rawName, maxLen: maxDisplayNameLength);
      final cleanNick = _sanitizeField(rawNick, maxLen: maxNicknameLength);
      final cleanNotes = _sanitizeField(
        rawNotes,
        maxLen: maxNotesLength,
        allowNewlines: true,
      );
      out.add(
        ContactProfile(
          personaPk: pk,
          displayName: cleanName.isEmpty ? 'Peer ${shortHex(pk)}' : cleanName,
          nickname: cleanNick.isEmpty ? null : cleanNick,
          notes: cleanNotes,
          trustLevel: TrustLevel.unverifiedTofu,
        ),
      );
    }
    return out;
  }

  static String exportCsv(List<ContactProfile> contacts) {
    final buf = StringBuffer('display_name,persona_pk_hex,nickname,notes\n');
    for (final c in contacts) {
      buf.writeln(
        [
          _csvCell(c.displayName),
          encodeHex(c.personaPk),
          _csvCell(c.nickname ?? ''),
          _csvCell(c.notes),
        ].join(','),
      );
    }
    return buf.toString();
  }
}
