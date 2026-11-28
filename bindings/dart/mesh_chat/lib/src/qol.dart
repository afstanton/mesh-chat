import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'exceptions.dart';
import 'mesh_chat_bindings.dart';
import 'models.dart';

/// Symmetric out-of-band safety number derived from two persona Ed25519 keys.
final class SafetyNumber {
  const SafetyNumber._({required this.numeric, required this.digest});

  /// 60-digit formatted numeric fingerprint.
  final String numeric;

  /// 32-byte SHA-256 safety digest.
  final Uint8List digest;

  /// Compute the deterministic, symmetric [SafetyNumber] for ([pkA], [pkB]).
  factory SafetyNumber.compute(Uint8List pkA, Uint8List pkB) {
    if (pkA.length != 32 || pkB.length != 32) {
      throw const InvalidArgumentsException(
        'Both persona public keys must be exactly 32 bytes',
      );
    }
    return using((Arena arena) {
      final aPtr = MeshChatBindings.copyBytesToArena(arena, pkA);
      final bPtr = MeshChatBindings.copyBytesToArena(arena, pkB);
      final outNumBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outNumLen = arena<ffi.Size>();
      final outDigest = arena<ffi.Uint8>(32);
      final res = mesh_chat_safety_number_compute(
        aPtr,
        32,
        bPtr,
        32,
        outNumBuf,
        outNumLen,
        outDigest,
        32,
      );
      MeshChatBindings.checkResult(res, 'Failed to compute safety number');
      final numeric = MeshChatBindings.takeOwnedUtf8(
        outNumBuf.value,
        outNumLen.value,
      );
      final digest = Uint8List.fromList(outDigest.asTypedList(32));
      return SafetyNumber._(numeric: numeric, digest: digest);
    });
  }

  /// Verify equality of both [numeric] and [digest] against [other].
  bool verifyMatch(SafetyNumber other) {
    if (numeric != other.numeric || digest.length != other.digest.length) {
      return false;
    }
    var diff = 0;
    for (var i = 0; i < digest.length; i++) {
      diff |= digest[i] ^ other.digest[i];
    }
    return diff == 0;
  }
}

/// 256-bit user-held recovery key for encrypting and restoring `.meshbak` archives.
final class RecoveryKey {
  /// Maximum encrypted `.meshbak` backup archive size (32 MiB).
  static const int maxBackupBytes = 32 * 1024 * 1024;

  /// Maximum JSON bridge size when exporting a `.meshbak` archive (65 MiB).
  static const int maxBackupExportJsonBytes = 65 * 1024 * 1024;

  RecoveryKey._(this._bytes);

  final Uint8List _bytes;
  bool _zeroized = false;

  void _ensureAlive() {
    if (_zeroized) {
      throw const DisposedException('RecoveryKey has been zeroized');
    }
  }

  /// Generate a fresh 256-bit [RecoveryKey] from OS randomness.
  factory RecoveryKey.generate() {
    return using((Arena arena) {
      final outKey = arena<ffi.Uint8>(32);
      final res = mesh_chat_recovery_key_generate(outKey, 32);
      try {
        MeshChatBindings.checkResult(res, 'Failed to generate recovery key');
        return RecoveryKey._(Uint8List.fromList(outKey.asTypedList(32)));
      } finally {
        outKey.asTypedList(32).fillRange(0, 32, 0);
      }
    });
  }

  /// Construct a [RecoveryKey] from raw 32-byte key material.
  factory RecoveryKey.fromBytes(Uint8List bytes) {
    if (bytes.length != 32) {
      throw const InvalidArgumentsException(
        'RecoveryKey must be exactly 32 bytes',
      );
    }
    return RecoveryKey._(Uint8List.fromList(bytes));
  }

  /// Parse and verify a checksummed Base32 recovery key string.
  factory RecoveryKey.fromBase32(String encoded) {
    final encodedBytes = Uint8List.fromList(utf8.encode(encoded));
    return using((Arena arena) {
      final strPtr = MeshChatBindings.copyBytesToArena(arena, encodedBytes);
      final outKey = arena<ffi.Uint8>(32);
      try {
        final res = mesh_chat_recovery_key_from_base32(
          strPtr,
          encodedBytes.length,
          outKey,
          32,
        );
        MeshChatBindings.checkResult(res, 'Invalid Base32 recovery key');
        return RecoveryKey._(Uint8List.fromList(outKey.asTypedList(32)));
      } finally {
        outKey.asTypedList(32).fillRange(0, 32, 0);
        if (strPtr != ffi.nullptr) {
          strPtr
              .asTypedList(encodedBytes.length)
              .fillRange(0, encodedBytes.length, 0);
        }
        encodedBytes.fillRange(0, encodedBytes.length, 0);
      }
    });
  }

  /// Copy of the raw 32-byte key material.
  Uint8List get bytes {
    _ensureAlive();
    return Uint8List.fromList(_bytes);
  }

  /// Format as a hyphen-grouped, checksummed RFC 4648 Base32 string.
  String toBase32() {
    _ensureAlive();
    return using((Arena arena) {
      final keyPtr = arena<ffi.Uint8>(32);
      keyPtr.asTypedList(32).setAll(0, _bytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_recovery_key_to_base32(
          keyPtr,
          32,
          outBuf,
          outLen,
        );
        MeshChatBindings.checkResult(res, 'Failed to format recovery key');
        return MeshChatBindings.takeOwnedUtf8(
          outBuf.value,
          outLen.value,
          secret: true,
        );
      } finally {
        keyPtr.asTypedList(32).fillRange(0, 32, 0);
      }
    });
  }

  /// Encrypt [archive] into an authenticated `.meshbak` binary blob.
  Uint8List exportBackup(BackupArchive archive) {
    _ensureAlive();
    final seed = archive.personaSeed;
    if (seed != null && seed.length != 32) {
      throw const InvalidArgumentsException(
        'personaSeed must be exactly 32 bytes when provided',
      );
    }
    final jsonBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(archive.toJson())),
    );
    if (jsonBytes.length > maxBackupExportJsonBytes) {
      jsonBytes.fillRange(0, jsonBytes.length, 0);
      throw const TooLargeException(
        'Backup JSON exceeds maxBackupExportJsonBytes (65 MiB)',
      );
    }
    return using((Arena arena) {
      final keyPtr = arena<ffi.Uint8>(32);
      keyPtr.asTypedList(32).setAll(0, _bytes);
      final seedPtr = seed == null
          ? ffi.nullptr
          : MeshChatBindings.copyBytesToArena(arena, seed);
      final jsonPtr = MeshChatBindings.copyBytesToArena(arena, jsonBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_backup_export(
          keyPtr,
          32,
          seedPtr,
          seed?.length ?? 0,
          jsonPtr,
          jsonBytes.length,
          outBuf,
          outLen,
        );
        MeshChatBindings.checkResult(res, 'Failed to export backup');
        return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
      } finally {
        keyPtr.asTypedList(32).fillRange(0, 32, 0);
        if (seedPtr != ffi.nullptr) {
          seedPtr.asTypedList(32).fillRange(0, 32, 0);
        }
        if (jsonPtr != ffi.nullptr) {
          jsonPtr
              .asTypedList(jsonBytes.length)
              .fillRange(0, jsonBytes.length, 0);
        }
        jsonBytes.fillRange(0, jsonBytes.length, 0);
      }
    });
  }

  /// Decrypt and validate a `.meshbak` binary [blob] into a [BackupArchive].
  BackupArchive restoreBackup(Uint8List blob) {
    _ensureAlive();
    if (blob.isEmpty) {
      throw const InvalidArgumentsException('Backup blob cannot be empty');
    }
    if (blob.length > maxBackupBytes) {
      throw const TooLargeException(
        'Backup blob exceeds maxBackupBytes (32 MiB)',
      );
    }
    return using((Arena arena) {
      final keyPtr = arena<ffi.Uint8>(32);
      keyPtr.asTypedList(32).setAll(0, _bytes);
      final blobPtr = MeshChatBindings.copyBytesToArena(arena, blob);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final outSeed = arena<ffi.Uint8>(32);
      final outHasSeed = arena<ffi.Uint8>();
      try {
        final res = mesh_chat_backup_restore(
          keyPtr,
          32,
          blobPtr,
          blob.length,
          outBuf,
          outLen,
          outSeed,
          32,
          outHasSeed,
        );
        MeshChatBindings.checkResult(res, 'Failed to restore backup');
        final jsonStr = MeshChatBindings.takeOwnedUtf8(
          outBuf.value,
          outLen.value,
          secret: true,
        );
        final personaSeed = outHasSeed.value != 0
            ? Uint8List.fromList(outSeed.asTypedList(32))
            : null;
        return BackupArchive.fromJson(
          jsonDecode(jsonStr) as Map<String, Object?>,
          personaSeed: personaSeed,
        );
      } finally {
        keyPtr.asTypedList(32).fillRange(0, 32, 0);
        outSeed.asTypedList(32).fillRange(0, 32, 0);
      }
    });
  }

  /// Zeroize the in-memory key bytes and mark this key as disposed.
  void zeroize() {
    _zeroized = true;
    _bytes.fillRange(0, _bytes.length, 0);
  }
}

/// Pure-Rust `.vcf` (vCard 4.0) and `.csv` contact import/export helpers.
abstract final class ContactCodec {
  /// Maximum byte length accepted when importing `.vcf` or `.csv` files (8 MiB).
  static const int maxImportFileBytes = 8 * 1024 * 1024;

  /// Export [contacts] as a vCard 4.0 UTF-8 string.
  static String exportVcard(List<ContactProfile> contacts) {
    final jsonBytes = Uint8List.fromList(
      utf8.encode(
        jsonEncode(contacts.map((c) => c.toJson()).toList(growable: false)),
      ),
    );
    return using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, jsonBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_contacts_export_vcard(
        ptr,
        jsonBytes.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to export vCard');
      return MeshChatBindings.takeOwnedUtf8(outBuf.value, outLen.value);
    });
  }

  /// Parse vCard 4.0 UTF-8 text into validated [ContactProfile] records.
  static List<ContactProfile> importVcard(String vcard) {
    final vcardBytes = Uint8List.fromList(utf8.encode(vcard));
    if (vcardBytes.length > maxImportFileBytes) {
      throw const TooLargeException(
        'vCard input exceeds maxImportFileBytes (8 MiB)',
      );
    }
    return using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, vcardBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_contacts_import_vcard(
        ptr,
        vcardBytes.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to import vCard');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      final list = (jsonDecode(jsonStr) as List<Object?>)
          .cast<Map<String, Object?>>();
      return list.map(ContactProfile.fromJson).toList(growable: false);
    });
  }

  /// Export [contacts] as a CSV UTF-8 string.
  static String exportCsv(List<ContactProfile> contacts) {
    final jsonBytes = Uint8List.fromList(
      utf8.encode(
        jsonEncode(contacts.map((c) => c.toJson()).toList(growable: false)),
      ),
    );
    return using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, jsonBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_contacts_export_csv(
        ptr,
        jsonBytes.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to export CSV');
      return MeshChatBindings.takeOwnedUtf8(outBuf.value, outLen.value);
    });
  }

  /// Parse CSV UTF-8 text into validated [ContactProfile] records.
  static List<ContactProfile> importCsv(String csv) {
    final csvBytes = Uint8List.fromList(utf8.encode(csv));
    if (csvBytes.length > maxImportFileBytes) {
      throw const TooLargeException(
        'CSV input exceeds maxImportFileBytes (8 MiB)',
      );
    }
    return using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, csvBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_contacts_import_csv(
        ptr,
        csvBytes.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to import CSV');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      final list = (jsonDecode(jsonStr) as List<Object?>)
          .cast<Map<String, Object?>>();
      return list.map(ContactProfile.fromJson).toList(growable: false);
    });
  }
}

/// Signing helpers for [DeviceRevocation] statements.
abstract final class DeviceRevocationSigner {
  /// Sign a [DeviceRevocation] using the 32-byte [personaSeed].
  ///
  /// Callers should zeroize [personaSeed] once this call returns.
  static DeviceRevocation sign({
    required Uint8List personaSeed,
    required Uint8List revokedDeviceMlsPk,
    required int revokedSeq,
  }) {
    if (personaSeed.length != 32) {
      throw const InvalidArgumentsException(
        'personaSeed must be exactly 32 bytes',
      );
    }
    if (revokedDeviceMlsPk.length != 32) {
      throw const InvalidArgumentsException(
        'revokedDeviceMlsPk must be exactly 32 bytes',
      );
    }
    return using((Arena arena) {
      final seedPtr = arena<ffi.Uint8>(32);
      seedPtr.asTypedList(32).setAll(0, personaSeed);
      final pkPtr = MeshChatBindings.copyBytesToArena(
        arena,
        revokedDeviceMlsPk,
      );
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_device_revocation_sign(
          seedPtr,
          32,
          pkPtr,
          32,
          revokedSeq,
          outBuf,
          outLen,
        );
        MeshChatBindings.checkResult(res, 'Failed to sign device revocation');
        final jsonStr = MeshChatBindings.takeOwnedUtf8(
          outBuf.value,
          outLen.value,
        );
        return DeviceRevocation.fromJson(
          jsonDecode(jsonStr) as Map<String, Object?>,
        );
      } finally {
        seedPtr.asTypedList(32).fillRange(0, 32, 0);
      }
    });
  }
}

/// Signing helpers for group-bound [AppArtifactRecord] payloads.
abstract final class AppArtifactSigner {
  /// Sign an [AppArtifactRecord] using the 32-byte [authorSeed].
  ///
  /// Callers should zeroize [authorSeed] once this call returns.
  static AppArtifactRecord sign({
    required Uint8List authorSeed,
    required Uint8List groupId,
    required String namespace,
    required Uint8List payload,
  }) {
    if (authorSeed.length != 32) {
      throw const InvalidArgumentsException(
        'authorSeed must be exactly 32 bytes',
      );
    }
    if (groupId.isEmpty || groupId.length > 64) {
      throw const InvalidArgumentsException('groupId must be 1..=64 bytes');
    }
    final nsBytes = Uint8List.fromList(utf8.encode(namespace));
    if (nsBytes.isEmpty || nsBytes.length > 128) {
      throw const InvalidArgumentsException(
        'namespace must be 1..=128 UTF-8 bytes',
      );
    }
    if (payload.length > 32 * 1024) {
      throw const TooLargeException(
        'payload exceeds maxArtifactPayloadBytes (32 KiB)',
      );
    }
    return using((Arena arena) {
      final seedPtr = arena<ffi.Uint8>(32);
      seedPtr.asTypedList(32).setAll(0, authorSeed);
      final gidPtr = MeshChatBindings.copyBytesToArena(arena, groupId);
      final nsPtr = MeshChatBindings.copyBytesToArena(arena, nsBytes);
      final payloadPtr = MeshChatBindings.copyBytesToArena(arena, payload);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_app_artifact_sign(
          seedPtr,
          32,
          gidPtr,
          groupId.length,
          nsPtr,
          nsBytes.length,
          payloadPtr,
          payload.length,
          outBuf,
          outLen,
        );
        MeshChatBindings.checkResult(res, 'Failed to sign app artifact');
        final jsonStr = MeshChatBindings.takeOwnedUtf8(
          outBuf.value,
          outLen.value,
        );
        return AppArtifactRecord.fromJson(
          jsonDecode(jsonStr) as Map<String, Object?>,
        );
      } finally {
        seedPtr.asTypedList(32).fillRange(0, 32, 0);
      }
    });
  }
}

/// Canonical CBOR encoder/decoder for [PresenceControl] frames (<= 256 bytes).
abstract final class PresenceCodec {
  /// Maximum canonical CBOR byte length of a [PresenceControl] frame.
  static const int maxPresenceBytes = 256;

  /// Encode [presence] to canonical CBOR (`<= 256` bytes).
  static Uint8List encode(PresenceControl presence) {
    final jsonBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(presence.toJson())),
    );
    return using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, jsonBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_presence_encode(
        ptr,
        jsonBytes.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to encode presence control');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Decode canonical CBOR [bytes] (`1..=256` bytes) into a [PresenceControl].
  static PresenceControl decode(Uint8List bytes) {
    if (bytes.isEmpty) {
      throw const InvalidArgumentsException('presence bytes cannot be empty');
    }
    if (bytes.length > maxPresenceBytes) {
      throw const TooLargeException(
        'presence bytes exceed maxPresenceBytes (256)',
      );
    }
    return using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, bytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_presence_decode(ptr, bytes.length, outBuf, outLen);
      MeshChatBindings.checkResult(res, 'Failed to decode presence control');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      return PresenceControl.fromJson(
        jsonDecode(jsonStr) as Map<String, Object?>,
      );
    });
  }
}
