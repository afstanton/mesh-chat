import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'exceptions.dart';
import 'mesh_chat_bindings.dart';
import 'models.dart';

part 'blobs.dart';
part 'group.dart';
part 'transport.dart';

/// Encrypted device installation holding an OpenMLS provider, leaf keypair,
/// and persona-signed device authorization.
///
/// **Concurrency Note**: Instances wrap raw native pointers without internal
/// locking. Do not access an instance concurrently across multiple isolates.
class ChatDevice implements ffi.Finalizable {
  /// Maximum UTF-8 byte length of the encrypted database path.
  static const int maxPathBytes = 4096;

  /// Maximum byte length of a group identifier.
  static const int maxGroupIdBytes = 64;

  /// Maximum UTF-8 byte length of an unsent per-group message draft.
  static const int maxDraftBytes = 16 * 1024;

  /// Maximum number of contacts persisted in a contact book.
  static const int maxContacts = 4096;

  static final ffi.NativeFinalizer _finalizer = ffi.NativeFinalizer(
    MeshChatBindings.deviceFreePtr,
  );

  ffi.Pointer<ffi.Void> _handle;
  bool _disposed = false;

  ChatDevice._(this._handle) {
    _finalizer.attach(this, _handle, detach: this);
  }

  /// Open or create an encrypted `redb` device vault at [dbPath].
  ///
  /// Both [masterKey] and [personaSeed] must be exactly 32 bytes. Callers
  /// should zeroize their [masterKey] and [personaSeed] `Uint8List` buffers
  /// once this call returns.
  ///
  /// When [anchorPath] is provided, a file-backed monotonic commit-sequence
  /// anchor is used to detect vault rollback (restoring an older `.redb` file).
  /// Note: a local anchor file protects against partial restores; full-device
  /// rollback resistance requires storing the anchor in an external store such
  /// as a platform keychain.
  ///
  /// Note: In `mesh-chat` `0.1.0`, `ChatDevice::open_or_create` requires
  /// [personaSeed] to verify or initialize the device authorization.
  factory ChatDevice.openOrCreate({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
    required Uint8List personaSeed,
    int issuedSeq = 0,
  }) {
    final pathBytes = Uint8List.fromList(utf8.encode(dbPath));
    if (pathBytes.isEmpty) {
      throw const InvalidArgumentsException('dbPath cannot be empty');
    }
    if (pathBytes.length > maxPathBytes) {
      throw const TooLargeException('dbPath exceeds 4096 UTF-8 bytes');
    }
    Uint8List? anchorBytes;
    if (anchorPath != null) {
      anchorBytes = Uint8List.fromList(utf8.encode(anchorPath));
      if (anchorBytes.isEmpty) {
        throw const InvalidArgumentsException('anchorPath cannot be empty');
      }
      if (anchorBytes.length > maxPathBytes) {
        throw const TooLargeException('anchorPath exceeds 4096 UTF-8 bytes');
      }
    }
    if (masterKey.length != 32) {
      throw const InvalidArgumentsException(
        'masterKey must be exactly 32 bytes',
      );
    }
    if (personaSeed.length != 32) {
      throw const InvalidArgumentsException(
        'personaSeed must be exactly 32 bytes',
      );
    }

    return using((Arena arena) {
      final pathPtr = MeshChatBindings.copyBytesToArena(arena, pathBytes);
      final anchorPtr = anchorBytes == null
          ? ffi.nullptr
          : MeshChatBindings.copyBytesToArena(arena, anchorBytes);

      final masterPtr = arena<ffi.Uint8>(32);
      masterPtr.asTypedList(32).setAll(0, masterKey);

      final seedPtr = arena<ffi.Uint8>(32);
      seedPtr.asTypedList(32).setAll(0, personaSeed);

      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      try {
        final res = mesh_chat_device_open_or_create(
          pathPtr,
          pathBytes.length,
          anchorPtr,
          anchorBytes?.length ?? 0,
          masterPtr,
          32,
          seedPtr,
          32,
          issuedSeq,
          outHandle,
        );
        MeshChatBindings.checkResult(res, 'Failed to open or create device');
      } finally {
        masterPtr.asTypedList(32).fillRange(0, 32, 0);
        seedPtr.asTypedList(32).fillRange(0, 32, 0);
      }

      final handle = outHandle.value;
      if (handle == ffi.nullptr) {
        throw const GenericMeshChatException(
          'Native returned null device handle',
        );
      }
      return ChatDevice._(handle);
    });
  }

  /// Open an already-initialized encrypted `redb` device vault at [dbPath]
  /// without requiring `personaSeed`.
  ///
  /// Never creates a vault file on a missing path. Anchor rollback semantics
  /// match [ChatDevice.openOrCreate]. Callers should zeroize [masterKey] once
  /// this call returns.
  factory ChatDevice.openExisting({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
  }) {
    final pathBytes = Uint8List.fromList(utf8.encode(dbPath));
    if (pathBytes.isEmpty) {
      throw const InvalidArgumentsException('dbPath cannot be empty');
    }
    if (pathBytes.length > maxPathBytes) {
      throw const TooLargeException('dbPath exceeds 4096 UTF-8 bytes');
    }
    Uint8List? anchorBytes;
    if (anchorPath != null) {
      anchorBytes = Uint8List.fromList(utf8.encode(anchorPath));
      if (anchorBytes.isEmpty) {
        throw const InvalidArgumentsException('anchorPath cannot be empty');
      }
      if (anchorBytes.length > maxPathBytes) {
        throw const TooLargeException('anchorPath exceeds 4096 UTF-8 bytes');
      }
    }
    if (masterKey.length != 32) {
      throw const InvalidArgumentsException(
        'masterKey must be exactly 32 bytes',
      );
    }

    return using((Arena arena) {
      final pathPtr = MeshChatBindings.copyBytesToArena(arena, pathBytes);
      final anchorPtr = anchorBytes == null
          ? ffi.nullptr
          : MeshChatBindings.copyBytesToArena(arena, anchorBytes);
      final masterPtr = arena<ffi.Uint8>(32);
      masterPtr.asTypedList(32).setAll(0, masterKey);
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      try {
        final res = mesh_chat_device_open_existing(
          pathPtr,
          pathBytes.length,
          anchorPtr,
          anchorBytes?.length ?? 0,
          masterPtr,
          32,
          outHandle,
        );
        MeshChatBindings.checkResult(res, 'Failed to open existing device');
      } finally {
        masterPtr.asTypedList(32).fillRange(0, 32, 0);
      }
      final handle = outHandle.value;
      if (handle == ffi.nullptr) {
        throw const GenericMeshChatException(
          'Native returned null device handle',
        );
      }
      return ChatDevice._(handle);
    });
  }

  ffi.Pointer<ffi.Void> get _activeHandle {
    if (_disposed || _handle == ffi.nullptr) {
      throw const DisposedException('ChatDevice has been disposed');
    }
    return _handle;
  }

  /// Dispose of native resources immediately.
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _finalizer.detach(this);
    if (_handle != ffi.nullptr) {
      mesh_chat_device_free(_handle);
      _handle = ffi.nullptr;
    }
  }

  /// The 32-byte persona Ed25519 verifying key.
  Uint8List get personaPk {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outPk = arena<ffi.Uint8>(32);
      final res = mesh_chat_device_persona_pk(handle, outPk, 32);
      MeshChatBindings.checkResult(res, 'Failed to read personaPk');
      return Uint8List.fromList(outPk.asTypedList(32));
    });
  }

  /// The 32-byte device MLS Ed25519 verifying key.
  Uint8List get deviceMlsPk {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outPk = arena<ffi.Uint8>(32);
      final res = mesh_chat_device_mls_pk(handle, outPk, 32);
      MeshChatBindings.checkResult(res, 'Failed to read deviceMlsPk');
      return Uint8List.fromList(outPk.asTypedList(32));
    });
  }

  /// Authenticated monotonic storage commit sequence number (`commit_seq`).
  int get commitSeq {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outSeq = arena<ffi.Uint64>();
      final res = mesh_chat_device_commit_seq(handle, outSeq);
      MeshChatBindings.checkResult(res, 'Failed to read commitSeq');
      return outSeq.value;
    });
  }

  /// Create a serialized MLS `KeyPackage` for joining groups.
  Uint8List createKeyPackage() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_device_create_key_package(handle, outBuf, outLen);
      MeshChatBindings.checkResult(res, 'Failed to create key package');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Load all contacts from the encrypted in-vault contact book.
  List<ContactProfile> loadContacts() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_contacts_load_json(handle, outBuf, outLen);
      MeshChatBindings.checkResult(res, 'Failed to load contacts');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      final list = (jsonDecode(jsonStr) as List<Object?>)
          .cast<Map<String, Object?>>();
      return list.map(ContactProfile.fromJson).toList(growable: false);
    });
  }

  /// Replace and persist the entire encrypted in-vault contact book.
  void saveContacts(List<ContactProfile> contacts) {
    final handle = _activeHandle;
    if (contacts.length > maxContacts) {
      throw const TooLargeException(
        'contacts count exceeds maxContacts (4096)',
      );
    }
    final jsonBytes = Uint8List.fromList(
      utf8.encode(
        jsonEncode(contacts.map((c) => c.toJson()).toList(growable: false)),
      ),
    );
    using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, jsonBytes);
      final res = mesh_chat_contacts_save_json(handle, ptr, jsonBytes.length);
      MeshChatBindings.checkResult(res, 'Failed to save contacts');
    });
  }

  /// Save an unsent UTF-8 draft for [groupId] in encrypted storage.
  void saveDraft({required Uint8List groupId, required String text}) {
    final handle = _activeHandle;
    if (groupId.isEmpty) {
      throw const InvalidArgumentsException('groupId cannot be empty');
    }
    if (groupId.length > maxGroupIdBytes) {
      throw const TooLargeException('groupId exceeds maxGroupIdBytes (64)');
    }
    final textBytes = Uint8List.fromList(utf8.encode(text));
    if (textBytes.length > maxDraftBytes) {
      throw const TooLargeException(
        'draft text exceeds maxDraftBytes (16 KiB)',
      );
    }
    using((Arena arena) {
      final gidPtr = MeshChatBindings.copyBytesToArena(arena, groupId);
      final textPtr = MeshChatBindings.copyBytesToArena(arena, textBytes);
      final res = mesh_chat_draft_save(
        handle,
        gidPtr,
        groupId.length,
        textPtr,
        textBytes.length,
      );
      MeshChatBindings.checkResult(res, 'Failed to save draft');
    });
  }

  /// Load any stored draft for [groupId], or `null` if absent.
  String? loadDraft({required Uint8List groupId}) {
    final handle = _activeHandle;
    if (groupId.isEmpty) {
      throw const InvalidArgumentsException('groupId cannot be empty');
    }
    if (groupId.length > maxGroupIdBytes) {
      throw const TooLargeException('groupId exceeds maxGroupIdBytes (64)');
    }
    return using((Arena arena) {
      final gidPtr = MeshChatBindings.copyBytesToArena(arena, groupId);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final outFound = arena<ffi.Uint8>();
      final res = mesh_chat_draft_load(
        handle,
        gidPtr,
        groupId.length,
        outBuf,
        outLen,
        outFound,
      );
      MeshChatBindings.checkResult(res, 'Failed to load draft');
      if (outFound.value == 0) {
        return null;
      }
      return MeshChatBindings.takeOwnedUtf8(outBuf.value, outLen.value);
    });
  }

  /// Clear any stored draft for [groupId].
  void clearDraft({required Uint8List groupId}) {
    final handle = _activeHandle;
    if (groupId.isEmpty) {
      throw const InvalidArgumentsException('groupId cannot be empty');
    }
    if (groupId.length > maxGroupIdBytes) {
      throw const TooLargeException('groupId exceeds maxGroupIdBytes (64)');
    }
    using((Arena arena) {
      final gidPtr = MeshChatBindings.copyBytesToArena(arena, groupId);
      final res = mesh_chat_draft_clear(handle, gidPtr, groupId.length);
      MeshChatBindings.checkResult(res, 'Failed to clear draft');
    });
  }

  /// Record a verified [DeviceRevocation] in this device's persistent registry.
  ///
  /// [rosterPersonaPks] represents the application's certified authorization
  /// decision; this device's persona key is automatically included.
  void recordRevocation({
    required DeviceRevocation revocation,
    required List<Uint8List> rosterPersonaPks,
  }) {
    final handle = _activeHandle;
    final revBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(revocation.toJson())),
    );
    using((Arena arena) {
      final revPtr = MeshChatBindings.copyBytesToArena(arena, revBytes);
      final rosterPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        rosterPersonaPks,
        label: 'rosterPersonaPks',
      );
      final res = mesh_chat_device_record_revocation(
        handle,
        revPtr,
        revBytes.length,
        rosterPtr,
        rosterPersonaPks.length,
      );
      MeshChatBindings.checkResult(res, 'Failed to record revocation');
    });
  }

  /// Insert or update a single [ContactProfile] in the encrypted contact book.
  void upsertContact(ContactProfile profile) {
    final handle = _activeHandle;
    final jsonBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(profile.toJson())),
    );
    using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, jsonBytes);
      final res = mesh_chat_contacts_upsert_json(handle, ptr, jsonBytes.length);
      MeshChatBindings.checkResult(res, 'Failed to upsert contact');
    });
  }

  /// Merge an imported [ContactProfile] without overwriting existing trust levels or notes.
  void mergeImportedContact(ContactProfile profile) {
    final handle = _activeHandle;
    final jsonBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(profile.toJson())),
    );
    using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, jsonBytes);
      final res = mesh_chat_contacts_merge_imported_json(
        handle,
        ptr,
        jsonBytes.length,
      );
      MeshChatBindings.checkResult(res, 'Failed to merge imported contact');
    });
  }

  /// Remove a contact by 32-byte [personaPk], returning `true` if one existed.
  bool removeContact(Uint8List personaPk) {
    final handle = _activeHandle;
    if (personaPk.length != 32) {
      throw const InvalidArgumentsException(
        'personaPk must be exactly 32 bytes',
      );
    }
    return using((Arena arena) {
      final pkPtr = MeshChatBindings.copyBytesToArena(arena, personaPk);
      final outRemoved = arena<ffi.Uint8>();
      final res = mesh_chat_contacts_remove(handle, pkPtr, 32, outRemoved);
      MeshChatBindings.checkResult(res, 'Failed to remove contact');
      return outRemoved.value != 0;
    });
  }

  /// Update [trustLevel] for the contact identified by [personaPk].
  bool setContactTrustLevel(Uint8List personaPk, TrustLevel trustLevel) {
    final handle = _activeHandle;
    if (personaPk.length != 32) {
      throw const InvalidArgumentsException(
        'personaPk must be exactly 32 bytes',
      );
    }
    final code = switch (trustLevel) {
      TrustLevel.unverifiedTofu => 0,
      TrustLevel.verifiedSafetyNumber => 1,
      TrustLevel.verifiedInPersonQr => 2,
    };
    return using((Arena arena) {
      final pkPtr = MeshChatBindings.copyBytesToArena(arena, personaPk);
      final outUpdated = arena<ffi.Uint8>();
      final res = mesh_chat_contacts_set_trust_level(
        handle,
        pkPtr,
        32,
        code,
        outUpdated,
      );
      MeshChatBindings.checkResult(res, 'Failed to set contact trust level');
      return outUpdated.value != 0;
    });
  }

  /// Load encrypted [NotificationPrefs] (returning defaults if absent).
  NotificationPrefs loadNotificationPrefs() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_prefs_load_json(handle, outBuf, outLen);
      MeshChatBindings.checkResult(res, 'Failed to load notification prefs');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      return NotificationPrefs.fromJson(
        jsonDecode(jsonStr) as Map<String, Object?>,
      );
    });
  }

  /// Persist [prefs] atomically in encrypted storage.
  void saveNotificationPrefs(NotificationPrefs prefs) {
    final handle = _activeHandle;
    final jsonBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(prefs.toJson())),
    );
    using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, jsonBytes);
      final res = mesh_chat_prefs_save_json(handle, ptr, jsonBytes.length);
      MeshChatBindings.checkResult(res, 'Failed to save notification prefs');
    });
  }

  /// Generate a fresh device leaf keypair on a new secondary vault at [dbPath]
  /// and persist a [PendingDeviceEnrollment] without touching a persona seed.
  ///
  /// Callers should zeroize [masterKey] once this call returns.
  static PendingDeviceEnrollment prepareDelegatedEnrollment({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
  }) {
    final pathBytes = Uint8List.fromList(utf8.encode(dbPath));
    if (pathBytes.isEmpty) {
      throw const InvalidArgumentsException('dbPath cannot be empty');
    }
    if (pathBytes.length > maxPathBytes) {
      throw const TooLargeException('dbPath exceeds 4096 UTF-8 bytes');
    }
    Uint8List? anchorBytes;
    if (anchorPath != null) {
      anchorBytes = Uint8List.fromList(utf8.encode(anchorPath));
      if (anchorBytes.isEmpty) {
        throw const InvalidArgumentsException('anchorPath cannot be empty');
      }
      if (anchorBytes.length > maxPathBytes) {
        throw const TooLargeException('anchorPath exceeds 4096 UTF-8 bytes');
      }
    }
    if (masterKey.length != 32) {
      throw const InvalidArgumentsException(
        'masterKey must be exactly 32 bytes',
      );
    }
    return using((Arena arena) {
      final pathPtr = MeshChatBindings.copyBytesToArena(arena, pathBytes);
      final anchorPtr = anchorBytes == null
          ? ffi.nullptr
          : MeshChatBindings.copyBytesToArena(arena, anchorBytes);
      final masterPtr = arena<ffi.Uint8>(32);
      masterPtr.asTypedList(32).setAll(0, masterKey);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_device_prepare_delegated_enrollment(
          pathPtr,
          pathBytes.length,
          anchorPtr,
          anchorBytes?.length ?? 0,
          masterPtr,
          32,
          outBuf,
          outLen,
        );
        MeshChatBindings.checkResult(
          res,
          'Failed to prepare delegated enrollment',
        );
        final jsonStr = MeshChatBindings.takeOwnedUtf8(
          outBuf.value,
          outLen.value,
        );
        return PendingDeviceEnrollment.fromJson(
          jsonDecode(jsonStr) as Map<String, Object?>,
        );
      } finally {
        masterPtr.asTypedList(32).fillRange(0, 32, 0);
      }
    });
  }

  /// Sign a CBOR-encoded `DeviceAuthorization` on D1 for a secondary device's
  /// [PendingDeviceEnrollment].
  ///
  /// Callers should zeroize [personaSeed] once this call returns.
  static Uint8List signDeviceAuthorization({
    required Uint8List personaSeed,
    required Uint8List deviceMlsPk,
    required Uint8List deviceNonce,
    required int issuedSeq,
  }) {
    if (personaSeed.length != 32) {
      throw const InvalidArgumentsException(
        'personaSeed must be exactly 32 bytes',
      );
    }
    if (deviceMlsPk.length != 32) {
      throw const InvalidArgumentsException(
        'deviceMlsPk must be exactly 32 bytes',
      );
    }
    if (deviceNonce.length != 16) {
      throw const InvalidArgumentsException(
        'deviceNonce must be exactly 16 bytes',
      );
    }
    if (issuedSeq < 0) {
      throw const InvalidArgumentsException('issuedSeq cannot be negative');
    }
    return using((Arena arena) {
      final seedPtr = arena<ffi.Uint8>(32);
      seedPtr.asTypedList(32).setAll(0, personaSeed);
      final pkPtr = MeshChatBindings.copyBytesToArena(arena, deviceMlsPk);
      final noncePtr = MeshChatBindings.copyBytesToArena(arena, deviceNonce);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_device_authorization_sign(
          seedPtr,
          32,
          pkPtr,
          32,
          noncePtr,
          16,
          issuedSeq,
          outBuf,
          outLen,
        );
        MeshChatBindings.checkResult(res, 'Failed to sign DeviceAuthorization');
        return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
      } finally {
        seedPtr.asTypedList(32).fillRange(0, 32, 0);
      }
    });
  }

  /// Complete delegated D2 enrollment by installing a D1-signed
  /// [authorizationCbor] and opening the secondary [ChatDevice].
  ///
  /// Callers should zeroize [masterKey] once this call returns.
  factory ChatDevice.openWithAuthorization({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
    required Uint8List authorizationCbor,
  }) {
    final pathBytes = Uint8List.fromList(utf8.encode(dbPath));
    if (pathBytes.isEmpty) {
      throw const InvalidArgumentsException('dbPath cannot be empty');
    }
    if (pathBytes.length > maxPathBytes) {
      throw const TooLargeException('dbPath exceeds 4096 UTF-8 bytes');
    }
    Uint8List? anchorBytes;
    if (anchorPath != null) {
      anchorBytes = Uint8List.fromList(utf8.encode(anchorPath));
      if (anchorBytes.isEmpty) {
        throw const InvalidArgumentsException('anchorPath cannot be empty');
      }
      if (anchorBytes.length > maxPathBytes) {
        throw const TooLargeException('anchorPath exceeds 4096 UTF-8 bytes');
      }
    }
    if (masterKey.length != 32) {
      throw const InvalidArgumentsException(
        'masterKey must be exactly 32 bytes',
      );
    }
    if (authorizationCbor.isEmpty) {
      throw const InvalidArgumentsException(
        'authorizationCbor cannot be empty',
      );
    }
    if (authorizationCbor.length > ChatGroupHandle.maxEnvelopeBytes) {
      throw const TooLargeException(
        'authorizationCbor exceeds maxEnvelopeBytes',
      );
    }
    return using((Arena arena) {
      final pathPtr = MeshChatBindings.copyBytesToArena(arena, pathBytes);
      final anchorPtr = anchorBytes == null
          ? ffi.nullptr
          : MeshChatBindings.copyBytesToArena(arena, anchorBytes);
      final masterPtr = arena<ffi.Uint8>(32);
      masterPtr.asTypedList(32).setAll(0, masterKey);
      final authPtr = MeshChatBindings.copyBytesToArena(
        arena,
        authorizationCbor,
      );
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      try {
        final res = mesh_chat_device_open_with_authorization(
          pathPtr,
          pathBytes.length,
          anchorPtr,
          anchorBytes?.length ?? 0,
          masterPtr,
          32,
          authPtr,
          authorizationCbor.length,
          outHandle,
        );
        MeshChatBindings.checkResult(
          res,
          'Failed to open device with authorization',
        );
      } finally {
        masterPtr.asTypedList(32).fillRange(0, 32, 0);
      }
      final handle = outHandle.value;
      if (handle == ffi.nullptr) {
        throw const GenericMeshChatException(
          'Native returned null device handle',
        );
      }
      return ChatDevice._(handle);
    });
  }

  /// List all pending P2P delivery receipt obligations persisted on this device.
  List<PendingReceiptObligation> pendingReceiptObligations() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_device_pending_receipt_obligations(
        handle,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(
        res,
        'Failed to read pending receipt obligations',
      );
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      final list = (jsonDecode(jsonStr) as List<Object?>)
          .cast<Map<String, Object?>>();
      return list
          .map(PendingReceiptObligation.fromJson)
          .toList(growable: false);
    });
  }

  /// Acknowledge and remove a pending P2P delivery receipt obligation for
  /// `(groupId, deliveryId)`. Returns `true` if a matching obligation existed.
  bool acknowledgeReceiptSent({
    required Uint8List groupId,
    required Uint8List deliveryId,
  }) {
    final handle = _activeHandle;
    if (groupId.isEmpty) {
      throw const InvalidArgumentsException('groupId cannot be empty');
    }
    if (groupId.length > maxGroupIdBytes) {
      throw const TooLargeException('groupId exceeds 64 bytes');
    }
    if (deliveryId.length != 32) {
      throw const InvalidArgumentsException(
        'deliveryId must be exactly 32 bytes',
      );
    }
    return using((Arena arena) {
      final gidPtr = MeshChatBindings.copyBytesToArena(arena, groupId);
      final didPtr = MeshChatBindings.copyBytesToArena(arena, deliveryId);
      final outRemoved = arena<ffi.Uint8>();
      final res = mesh_chat_device_acknowledge_receipt_sent(
        handle,
        gidPtr,
        groupId.length,
        didPtr,
        32,
        outRemoved,
      );
      MeshChatBindings.checkResult(res, 'Failed to acknowledge receipt sent');
      return outRemoved.value != 0;
    });
  }
}
