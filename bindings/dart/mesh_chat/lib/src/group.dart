part of 'device.dart';

/// Persistent MLS group handle bound to its owning [ChatDevice]'s encrypted vault.
///
/// **Concurrency Note**: Instances wrap raw native pointers without internal
/// locking. Do not access an instance concurrently across multiple isolates.
class ChatGroupHandle implements ffi.Finalizable {
  /// Maximum serialized byte length of a standard wire frame (256 KiB).
  static const int maxWireFrameBytes = 256 * 1024;

  /// Maximum serialized byte length of an MLS `Welcome` frame (2 MiB).
  static const int maxWelcomeFrameBytes = 2 * 1024 * 1024;

  /// Maximum byte length of a single serialized MLS `KeyPackage` (4 KiB).
  static const int maxKeyPackageBytes = 4 * 1024;

  /// Maximum total MLS leaf nodes permitted in a single group (1,536).
  static const int maxGroupLeaves = 1536;

  /// Maximum number of causal parent IDs referenced by one envelope (16).
  static const int maxCausalParents = 16;

  /// Maximum serialized byte length of an envelope payload (64 KiB).
  static const int maxEnvelopeBytes = 64 * 1024;

  /// Maximum byte length of an `AppArtifact` payload (32 KiB).
  static const int maxArtifactPayloadBytes = 32 * 1024;

  /// Maximum byte length of a namespace or MIME label (128 bytes).
  static const int maxMimeBytes = 128;

  /// Maximum number of search hits returned by [searchMessages].
  static const int maxSearchResults = 10000;

  /// Maximum canonical CBOR byte length of a `HistoryBundle` (16 MiB).
  static const int maxHistoryBundleBytes = 16 * 1024 * 1024;

  static final ffi.NativeFinalizer _finalizer = ffi.NativeFinalizer(
    MeshChatBindings.groupFreePtr,
  );

  final ChatDevice _device;
  ffi.Pointer<ffi.Void> _handle;
  bool _disposed = false;

  ChatGroupHandle._(this._device, this._handle) {
    _finalizer.attach(this, _handle, detach: this);
  }

  static void _validateGroupId(Uint8List groupId, {required String name}) {
    if (groupId.isEmpty) {
      throw InvalidArgumentsException('$name cannot be empty');
    }
    if (groupId.length > ChatDevice.maxGroupIdBytes) {
      throw TooLargeException(
        '$name exceeds maxGroupIdBytes (${ChatDevice.maxGroupIdBytes})',
      );
    }
  }

  static void _validateRoster(List<Uint8List> rosterPersonaPks) {
    if (rosterPersonaPks.length > maxGroupLeaves) {
      throw const TooLargeException(
        'rosterPersonaPks exceeds maxGroupLeaves (1536)',
      );
    }
  }

  /// Create and persist a new MLS group for [groupId].
  ///
  /// [rosterPersonaPks] represents the application's certified authorization
  /// decision for which personas may join this group; the creator's persona key
  /// is automatically included.
  factory ChatGroupHandle.create({
    required ChatDevice device,
    required Uint8List groupId,
    bool isOneToOne = false,
    List<Uint8List> rosterPersonaPks = const [],
  }) {
    final devHandle = device._activeHandle;
    _validateGroupId(groupId, name: 'groupId');
    _validateRoster(rosterPersonaPks);
    return using((Arena arena) {
      final gidPtr = MeshChatBindings.copyBytesToArena(arena, groupId);
      final rosterPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        rosterPersonaPks,
        label: 'rosterPersonaPks',
      );
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      final res = mesh_chat_group_create(
        devHandle,
        gidPtr,
        groupId.length,
        isOneToOne ? 1 : 0,
        rosterPtr,
        rosterPersonaPks.length,
        outHandle,
      );
      MeshChatBindings.checkResult(res, 'Failed to create group');
      final handle = outHandle.value;
      if (handle == ffi.nullptr) {
        throw const GenericMeshChatException(
          'Native returned null group handle',
        );
      }
      return ChatGroupHandle._(device, handle);
    });
  }

  /// Join an existing MLS group from a [welcomeFrame].
  ///
  /// When [expectedGroupId] is provided, the native layer rejects the Welcome
  /// before activating group state if the embedded group ID does not match.
  ///
  /// [rosterPersonaPks] represents the application's certified authorization
  /// decision for group members; the local device's persona key is included.
  factory ChatGroupHandle.joinFromWelcome({
    required ChatDevice device,
    required Uint8List welcomeFrame,
    Uint8List? expectedGroupId,
    bool isOneToOne = false,
    List<Uint8List> rosterPersonaPks = const [],
  }) {
    final devHandle = device._activeHandle;
    if (welcomeFrame.isEmpty) {
      throw const InvalidArgumentsException('welcomeFrame cannot be empty');
    }
    if (welcomeFrame.length > maxWelcomeFrameBytes) {
      throw const TooLargeException(
        'welcomeFrame exceeds maxWelcomeFrameBytes (2 MiB)',
      );
    }
    if (expectedGroupId != null) {
      _validateGroupId(expectedGroupId, name: 'expectedGroupId');
    }
    _validateRoster(rosterPersonaPks);
    return using((Arena arena) {
      final welcomePtr = MeshChatBindings.copyBytesToArena(arena, welcomeFrame);
      final expectedPtr = expectedGroupId == null
          ? ffi.nullptr
          : MeshChatBindings.copyBytesToArena(arena, expectedGroupId);
      final rosterPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        rosterPersonaPks,
        label: 'rosterPersonaPks',
      );
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      final res = mesh_chat_group_join_from_welcome(
        devHandle,
        welcomePtr,
        welcomeFrame.length,
        expectedPtr,
        expectedGroupId?.length ?? 0,
        isOneToOne ? 1 : 0,
        rosterPtr,
        rosterPersonaPks.length,
        outHandle,
      );
      MeshChatBindings.checkResult(res, 'Failed to join group from welcome');
      final handle = outHandle.value;
      if (handle == ffi.nullptr) {
        throw const GenericMeshChatException(
          'Native returned null group handle',
        );
      }
      return ChatGroupHandle._(device, handle);
    });
  }

  /// Rejoin an existing MLS group from a [welcomeFrame], replacing stale local
  /// group state for the same group ID (e.g. after `re-add` fork recovery).
  factory ChatGroupHandle.rejoinFromWelcome({
    required ChatDevice device,
    required Uint8List welcomeFrame,
    Uint8List? expectedGroupId,
    bool isOneToOne = false,
    List<Uint8List> rosterPersonaPks = const [],
  }) {
    final devHandle = device._activeHandle;
    if (welcomeFrame.isEmpty) {
      throw const InvalidArgumentsException('welcomeFrame cannot be empty');
    }
    if (welcomeFrame.length > maxWelcomeFrameBytes) {
      throw const TooLargeException(
        'welcomeFrame exceeds maxWelcomeFrameBytes (2 MiB)',
      );
    }
    if (expectedGroupId != null) {
      _validateGroupId(expectedGroupId, name: 'expectedGroupId');
    }
    _validateRoster(rosterPersonaPks);
    return using((Arena arena) {
      final welcomePtr = MeshChatBindings.copyBytesToArena(arena, welcomeFrame);
      final expectedPtr = expectedGroupId == null
          ? ffi.nullptr
          : MeshChatBindings.copyBytesToArena(arena, expectedGroupId);
      final rosterPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        rosterPersonaPks,
        label: 'rosterPersonaPks',
      );
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      final res = mesh_chat_group_rejoin_from_welcome(
        devHandle,
        welcomePtr,
        welcomeFrame.length,
        expectedPtr,
        expectedGroupId?.length ?? 0,
        isOneToOne ? 1 : 0,
        rosterPtr,
        rosterPersonaPks.length,
        outHandle,
      );
      MeshChatBindings.checkResult(res, 'Failed to rejoin group from welcome');
      final handle = outHandle.value;
      if (handle == ffi.nullptr) {
        throw const GenericMeshChatException(
          'Native returned null group handle',
        );
      }
      return ChatGroupHandle._(device, handle);
    });
  }

  /// Reload a persisted [ChatGroupHandle] for [groupId] from [device] storage.
  factory ChatGroupHandle.load({
    required ChatDevice device,
    required Uint8List groupId,
    bool isOneToOne = false,
  }) {
    final devHandle = device._activeHandle;
    _validateGroupId(groupId, name: 'groupId');
    return using((Arena arena) {
      final gidPtr = MeshChatBindings.copyBytesToArena(arena, groupId);
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      final res = mesh_chat_group_load(
        devHandle,
        gidPtr,
        groupId.length,
        isOneToOne ? 1 : 0,
        outHandle,
      );
      MeshChatBindings.checkResult(res, 'Failed to load group');
      final handle = outHandle.value;
      if (handle == ffi.nullptr) {
        throw const GenericMeshChatException(
          'Native returned null group handle',
        );
      }
      return ChatGroupHandle._(device, handle);
    });
  }

  ffi.Pointer<ffi.Void> get _activeHandle {
    if (_disposed || _handle == ffi.nullptr) {
      throw const DisposedException('ChatGroupHandle has been disposed');
    }
    return _handle;
  }

  /// Dispose of native resources immediately.
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _finalizer.detach(this);
    if (_handle != ffi.nullptr) {
      mesh_chat_group_free(_handle);
      _handle = ffi.nullptr;
    }
  }

  /// Current MLS epoch number.
  int get epoch {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outEpoch = arena<ffi.Uint64>();
      final res = mesh_chat_group_epoch(handle, outEpoch);
      MeshChatBindings.checkResult(res, 'Failed to read group epoch');
      return outEpoch.value;
    });
  }

  /// Group identifier bytes.
  Uint8List get groupId {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_id(handle, outBuf, outLen);
      MeshChatBindings.checkResult(res, 'Failed to read groupId');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Derives an epoch-bound MLS exporter secret (RFC 9420 §8.5) of
  /// [keyLength] bytes using [label] and [context].
  ///
  /// The native FFI buffer is zeroized on release, and callers are responsible
  /// for zeroizing the returned [Uint8List] copy after use.
  Uint8List exportSecret({
    required String label,
    required Uint8List context,
    int keyLength = 32,
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    final labelBytes = Uint8List.fromList(utf8.encode(label));
    if (labelBytes.isEmpty || labelBytes.length > 256) {
      throw const InvalidArgumentsException(
        'exportSecret label must be 1..=256 UTF-8 bytes',
      );
    }
    if (context.length > 1024) {
      throw const TooLargeException('exportSecret context exceeds 1024 bytes');
    }
    if (keyLength <= 0 || keyLength > 256) {
      throw const InvalidArgumentsException(
        'exportSecret keyLength must be in 1..=256',
      );
    }
    return using((Arena arena) {
      final labelPtr = MeshChatBindings.copyBytesToArena(arena, labelBytes);
      final ctxPtr = MeshChatBindings.copyBytesToArena(arena, context);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_export_secret(
        handle,
        devHandle,
        labelPtr,
        labelBytes.length,
        ctxPtr,
        context.length,
        keyLength,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to export MLS secret');
      return MeshChatBindings.takeOwnedBytes(
        outBuf.value,
        outLen.value,
        secret: true,
      );
    });
  }

  /// Add new member leaves using their serialized MLS [keyPackages].
  ///
  /// [rosterPersonaPks] represents the application's certified authorization
  /// decision for which personas may join.
  AddLeavesResult addLeaves({
    required List<Uint8List> keyPackages,
    required List<Uint8List> rosterPersonaPks,
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (keyPackages.isEmpty) {
      throw const InvalidArgumentsException('keyPackages cannot be empty');
    }
    if (keyPackages.length > maxGroupLeaves) {
      throw const TooLargeException(
        'keyPackages count exceeds maxGroupLeaves (1536)',
      );
    }
    for (var i = 0; i < keyPackages.length; i++) {
      final kp = keyPackages[i];
      if (kp.isEmpty) {
        throw InvalidArgumentsException('keyPackages[$i] cannot be empty');
      }
      if (kp.length > maxKeyPackageBytes) {
        throw TooLargeException(
          'keyPackages[$i] exceeds maxKeyPackageBytes (4 KiB)',
        );
      }
    }
    _validateRoster(rosterPersonaPks);

    final kpJsonBytes = Uint8List.fromList(
      utf8.encode(
        jsonEncode(keyPackages.map(bytesToHex).toList(growable: false)),
      ),
    );
    return using((Arena arena) {
      final kpPtr = MeshChatBindings.copyBytesToArena(arena, kpJsonBytes);
      final rosterPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        rosterPersonaPks,
        label: 'rosterPersonaPks',
      );
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_add_leaves(
        handle,
        devHandle,
        kpPtr,
        kpJsonBytes.length,
        rosterPtr,
        rosterPersonaPks.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to add leaves');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      final map = jsonDecode(jsonStr) as Map<String, Object?>;
      return AddLeavesResult(
        commitFrame: hexToBytes(map['commit_hex'] as String),
        welcomeFrame: hexToBytes(map['welcome_hex'] as String),
      );
    });
  }

  /// Encrypt and persist a plain UTF-8 chat message.
  SendMessageResult sendChat({
    required String text,
    List<Uint8List> parents = const [],
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (parents.length > maxCausalParents) {
      throw const TooLargeException(
        'parents count exceeds maxCausalParents (16)',
      );
    }
    final textBytes = Uint8List.fromList(utf8.encode(text));
    if (textBytes.length > maxEnvelopeBytes) {
      throw const TooLargeException('text exceeds maxEnvelopeBytes (64 KiB)');
    }
    return using((Arena arena) {
      final textPtr = MeshChatBindings.copyBytesToArena(arena, textBytes);
      final parentsPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        parents,
        label: 'parents',
      );
      final outFrameBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outFrameLen = arena<ffi.Size>();
      final outEnvBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outEnvLen = arena<ffi.Size>();
      final res = mesh_chat_group_send_chat(
        handle,
        devHandle,
        textPtr,
        textBytes.length,
        parentsPtr,
        parents.length,
        outFrameBuf,
        outFrameLen,
        outEnvBuf,
        outEnvLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to send chat');
      final frame = MeshChatBindings.takeOwnedBytes(
        outFrameBuf.value,
        outFrameLen.value,
      );
      final envJson = MeshChatBindings.takeOwnedUtf8(
        outEnvBuf.value,
        outEnvLen.value,
      );
      return SendMessageResult(
        envelope: ChatEnvelope.fromJson(
          jsonDecode(envJson) as Map<String, Object?>,
        ),
        wireFrame: frame,
      );
    });
  }

  /// Validate, encode, encrypt, and persist a typed [ChatContent] message.
  SendMessageResult sendContent({
    required ChatContent content,
    List<Uint8List> parents = const [],
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (parents.length > maxCausalParents) {
      throw const TooLargeException(
        'parents count exceeds maxCausalParents (16)',
      );
    }
    final jsonBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(content.toJson())),
    );
    if (jsonBytes.length > maxEnvelopeBytes * 2) {
      throw const TooLargeException('serialized ChatContent exceeds ceiling');
    }
    return using((Arena arena) {
      final jsonPtr = MeshChatBindings.copyBytesToArena(arena, jsonBytes);
      final parentsPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        parents,
        label: 'parents',
      );
      final outFrameBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outFrameLen = arena<ffi.Size>();
      final outEnvBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outEnvLen = arena<ffi.Size>();
      final res = mesh_chat_group_send_content(
        handle,
        devHandle,
        jsonPtr,
        jsonBytes.length,
        parentsPtr,
        parents.length,
        outFrameBuf,
        outFrameLen,
        outEnvBuf,
        outEnvLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to send content');
      final frame = MeshChatBindings.takeOwnedBytes(
        outFrameBuf.value,
        outFrameLen.value,
      );
      final envJson = MeshChatBindings.takeOwnedUtf8(
        outEnvBuf.value,
        outEnvLen.value,
      );
      return SendMessageResult(
        envelope: ChatEnvelope.fromJson(
          jsonDecode(envJson) as Map<String, Object?>,
        ),
        wireFrame: frame,
      );
    });
  }

  /// Process an inbound wire frame and return all resulting [ChatEvent]s.
  ///
  /// [rosterPersonaPks] represents the application's certified authorization
  /// decision for validating commits against the group roster.
  List<ChatEvent> receiveFrame({
    required Uint8List frame,
    required List<Uint8List> rosterPersonaPks,
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (frame.isEmpty) {
      throw const InvalidArgumentsException('frame cannot be empty');
    }
    if (frame.length > maxWireFrameBytes) {
      throw const TooLargeException(
        'frame exceeds maxWireFrameBytes (256 KiB)',
      );
    }
    _validateRoster(rosterPersonaPks);
    return using((Arena arena) {
      final framePtr = MeshChatBindings.copyBytesToArena(arena, frame);
      final rosterPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        rosterPersonaPks,
        label: 'rosterPersonaPks',
      );
      final outEventsBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outEventsLen = arena<ffi.Size>();
      final res = mesh_chat_group_receive_frame(
        handle,
        devHandle,
        framePtr,
        frame.length,
        rosterPtr,
        rosterPersonaPks.length,
        outEventsBuf,
        outEventsLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to receive frame');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outEventsBuf.value,
        outEventsLen.value,
      );
      final list = (jsonDecode(jsonStr) as List<Object?>)
          .cast<Map<String, Object?>>();
      return list.map(ChatEvent.fromJson).toList(growable: false);
    });
  }

  /// Return the released causal chat archive for this group.
  List<ChatEnvelope> chatArchive() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_archive_json(handle, outBuf, outLen);
      MeshChatBindings.checkResult(res, 'Failed to read chat archive');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      final list = (jsonDecode(jsonStr) as List<Object?>)
          .cast<Map<String, Object?>>();
      return list.map(ChatEnvelope.fromJson).toList(growable: false);
    });
  }

  /// Whether this group has been archived (e.g. after 1:1 departure).
  bool get isArchived {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outArchived = arena<ffi.Uint8>();
      final res = mesh_chat_group_is_archived(handle, outArchived);
      MeshChatBindings.checkResult(res, 'Failed to read isArchived');
      return outArchived.value != 0;
    });
  }

  /// List all active MLS leaves and their verified device authorizations.
  List<ActiveLeaf> activeLeaves() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_active_leaves_json(handle, outBuf, outLen);
      MeshChatBindings.checkResult(res, 'Failed to list active leaves');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      final list = (jsonDecode(jsonStr) as List<Object?>)
          .cast<Map<String, Object?>>();
      return list.map(ActiveLeaf.fromJson).toList(growable: false);
    });
  }

  /// Issue a self-update Commit for PCS key rotation.
  Uint8List selfUpdateCommit({required List<Uint8List> rosterPersonaPks}) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    _validateRoster(rosterPersonaPks);
    return using((Arena arena) {
      final rosterPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        rosterPersonaPks,
        label: 'rosterPersonaPks',
      );
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_self_update_commit(
        handle,
        devHandle,
        rosterPtr,
        rosterPersonaPks.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to create self-update commit');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Commit any queued MLS proposals in this group.
  Uint8List commitPendingProposals({
    required List<Uint8List> rosterPersonaPks,
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    _validateRoster(rosterPersonaPks);
    return using((Arena arena) {
      final rosterPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        rosterPersonaPks,
        label: 'rosterPersonaPks',
      );
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_commit_pending_proposals(
        handle,
        devHandle,
        rosterPtr,
        rosterPersonaPks.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to commit pending proposals');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Produce a self-remove proposal / leave wire frame for this group.
  Uint8List leaveGroup() {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_leave(handle, devHandle, outBuf, outLen);
      MeshChatBindings.checkResult(res, 'Failed to leave group');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Remove all leaves belonging to [targetPersonaPk] (must be absent from [rosterPersonaPks]).
  Uint8List removePersona({
    required Uint8List targetPersonaPk,
    required List<Uint8List> rosterPersonaPks,
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (targetPersonaPk.length != 32) {
      throw const InvalidArgumentsException(
        'targetPersonaPk must be exactly 32 bytes',
      );
    }
    _validateRoster(rosterPersonaPks);
    return using((Arena arena) {
      final targetPtr = MeshChatBindings.copyBytesToArena(
        arena,
        targetPersonaPk,
      );
      final rosterPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        rosterPersonaPks,
        label: 'rosterPersonaPks',
      );
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_remove_persona(
        handle,
        devHandle,
        targetPtr,
        32,
        rosterPtr,
        rosterPersonaPks.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to remove persona');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Revoke a specific device leaf using a signed [revocation].
  Uint8List revokeDevice({
    required DeviceRevocation revocation,
    required List<Uint8List> rosterPersonaPks,
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    _validateRoster(rosterPersonaPks);
    final revBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(revocation.toJson())),
    );
    return using((Arena arena) {
      final revPtr = MeshChatBindings.copyBytesToArena(arena, revBytes);
      final rosterPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        rosterPersonaPks,
        label: 'rosterPersonaPks',
      );
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_revoke_device(
        handle,
        devHandle,
        revPtr,
        revBytes.length,
        rosterPtr,
        rosterPersonaPks.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to revoke device');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Encrypt and persist a `Channel::AppState` message carrying a signed [artifact].
  SendMessageResult sendAppState({
    required AppArtifactRecord artifact,
    List<Uint8List> parents = const [],
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (parents.length > maxCausalParents) {
      throw const TooLargeException(
        'parents count exceeds maxCausalParents (16)',
      );
    }
    if (artifact.payload.length > maxArtifactPayloadBytes) {
      throw const TooLargeException(
        'artifact payload exceeds maxArtifactPayloadBytes (32 KiB)',
      );
    }
    final nsBytes = utf8.encode(artifact.namespace);
    if (nsBytes.isEmpty || nsBytes.length > maxMimeBytes) {
      throw const InvalidArgumentsException(
        'artifact namespace must be 1..=128 UTF-8 bytes',
      );
    }
    final jsonBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(artifact.toJson())),
    );
    return using((Arena arena) {
      final jsonPtr = MeshChatBindings.copyBytesToArena(arena, jsonBytes);
      final parentsPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        parents,
        label: 'parents',
      );
      final outFrameBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outFrameLen = arena<ffi.Size>();
      final outEnvBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outEnvLen = arena<ffi.Size>();
      final res = mesh_chat_group_send_app_state(
        handle,
        devHandle,
        jsonPtr,
        jsonBytes.length,
        parentsPtr,
        parents.length,
        outFrameBuf,
        outFrameLen,
        outEnvBuf,
        outEnvLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to send app state');
      final frame = MeshChatBindings.takeOwnedBytes(
        outFrameBuf.value,
        outFrameLen.value,
      );
      final envJson = MeshChatBindings.takeOwnedUtf8(
        outEnvBuf.value,
        outEnvLen.value,
      );
      return SendMessageResult(
        envelope: ChatEnvelope.fromJson(
          jsonDecode(envJson) as Map<String, Object?>,
        ),
        wireFrame: frame,
      );
    });
  }

  /// Return all delivered `AppArtifactRecord`s for this group.
  List<AppArtifactRecord> appArtifacts() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_app_artifacts_json(handle, outBuf, outLen);
      MeshChatBindings.checkResult(res, 'Failed to read app artifacts');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      final list = (jsonDecode(jsonStr) as List<Object?>)
          .cast<Map<String, Object?>>();
      return list.map(AppArtifactRecord.fromJson).toList(growable: false);
    });
  }

  /// Search the released chat archive (case-insensitive, honoring edits and deletes).
  List<SearchHit> searchMessages({required String query, int maxResults = 50}) {
    final handle = _activeHandle;
    if (maxResults < 0) {
      throw const InvalidArgumentsException('maxResults must be non-negative');
    }
    if (maxResults > maxSearchResults) {
      throw const TooLargeException(
        'maxResults exceeds maxSearchResults (10000)',
      );
    }
    final queryBytes = Uint8List.fromList(utf8.encode(query));
    if (queryBytes.length > maxEnvelopeBytes) {
      throw const TooLargeException('query exceeds maxEnvelopeBytes (64 KiB)');
    }
    return using((Arena arena) {
      final queryPtr = MeshChatBindings.copyBytesToArena(arena, queryBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_search_messages_json(
        handle,
        queryPtr,
        queryBytes.length,
        maxResults,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to search messages');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      final list = (jsonDecode(jsonStr) as List<Object?>)
          .cast<Map<String, Object?>>();
      return list.map(SearchHit.fromJson).toList(growable: false);
    });
  }

  /// Import a verified, HPKE-unsealed `HistoryBundle` into this group's history.
  ///
  /// [personaJoinEpoch] is the epoch at which this persona first joined the
  /// group; records from earlier epochs are rejected.
  HistoryBackfillApplied importHistoryBundle({
    required int personaJoinEpoch,
    required Uint8List bundleBytes,
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (bundleBytes.isEmpty) {
      throw const InvalidArgumentsException('bundleBytes cannot be empty');
    }
    if (bundleBytes.length > maxHistoryBundleBytes) {
      throw const TooLargeException(
        'bundleBytes exceeds maxHistoryBundleBytes (16 MiB)',
      );
    }
    return using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, bundleBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_import_history_bundle(
        handle,
        devHandle,
        personaJoinEpoch,
        ptr,
        bundleBytes.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to import history bundle');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      return HistoryBackfillApplied.fromJson(
        jsonDecode(jsonStr) as Map<String, Object?>,
      );
    });
  }

  /// Compute the deterministic, frame-scoped 32-byte P2P `deliveryId` for
  /// `(groupId, frameBytes)`.
  static Uint8List computeP2pDeliveryId({
    required Uint8List groupId,
    required Uint8List frameBytes,
  }) {
    _validateGroupId(groupId, name: 'groupId');
    if (frameBytes.isEmpty) {
      throw const InvalidArgumentsException('frameBytes cannot be empty');
    }
    if (frameBytes.length > maxWireFrameBytes) {
      throw const TooLargeException('frameBytes exceeds maxWireFrameBytes');
    }
    return using((Arena arena) {
      final gidPtr = MeshChatBindings.copyBytesToArena(arena, groupId);
      final framePtr = MeshChatBindings.copyBytesToArena(arena, frameBytes);
      final outId = arena<ffi.Uint8>(32);
      final res = mesh_chat_p2p_delivery_id(
        gidPtr,
        groupId.length,
        framePtr,
        frameBytes.length,
        outId,
        32,
      );
      MeshChatBindings.checkResult(res, 'Failed to compute P2P delivery ID');
      return Uint8List.fromList(outId.asTypedList(32));
    });
  }

  /// Send an authenticated `ControlMessage::DeliveryReceipt` for [deliveryId].
  Uint8List sendDeliveryReceipt({required Uint8List deliveryId}) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (deliveryId.length != 32) {
      throw const InvalidArgumentsException(
        'deliveryId must be exactly 32 bytes',
      );
    }
    return using((Arena arena) {
      final didPtr = MeshChatBindings.copyBytesToArena(arena, deliveryId);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_send_delivery_receipt(
        handle,
        devHandle,
        didPtr,
        32,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to send delivery receipt');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Receive a P2P MLS wire frame with durable `deliveryId` deduplication and
  /// pending delivery receipt tracking.
  P2pReceiveOutcome receiveP2pFrame({
    required Uint8List frameBytes,
    List<Uint8List> rosterPersonaPks = const [],
    bool sendReceipts = true,
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (frameBytes.isEmpty) {
      throw const InvalidArgumentsException('frameBytes cannot be empty');
    }
    if (frameBytes.length > maxWireFrameBytes) {
      throw const TooLargeException('frameBytes exceeds maxWireFrameBytes');
    }
    _validateRoster(rosterPersonaPks);
    return using((Arena arena) {
      final framePtr = MeshChatBindings.copyBytesToArena(arena, frameBytes);
      final rosterPtr = MeshChatBindings.copyKeyList32ToArena(
        arena,
        rosterPersonaPks,
        label: 'rosterPersonaPks',
      );
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_group_receive_p2p_frame(
        handle,
        devHandle,
        framePtr,
        frameBytes.length,
        rosterPtr,
        rosterPersonaPks.length,
        sendReceipts ? 1 : 0,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to receive P2P frame');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      return P2pReceiveOutcome.fromJson(
        jsonDecode(jsonStr) as Map<String, Object?>,
      );
    });
  }

  /// Decode and authenticate a `ControlMessage::DeliveryReceipt` body against
  /// the MLS-authenticated [authorDeviceLeafPk]. Returns a
  /// [VerifiedDeliveryReceipt] containing both `deliveryId` and
  /// `authorDeviceLeafPk`, or throws [AuthException] on mismatch.
  static VerifiedDeliveryReceipt verifyDeliveryReceipt({
    required Uint8List authorDeviceLeafPk,
    required Uint8List controlBody,
    String channel = 'control',
  }) {
    if (authorDeviceLeafPk.length != 32) {
      throw const InvalidArgumentsException(
        'authorDeviceLeafPk must be exactly 32 bytes',
      );
    }
    if (controlBody.isEmpty) {
      throw const InvalidArgumentsException('controlBody cannot be empty');
    }
    if (controlBody.length > maxEnvelopeBytes) {
      throw const TooLargeException('controlBody exceeds maxEnvelopeBytes');
    }
    final channelBytes = Uint8List.fromList(utf8.encode(channel));
    if (channelBytes.isEmpty) {
      throw const InvalidArgumentsException('channel cannot be empty');
    }
    if (channelBytes.length > maxMimeBytes) {
      throw const TooLargeException('channel exceeds maxMimeBytes');
    }
    return using((Arena arena) {
      final chanPtr = MeshChatBindings.copyBytesToArena(arena, channelBytes);
      final pkPtr = MeshChatBindings.copyBytesToArena(
        arena,
        authorDeviceLeafPk,
      );
      final bodyPtr = MeshChatBindings.copyBytesToArena(arena, controlBody);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_control_verify_delivery_receipt(
        chanPtr,
        channelBytes.length,
        pkPtr,
        32,
        bodyPtr,
        controlBody.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to verify delivery receipt');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      return VerifiedDeliveryReceipt.fromJson(
        jsonDecode(jsonStr) as Map<String, Object?>,
      );
    });
  }

  /// Verify that [envelope] is a `control` [ChatEnvelope] carrying an
  /// authenticated `DeliveryReceipt`, returning [VerifiedDeliveryReceipt].
  static VerifiedDeliveryReceipt verifyDeliveryReceiptEnvelope(
    ChatEnvelope envelope,
  ) {
    return verifyDeliveryReceipt(
      authorDeviceLeafPk: envelope.authorDeviceLeafPk,
      controlBody: envelope.body,
      channel: envelope.channel,
    );
  }
}
