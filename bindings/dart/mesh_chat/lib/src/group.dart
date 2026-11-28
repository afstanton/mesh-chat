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

  /// Add new member leaves using their serialized MLS [keyPackages].
  ///
  /// [rosterPersonaPks] represents the application's certified authorization
  /// decision for which personas may join.
  AddLeavesResult addLeaves({
    required List<Uint8List> keyPackages,
    List<Uint8List> rosterPersonaPks = const [],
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
    List<Uint8List> rosterPersonaPks = const [],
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
}
