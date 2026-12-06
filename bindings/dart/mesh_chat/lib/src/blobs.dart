part of 'device.dart';

/// Public metadata extracted from a canonical CBOR `BlobPointer`.
final class BlobPointerMetadata {
  const BlobPointerMetadata({
    required this.blobHash,
    required this.totalPlaintextBytes,
    required this.totalCiphertextBytes,
    required this.totalChunks,
    required this.mimeType,
  });

  final Uint8List blobHash;
  final int totalPlaintextBytes;
  final int totalCiphertextBytes;
  final int totalChunks;
  final String mimeType;

  factory BlobPointerMetadata.fromJson(Map<String, Object?> json) {
    try {
      return BlobPointerMetadata(
        blobHash: hexToBytes(
          json['blob_hash_hex'] as String,
          expectedLength: 32,
        ),
        totalPlaintextBytes: (json['total_plaintext_bytes'] as num).toInt(),
        totalCiphertextBytes: (json['total_ciphertext_bytes'] as num).toInt(),
        totalChunks: (json['total_chunks'] as num).toInt(),
        mimeType: json['mime_type'] as String,
      );
    } on MeshChatException {
      rethrow;
    } catch (e) {
      throw InvalidArgumentsException('Malformed BlobPointerMetadata JSON: $e');
    }
  }
}

/// Output of [BlobEncoder.encodeBytes].
final class EncodedBlobResult {
  const EncodedBlobResult({
    required this.pointerCbor,
    required this.ciphertext,
  });

  /// Canonical CBOR-encoded `BlobPointer` (<= 512 bytes).
  ///
  /// Contains the symmetric `BlobKey`; callers own these bytes and should
  /// zeroize them when no longer needed.
  final Uint8List pointerCbor;

  /// Chunked ChaCha20Poly1305 ciphertext bytes.
  final Uint8List ciphertext;
}

/// A `(startChunk, chunkCount)` Bao range request returned by [BlobPuller.nextRequests].
final class ChunkRangeRequest {
  const ChunkRangeRequest({required this.startChunk, required this.chunkCount});

  final int startChunk;
  final int chunkCount;

  factory ChunkRangeRequest.fromJson(Map<String, Object?> json) {
    try {
      return ChunkRangeRequest(
        startChunk: (json['start_chunk'] as num).toInt(),
        chunkCount: (json['chunk_count'] as num).toInt(),
      );
    } catch (e) {
      throw InvalidArgumentsException('Malformed ChunkRangeRequest JSON: $e');
    }
  }
}

/// Chunked ChaCha20Poly1305 + Bao outboard blob encoder and range server.
abstract final class BlobEncoder {
  /// Maximum plaintext size of a single lazy blob (64 MiB).
  static const int maxBlobBytes = 64 * 1024 * 1024;

  /// Maximum UTF-8 byte length of a MIME type label (128 bytes).
  static const int maxMimeBytes = 128;

  /// Maximum canonical CBOR byte length of a `BlobPointer` (512 bytes).
  static const int maxBlobPointerBytes = 512;

  /// Maximum number of chunks served/requested in a single Bao range (64).
  static const int maxRangeChunks = 64;

  /// Maximum byte length of a single Bao range response (~1 MiB).
  static const int maxRangeResponseBytes =
      maxRangeChunks * 16384 + (maxRangeChunks - 1) * 64 + 4096;

  /// Encrypt [plaintext] in 16,368-byte chunks with a fresh random key.
  ///
  /// Callers own the returned [EncodedBlobResult.pointerCbor] (which embeds the
  /// symmetric `BlobKey`) and should zeroize [plaintext] and `pointerCbor`
  /// when no longer needed.
  static EncodedBlobResult encodeBytes({
    required Uint8List plaintext,
    required String mimeType,
  }) {
    if (plaintext.length > maxBlobBytes) {
      throw const TooLargeException('plaintext exceeds maxBlobBytes (64 MiB)');
    }
    final mimeBytes = Uint8List.fromList(utf8.encode(mimeType));
    if (mimeBytes.isEmpty || mimeBytes.length > maxMimeBytes) {
      throw const InvalidArgumentsException(
        'mimeType must be 1..=128 UTF-8 bytes',
      );
    }
    return using((Arena arena) {
      final ptPtr = MeshChatBindings.copyBytesToArena(arena, plaintext);
      final mimePtr = MeshChatBindings.copyBytesToArena(arena, mimeBytes);
      final outPtrBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outPtrLen = arena<ffi.Size>();
      final outCtBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outCtLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_blob_encode(
          ptPtr,
          plaintext.length,
          mimePtr,
          mimeBytes.length,
          outPtrBuf,
          outPtrLen,
          outCtBuf,
          outCtLen,
        );
        MeshChatBindings.checkResult(res, 'Failed to encode blob');
        return EncodedBlobResult(
          pointerCbor: MeshChatBindings.takeOwnedBytes(
            outPtrBuf.value,
            outPtrLen.value,
            secret: true,
          ),
          ciphertext: MeshChatBindings.takeOwnedBytes(
            outCtBuf.value,
            outCtLen.value,
          ),
        );
      } finally {
        if (ptPtr != ffi.nullptr) {
          ptPtr.asTypedList(plaintext.length).fillRange(0, plaintext.length, 0);
        }
      }
    });
  }

  /// Inspect public metadata of a canonical CBOR [pointerCbor].
  static BlobPointerMetadata inspectPointer(Uint8List pointerCbor) {
    if (pointerCbor.isEmpty) {
      throw const InvalidArgumentsException('pointerCbor cannot be empty');
    }
    if (pointerCbor.length > maxBlobPointerBytes) {
      throw const TooLargeException(
        'pointerCbor exceeds maxBlobPointerBytes (512)',
      );
    }
    return using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, pointerCbor);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_blob_pointer_inspect(
          ptr,
          pointerCbor.length,
          outBuf,
          outLen,
        );
        MeshChatBindings.checkResult(res, 'Failed to inspect BlobPointer');
        final jsonStr = MeshChatBindings.takeOwnedUtf8(
          outBuf.value,
          outLen.value,
        );
        return BlobPointerMetadata.fromJson(
          jsonDecode(jsonStr) as Map<String, Object?>,
        );
      } finally {
        ptr.asTypedList(pointerCbor.length).fillRange(0, pointerCbor.length, 0);
      }
    });
  }

  /// Stateless convenience/demo helper to serve a Bao-verified range
  /// `[startChunk, startChunk + chunkCount)` from [ciphertext] using only
  /// public [blobHash] and [totalPlaintextBytes] (no `BlobKey` required).
  ///
  /// Note: This is `O(blob size)` per call because it hashes [ciphertext] and
  /// rebuilds the Bao outboard each time.
  static Uint8List serveRange({
    required Uint8List ciphertext,
    required Uint8List blobHash,
    required int totalPlaintextBytes,
    required int startChunk,
    required int chunkCount,
  }) {
    if (ciphertext.isEmpty) {
      throw const InvalidArgumentsException('ciphertext cannot be empty');
    }
    if (blobHash.length != 32) {
      throw const InvalidArgumentsException(
        'blobHash must be exactly 32 bytes',
      );
    }
    if (totalPlaintextBytes < 0) {
      throw const InvalidArgumentsException(
        'totalPlaintextBytes must be non-negative',
      );
    }
    if (totalPlaintextBytes > maxBlobBytes) {
      throw const TooLargeException(
        'totalPlaintextBytes exceeds maxBlobBytes (64 MiB)',
      );
    }
    if (startChunk < 0) {
      throw const InvalidArgumentsException('startChunk must be non-negative');
    }
    if (chunkCount <= 0) {
      throw const InvalidArgumentsException('chunkCount must be >= 1');
    }
    if (chunkCount > maxRangeChunks) {
      throw const TooLargeException('chunkCount exceeds maxRangeChunks (64)');
    }
    return using((Arena arena) {
      final ctPtr = MeshChatBindings.copyBytesToArena(arena, ciphertext);
      final hashPtr = MeshChatBindings.copyBytesToArena(arena, blobHash);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_blob_serve_range(
        ctPtr,
        ciphertext.length,
        hashPtr,
        32,
        totalPlaintextBytes,
        startChunk,
        chunkCount,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to serve Bao range');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Serves a Bao-validated range covering `[startChunk, startChunk + chunkCount)`
  /// directly from the ciphertext file at [filePath] without loading the full
  /// file into memory.
  ///
  /// When [outboardPath] is provided, the post-order Bao outboard is cached at
  /// [outboardPath] and reused on subsequent calls.
  static Uint8List serveRangeFromFile({
    required String filePath,
    required Uint8List blobHash,
    required int totalPlaintextBytes,
    required int startChunk,
    required int chunkCount,
    String? outboardPath,
  }) {
    if (filePath.isEmpty) {
      throw const InvalidArgumentsException('filePath cannot be empty');
    }
    if (blobHash.length != 32) {
      throw const InvalidArgumentsException(
        'blobHash must be exactly 32 bytes',
      );
    }
    if (totalPlaintextBytes < 0) {
      throw const InvalidArgumentsException(
        'totalPlaintextBytes must be non-negative',
      );
    }
    if (totalPlaintextBytes > maxBlobBytes) {
      throw const TooLargeException(
        'totalPlaintextBytes exceeds maxBlobBytes (64 MiB)',
      );
    }
    if (startChunk < 0) {
      throw const InvalidArgumentsException('startChunk must be non-negative');
    }
    if (chunkCount <= 0) {
      throw const InvalidArgumentsException('chunkCount must be >= 1');
    }
    if (chunkCount > maxRangeChunks) {
      throw const TooLargeException('chunkCount exceeds maxRangeChunks (64)');
    }
    return using((Arena arena) {
      final pathBytes = Uint8List.fromList(utf8.encode(filePath));
      if (pathBytes.length > 4096) {
        throw const TooLargeException('filePath exceeds 4096 UTF-8 bytes');
      }
      final obBytes = outboardPath == null || outboardPath.isEmpty
          ? Uint8List(0)
          : Uint8List.fromList(utf8.encode(outboardPath));
      if (obBytes.length > 4096) {
        throw const TooLargeException('outboardPath exceeds 4096 UTF-8 bytes');
      }
      final pathPtr = MeshChatBindings.copyBytesToArena(arena, pathBytes);
      final hashPtr = MeshChatBindings.copyBytesToArena(arena, blobHash);
      final obPtr = MeshChatBindings.copyBytesToArena(arena, obBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_blob_serve_range_from_file(
        pathPtr,
        pathBytes.length,
        hashPtr,
        32,
        totalPlaintextBytes,
        startChunk,
        chunkCount,
        obPtr,
        obBytes.length,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to serve Bao range from file');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }
}

/// Resumable, Bao-verified chunked blob puller (in-memory or `VaultChunkStore`-backed).
class BlobPuller implements ffi.Finalizable {
  /// Maximum canonical CBOR byte length of a saved progress checkpoint (64 KiB).
  static const int maxCheckpointBytes = 64 * 1024;

  static final ffi.NativeFinalizer _finalizer = ffi.NativeFinalizer(
    MeshChatBindings.blobPullerFreePtr,
  );

  final ChatDevice? _device;
  ffi.Pointer<ffi.Void> _handle;
  bool _disposed = false;

  BlobPuller._(this._device, this._handle) {
    _finalizer.attach(this, _handle, detach: this);
  }

  /// Start a new pull for [pointerCbor].
  ///
  /// When [device] and [chunkDir] are provided, verified chunks and Bao parents
  /// are persisted via `VaultChunkStore` (`FsChunkStore` + `EncryptedRedbStorage`)
  /// so pulls can resume across restarts; otherwise an in-memory store is used.
  factory BlobPuller.start({
    required Uint8List pointerCbor,
    ChatDevice? device,
    String? chunkDir,
  }) {
    if (pointerCbor.isEmpty) {
      throw const InvalidArgumentsException('pointerCbor cannot be empty');
    }
    if (pointerCbor.length > BlobEncoder.maxBlobPointerBytes) {
      throw const TooLargeException(
        'pointerCbor exceeds maxBlobPointerBytes (512)',
      );
    }
    if ((device == null) != (chunkDir == null)) {
      throw const InvalidArgumentsException(
        'device and chunkDir must either both be provided or both be null',
      );
    }
    final devHandle = device == null ? ffi.nullptr : device._activeHandle;
    Uint8List? dirBytes;
    if (chunkDir != null) {
      dirBytes = Uint8List.fromList(utf8.encode(chunkDir));
      if (dirBytes.isEmpty || dirBytes.length > ChatDevice.maxPathBytes) {
        throw const InvalidArgumentsException(
          'chunkDir must be 1..=4096 UTF-8 bytes',
        );
      }
    }
    return using((Arena arena) {
      final ptrPtr = MeshChatBindings.copyBytesToArena(arena, pointerCbor);
      final dirPtr = dirBytes == null
          ? ffi.nullptr
          : MeshChatBindings.copyBytesToArena(arena, dirBytes);
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      try {
        final res = mesh_chat_blob_puller_start(
          ptrPtr,
          pointerCbor.length,
          devHandle,
          dirPtr,
          dirBytes?.length ?? 0,
          outHandle,
        );
        MeshChatBindings.checkResult(res, 'Failed to start BlobPuller');
        final handle = outHandle.value;
        if (handle == ffi.nullptr) {
          throw const GenericMeshChatException(
            'Native returned null BlobPuller handle',
          );
        }
        return BlobPuller._(device, handle);
      } finally {
        ptrPtr
            .asTypedList(pointerCbor.length)
            .fillRange(0, pointerCbor.length, 0);
      }
    });
  }

  /// Resume an interrupted pull from [checkpoint] and [pointerCbor].
  factory BlobPuller.resume({
    required Uint8List pointerCbor,
    required Uint8List checkpoint,
    ChatDevice? device,
    String? chunkDir,
  }) {
    if (pointerCbor.isEmpty ||
        pointerCbor.length > BlobEncoder.maxBlobPointerBytes) {
      throw const InvalidArgumentsException(
        'pointerCbor must be 1..=512 bytes',
      );
    }
    if (checkpoint.isEmpty) {
      throw const InvalidArgumentsException('checkpoint cannot be empty');
    }
    if (checkpoint.length > maxCheckpointBytes) {
      throw const TooLargeException(
        'checkpoint exceeds maxCheckpointBytes (64 KiB)',
      );
    }
    if ((device == null) != (chunkDir == null)) {
      throw const InvalidArgumentsException(
        'device and chunkDir must either both be provided or both be null',
      );
    }
    final devHandle = device == null ? ffi.nullptr : device._activeHandle;
    Uint8List? dirBytes;
    if (chunkDir != null) {
      dirBytes = Uint8List.fromList(utf8.encode(chunkDir));
      if (dirBytes.isEmpty || dirBytes.length > ChatDevice.maxPathBytes) {
        throw const InvalidArgumentsException(
          'chunkDir must be 1..=4096 UTF-8 bytes',
        );
      }
    }
    return using((Arena arena) {
      final ptrPtr = MeshChatBindings.copyBytesToArena(arena, pointerCbor);
      final cpPtr = MeshChatBindings.copyBytesToArena(arena, checkpoint);
      final dirPtr = dirBytes == null
          ? ffi.nullptr
          : MeshChatBindings.copyBytesToArena(arena, dirBytes);
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      try {
        final res = mesh_chat_blob_puller_resume(
          ptrPtr,
          pointerCbor.length,
          cpPtr,
          checkpoint.length,
          devHandle,
          dirPtr,
          dirBytes?.length ?? 0,
          outHandle,
        );
        MeshChatBindings.checkResult(res, 'Failed to resume BlobPuller');
        final handle = outHandle.value;
        if (handle == ffi.nullptr) {
          throw const GenericMeshChatException(
            'Native returned null BlobPuller handle',
          );
        }
        return BlobPuller._(device, handle);
      } finally {
        ptrPtr
            .asTypedList(pointerCbor.length)
            .fillRange(0, pointerCbor.length, 0);
      }
    });
  }

  ffi.Pointer<ffi.Void> get _activeHandle {
    if (_disposed || _handle == ffi.nullptr) {
      throw const DisposedException('BlobPuller has been disposed');
    }
    return _handle;
  }

  /// Dispose native puller resources immediately.
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _finalizer.detach(this);
    if (_handle != ffi.nullptr) {
      mesh_chat_blob_puller_free(_handle);
      _handle = ffi.nullptr;
    }
  }

  ({int receivedChunks, int totalChunks, bool isComplete}) _readStatus() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outReceived = arena<ffi.Uint64>();
      final outTotal = arena<ffi.Uint64>();
      final outComplete = arena<ffi.Uint8>();
      final res = mesh_chat_blob_puller_status(
        handle,
        outReceived,
        outTotal,
        outComplete,
      );
      MeshChatBindings.checkResult(res, 'Failed to read BlobPuller status');
      return (
        receivedChunks: outReceived.value,
        totalChunks: outTotal.value,
        isComplete: outComplete.value != 0,
      );
    });
  }

  int get receivedChunks => _readStatus().receivedChunks;
  int get totalChunks => _readStatus().totalChunks;
  bool get isComplete => _readStatus().isComplete;

  /// Compute the next chunk range requests to fetch.
  List<ChunkRangeRequest> nextRequests({
    int maxBatch = 4,
    int maxChunksPerRange = BlobEncoder.maxRangeChunks,
  }) {
    final handle = _activeHandle;
    if (maxBatch < 0 || maxBatch > 1024) {
      throw const InvalidArgumentsException('maxBatch must be 0..=1024');
    }
    if (maxChunksPerRange <= 0) {
      throw const InvalidArgumentsException('maxChunksPerRange must be >= 1');
    }
    if (maxChunksPerRange > BlobEncoder.maxRangeChunks) {
      throw const TooLargeException(
        'maxChunksPerRange exceeds maxRangeChunks (64)',
      );
    }
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_blob_puller_next_requests(
        handle,
        maxBatch,
        maxChunksPerRange,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to get next chunk requests');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      final list = (jsonDecode(jsonStr) as List<Object?>)
          .cast<Map<String, Object?>>();
      return list.map(ChunkRangeRequest.fromJson).toList(growable: false);
    });
  }

  /// Verify and store a Bao-encoded range response.
  void ingestRange({
    required int startChunk,
    required int chunkCount,
    required Uint8List baoBytes,
  }) {
    final handle = _activeHandle;
    final devHandle = _device == null ? ffi.nullptr : _device._activeHandle;
    if (startChunk < 0) {
      throw const InvalidArgumentsException('startChunk must be non-negative');
    }
    if (chunkCount <= 0) {
      throw const InvalidArgumentsException('chunkCount must be >= 1');
    }
    if (chunkCount > BlobEncoder.maxRangeChunks) {
      throw const TooLargeException('chunkCount exceeds maxRangeChunks (64)');
    }
    if (baoBytes.isEmpty) {
      throw const InvalidArgumentsException('baoBytes cannot be empty');
    }
    if (baoBytes.length > BlobEncoder.maxRangeResponseBytes) {
      throw const TooLargeException('baoBytes exceeds maxRangeResponseBytes');
    }
    using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, baoBytes);
      final res = mesh_chat_blob_puller_ingest_range(
        handle,
        devHandle,
        startChunk,
        chunkCount,
        ptr,
        baoBytes.length,
      );
      MeshChatBindings.checkResult(res, 'Failed to ingest Bao range');
    });
  }

  /// Serialize a resumable progress checkpoint.
  Uint8List saveProgress() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_blob_puller_save_progress(handle, outBuf, outLen);
      MeshChatBindings.checkResult(res, 'Failed to save pull progress');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Decrypt and reassemble the verified plaintext once [isComplete] is `true`.
  ///
  /// The native plaintext buffer is zeroized on release. Callers own the
  /// returned `Uint8List` and should zeroize it when no longer needed.
  Uint8List finish() {
    final handle = _activeHandle;
    final devHandle = _device == null ? ffi.nullptr : _device._activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_blob_puller_finish(
        handle,
        devHandle,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to finish BlobPuller');
      return MeshChatBindings.takeOwnedBytes(
        outBuf.value,
        outLen.value,
        secret: true,
      );
    });
  }
}

/// D1 multi-device history backfill exporter backed by a vault-resident [ChatDevice].
///
/// **State & Replay Note**: Group opt-ins and the `seen_requests` replay table
/// are durably persisted in the owning [ChatDevice]'s encrypted vault and
/// restored by [BackfillExporter.fromDevice]. Active offers and staged
/// ciphertext remain in memory for the request TTL window.
///
/// **Concurrency Note**: Access only on the owning [ChatDevice]'s isolate.
class BackfillExporter implements ffi.Finalizable {
  /// Maximum canonical CBOR byte length of a serialized `BackfillRequest` (2 KiB).
  static const int maxBackfillRequestBytes = 2 * 1024;

  static final ffi.NativeFinalizer _finalizer = ffi.NativeFinalizer(
    MeshChatBindings.backfillExporterFreePtr,
  );

  ffi.Pointer<ffi.Void> _handle;
  final ChatDevice _device;
  bool _disposed = false;

  BackfillExporter._(this._handle, this._device) {
    _finalizer.attach(this, _handle, detach: this);
  }

  /// Construct a [BackfillExporter] directly from [device] without extracting
  /// raw Ed25519 private keys.
  factory BackfillExporter.fromDevice(ChatDevice device) {
    final devHandle = device._activeHandle;
    return using((Arena arena) {
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      final res = mesh_chat_backfill_exporter_from_device(devHandle, outHandle);
      MeshChatBindings.checkResult(res, 'Failed to create BackfillExporter');
      return BackfillExporter._(outHandle.value, device);
    });
  }

  ffi.Pointer<ffi.Void> get _activeHandle {
    if (_disposed) {
      throw const DisposedException('BackfillExporter has been disposed');
    }
    return _handle;
  }

  /// Release native exporter resources.
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _finalizer.detach(this);
    mesh_chat_backfill_exporter_free(_handle);
    _handle = ffi.nullptr;
  }

  /// Enable or disable backfill export for [groupId] starting at [historyFromEpoch].
  void setGroupOptIn({
    required Uint8List groupId,
    required bool enabled,
    int historyFromEpoch = 0,
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (groupId.isEmpty) {
      throw const InvalidArgumentsException('groupId cannot be empty');
    }
    if (groupId.length > ChatDevice.maxGroupIdBytes) {
      throw const TooLargeException('groupId exceeds 64 bytes');
    }
    if (historyFromEpoch < 0) {
      throw const InvalidArgumentsException(
        'historyFromEpoch cannot be negative',
      );
    }
    using((Arena arena) {
      final gidPtr = MeshChatBindings.copyBytesToArena(arena, groupId);
      final res = mesh_chat_backfill_exporter_set_group_opt_in(
        handle,
        devHandle,
        gidPtr,
        groupId.length,
        enabled ? 1 : 0,
        historyFromEpoch,
      );
      MeshChatBindings.checkResult(res, 'Failed to set backfill group opt-in');
    });
  }

  /// Stage all non-`Control` envelopes from [group]'s chat archive into this exporter.
  int pushGroupArchive(ChatGroupHandle group) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    final grpHandle = group._activeHandle;
    return using((Arena arena) {
      final outPushed = arena<ffi.Uint64>();
      final res = mesh_chat_backfill_exporter_push_group_archive(
        handle,
        devHandle,
        grpHandle,
        outPushed,
      );
      MeshChatBindings.checkResult(res, 'Failed to push group archive');
      return outPushed.value;
    });
  }

  /// Validate [requestBytes], enforce admission/revocation checks, stage the
  /// resulting `HistoryBundle` in memory, and return a signed `HistoryOffer`.
  ///
  /// [now] defaults to the current UTC Unix timestamp in seconds. Callers
  /// across devices should tolerate reasonable clock skew when setting TTLs.
  Uint8List serveRequest({
    required ChatGroupHandle group,
    required Uint8List requestBytes,
    required List<Uint8List> rosterPersonaPks,
    int? now,
    required int offerTtlSecs,
  }) {
    final effectiveNow = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    final grpHandle = group._activeHandle;
    if (requestBytes.isEmpty) {
      throw const InvalidArgumentsException('requestBytes cannot be empty');
    }
    if (requestBytes.length > maxBackfillRequestBytes) {
      throw const TooLargeException('requestBytes exceeds 2 KiB');
    }
    if (rosterPersonaPks.length > ChatGroupHandle.maxGroupLeaves) {
      throw const TooLargeException('rosterPersonaPks exceeds maxGroupLeaves');
    }
    if (effectiveNow < 0 || offerTtlSecs < 0) {
      throw const InvalidArgumentsException(
        'now and offerTtlSecs cannot be negative',
      );
    }
    final rosterFlat = Uint8List(rosterPersonaPks.length * 32);
    for (var i = 0; i < rosterPersonaPks.length; i++) {
      final pk = rosterPersonaPks[i];
      if (pk.length != 32) {
        throw const InvalidArgumentsException(
          'every roster personaPk must be 32 bytes',
        );
      }
      rosterFlat.setRange(i * 32, (i + 1) * 32, pk);
    }
    return using((Arena arena) {
      final reqPtr = MeshChatBindings.copyBytesToArena(arena, requestBytes);
      final rosterPtr = MeshChatBindings.copyBytesToArena(arena, rosterFlat);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_backfill_exporter_serve_request(
        handle,
        devHandle,
        grpHandle,
        reqPtr,
        requestBytes.length,
        rosterPtr,
        rosterPersonaPks.length,
        effectiveNow,
        offerTtlSecs,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to serve backfill request');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Serve a Bao-verified ciphertext range for [blobHash] from this exporter's
  /// staged in-memory chunk source.
  Uint8List serveRange({
    required Uint8List blobHash,
    required int startChunk,
    required int chunkCount,
  }) {
    final handle = _activeHandle;
    if (blobHash.length != 32) {
      throw const InvalidArgumentsException('blobHash must be 32 bytes');
    }
    if (startChunk < 0 || chunkCount <= 0) {
      throw const InvalidArgumentsException(
        'startChunk >= 0 and chunkCount > 0 required',
      );
    }
    if (chunkCount > BlobEncoder.maxRangeChunks) {
      throw const TooLargeException('chunkCount exceeds maxRangeChunks (64)');
    }
    return using((Arena arena) {
      final hashPtr = MeshChatBindings.copyBytesToArena(arena, blobHash);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_backfill_exporter_serve_range(
        handle,
        hashPtr,
        32,
        startChunk,
        chunkCount,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to serve backfill range');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Mark an offer completed and remove its staged blob from memory.
  void completeOffer(Uint8List blobHash) {
    final handle = _activeHandle;
    if (blobHash.length != 32) {
      throw const InvalidArgumentsException('blobHash must be 32 bytes');
    }
    using((Arena arena) {
      final hashPtr = MeshChatBindings.copyBytesToArena(arena, blobHash);
      final res = mesh_chat_backfill_exporter_complete_offer(
        handle,
        hashPtr,
        32,
      );
      MeshChatBindings.checkResult(res, 'Failed to complete backfill offer');
    });
  }

  /// Prune expired offers from memory, returning the number removed.
  ///
  /// [now] defaults to the current UTC Unix timestamp in seconds.
  int pruneExpired([int? now]) {
    final effectiveNow = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (effectiveNow < 0) {
      throw const InvalidArgumentsException('now cannot be negative');
    }
    return using((Arena arena) {
      final outPruned = arena<ffi.Uint64>();
      final res = mesh_chat_backfill_exporter_prune_expired(
        handle,
        devHandle,
        effectiveNow,
        outPruned,
      );
      MeshChatBindings.checkResult(res, 'Failed to prune expired offers');
      return outPruned.value;
    });
  }
}

/// Output of [PendingBackfillRequest.createForDevice].
final class CreatedBackfillRequest {
  const CreatedBackfillRequest({
    required this.pending,
    required this.requestBytes,
  });

  final PendingBackfillRequest pending;
  final Uint8List requestBytes;
}

/// D2 pending backfill request holding its single-use ephemeral X25519 key.
class PendingBackfillRequest implements ffi.Finalizable {
  /// Maximum canonical CBOR byte length of a serialized `HistoryOffer` (4 KiB).
  static const int maxHistoryOfferBytes = 4 * 1024;

  static final ffi.NativeFinalizer _finalizer = ffi.NativeFinalizer(
    MeshChatBindings.backfillRequestFreePtr,
  );

  ffi.Pointer<ffi.Void> _handle;
  final ChatDevice _device;
  bool _disposed = false;

  PendingBackfillRequest._(this._handle, this._device) {
    _finalizer.attach(this, _handle, detach: this);
  }

  /// Construct and sign a `BackfillRequest` directly from [device].
  static CreatedBackfillRequest createForDevice({
    required ChatDevice device,
    required Uint8List groupId,
    required int d2JoinEpoch,
    required int expiresAt,
    Uint8List? cursor,
  }) {
    final devHandle = device._activeHandle;
    if (groupId.isEmpty) {
      throw const InvalidArgumentsException('groupId cannot be empty');
    }
    if (groupId.length > ChatDevice.maxGroupIdBytes) {
      throw const TooLargeException('groupId exceeds 64 bytes');
    }
    if (d2JoinEpoch < 0 || expiresAt < 0) {
      throw const InvalidArgumentsException(
        'd2JoinEpoch and expiresAt cannot be negative',
      );
    }
    if (cursor != null && cursor.length != 32) {
      throw const InvalidArgumentsException('cursor must be 32 bytes');
    }
    return using((Arena arena) {
      final gidPtr = MeshChatBindings.copyBytesToArena(arena, groupId);
      final curPtr = cursor == null
          ? ffi.nullptr
          : MeshChatBindings.copyBytesToArena(arena, cursor);
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      final outReqBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outReqLen = arena<ffi.Size>();
      final res = mesh_chat_backfill_request_create_for_device(
        devHandle,
        gidPtr,
        groupId.length,
        d2JoinEpoch,
        expiresAt,
        curPtr,
        cursor?.length ?? 0,
        outHandle,
        outReqBuf,
        outReqLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to create BackfillRequest');
      final pending = PendingBackfillRequest._(outHandle.value, device);
      final reqBytes = MeshChatBindings.takeOwnedBytes(
        outReqBuf.value,
        outReqLen.value,
      );
      return CreatedBackfillRequest(pending: pending, requestBytes: reqBytes);
    });
  }

  ffi.Pointer<ffi.Void> get _activeHandle {
    if (_disposed) {
      throw const DisposedException('PendingBackfillRequest has been disposed');
    }
    return _handle;
  }

  /// Release native request resources (and zeroize ephemeral X25519 key).
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _finalizer.detach(this);
    mesh_chat_backfill_request_free(_handle);
    _handle = ffi.nullptr;
  }

  /// Verify and HPKE-unseal [offerBytes], returning canonical CBOR `BlobPointer` bytes.
  ///
  /// [now] defaults to the current UTC Unix timestamp in seconds.
  /// The returned bytes contain the symmetric `BlobKey`; callers own them and
  /// should zeroize them when no longer needed.
  Uint8List unsealOffer({required Uint8List offerBytes, int? now}) {
    final effectiveNow = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (offerBytes.isEmpty) {
      throw const InvalidArgumentsException('offerBytes cannot be empty');
    }
    if (offerBytes.length > maxHistoryOfferBytes) {
      throw const TooLargeException('offerBytes exceeds 4 KiB');
    }
    if (effectiveNow < 0) {
      throw const InvalidArgumentsException('now cannot be negative');
    }
    return using((Arena arena) {
      final offerPtr = MeshChatBindings.copyBytesToArena(arena, offerBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_backfill_request_unseal_offer(
        handle,
        devHandle,
        offerPtr,
        offerBytes.length,
        effectiveNow,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to unseal HistoryOffer');
      return MeshChatBindings.takeOwnedBytes(
        outBuf.value,
        outLen.value,
        secret: true,
      );
    });
  }
}
