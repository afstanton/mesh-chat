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
