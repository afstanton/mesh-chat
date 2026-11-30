/// Base class for all `mesh_chat_dart` exceptions.
sealed class MeshChatException implements Exception {
  /// Creates a [MeshChatException] with the given [message].
  const MeshChatException(this.message);

  /// Human-readable description of the error.
  final String message;

  @override
  String toString() => '$runtimeType: $message';
}

/// Thrown when an unexpected internal native error occurs.
final class GenericMeshChatException extends MeshChatException {
  const GenericMeshChatException(super.message);
}

/// Thrown when a native Rust panic was caught at the FFI boundary.
final class NativePanicException extends MeshChatException {
  const NativePanicException(super.message);
}

/// Thrown when a handle was poisoned by an earlier native panic.
final class PoisonedHandleException extends MeshChatException {
  const PoisonedHandleException(super.message);
}

/// Thrown when invalid arguments (e.g. wrong key length or malformed input) are passed.
final class InvalidArgumentsException extends MeshChatException {
  const InvalidArgumentsException(super.message);
}

/// Thrown when an encrypted vault storage operation fails.
final class StorageException extends MeshChatException {
  const StorageException(super.message);
}

/// Thrown when an MLS or causal protocol operation fails permanently.
final class ProtocolException extends MeshChatException {
  const ProtocolException(super.message);
}

/// Thrown when an inbound frame failed with a retryable error (e.g. missing causal/epoch state).
final class RetryableProtocolException extends MeshChatException {
  const RetryableProtocolException(super.message);
}

/// Thrown when device authorization, revocation, or roster membership verification fails.
final class AuthException extends MeshChatException {
  const AuthException(super.message);
}

/// Thrown when a QoL operation (backup, recovery key, contact book, draft) fails.
final class QolException extends MeshChatException {
  const QolException(super.message);
}

/// Thrown when a requested group or record is not found in storage.
final class NotFoundException extends MeshChatException {
  const NotFoundException(super.message);
}

/// Thrown when an input exceeds defensive FFI or protocol size limits.
final class TooLargeException extends MeshChatException {
  const TooLargeException(super.message);
}

/// Thrown when attempting to operate on a handle that has already been disposed.
final class DisposedException extends MeshChatException {
  const DisposedException(super.message);
}

/// Thrown when an HTTP or WebSocket relay transport operation fails.
final class RelayException extends MeshChatException {
  /// Creates a [RelayException] with [message], optional HTTP [statusCode],
  /// and whether the failure is [retryable].
  const RelayException(
    super.message, {
    this.statusCode,
    this.retryable = false,
  });

  /// Optional HTTP status code returned by the relay.
  final int? statusCode;

  /// Whether this transport failure is transient/retryable (e.g. HTTP 429/5xx,
  /// timeout, or socket error).
  final bool retryable;
}
