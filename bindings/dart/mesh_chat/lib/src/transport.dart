part of 'device.dart';

/// Relay mailbox frame classification.
enum FrameKind { standard, welcome }

/// Outbox frame delivery classification for persist-before-send cleanup rules.
enum OutboxFrameClass { privateMessage, commit, welcome }

/// Relay capability token kind registered by a mailbox owner.
sealed class TokenKind {
  const TokenKind();

  Map<String, Object?> toJson();
}

/// Knock token permitting `KeyPackage` claims and issuing single-use `Welcome` tickets.
final class ContactKnockToken extends TokenKind {
  const ContactKnockToken({
    required this.maxClaims,
    required this.maxWelcomes,
    required this.expiresAt,
  });

  final int maxClaims;
  final int maxWelcomes;
  final int expiresAt;

  @override
  Map<String, Object?> toJson() => <String, Object?>{
    'ContactKnock': <String, Object?>{
      'max_claims': maxClaims,
      'max_welcomes': maxWelcomes,
      'expires_at': expiresAt,
    },
  };
}

/// Group posting capability token authorizing `FrameKind.standard` posts.
final class GroupPostToken extends TokenKind {
  const GroupPostToken({required this.labelHash, required this.expiresAt});

  final Uint8List labelHash;
  final int expiresAt;

  @override
  Map<String, Object?> toJson() {
    if (labelHash.length != 32) {
      throw const InvalidArgumentsException('labelHash must be 32 bytes');
    }
    return <String, Object?>{
      'GroupPost': <String, Object?>{
        'label_hash': labelHash.toList(),
        'expires_at': expiresAt,
      },
    };
  }
}

/// Persisted contiguous relay mailbox cursor `(bootId, lastSeq)`.
final class RelayCursor {
  const RelayCursor({required this.bootId, required this.lastSeq});

  final Uint8List bootId;
  final int lastSeq;

  factory RelayCursor.fromJson(Map<String, Object?> json) {
    return RelayCursor(
      bootId: hexToBytes(json['bootIdHex'] as String, expectedLength: 16),
      lastSeq: (json['lastSeq'] as num).toInt(),
    );
  }
}

/// Decoded and verified relay authentication proof.
final class AuthProofData {
  const AuthProofData({
    required this.domain,
    required this.nonce,
    required this.relayOrigin,
    required this.devicePk,
    required this.expiresAt,
    required this.signature,
  });

  final String domain;
  final Uint8List nonce;
  final String relayOrigin;
  final Uint8List devicePk;
  final int expiresAt;
  final Uint8List signature;

  factory AuthProofData.fromJson(Map<String, Object?> json) {
    return AuthProofData(
      domain: json['domain'] as String,
      nonce: hexToBytes(json['nonceHex'] as String, expectedLength: 32),
      relayOrigin: json['relayOrigin'] as String,
      devicePk: hexToBytes(json['devicePkHex'] as String, expectedLength: 32),
      expiresAt: (json['expiresAt'] as num).toInt(),
      signature: hexToBytes(json['signatureHex'] as String, expectedLength: 64),
    );
  }
}

/// Persona-signed contact invite card (`mesh://invite/v1/...`).
final class ContactCard {
  const ContactCard({
    required this.domain,
    required this.personaPk,
    required this.devicePk,
    required this.displayHint,
    required this.relayHints,
    required this.knockToken,
    required this.expiresAt,
    required this.signature,
    required this.cborBytes,
  });

  final String domain;
  final Uint8List personaPk;
  final Uint8List devicePk;
  final String displayHint;
  final List<String> relayHints;
  final Uint8List knockToken;
  final int expiresAt;
  final Uint8List signature;
  final Uint8List cborBytes;

  factory ContactCard.fromJson(Map<String, Object?> json, Uint8List cborBytes) {
    return ContactCard(
      domain: json['domain'] as String,
      personaPk: hexToBytes(json['personaPkHex'] as String, expectedLength: 32),
      devicePk: hexToBytes(json['devicePkHex'] as String, expectedLength: 32),
      displayHint: json['displayHint'] as String,
      relayHints: (json['relayHints'] as List<Object?>).cast<String>(),
      knockToken: hexToBytes(
        json['knockTokenHex'] as String,
        expectedLength: 16,
      ),
      expiresAt: (json['expiresAt'] as num).toInt(),
      signature: hexToBytes(json['signatureHex'] as String, expectedLength: 64),
      cborBytes: cborBytes,
    );
  }
}

/// Verified `DeviceAuthorization` extracted from a relay-claimed `KeyPackage`.
final class ClaimedKeyPackageAuth {
  const ClaimedKeyPackageAuth({
    required this.personaPk,
    required this.deviceMlsPk,
    required this.issuedSeq,
  });

  final Uint8List personaPk;
  final Uint8List deviceMlsPk;
  final int issuedSeq;

  factory ClaimedKeyPackageAuth.fromJson(Map<String, Object?> json) {
    return ClaimedKeyPackageAuth(
      personaPk: hexToBytes(json['personaPkHex'] as String, expectedLength: 32),
      deviceMlsPk: hexToBytes(
        json['deviceMlsPkHex'] as String,
        expectedLength: 32,
      ),
      issuedSeq: (json['issuedSeq'] as num).toInt(),
    );
  }
}

/// Destination mailbox + capability token pair for [ChatDevice.registerOutboxObligation].
final class OutboxDestinationInput {
  const OutboxDestinationInput({
    required this.mailboxId,
    required this.capability,
  });

  final Uint8List mailboxId;
  final Uint8List capability;
}

/// Reconstructed `Pending` outbox dispatch from [ChatDevice.resumeOutbox].
final class PendingOutboxDispatch {
  const PendingOutboxDispatch({
    required this.outboxSeq,
    required this.frameClass,
    required this.frameId,
    required this.mailboxId,
    required this.capability,
    required this.frameBytes,
  });

  final int outboxSeq;
  final OutboxFrameClass frameClass;
  final Uint8List frameId;
  final Uint8List mailboxId;
  final Uint8List capability;
  final Uint8List frameBytes;

  factory PendingOutboxDispatch.fromJson(Map<String, Object?> json) {
    return PendingOutboxDispatch(
      outboxSeq: (json['outboxSeq'] as num).toInt(),
      frameClass: _outboxFrameClassFromCode(
        (json['frameClass'] as num).toInt(),
      ),
      frameId: hexToBytes(json['frameIdHex'] as String, expectedLength: 32),
      mailboxId: hexToBytes(json['mailboxIdHex'] as String, expectedLength: 32),
      capability: hexToBytes(json['capabilityHex'] as String),
      frameBytes: Uint8List.fromList(
        base64Decode(json['frameBytesBase64'] as String),
      ),
    );
  }
}

/// Vault outbox row without a registered route obligation in `OutboxTracker`.
final class UnroutedOutboxFrame {
  const UnroutedOutboxFrame({
    required this.outboxSeq,
    required this.frameBytes,
  });

  final int outboxSeq;
  final Uint8List frameBytes;

  factory UnroutedOutboxFrame.fromJson(Map<String, Object?> json) {
    return UnroutedOutboxFrame(
      outboxSeq: (json['outboxSeq'] as num).toInt(),
      frameBytes: Uint8List.fromList(
        base64Decode(json['frameBytesBase64'] as String),
      ),
    );
  }
}

/// Decoded `PostFrameReq` payload.
final class PostFramePayload {
  const PostFramePayload({
    required this.frameId,
    required this.kind,
    required this.capability,
    required this.frameBytes,
  });

  final Uint8List frameId;
  final FrameKind kind;
  final Uint8List capability;
  final Uint8List frameBytes;
}

/// Client-to-relay WebSocket control message.
sealed class WsClientMessage {
  const WsClientMessage();
}

final class WsAuthMessage extends WsClientMessage {
  const WsAuthMessage(this.authProofCbor);
  final Uint8List authProofCbor;
}

final class WsSubscribeMessage extends WsClientMessage {
  const WsSubscribeMessage({required this.sinceSeq, this.clientBootId});
  final int sinceSeq;
  final Uint8List? clientBootId;
}

final class WsAckMessage extends WsClientMessage {
  const WsAckMessage(this.upToSeq);
  final int upToSeq;
}

/// Relay-to-client WebSocket message.
sealed class WsServerMessage {
  const WsServerMessage();
}

final class WsChallengeMessage extends WsServerMessage {
  const WsChallengeMessage({
    required this.nonce,
    required this.expiresAt,
    required this.bootId,
  });
  final Uint8List nonce;
  final int expiresAt;
  final Uint8List bootId;
}

final class WsAuthenticatedMessage extends WsServerMessage {
  const WsAuthenticatedMessage(this.mailboxId);
  final Uint8List mailboxId;
}

final class WsSubscribedMessage extends WsServerMessage {
  const WsSubscribedMessage({required this.bootId, required this.latestSeq});
  final Uint8List bootId;
  final int latestSeq;
}

final class WsCursorExpiredMessage extends WsServerMessage {
  const WsCursorExpiredMessage({
    required this.bootId,
    required this.oldestSeq,
    required this.latestSeq,
  });
  final Uint8List bootId;
  final int oldestSeq;
  final int latestSeq;
}

final class WsFrameMessage extends WsServerMessage {
  const WsFrameMessage({
    required this.seq,
    required this.frameId,
    required this.kind,
    required this.frameBytes,
  });
  final int seq;
  final Uint8List frameId;
  final FrameKind kind;
  final Uint8List frameBytes;
}

final class WsAckedMessage extends WsServerMessage {
  const WsAckedMessage(this.upToSeq);
  final int upToSeq;
}

final class WsErrorMessage extends WsServerMessage {
  const WsErrorMessage(this.code);
  final String code;
}

/// Outcome of [ChatGroupHandle.processMailboxFrame].
sealed class MailboxFrameOutcome {
  const MailboxFrameOutcome();
}

final class MailboxFrameProcessed extends MailboxFrameOutcome {
  const MailboxFrameProcessed(this.events);
  final List<ChatEvent> events;
}

final class MailboxFrameAlreadyProcessed extends MailboxFrameOutcome {
  const MailboxFrameAlreadyProcessed();
}

final class MailboxFrameRejectedPermanent extends MailboxFrameOutcome {
  const MailboxFrameRejectedPermanent({
    required this.seq,
    required this.reason,
  });
  final int seq;
  final String reason;
}

final class MailboxFrameParked extends MailboxFrameOutcome {
  const MailboxFrameParked({required this.seq, required this.msgEpoch});
  final int seq;
  final int msgEpoch;
}

int _frameKindCode(FrameKind kind) => switch (kind) {
  FrameKind.standard => 0,
  FrameKind.welcome => 1,
};

FrameKind _frameKindFromCode(int code) => switch (code) {
  0 => FrameKind.standard,
  1 => FrameKind.welcome,
  _ => throw InvalidArgumentsException('Invalid FrameKind code: $code'),
};

int _outboxFrameClassCode(OutboxFrameClass c) => switch (c) {
  OutboxFrameClass.privateMessage => 0,
  OutboxFrameClass.commit => 1,
  OutboxFrameClass.welcome => 2,
};

OutboxFrameClass _outboxFrameClassFromCode(int code) => switch (code) {
  0 => OutboxFrameClass.privateMessage,
  1 => OutboxFrameClass.commit,
  2 => OutboxFrameClass.welcome,
  _ => throw InvalidArgumentsException('Invalid OutboxFrameClass code: $code'),
};

/// Stateless relay transport protocol & canonical CBOR helpers.
abstract final class TransportProtocol {
  static const int maxAuthWireBytes = 1024;
  static const int maxContactCardBytes = 768;
  static const int maxInviteUriBytes = 2048;
  static const int maxWsControlBytes = 8192;
  static const int maxStdFrameBytes = 256 * 1024;
  static const int maxWelcomeFrameBytes = 1024 * 1024;
  static const int maxTokenBytes = 4096;
  static const int maxCapabilityBytes = 4096;

  /// Compute `SHA-256("mesh/chat/mailbox/v1" || devicePk)`.
  static Uint8List mailboxId(Uint8List devicePk) {
    if (devicePk.length != 32) {
      throw const InvalidArgumentsException('devicePk must be 32 bytes');
    }
    return using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, devicePk);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_mailbox_id(ptr, 32, outBuf, outLen);
      MeshChatBindings.checkResult(res, 'Failed to compute mailboxId');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Compute `SHA-256(token)`.
  static Uint8List tokenHash(Uint8List token) {
    if (token.isEmpty) {
      throw const InvalidArgumentsException('token cannot be empty');
    }
    if (token.length > maxTokenBytes) {
      throw const TooLargeException('token exceeds 4096 bytes');
    }
    return using((Arena arena) {
      final ptr = MeshChatBindings.copyBytesToArena(arena, token);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_token_hash(ptr, token.length, outBuf, outLen);
        MeshChatBindings.checkResult(res, 'Failed to compute tokenHash');
        return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
      } finally {
        ptr.asTypedList(token.length).fillRange(0, token.length, 0);
      }
    });
  }

  /// Sign an `AuthProof` with [deviceSeed] for [nonce] and [relayOrigin].
  static Uint8List signAuthProof({
    required Uint8List deviceSeed,
    required Uint8List nonce,
    required String relayOrigin,
    required int expiresAt,
  }) {
    if (deviceSeed.length != 32) {
      throw const InvalidArgumentsException('deviceSeed must be 32 bytes');
    }
    if (nonce.length != 32) {
      throw const InvalidArgumentsException('nonce must be 32 bytes');
    }
    if (expiresAt < 0) {
      throw const InvalidArgumentsException('expiresAt cannot be negative');
    }
    final originBytes = Uint8List.fromList(utf8.encode(relayOrigin));
    if (originBytes.isEmpty || originBytes.length > 512) {
      throw const InvalidArgumentsException(
        'relayOrigin must be 1..=512 UTF-8 bytes',
      );
    }
    return using((Arena arena) {
      final seedPtr = MeshChatBindings.copyBytesToArena(arena, deviceSeed);
      final noncePtr = MeshChatBindings.copyBytesToArena(arena, nonce);
      final originPtr = MeshChatBindings.copyBytesToArena(arena, originBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_auth_proof_sign(
          seedPtr,
          32,
          noncePtr,
          32,
          originPtr,
          originBytes.length,
          expiresAt,
          outBuf,
          outLen,
        );
        MeshChatBindings.checkResult(res, 'Failed to sign AuthProof');
        return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
      } finally {
        seedPtr.asTypedList(32).fillRange(0, 32, 0);
      }
    });
  }

  /// Decode and verify an `AuthProof` CBOR payload against [expectedOrigin].
  static AuthProofData verifyAuthProof({
    required Uint8List authProofCbor,
    required String expectedOrigin,
  }) {
    if (authProofCbor.isEmpty) {
      throw const InvalidArgumentsException('authProofCbor cannot be empty');
    }
    if (authProofCbor.length > maxAuthWireBytes) {
      throw const TooLargeException('authProofCbor exceeds 1024 bytes');
    }
    final originBytes = Uint8List.fromList(utf8.encode(expectedOrigin));
    if (originBytes.isEmpty || originBytes.length > 512) {
      throw const InvalidArgumentsException(
        'expectedOrigin must be 1..=512 UTF-8 bytes',
      );
    }
    return using((Arena arena) {
      final cborPtr = MeshChatBindings.copyBytesToArena(arena, authProofCbor);
      final originPtr = MeshChatBindings.copyBytesToArena(arena, originBytes);
      final outJsonBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outJsonLen = arena<ffi.Size>();
      final res = mesh_chat_auth_proof_verify(
        cborPtr,
        authProofCbor.length,
        originPtr,
        originBytes.length,
        outJsonBuf,
        outJsonLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to verify AuthProof');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outJsonBuf.value,
        outJsonLen.value,
      );
      return AuthProofData.fromJson(
        jsonDecode(jsonStr) as Map<String, Object?>,
      );
    });
  }

  /// Sign a canonical CBOR `ContactCard` (`<= 768` bytes).
  static Uint8List signContactCard({
    required Uint8List personaSeed,
    required Uint8List devicePk,
    required String displayHint,
    required List<String> relayHints,
    required Uint8List knockToken,
    required int expiresAt,
  }) {
    if (personaSeed.length != 32) {
      throw const InvalidArgumentsException('personaSeed must be 32 bytes');
    }
    if (devicePk.length != 32) {
      throw const InvalidArgumentsException('devicePk must be 32 bytes');
    }
    if (knockToken.length != 16) {
      throw const InvalidArgumentsException('knockToken must be 16 bytes');
    }
    if (expiresAt < 0) {
      throw const InvalidArgumentsException('expiresAt cannot be negative');
    }
    final reqBytes = Uint8List.fromList(
      utf8.encode(
        jsonEncode(<String, Object?>{
          'displayHint': displayHint,
          'relayHints': relayHints,
          'knockTokenHex': bytesToHex(knockToken),
          'expiresAt': expiresAt,
        }),
      ),
    );
    return using((Arena arena) {
      final seedPtr = MeshChatBindings.copyBytesToArena(arena, personaSeed);
      final devPtr = MeshChatBindings.copyBytesToArena(arena, devicePk);
      final reqPtr = MeshChatBindings.copyBytesToArena(arena, reqBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_contact_card_sign(
          seedPtr,
          32,
          devPtr,
          32,
          reqPtr,
          reqBytes.length,
          outBuf,
          outLen,
        );
        MeshChatBindings.checkResult(res, 'Failed to sign ContactCard');
        return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
      } finally {
        seedPtr.asTypedList(32).fillRange(0, 32, 0);
        reqPtr.asTypedList(reqBytes.length).fillRange(0, reqBytes.length, 0);
      }
    });
  }

  /// Verify a `ContactCard` at [now] and encode it as `mesh://invite/v1/...`.
  static String contactCardToInviteUri(Uint8List cardCbor, {required int now}) {
    if (cardCbor.isEmpty) {
      throw const InvalidArgumentsException('cardCbor cannot be empty');
    }
    if (cardCbor.length > maxContactCardBytes) {
      throw const TooLargeException('cardCbor exceeds 768 bytes');
    }
    if (now < 0) {
      throw const InvalidArgumentsException('now cannot be negative');
    }
    return using((Arena arena) {
      final cborPtr = MeshChatBindings.copyBytesToArena(arena, cardCbor);
      final outUriBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outUriLen = arena<ffi.Size>();
      final res = mesh_chat_contact_card_to_uri(
        cborPtr,
        cardCbor.length,
        now,
        outUriBuf,
        outUriLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to encode ContactCard URI');
      return MeshChatBindings.takeOwnedUtf8(outUriBuf.value, outUriLen.value);
    });
  }

  /// Parse and verify a `mesh://invite/v1/...` URI against [now].
  static ContactCard contactCardFromInviteUri(
    String inviteUri, {
    required int now,
  }) {
    final uriBytes = Uint8List.fromList(utf8.encode(inviteUri));
    if (uriBytes.isEmpty) {
      throw const InvalidArgumentsException('inviteUri cannot be empty');
    }
    if (uriBytes.length > maxInviteUriBytes) {
      throw const TooLargeException('inviteUri exceeds 2048 bytes');
    }
    if (now < 0) {
      throw const InvalidArgumentsException('now cannot be negative');
    }
    return using((Arena arena) {
      final uriPtr = MeshChatBindings.copyBytesToArena(arena, uriBytes);
      final outCborBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outCborLen = arena<ffi.Size>();
      final outJsonBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outJsonLen = arena<ffi.Size>();
      final res = mesh_chat_contact_card_from_uri(
        uriPtr,
        uriBytes.length,
        now,
        outCborBuf,
        outCborLen,
        outJsonBuf,
        outJsonLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to parse ContactCard URI');
      final cbor = MeshChatBindings.takeOwnedBytes(
        outCborBuf.value,
        outCborLen.value,
      );
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outJsonBuf.value,
        outJsonLen.value,
      );
      return ContactCard.fromJson(
        jsonDecode(jsonStr) as Map<String, Object?>,
        cbor,
      );
    });
  }

  /// Decode and verify a `ContactCard` from canonical CBOR against [now].
  static ContactCard contactCardFromBytes(
    Uint8List cardCbor, {
    required int now,
  }) {
    if (cardCbor.isEmpty) {
      throw const InvalidArgumentsException('cardCbor cannot be empty');
    }
    if (cardCbor.length > maxContactCardBytes) {
      throw const TooLargeException('cardCbor exceeds 768 bytes');
    }
    if (now < 0) {
      throw const InvalidArgumentsException('now cannot be negative');
    }
    return using((Arena arena) {
      final cborPtr = MeshChatBindings.copyBytesToArena(arena, cardCbor);
      final outJsonBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outJsonLen = arena<ffi.Size>();
      final res = mesh_chat_contact_card_from_bytes(
        cborPtr,
        cardCbor.length,
        now,
        outJsonBuf,
        outJsonLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to decode ContactCard');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outJsonBuf.value,
        outJsonLen.value,
      );
      return ContactCard.fromJson(
        jsonDecode(jsonStr) as Map<String, Object?>,
        Uint8List.fromList(cardCbor),
      );
    });
  }

  /// Encode a `PostFrameReq` to canonical CBOR.
  static Uint8List encodePostFrameReq({
    required Uint8List frameId,
    required FrameKind kind,
    required Uint8List capability,
    required Uint8List frameBytes,
  }) {
    if (frameId.length != 32) {
      throw const InvalidArgumentsException('frameId must be 32 bytes');
    }
    if (capability.length > maxCapabilityBytes) {
      throw const TooLargeException('capability exceeds 4096 bytes');
    }
    final maxFrame = kind == FrameKind.standard
        ? maxStdFrameBytes
        : maxWelcomeFrameBytes;
    if (frameBytes.isEmpty) {
      throw const InvalidArgumentsException('frameBytes cannot be empty');
    }
    if (frameBytes.length > maxFrame) {
      throw TooLargeException('frameBytes exceeds $maxFrame bytes');
    }
    final metaBytes = Uint8List.fromList(
      utf8.encode(
        jsonEncode(<String, Object?>{
          'frameIdHex': bytesToHex(frameId),
          'kind': _frameKindCode(kind),
          'capabilityHex': bytesToHex(capability),
        }),
      ),
    );
    return using((Arena arena) {
      final metaPtr = MeshChatBindings.copyBytesToArena(arena, metaBytes);
      final framePtr = MeshChatBindings.copyBytesToArena(arena, frameBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_post_frame_req_encode(
          metaPtr,
          metaBytes.length,
          framePtr,
          frameBytes.length,
          outBuf,
          outLen,
        );
        MeshChatBindings.checkResult(res, 'Failed to encode PostFrameReq');
        return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
      } finally {
        metaPtr.asTypedList(metaBytes.length).fillRange(0, metaBytes.length, 0);
      }
    });
  }

  /// Decode a canonical CBOR `PostFrameReq`.
  static PostFramePayload decodePostFrameReq(Uint8List cbor) {
    if (cbor.isEmpty) {
      throw const InvalidArgumentsException('cbor cannot be empty');
    }
    if (cbor.length > maxWelcomeFrameBytes + 4096) {
      throw const TooLargeException('PostFrameReq exceeds maximum length');
    }
    return using((Arena arena) {
      final cborPtr = MeshChatBindings.copyBytesToArena(arena, cbor);
      final outJsonBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outJsonLen = arena<ffi.Size>();
      final outFrameBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outFrameLen = arena<ffi.Size>();
      final res = mesh_chat_post_frame_req_decode(
        cborPtr,
        cbor.length,
        outJsonBuf,
        outJsonLen,
        outFrameBuf,
        outFrameLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to decode PostFrameReq');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outJsonBuf.value,
        outJsonLen.value,
      );
      final frameBytes = MeshChatBindings.takeOwnedBytes(
        outFrameBuf.value,
        outFrameLen.value,
      );
      final map = jsonDecode(jsonStr) as Map<String, Object?>;
      return PostFramePayload(
        frameId: hexToBytes(map['frameIdHex'] as String, expectedLength: 32),
        kind: _frameKindFromCode((map['kind'] as num).toInt()),
        capability: hexToBytes(map['capabilityHex'] as String),
        frameBytes: frameBytes,
      );
    });
  }

  /// Encode a [WsClientMessage] to canonical CBOR (`<= 8192` bytes).
  static Uint8List encodeWsClientMsg(WsClientMessage msg) {
    late final Map<String, Object?> json;
    Uint8List authCbor = Uint8List(0);
    switch (msg) {
      case WsAuthMessage(:final authProofCbor):
        if (authProofCbor.isEmpty) {
          throw const InvalidArgumentsException(
            'authProofCbor cannot be empty',
          );
        }
        if (authProofCbor.length > maxAuthWireBytes) {
          throw const TooLargeException('authProofCbor exceeds 1024 bytes');
        }
        authCbor = authProofCbor;
        json = const <String, Object?>{'type': 'auth'};
      case WsSubscribeMessage(:final sinceSeq, :final clientBootId):
        if (sinceSeq < 0) {
          throw const InvalidArgumentsException('sinceSeq cannot be negative');
        }
        if (clientBootId != null && clientBootId.length != 16) {
          throw const InvalidArgumentsException(
            'clientBootId must be 16 bytes',
          );
        }
        json = <String, Object?>{
          'type': 'subscribe',
          'sinceSeq': sinceSeq,
          'clientBootIdHex': clientBootId == null
              ? null
              : bytesToHex(clientBootId),
        };
      case WsAckMessage(:final upToSeq):
        if (upToSeq < 0) {
          throw const InvalidArgumentsException('upToSeq cannot be negative');
        }
        json = <String, Object?>{'type': 'ack', 'upToSeq': upToSeq};
    }
    final jsonBytes = Uint8List.fromList(utf8.encode(jsonEncode(json)));
    return using((Arena arena) {
      final jsonPtr = MeshChatBindings.copyBytesToArena(arena, jsonBytes);
      final authPtr = MeshChatBindings.copyBytesToArena(arena, authCbor);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final res = mesh_chat_ws_client_msg_encode(
          jsonPtr,
          jsonBytes.length,
          authPtr,
          authCbor.length,
          outBuf,
          outLen,
        );
        MeshChatBindings.checkResult(res, 'Failed to encode WsClientMsg');
        return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
      } finally {
        if (authCbor.isNotEmpty) {
          authPtr.asTypedList(authCbor.length).fillRange(0, authCbor.length, 0);
        }
      }
    });
  }

  /// Decode a canonical CBOR [WsServerMessage], enforcing per-kind frame size ceilings.
  static WsServerMessage decodeWsServerMsg(Uint8List cbor) {
    if (cbor.isEmpty) {
      throw const InvalidArgumentsException('cbor cannot be empty');
    }
    if (cbor.length > maxWelcomeFrameBytes + 4096) {
      throw const TooLargeException('WsServerMsg exceeds maximum length');
    }
    return using((Arena arena) {
      final cborPtr = MeshChatBindings.copyBytesToArena(arena, cbor);
      final outJsonBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outJsonLen = arena<ffi.Size>();
      final outFrameBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outFrameLen = arena<ffi.Size>();
      final res = mesh_chat_ws_server_msg_decode(
        cborPtr,
        cbor.length,
        outJsonBuf,
        outJsonLen,
        outFrameBuf,
        outFrameLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to decode WsServerMsg');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outJsonBuf.value,
        outJsonLen.value,
      );
      final frameBytes = MeshChatBindings.takeOwnedBytes(
        outFrameBuf.value,
        outFrameLen.value,
      );
      final map = jsonDecode(jsonStr) as Map<String, Object?>;
      return switch (map['type'] as String) {
        'challenge' => WsChallengeMessage(
          nonce: hexToBytes(map['nonceHex'] as String, expectedLength: 32),
          expiresAt: (map['expiresAt'] as num).toInt(),
          bootId: hexToBytes(map['bootIdHex'] as String, expectedLength: 16),
        ),
        'authenticated' => WsAuthenticatedMessage(
          hexToBytes(map['mailboxIdHex'] as String, expectedLength: 32),
        ),
        'subscribed' => WsSubscribedMessage(
          bootId: hexToBytes(map['bootIdHex'] as String, expectedLength: 16),
          latestSeq: (map['latestSeq'] as num).toInt(),
        ),
        'cursorExpired' => WsCursorExpiredMessage(
          bootId: hexToBytes(map['bootIdHex'] as String, expectedLength: 16),
          oldestSeq: (map['oldestSeq'] as num).toInt(),
          latestSeq: (map['latestSeq'] as num).toInt(),
        ),
        'frame' => WsFrameMessage(
          seq: (map['seq'] as num).toInt(),
          frameId: hexToBytes(map['frameIdHex'] as String, expectedLength: 32),
          kind: _frameKindFromCode((map['kind'] as num).toInt()),
          frameBytes: frameBytes,
        ),
        'acked' => WsAckedMessage((map['upToSeq'] as num).toInt()),
        'error' => WsErrorMessage(map['code'] as String),
        final other => throw ProtocolException('Unknown WsServerMsg: $other'),
      };
    });
  }
}

/// Vault-backed relay trust, outbox tracking, and cursor helpers on [ChatDevice].
extension ChatDeviceTransport on ChatDevice {
  /// Sign a relay `AuthProof` using this device's vault-resident MLS leaf key.
  Uint8List signAuthProof({
    required Uint8List nonce,
    required String relayOrigin,
    required int expiresAt,
  }) {
    final handle = _activeHandle;
    if (nonce.length != 32) {
      throw const InvalidArgumentsException('nonce must be 32 bytes');
    }
    if (expiresAt < 0) {
      throw const InvalidArgumentsException('expiresAt cannot be negative');
    }
    final originBytes = Uint8List.fromList(utf8.encode(relayOrigin));
    if (originBytes.isEmpty || originBytes.length > 512) {
      throw const InvalidArgumentsException(
        'relayOrigin must be 1..=512 UTF-8 bytes',
      );
    }
    return using((Arena arena) {
      final noncePtr = MeshChatBindings.copyBytesToArena(arena, nonce);
      final originPtr = MeshChatBindings.copyBytesToArena(arena, originBytes);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_device_sign_auth_proof(
        handle,
        noncePtr,
        32,
        originPtr,
        originBytes.length,
        expiresAt,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to sign AuthProof on device');
      return MeshChatBindings.takeOwnedBytes(outBuf.value, outLen.value);
    });
  }

  /// Verify that [cardCbor] is valid at [now] and that [keyPackageBytes] matches
  /// the card's persona/device keys and is unrevoked in this device's registry.
  ClaimedKeyPackageAuth verifyClaimedKeyPackage({
    required Uint8List cardCbor,
    required Uint8List keyPackageBytes,
    required int now,
  }) {
    final handle = _activeHandle;
    if (cardCbor.isEmpty) {
      throw const InvalidArgumentsException('cardCbor cannot be empty');
    }
    if (cardCbor.length > TransportProtocol.maxContactCardBytes) {
      throw const TooLargeException('cardCbor exceeds 768 bytes');
    }
    if (keyPackageBytes.isEmpty) {
      throw const InvalidArgumentsException('keyPackageBytes cannot be empty');
    }
    if (keyPackageBytes.length > ChatDevice.maxGroupIdBytes * 64) {
      throw const TooLargeException('keyPackageBytes exceeds 4096 bytes');
    }
    if (now < 0) {
      throw const InvalidArgumentsException('now cannot be negative');
    }
    return using((Arena arena) {
      final cardPtr = MeshChatBindings.copyBytesToArena(arena, cardCbor);
      final kpPtr = MeshChatBindings.copyBytesToArena(arena, keyPackageBytes);
      final outJsonBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outJsonLen = arena<ffi.Size>();
      final res = mesh_chat_verify_claimed_key_package(
        handle,
        cardPtr,
        cardCbor.length,
        kpPtr,
        keyPackageBytes.length,
        now,
        outJsonBuf,
        outJsonLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to verify claimed KeyPackage');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outJsonBuf.value,
        outJsonLen.value,
      );
      return ClaimedKeyPackageAuth.fromJson(
        jsonDecode(jsonStr) as Map<String, Object?>,
      );
    });
  }

  /// Durably register per-destination outbox delivery obligations for [outboxSeq].
  void registerOutboxObligation({
    required int outboxSeq,
    required OutboxFrameClass frameClass,
    required Uint8List frameId,
    required List<OutboxDestinationInput> destinations,
  }) {
    final handle = _activeHandle;
    if (outboxSeq < 0) {
      throw const InvalidArgumentsException('outboxSeq cannot be negative');
    }
    if (frameId.length != 32) {
      throw const InvalidArgumentsException('frameId must be 32 bytes');
    }
    for (final d in destinations) {
      if (d.mailboxId.length != 32) {
        throw const InvalidArgumentsException('mailboxId must be 32 bytes');
      }
      if (d.capability.length > TransportProtocol.maxCapabilityBytes) {
        throw const TooLargeException('capability exceeds 4096 bytes');
      }
    }
    final destsBytes = Uint8List.fromList(
      utf8.encode(
        jsonEncode(
          destinations
              .map(
                (d) => <String, Object?>{
                  'mailboxIdHex': bytesToHex(d.mailboxId),
                  'capabilityHex': bytesToHex(d.capability),
                },
              )
              .toList(),
        ),
      ),
    );
    using((Arena arena) {
      final fidPtr = MeshChatBindings.copyBytesToArena(arena, frameId);
      final destsPtr = MeshChatBindings.copyBytesToArena(arena, destsBytes);
      try {
        final res = mesh_chat_device_outbox_register(
          handle,
          outboxSeq,
          _outboxFrameClassCode(frameClass),
          fidPtr,
          32,
          destsPtr,
          destsBytes.length,
        );
        MeshChatBindings.checkResult(
          res,
          'Failed to register outbox obligation',
        );
      } finally {
        destsPtr
            .asTypedList(destsBytes.length)
            .fillRange(0, destsBytes.length, 0);
      }
    });
  }

  /// Handle relay `Enqueued` acknowledgement for `(outboxSeq, mailboxId)`.
  ///
  /// Returns `true` when all destinations are satisfied and the vault outbox row was retired.
  bool outboxOnEnqueued({
    required int outboxSeq,
    required Uint8List mailboxId,
    required Uint8List bootId,
    required int relaySeq,
  }) {
    final handle = _activeHandle;
    if (outboxSeq < 0 || relaySeq < 0) {
      throw const InvalidArgumentsException('sequence cannot be negative');
    }
    if (mailboxId.length != 32) {
      throw const InvalidArgumentsException('mailboxId must be 32 bytes');
    }
    if (bootId.length != 16) {
      throw const InvalidArgumentsException('bootId must be 16 bytes');
    }
    return using((Arena arena) {
      final mboxPtr = MeshChatBindings.copyBytesToArena(arena, mailboxId);
      final bootPtr = MeshChatBindings.copyBytesToArena(arena, bootId);
      final outRetired = arena<ffi.Uint8>();
      final res = mesh_chat_device_outbox_on_enqueued(
        handle,
        outboxSeq,
        mboxPtr,
        32,
        bootPtr,
        16,
        relaySeq,
        outRetired,
      );
      MeshChatBindings.checkResult(res, 'Failed to record outbox Enqueued');
      return outRetired.value != 0;
    });
  }

  /// Confirm delivery of an `InFlight` `Commit` or `Welcome` destination.
  ///
  /// Returns `true` when all destinations are confirmed and the vault outbox row was retired.
  bool confirmOutboxDelivered({
    required int outboxSeq,
    required Uint8List mailboxId,
  }) {
    final handle = _activeHandle;
    if (outboxSeq < 0) {
      throw const InvalidArgumentsException('outboxSeq cannot be negative');
    }
    if (mailboxId.length != 32) {
      throw const InvalidArgumentsException('mailboxId must be 32 bytes');
    }
    return using((Arena arena) {
      final mboxPtr = MeshChatBindings.copyBytesToArena(arena, mailboxId);
      final outRetired = arena<ffi.Uint8>();
      final res = mesh_chat_device_outbox_confirm_delivered(
        handle,
        outboxSeq,
        mboxPtr,
        32,
        outRetired,
      );
      MeshChatBindings.checkResult(res, 'Failed to confirm outbox delivery');
      return outRetired.value != 0;
    });
  }

  /// Transition `InFlight` `Commit`/`Welcome` entries for [mailboxId] affected by
  /// `CursorExpired` back to `Pending`, returning affected `outboxSeq` values.
  List<int> outboxOnCursorExpired({
    required Uint8List mailboxId,
    required Uint8List newBootId,
    required int oldestSeq,
  }) {
    final handle = _activeHandle;
    if (mailboxId.length != 32) {
      throw const InvalidArgumentsException('mailboxId must be 32 bytes');
    }
    if (newBootId.length != 16) {
      throw const InvalidArgumentsException('newBootId must be 16 bytes');
    }
    if (oldestSeq < 0) {
      throw const InvalidArgumentsException('oldestSeq cannot be negative');
    }
    return using((Arena arena) {
      final mboxPtr = MeshChatBindings.copyBytesToArena(arena, mailboxId);
      final bootPtr = MeshChatBindings.copyBytesToArena(arena, newBootId);
      final outJsonBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outJsonLen = arena<ffi.Size>();
      final res = mesh_chat_device_outbox_on_cursor_expired(
        handle,
        mboxPtr,
        32,
        bootPtr,
        16,
        oldestSeq,
        outJsonBuf,
        outJsonLen,
      );
      MeshChatBindings.checkResult(
        res,
        'Failed to handle outbox CursorExpired',
      );
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outJsonBuf.value,
        outJsonLen.value,
      );
      return (jsonDecode(jsonStr) as List<Object?>)
          .map((e) => (e as num).toInt())
          .toList();
    });
  }

  /// Reconstruct all `Pending` per-destination dispatches from the vault.
  List<PendingOutboxDispatch> resumeOutbox() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outJsonBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outJsonLen = arena<ffi.Size>();
      final res = mesh_chat_device_outbox_resume(
        handle,
        outJsonBuf,
        outJsonLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to resume outbox');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outJsonBuf.value,
        outJsonLen.value,
      );
      return (jsonDecode(jsonStr) as List<Object?>)
          .map((e) => PendingOutboxDispatch.fromJson(e as Map<String, Object?>))
          .toList();
    });
  }

  /// Return vault outbox rows that do not yet have any registered route obligation.
  List<UnroutedOutboxFrame> unroutedOutboxFrames() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outJsonBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outJsonLen = arena<ffi.Size>();
      final res = mesh_chat_device_outbox_unrouted(
        handle,
        outJsonBuf,
        outJsonLen,
      );
      MeshChatBindings.checkResult(
        res,
        'Failed to load unrouted outbox frames',
      );
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outJsonBuf.value,
        outJsonLen.value,
      );
      return (jsonDecode(jsonStr) as List<Object?>)
          .map((e) => UnroutedOutboxFrame.fromJson(e as Map<String, Object?>))
          .toList();
    });
  }

  /// Read the persisted [RelayCursor] for [mailboxId], if any.
  RelayCursor? relayCursor(Uint8List mailboxId) {
    final handle = _activeHandle;
    if (mailboxId.length != 32) {
      throw const InvalidArgumentsException('mailboxId must be 32 bytes');
    }
    return using((Arena arena) {
      final mboxPtr = MeshChatBindings.copyBytesToArena(arena, mailboxId);
      final outJsonBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outJsonLen = arena<ffi.Size>();
      final res = mesh_chat_device_relay_cursor_get(
        handle,
        mboxPtr,
        32,
        outJsonBuf,
        outJsonLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to read relay cursor');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outJsonBuf.value,
        outJsonLen.value,
      );
      final decoded = jsonDecode(jsonStr);
      if (decoded == null) return null;
      return RelayCursor.fromJson(decoded as Map<String, Object?>);
    });
  }

  /// Advance the persisted [RelayCursor] after a relay `CursorExpired` notification.
  void advanceRelayCursorForExpiry({
    required Uint8List mailboxId,
    required Uint8List bootId,
    required int oldestSeq,
  }) {
    final handle = _activeHandle;
    if (mailboxId.length != 32) {
      throw const InvalidArgumentsException('mailboxId must be 32 bytes');
    }
    if (bootId.length != 16) {
      throw const InvalidArgumentsException('bootId must be 16 bytes');
    }
    if (oldestSeq < 0) {
      throw const InvalidArgumentsException('oldestSeq cannot be negative');
    }
    using((Arena arena) {
      final mboxPtr = MeshChatBindings.copyBytesToArena(arena, mailboxId);
      final bootPtr = MeshChatBindings.copyBytesToArena(arena, bootId);
      final res = mesh_chat_device_relay_cursor_advance_expiry(
        handle,
        mboxPtr,
        32,
        bootPtr,
        16,
        oldestSeq,
      );
      MeshChatBindings.checkResult(
        res,
        'Failed to advance relay cursor for expiry',
      );
    });
  }
}

/// Mailbox frame processing extension on [ChatGroupHandle].
extension ChatGroupMailboxTransport on ChatGroupHandle {
  /// Process a WebSocket-delivered mailbox [frame] alongside the persisted [RelayCursor].
  ///
  /// Enforces contiguous sequence progression, returns [MailboxFrameAlreadyProcessed]
  /// for redeliveries `(bootId, seq <= lastSeq)`, throws [RetryableProtocolException]
  /// without advancing the cursor on transient errors, and advances the cursor on
  /// permanent failures ([MailboxFrameRejectedPermanent]).
  ///
  /// Atomically commits both MLS/DAG state and `RelayCursor` in a single
  /// encrypted vault transaction via `receive_frame_with_relay_cursor`.
  /// Callers must route each inbound frame to the matching [ChatGroupHandle]
  /// (and handle `FrameKind.welcome` frames via [ChatGroupHandle.joinFromWelcome]
  /// before calling `processMailboxFrame`).
  MailboxFrameOutcome processMailboxFrame({
    required Uint8List mailboxId,
    required Uint8List bootId,
    required int expectedNextSeq,
    required int seq,
    required Uint8List frame,
    required List<Uint8List> rosterPersonaPks,
  }) {
    final handle = _activeHandle;
    final devHandle = _device._activeHandle;
    if (mailboxId.length != 32) {
      throw const InvalidArgumentsException('mailboxId must be 32 bytes');
    }
    if (bootId.length != 16) {
      throw const InvalidArgumentsException('bootId must be 16 bytes');
    }
    if (expectedNextSeq < 0 || seq < 0) {
      throw const InvalidArgumentsException('sequence cannot be negative');
    }
    if (frame.isEmpty) {
      throw const InvalidArgumentsException('frame cannot be empty');
    }
    if (frame.length > ChatGroupHandle.maxWireFrameBytes) {
      throw const TooLargeException('frame exceeds maxWireFrameBytes');
    }
    if (rosterPersonaPks.length > ChatGroupHandle.maxGroupLeaves) {
      throw const TooLargeException('rosterPersonaPks exceeds maxGroupLeaves');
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
      final mboxPtr = MeshChatBindings.copyBytesToArena(arena, mailboxId);
      final bootPtr = MeshChatBindings.copyBytesToArena(arena, bootId);
      final framePtr = MeshChatBindings.copyBytesToArena(arena, frame);
      final rosterPtr = MeshChatBindings.copyBytesToArena(arena, rosterFlat);
      final outJsonBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outJsonLen = arena<ffi.Size>();
      final res = mesh_chat_group_process_mailbox_frame(
        handle,
        devHandle,
        mboxPtr,
        32,
        bootPtr,
        16,
        expectedNextSeq,
        seq,
        framePtr,
        frame.length,
        rosterPtr,
        rosterPersonaPks.length,
        outJsonBuf,
        outJsonLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to process mailbox frame');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outJsonBuf.value,
        outJsonLen.value,
      );
      final map = jsonDecode(jsonStr) as Map<String, Object?>;
      return switch (map['outcome'] as String) {
        'processed' => MailboxFrameProcessed(
          (map['events'] as List<Object?>)
              .map((e) => ChatEvent.fromJson(e as Map<String, Object?>))
              .toList(),
        ),
        'alreadyProcessed' => const MailboxFrameAlreadyProcessed(),
        'rejectedPermanent' => MailboxFrameRejectedPermanent(
          seq: (map['seq'] as num).toInt(),
          reason: map['reason'] as String,
        ),
        'parked' => MailboxFrameParked(
          seq: (map['seq'] as num).toInt(),
          msgEpoch: (map['msgEpoch'] as num).toInt(),
        ),
        final other => throw ProtocolException(
          'Unknown mailbox frame outcome: $other',
        ),
      };
    });
  }
}

/// P2P `Forwarded` outbox obligation helpers on [ChatDevice].
extension ChatDeviceOutboxForwardedExtension on ChatDevice {
  /// Mark `(outboxSeq, mailboxId)` as P2P `Forwarded` with [deliveryId] at
  /// [now] (Unix timestamp in seconds).
  /// Returns `true` if a matching destination was updated.
  bool outboxMarkForwarded({
    required int outboxSeq,
    required Uint8List mailboxId,
    required Uint8List deliveryId,
    required int now,
  }) {
    final handle = _activeHandle;
    if (outboxSeq < 0 || now < 0) {
      throw const InvalidArgumentsException(
        'outboxSeq and now must be non-negative',
      );
    }
    if (mailboxId.length != 32) {
      throw const InvalidArgumentsException('mailboxId must be 32 bytes');
    }
    if (deliveryId.length != 32) {
      throw const InvalidArgumentsException('deliveryId must be 32 bytes');
    }
    return using((Arena arena) {
      final mboxPtr = MeshChatBindings.copyBytesToArena(arena, mailboxId);
      final didPtr = MeshChatBindings.copyBytesToArena(arena, deliveryId);
      final outMarked = arena<ffi.Uint8>();
      final res = mesh_chat_device_outbox_mark_forwarded(
        handle,
        outboxSeq,
        mboxPtr,
        32,
        didPtr,
        32,
        now,
        outMarked,
      );
      MeshChatBindings.checkResult(res, 'Failed to mark outbox forwarded');
      return outMarked.value != 0;
    });
  }

  /// Confirm P2P delivery for `mailboxId` matching `deliveryId`, retiring any
  /// outbox sequences whose obligations are now empty and returning their sorted
  /// `outboxSeq` values.
  List<int> outboxConfirmDeliveredByDeliveryId({
    required Uint8List deliveryId,
    required Uint8List mailboxId,
  }) {
    final handle = _activeHandle;
    if (deliveryId.length != 32) {
      throw const InvalidArgumentsException('deliveryId must be 32 bytes');
    }
    if (mailboxId.length != 32) {
      throw const InvalidArgumentsException('mailboxId must be 32 bytes');
    }
    return using((Arena arena) {
      final didPtr = MeshChatBindings.copyBytesToArena(arena, deliveryId);
      final mboxPtr = MeshChatBindings.copyBytesToArena(arena, mailboxId);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_device_outbox_confirm_delivered_by_delivery_id(
        handle,
        didPtr,
        32,
        mboxPtr,
        32,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(
        res,
        'Failed to confirm outbox delivery by deliveryId',
      );
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      return (jsonDecode(jsonStr) as List<Object?>)
          .map((e) => (e as num).toInt())
          .toList(growable: false);
    });
  }

  /// Retire `Forwarded` P2P obligations whose `forwardedAt` age is
  /// `>= maxAgeSecs` at [now] (Unix timestamp in seconds), returning sorted
  /// retired `outboxSeq` values.
  List<int> outboxExpireForwarded({required int now, required int maxAgeSecs}) {
    final handle = _activeHandle;
    if (now < 0 || maxAgeSecs < 0) {
      throw const InvalidArgumentsException(
        'now and maxAgeSecs must be non-negative',
      );
    }
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_device_outbox_expire_forwarded(
        handle,
        now,
        maxAgeSecs,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(res, 'Failed to expire forwarded outbox');
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      return (jsonDecode(jsonStr) as List<Object?>)
          .map((e) => (e as num).toInt())
          .toList(growable: false);
    });
  }

  /// List all outbox destinations currently in the `Forwarded` state.
  List<ForwardedDestination> outboxForwardedDestinations() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_device_outbox_forwarded_destinations(
        handle,
        outBuf,
        outLen,
      );
      MeshChatBindings.checkResult(
        res,
        'Failed to list forwarded outbox destinations',
      );
      final jsonStr = MeshChatBindings.takeOwnedUtf8(
        outBuf.value,
        outLen.value,
      );
      final list = (jsonDecode(jsonStr) as List<Object?>)
          .cast<Map<String, Object?>>();
      return list.map(ForwardedDestination.fromJson).toList(growable: false);
    });
  }
}
