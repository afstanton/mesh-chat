import 'dart:convert';
import 'dart:typed_data';

import '../core/formatters.dart';

/// Maximum allowed wire payload size (1 MiB) before decoding untrusted input.
const int maxP2pWirePayloadBytes = 1024 * 1024;
const int maxP2pWireJsonDepth = 16;
const int maxWireTitleLength = 128;
const int maxWireRosterEntries = 64;
const int maxWireOriginLength = 256;
const int maxWireReasonLength = 256;

String _reqString(
  Map<String, Object?> json,
  String key, {
  int? maxLen,
  bool allowEmpty = true,
}) {
  final val = json[key];
  if (val is! String) {
    throw FormatException('Missing or invalid string field "$key"');
  }
  if (!allowEmpty && val.isEmpty) {
    throw FormatException('Field "$key" cannot be empty');
  }
  if (maxLen != null && val.length > maxLen) {
    throw FormatException('Field "$key" exceeds max length ($maxLen)');
  }
  return val;
}

bool _reqBool(Map<String, Object?> json, String key) {
  final val = json[key];
  if (val is! bool) {
    throw FormatException('Missing or invalid bool field "$key"');
  }
  return val;
}

Uint8List _reqBase64(
  Map<String, Object?> json,
  String key, {
  int? exactLen,
  bool allowEmpty = false,
}) {
  final raw = _reqString(json, key, allowEmpty: allowEmpty);
  final bytes = Uint8List.fromList(base64Decode(raw));
  if (!allowEmpty && bytes.isEmpty) {
    throw FormatException('Field "$key" cannot be empty');
  }
  if (exactLen != null && bytes.length != exactLen) {
    throw FormatException('Field "$key" must be $exactLen bytes');
  }
  return bytes;
}

/// Tagged wire messages exchanged over `AppP2pTransport`.
///
/// Format: `[1-byte tag][UTF-8 JSON payload]`.
sealed class P2pWireMessage {
  const P2pWireMessage();

  int get tag;
  Map<String, Object?> toJson();

  Uint8List encode() {
    final jsonBytes = utf8.encode(jsonEncode(toJson()));
    final total = 1 + jsonBytes.length;
    if (total > maxP2pWirePayloadBytes) {
      throw ArgumentError(
        'Wire payload ($total bytes) exceeds $maxP2pWirePayloadBytes bytes',
      );
    }
    final out = Uint8List(total);
    out[0] = tag;
    out.setRange(1, total, jsonBytes);
    return out;
  }

  static void _checkJsonNestingDepth(String jsonStr, int maxDepth) {
    var depth = 0;
    var inString = false;
    var escaped = false;
    for (var i = 0; i < jsonStr.length; i++) {
      final code = jsonStr.codeUnitAt(i);
      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (code == 0x5C /* \ */ ) {
          escaped = true;
        } else if (code == 0x22 /* " */ ) {
          inString = false;
        }
        continue;
      }
      if (code == 0x22 /* " */ ) {
        inString = true;
      } else if (code == 0x7B /* { */ || code == 0x5B /* [ */ ) {
        depth++;
        if (depth > maxDepth) {
          throw FormatException(
            'P2P wire JSON exceeds max nesting depth ($maxDepth)',
          );
        }
      } else if (code == 0x7D /* } */ || code == 0x5D /* ] */ ) {
        if (depth > 0) depth--;
      }
    }
  }

  static P2pWireMessage decode(Uint8List bytes) {
    if (bytes.isEmpty) {
      throw const FormatException('Empty P2P wire message');
    }
    if (bytes.length > maxP2pWirePayloadBytes) {
      throw FormatException(
        'P2P wire message (${bytes.length} bytes) exceeds 1 MiB ceiling',
      );
    }
    final tag = bytes[0];
    final jsonStr = utf8.decode(Uint8List.sublistView(bytes, 1));
    _checkJsonNestingDepth(jsonStr, maxP2pWireJsonDepth);
    final decoded = jsonDecode(jsonStr);
    if (decoded is! Map<String, Object?>) {
      throw const FormatException('P2P wire payload must be a JSON object');
    }

    return switch (tag) {
      AuthChallengeWire.wireTag => AuthChallengeWire.fromJson(decoded),
      AuthResponseWire.wireTag => AuthResponseWire.fromJson(decoded),
      WelcomeWire.wireTag => WelcomeWire.fromJson(decoded),
      GroupFrameWire.wireTag => GroupFrameWire.fromJson(decoded),
      AuthRejectWire.wireTag => AuthRejectWire.fromJson(decoded),
      PresenceWire.wireTag => PresenceWire.fromJson(decoded),
      BlobRangeRequestWire.wireTag => BlobRangeRequestWire.fromJson(decoded),
      BlobRangeResponseWire.wireTag => BlobRangeResponseWire.fromJson(decoded),
      BackfillRequestWire.wireTag => BackfillRequestWire.fromJson(decoded),
      BackfillOfferWire.wireTag => BackfillOfferWire.fromJson(decoded),
      BackfillRangeRequestWire.wireTag => BackfillRangeRequestWire.fromJson(
        decoded,
      ),
      BackfillRangeResponseWire.wireTag => BackfillRangeResponseWire.fromJson(
        decoded,
      ),
      BackfillCompleteWire.wireTag => BackfillCompleteWire.fromJson(decoded),
      DeviceRouteWire.wireTag => DeviceRouteWire.fromJson(decoded),
      _ => throw FormatException('Unknown P2P wire tag: $tag'),
    };
  }
}

/// Mutual endpoint authentication challenge sent before `KeyPackage` exchange.
final class AuthChallengeWire extends P2pWireMessage {
  const AuthChallengeWire({
    required this.nonce,
    this.origin = '',
    this.knockToken,
  });

  static const int wireTag = 0x01;

  final Uint8List nonce;
  final String origin;
  final Uint8List? knockToken;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'nonce_b64': base64Encode(nonce),
    if (origin.isNotEmpty) 'origin': origin,
    if (knockToken != null) 'knock_token_b64': base64Encode(knockToken!),
  };

  factory AuthChallengeWire.fromJson(Map<String, Object?> json) {
    final nonce = _reqBase64(json, 'nonce_b64', exactLen: 32);
    final rawOrigin = json['origin'];
    var origin = '';
    if (rawOrigin != null) {
      if (rawOrigin is! String || rawOrigin.length > maxWireOriginLength) {
        throw const FormatException('Invalid AuthChallenge origin');
      }
      origin = rawOrigin;
    }
    Uint8List? knockToken;
    final rawToken = json['knock_token_b64'];
    if (rawToken != null) {
      if (rawToken is! String) {
        throw const FormatException('Invalid knock_token_b64 field');
      }
      knockToken = Uint8List.fromList(base64Decode(rawToken));
      if (knockToken.length != 16) {
        throw const FormatException('knock_token_b64 must be 16 bytes');
      }
    }
    return AuthChallengeWire(
      nonce: nonce,
      origin: origin,
      knockToken: knockToken,
    );
  }
}

/// Responder's `AuthProof` + fresh MLS `KeyPackage` (+ optional `ContactCard`).
final class AuthResponseWire extends P2pWireMessage {
  const AuthResponseWire({
    required this.authProofCbor,
    required this.keyPackageBytes,
    this.contactCardCbor,
  });

  static const int wireTag = 0x02;

  final Uint8List authProofCbor;
  final Uint8List keyPackageBytes;
  final Uint8List? contactCardCbor;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'auth_proof_b64': base64Encode(authProofCbor),
    'key_package_b64': base64Encode(keyPackageBytes),
    if (contactCardCbor != null)
      'contact_card_b64': base64Encode(contactCardCbor!),
  };

  factory AuthResponseWire.fromJson(Map<String, Object?> json) {
    final cardRaw = json['contact_card_b64'];
    Uint8List? cardBytes;
    if (cardRaw != null) {
      if (cardRaw is! String) {
        throw const FormatException('Invalid contact_card_b64 field');
      }
      cardBytes = Uint8List.fromList(base64Decode(cardRaw));
    }
    return AuthResponseWire(
      authProofCbor: _reqBase64(json, 'auth_proof_b64'),
      keyPackageBytes: _reqBase64(json, 'key_package_b64'),
      contactCardCbor: cardBytes,
    );
  }
}

/// Transport route entry shared in [WelcomeWire] so newly linked devices can
/// reach existing group participants directly.
final class PeerRouteInfo {
  const PeerRouteInfo({required this.peerId, required this.addr});

  final Uint8List peerId;
  final String addr;

  Map<String, Object?> toJson() => {
    'peer_id_hex': encodeHex(peerId),
    'addr': addr,
  };

  factory PeerRouteInfo.fromJson(Map<String, Object?> json) {
    final peerId = decodeHex(
      _reqString(json, 'peer_id_hex', allowEmpty: false),
    );
    if (peerId.length != 32) {
      throw const FormatException('PeerRouteInfo peer_id_hex must be 32 bytes');
    }
    final addr = _reqString(json, 'addr', maxLen: maxWireOriginLength);
    return PeerRouteInfo(peerId: peerId, addr: addr);
  }
}

/// Inviter's MLS `Welcome` + initial group metadata.
final class WelcomeWire extends P2pWireMessage {
  const WelcomeWire({
    required this.groupId,
    required this.title,
    required this.isOneToOne,
    required this.rosterPersonaPks,
    required this.welcomeFrame,
    this.peerRoutes = const [],
  });

  static const int wireTag = 0x03;

  final Uint8List groupId;
  final String title;
  final bool isOneToOne;
  final List<Uint8List> rosterPersonaPks;
  final Uint8List welcomeFrame;
  final List<PeerRouteInfo> peerRoutes;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'group_id_hex': encodeHex(groupId),
    'title': title,
    'is_one_to_one': isOneToOne,
    'roster_persona_pks_hex': rosterPersonaPks.map(encodeHex).toList(),
    'welcome_frame_b64': base64Encode(welcomeFrame),
    if (peerRoutes.isNotEmpty)
      'peer_routes': peerRoutes.map((r) => r.toJson()).toList(),
  };

  factory WelcomeWire.fromJson(Map<String, Object?> json) {
    final groupId = decodeHex(
      _reqString(json, 'group_id_hex', allowEmpty: false),
    );
    if (groupId.isEmpty || groupId.length > 64) {
      throw const FormatException('WelcomeWire groupId must be 1..=64 bytes');
    }
    final title = _reqString(json, 'title', maxLen: maxWireTitleLength);
    final isOneToOne = _reqBool(json, 'is_one_to_one');
    final rosterObj = json['roster_persona_pks_hex'];
    if (rosterObj is! List<Object?> ||
        rosterObj.isEmpty ||
        rosterObj.length > maxWireRosterEntries) {
      throw const FormatException('Invalid WelcomeWire roster');
    }
    final roster = <Uint8List>[];
    for (final entry in rosterObj) {
      if (entry is! String) {
        throw const FormatException('Roster entry must be hex string');
      }
      final pk = decodeHex(entry);
      if (pk.length != 32) {
        throw const FormatException('Roster persona PK must be 32 bytes');
      }
      roster.add(pk);
    }
    final routesRaw = json['peer_routes'];
    final peerRoutes = <PeerRouteInfo>[];
    if (routesRaw != null) {
      if (routesRaw is! List<Object?> ||
          routesRaw.length > maxWireRosterEntries) {
        throw const FormatException('Invalid WelcomeWire peer_routes');
      }
      for (final r in routesRaw) {
        if (r is! Map<String, Object?>) {
          throw const FormatException('Invalid PeerRouteInfo entry');
        }
        peerRoutes.add(PeerRouteInfo.fromJson(r));
      }
    }
    return WelcomeWire(
      groupId: groupId,
      title: title,
      isOneToOne: isOneToOne,
      rosterPersonaPks: roster,
      welcomeFrame: _reqBase64(json, 'welcome_frame_b64'),
      peerRoutes: peerRoutes,
    );
  }
}

/// Encrypted MLS application or commit frame for an existing group.
final class GroupFrameWire extends P2pWireMessage {
  const GroupFrameWire({required this.groupId, required this.wireFrame});

  static const int wireTag = 0x04;

  final Uint8List groupId;
  final Uint8List wireFrame;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'group_id_hex': encodeHex(groupId),
    'wire_frame_b64': base64Encode(wireFrame),
  };

  factory GroupFrameWire.fromJson(Map<String, Object?> json) {
    final groupId = decodeHex(
      _reqString(json, 'group_id_hex', allowEmpty: false),
    );
    if (groupId.isEmpty || groupId.length > 64) {
      throw const FormatException(
        'GroupFrameWire groupId must be 1..=64 bytes',
      );
    }
    return GroupFrameWire(
      groupId: groupId,
      wireFrame: _reqBase64(json, 'wire_frame_b64'),
    );
  }
}

/// Explicit rejection sent when mutual endpoint authentication fails.
final class AuthRejectWire extends P2pWireMessage {
  const AuthRejectWire({required this.reason});

  static const int wireTag = 0x05;

  final String reason;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'reason': reason.length > maxWireReasonLength
        ? reason.substring(0, maxWireReasonLength)
        : reason,
  };

  factory AuthRejectWire.fromJson(Map<String, Object?> json) {
    return AuthRejectWire(
      reason: _reqString(json, 'reason', maxLen: maxWireReasonLength),
    );
  }
}

/// Bounded typing / read-receipt presence frame (<= 256 B CBOR).
final class PresenceWire extends P2pWireMessage {
  const PresenceWire({required this.groupId, required this.presenceCbor});

  static const int wireTag = 0x06;
  static const int maxPresenceBytes = 256;

  final Uint8List groupId;
  final Uint8List presenceCbor;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'group_id_hex': encodeHex(groupId),
    'presence_cbor_b64': base64Encode(presenceCbor),
  };

  factory PresenceWire.fromJson(Map<String, Object?> json) {
    final groupId = decodeHex(
      _reqString(json, 'group_id_hex', allowEmpty: false),
    );
    if (groupId.isEmpty || groupId.length > 64) {
      throw const FormatException('PresenceWire groupId must be 1..=64 bytes');
    }
    final cbor = _reqBase64(json, 'presence_cbor_b64');
    if (cbor.length > maxPresenceBytes) {
      throw const FormatException(
        'PresenceWire presenceCbor exceeds 256-byte ceiling',
      );
    }
    return PresenceWire(groupId: groupId, presenceCbor: cbor);
  }
}

/// Request for a bounded Bao-verified encrypted blob chunk range.
final class BlobRangeRequestWire extends P2pWireMessage {
  const BlobRangeRequestWire({
    required this.requestId,
    required this.groupId,
    required this.blobHashHex,
    required this.startChunk,
    required this.chunkCount,
  });

  static const int wireTag = 0x07;
  static const int maxRangeChunks = 64;

  final int requestId;
  final Uint8List groupId;
  final String blobHashHex;
  final int startChunk;
  final int chunkCount;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'request_id': requestId,
    'group_id_hex': encodeHex(groupId),
    'blob_hash_hex': blobHashHex,
    'start_chunk': startChunk,
    'chunk_count': chunkCount,
  };

  factory BlobRangeRequestWire.fromJson(Map<String, Object?> json) {
    final reqId = json['request_id'];
    final start = json['start_chunk'];
    final count = json['chunk_count'];
    if (reqId is! int || reqId < 0) {
      throw const FormatException('Invalid BlobRangeRequestWire request_id');
    }
    if (start is! int || start < 0) {
      throw const FormatException('Invalid BlobRangeRequestWire start_chunk');
    }
    if (count is! int || count < 1 || count > maxRangeChunks) {
      throw const FormatException('Invalid BlobRangeRequestWire chunk_count');
    }
    final groupId = decodeHex(
      _reqString(json, 'group_id_hex', allowEmpty: false),
    );
    if (groupId.isEmpty || groupId.length > 64) {
      throw const FormatException('Invalid BlobRangeRequestWire group_id_hex');
    }
    final blobHashHex = _reqString(json, 'blob_hash_hex', allowEmpty: false);
    if (blobHashHex.length != 64) {
      throw const FormatException(
        'BlobRangeRequestWire blob_hash_hex must be 64 hex chars',
      );
    }
    decodeHex(blobHashHex);
    return BlobRangeRequestWire(
      requestId: reqId,
      groupId: groupId,
      blobHashHex: blobHashHex,
      startChunk: start,
      chunkCount: count,
    );
  }
}

/// Response to a [BlobRangeRequestWire] containing verified range bytes or error.
final class BlobRangeResponseWire extends P2pWireMessage {
  const BlobRangeResponseWire({
    required this.requestId,
    this.rangeBytes,
    this.error,
  });

  static const int wireTag = 0x08;

  final int requestId;
  final Uint8List? rangeBytes;
  final String? error;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'request_id': requestId,
    if (rangeBytes != null) 'range_b64': base64Encode(rangeBytes!),
    if (error != null) 'error': error,
  };

  factory BlobRangeResponseWire.fromJson(Map<String, Object?> json) {
    final reqId = json['request_id'];
    if (reqId is! int || reqId < 0) {
      throw const FormatException('Invalid BlobRangeResponseWire request_id');
    }
    Uint8List? rangeBytes;
    final rawRange = json['range_b64'];
    if (rawRange != null) {
      if (rawRange is! String) {
        throw const FormatException('Invalid BlobRangeResponseWire range_b64');
      }
      rangeBytes = Uint8List.fromList(base64Decode(rawRange));
    }
    String? error;
    final rawErr = json['error'];
    if (rawErr != null) {
      if (rawErr is! String || rawErr.length > maxWireReasonLength) {
        throw const FormatException('Invalid BlobRangeResponseWire error');
      }
      error = rawErr;
    }
    return BlobRangeResponseWire(
      requestId: reqId,
      rangeBytes: rangeBytes,
      error: error,
    );
  }
}

Uint8List _reqGroupId(Map<String, Object?> json, String context) {
  final groupId = decodeHex(
    _reqString(json, 'group_id_hex', allowEmpty: false),
  );
  if (groupId.isEmpty || groupId.length > 64) {
    throw FormatException('Invalid $context group_id_hex');
  }
  return groupId;
}

String _reqBlobHashHex(Map<String, Object?> json, String context) {
  final blobHashHex = _reqString(json, 'blob_hash_hex', allowEmpty: false);
  if (blobHashHex.length != 64) {
    throw FormatException('$context blob_hash_hex must be 64 hex chars');
  }
  decodeHex(blobHashHex);
  return blobHashHex;
}

int _reqNonNegInt(Map<String, Object?> json, String key, String context) {
  final val = json[key];
  if (val is! int || val < 0) {
    throw FormatException('Invalid $context $key');
  }
  return val;
}

String? _optError(Map<String, Object?> json, String context) {
  final rawErr = json['error'];
  if (rawErr == null) return null;
  if (rawErr is! String || rawErr.length > maxWireReasonLength) {
    throw FormatException('Invalid $context error');
  }
  return rawErr;
}

/// D2 -> D1 signed `BackfillRequest` for a group's history.
final class BackfillRequestWire extends P2pWireMessage {
  const BackfillRequestWire({
    required this.requestId,
    required this.groupId,
    required this.requestBytes,
  });

  static const int wireTag = 0x09;
  static const int maxRequestBytes = 2048;

  final int requestId;
  final Uint8List groupId;
  final Uint8List requestBytes;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'request_id': requestId,
    'group_id_hex': encodeHex(groupId),
    'request_b64': base64Encode(requestBytes),
  };

  factory BackfillRequestWire.fromJson(Map<String, Object?> json) {
    final reqId = _reqNonNegInt(json, 'request_id', 'BackfillRequestWire');
    final groupId = _reqGroupId(json, 'BackfillRequestWire');
    final requestBytes = _reqBase64(json, 'request_b64');
    if (requestBytes.length > maxRequestBytes) {
      throw const FormatException(
        'BackfillRequestWire request_b64 exceeds 2048 bytes',
      );
    }
    return BackfillRequestWire(
      requestId: reqId,
      groupId: groupId,
      requestBytes: requestBytes,
    );
  }
}

/// D1 -> D2 HPKE-sealed `HistoryOffer` or error response.
final class BackfillOfferWire extends P2pWireMessage {
  const BackfillOfferWire({
    required this.requestId,
    this.offerBytes,
    this.error,
  });

  static const int wireTag = 0x0A;
  static const int maxOfferBytes = 4096;

  final int requestId;
  final Uint8List? offerBytes;
  final String? error;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'request_id': requestId,
    if (offerBytes != null) 'offer_b64': base64Encode(offerBytes!),
    if (error != null) 'error': error,
  };

  factory BackfillOfferWire.fromJson(Map<String, Object?> json) {
    final reqId = _reqNonNegInt(json, 'request_id', 'BackfillOfferWire');
    Uint8List? offerBytes;
    final rawOffer = json['offer_b64'];
    if (rawOffer != null) {
      if (rawOffer is! String) {
        throw const FormatException('Invalid BackfillOfferWire offer_b64');
      }
      offerBytes = Uint8List.fromList(base64Decode(rawOffer));
      if (offerBytes.isEmpty || offerBytes.length > maxOfferBytes) {
        throw const FormatException(
          'BackfillOfferWire offer_b64 must be 1..=4096 bytes',
        );
      }
    }
    return BackfillOfferWire(
      requestId: reqId,
      offerBytes: offerBytes,
      error: _optError(json, 'BackfillOfferWire'),
    );
  }
}

/// D2 -> D1 request for a bounded Bao-verified backfill archive chunk range.
final class BackfillRangeRequestWire extends P2pWireMessage {
  const BackfillRangeRequestWire({
    required this.requestId,
    required this.groupId,
    required this.blobHashHex,
    required this.startChunk,
    required this.chunkCount,
  });

  static const int wireTag = 0x0B;
  static const int maxRangeChunks = 64;

  final int requestId;
  final Uint8List groupId;
  final String blobHashHex;
  final int startChunk;
  final int chunkCount;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'request_id': requestId,
    'group_id_hex': encodeHex(groupId),
    'blob_hash_hex': blobHashHex,
    'start_chunk': startChunk,
    'chunk_count': chunkCount,
  };

  factory BackfillRangeRequestWire.fromJson(Map<String, Object?> json) {
    final reqId = _reqNonNegInt(json, 'request_id', 'BackfillRangeRequestWire');
    final start = _reqNonNegInt(
      json,
      'start_chunk',
      'BackfillRangeRequestWire',
    );
    final count = _reqNonNegInt(
      json,
      'chunk_count',
      'BackfillRangeRequestWire',
    );
    if (count < 1 || count > maxRangeChunks) {
      throw const FormatException(
        'Invalid BackfillRangeRequestWire chunk_count',
      );
    }
    return BackfillRangeRequestWire(
      requestId: reqId,
      groupId: _reqGroupId(json, 'BackfillRangeRequestWire'),
      blobHashHex: _reqBlobHashHex(json, 'BackfillRangeRequestWire'),
      startChunk: start,
      chunkCount: count,
    );
  }
}

/// D1 -> D2 response to [BackfillRangeRequestWire].
final class BackfillRangeResponseWire extends P2pWireMessage {
  const BackfillRangeResponseWire({
    required this.requestId,
    this.rangeBytes,
    this.error,
  });

  static const int wireTag = 0x0C;

  final int requestId;
  final Uint8List? rangeBytes;
  final String? error;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'request_id': requestId,
    if (rangeBytes != null) 'range_b64': base64Encode(rangeBytes!),
    if (error != null) 'error': error,
  };

  factory BackfillRangeResponseWire.fromJson(Map<String, Object?> json) {
    final reqId = _reqNonNegInt(
      json,
      'request_id',
      'BackfillRangeResponseWire',
    );
    Uint8List? rangeBytes;
    final rawRange = json['range_b64'];
    if (rawRange != null) {
      if (rawRange is! String) {
        throw const FormatException(
          'Invalid BackfillRangeResponseWire range_b64',
        );
      }
      rangeBytes = Uint8List.fromList(base64Decode(rawRange));
    }
    return BackfillRangeResponseWire(
      requestId: reqId,
      rangeBytes: rangeBytes,
      error: _optError(json, 'BackfillRangeResponseWire'),
    );
  }
}

/// D2 -> D1 completion notification so D1 can drop the staged backfill offer.
final class BackfillCompleteWire extends P2pWireMessage {
  const BackfillCompleteWire({
    required this.groupId,
    required this.blobHashHex,
  });

  static const int wireTag = 0x0D;

  final Uint8List groupId;
  final String blobHashHex;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'group_id_hex': encodeHex(groupId),
    'blob_hash_hex': blobHashHex,
  };

  factory BackfillCompleteWire.fromJson(Map<String, Object?> json) {
    return BackfillCompleteWire(
      groupId: _reqGroupId(json, 'BackfillCompleteWire'),
      blobHashHex: _reqBlobHashHex(json, 'BackfillCompleteWire'),
    );
  }
}

/// Authenticated device transport route announcement for a group member device.
final class DeviceRouteWire extends P2pWireMessage {
  const DeviceRouteWire({
    required this.groupId,
    required this.peerId,
    required this.addr,
    required this.authProofCbor,
  });

  static const int wireTag = 0x0E;
  static const int maxAuthProofBytes = 1024;

  final Uint8List groupId;
  final Uint8List peerId;
  final String addr;
  final Uint8List authProofCbor;

  @override
  int get tag => wireTag;

  @override
  Map<String, Object?> toJson() => {
    'group_id_hex': encodeHex(groupId),
    'peer_id_hex': encodeHex(peerId),
    'addr': addr,
    'auth_proof_b64': base64Encode(authProofCbor),
  };

  factory DeviceRouteWire.fromJson(Map<String, Object?> json) {
    final peerId = decodeHex(
      _reqString(json, 'peer_id_hex', allowEmpty: false),
    );
    if (peerId.length != 32) {
      throw const FormatException(
        'DeviceRouteWire peer_id_hex must be 32 bytes',
      );
    }
    final authProofCbor = _reqBase64(json, 'auth_proof_b64');
    if (authProofCbor.length > maxAuthProofBytes) {
      throw const FormatException(
        'DeviceRouteWire auth_proof_b64 exceeds 1024 bytes',
      );
    }
    return DeviceRouteWire(
      groupId: _reqGroupId(json, 'DeviceRouteWire'),
      peerId: peerId,
      addr: _reqString(json, 'addr', maxLen: maxWireOriginLength),
      authProofCbor: authProofCbor,
    );
  }
}
