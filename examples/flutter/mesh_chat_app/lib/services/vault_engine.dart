import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:mesh_chat_dart/mesh_chat_dart.dart';
import 'package:mesh_chat_p2p_dart/mesh_chat_p2p_dart.dart';
import 'package:path/path.dart' as p;

import '../core/formatters.dart';
import 'p2p_transport.dart';
import 'p2p_wire.dart';
import 'vault_protocol.dart';
import 'webdav_client.dart';

class _PendingReconnect {
  _PendingReconnect({
    required this.nonce,
    required this.origin,
    required this.expectedDevicePksHex,
    required this.completer,
  });

  final Uint8List nonce;
  final String origin;
  final Set<String> expectedDevicePksHex;
  final Completer<Uint8List> completer;
}

const String _reconnectKnockLabel = 'mesh-chat:reconnect-knock:v3';

Uint8List _reconnectKnockToken(ChatGroupHandle group, Uint8List nonce) => group
    .exportSecret(label: _reconnectKnockLabel, context: nonce, keyLength: 16);

class _PendingBootstrap {
  _PendingBootstrap({
    required this.nonce,
    required this.origin,
    required this.cardCbor,
    required this.expectedCard,
    required this.contactPersonaPk,
    required this.groupTitle,
    required this.isOneToOne,
    required this.completer,
  });

  final Uint8List nonce;
  final String origin;
  final Uint8List cardCbor;
  final ContactCard expectedCard;
  final Uint8List contactPersonaPk;
  final String groupTitle;
  final bool isOneToOne;
  final Completer<String> completer;
}

class _StoredGroupMeta {
  _StoredGroupMeta({
    required this.groupIdHex,
    required this.title,
    required this.isOneToOne,
    required this.memberPersonaPksHex,
    required List<String> peerDevicePksHex,
    required this.pendingMsgIdsHex,
    Map<String, String>? peerIdByPersonaHex,
    Map<String, List<String>>? peerIdsByPersonaHex,
    this.outgoingPageCount = 0,
    this.lastMsgIdHex,
    this.lastActivityMs,
    this.backfillOptIn = false,
    this.backfillHistoryFromEpoch = 0,
    this.joinEpoch = 0,
    this.isRestoredArchive = false,
  }) : peerDevicePksHex = List<String>.of(peerDevicePksHex),
       peerIdByPersonaHex = peerIdByPersonaHex ?? <String, String>{},
       peerIdsByPersonaHex = peerIdsByPersonaHex ?? <String, List<String>>{};

  final String groupIdHex;
  String title;
  final bool isOneToOne;
  final List<String> memberPersonaPksHex;
  final List<String> peerDevicePksHex;
  final List<String> pendingMsgIdsHex;
  final Map<String, String> peerIdByPersonaHex;
  final Map<String, List<String>> peerIdsByPersonaHex;
  int outgoingPageCount;
  String? lastMsgIdHex;
  int? lastActivityMs;
  bool backfillOptIn;
  int backfillHistoryFromEpoch;
  int joinEpoch;
  bool isRestoredArchive;

  Map<String, Object?> toJson() => {
    'group_id_hex': groupIdHex,
    'title': title,
    'is_one_to_one': isOneToOne,
    'member_persona_pks_hex': memberPersonaPksHex,
    'peer_device_pks_hex': peerDevicePksHex,
    'pending_msg_ids_hex': pendingMsgIdsHex,
    if (peerIdByPersonaHex.isNotEmpty)
      'peer_id_by_persona_hex': peerIdByPersonaHex,
    if (peerIdsByPersonaHex.isNotEmpty)
      'peer_ids_by_persona_hex': peerIdsByPersonaHex,
    'outgoing_page_count': outgoingPageCount,
    if (lastMsgIdHex != null) 'last_msg_id_hex': lastMsgIdHex,
    'last_activity_ms': lastActivityMs,
    if (backfillOptIn) 'backfill_opt_in': true,
    if (backfillHistoryFromEpoch != 0)
      'backfill_history_from_epoch': backfillHistoryFromEpoch,
    if (joinEpoch != 0) 'join_epoch': joinEpoch,
    if (isRestoredArchive) 'is_restored_archive': true,
  };

  factory _StoredGroupMeta.fromJson(Map<String, Object?> json) {
    final pendingRaw =
        (json['pending_msg_ids_hex'] ?? json['msg_ids_hex'])
            as List<Object?>? ??
        const [];
    final peerMapRaw = json['peer_id_by_persona_hex'];
    final peerMap = <String, String>{};
    if (peerMapRaw is Map<String, Object?>) {
      for (final e in peerMapRaw.entries) {
        if (e.value is String) {
          peerMap[e.key] = e.value! as String;
        }
      }
    }
    final peersMapRaw = json['peer_ids_by_persona_hex'];
    final peersMap = <String, List<String>>{};
    if (peersMapRaw is Map<String, Object?>) {
      for (final e in peersMapRaw.entries) {
        if (e.value is List<Object?>) {
          peersMap[e.key] = (e.value! as List<Object?>)
              .whereType<String>()
              .toList();
        }
      }
    }
    for (final e in peerMap.entries) {
      final list = peersMap.putIfAbsent(e.key, () => <String>[]);
      if (!list.contains(e.value)) {
        list.add(e.value);
      }
    }
    return _StoredGroupMeta(
      groupIdHex: json['group_id_hex'] as String,
      title: json['title'] as String,
      isOneToOne: json['is_one_to_one'] as bool? ?? false,
      memberPersonaPksHex: (json['member_persona_pks_hex'] as List<Object?>)
          .cast<String>(),
      peerDevicePksHex:
          (json['peer_device_pks_hex'] as List<Object?>? ?? const [])
              .cast<String>(),
      pendingMsgIdsHex: pendingRaw.cast<String>().toList(),
      peerIdByPersonaHex: peerMap,
      peerIdsByPersonaHex: peersMap,
      outgoingPageCount: (json['outgoing_page_count'] as num?)?.toInt() ?? 0,
      lastMsgIdHex: json['last_msg_id_hex'] as String?,
      lastActivityMs: (json['last_activity_ms'] as num?)?.toInt(),
      backfillOptIn: json['backfill_opt_in'] as bool? ?? false,
      backfillHistoryFromEpoch:
          (json['backfill_history_from_epoch'] as num?)?.toInt() ?? 0,
      joinEpoch: (json['join_epoch'] as num?)?.toInt() ?? 0,
      isRestoredArchive: json['is_restored_archive'] as bool? ?? false,
    );
  }
}

class _DeliveryRecord {
  _DeliveryRecord({
    required this.state,
    required this.timestampMs,
    this.groupIdHex,
    this.authorPersonaHex,
    this.errorDetail,
    this.deliveryIdHex,
    this.forwardedAtSecs,
    this.wireFrameChunks = 0,
    this.textChunks = 0,
    this.envelopeChunks = 0,
    this.isContentJson = false,
    List<String> pendingPeersHex = const [],
  }) : pendingPeersHex = List<String>.of(pendingPeersHex);

  DeliveryState state;
  int timestampMs;
  String? groupIdHex;
  String? authorPersonaHex;
  String? errorDetail;
  String? deliveryIdHex;
  int? forwardedAtSecs;
  int wireFrameChunks;
  int textChunks;
  int envelopeChunks;
  bool isContentJson;
  final List<String> pendingPeersHex;

  Map<String, Object?> toJson() => {
    'state': state.name,
    'timestamp_ms': timestampMs,
    if (groupIdHex != null) 'group_id_hex': groupIdHex,
    if (authorPersonaHex != null) 'author_persona_hex': authorPersonaHex,
    if (errorDetail != null) 'error_detail': errorDetail,
    if (deliveryIdHex != null) 'delivery_id_hex': deliveryIdHex,
    if (forwardedAtSecs != null) 'forwarded_at_secs': forwardedAtSecs,
    if (wireFrameChunks > 0) 'wire_frame_chunks': wireFrameChunks,
    if (textChunks > 0) 'text_chunks': textChunks,
    if (envelopeChunks > 0) 'envelope_chunks': envelopeChunks,
    if (isContentJson) 'is_content_json': true,
    if (pendingPeersHex.isNotEmpty) 'pending_peers_hex': pendingPeersHex,
  };

  factory _DeliveryRecord.fromJson(Map<String, Object?> json) {
    final stateName = json['state'] as String? ?? 'sentToPeer';
    final state = DeliveryState.values.firstWhere(
      (e) => e.name == stateName,
      orElse: () => DeliveryState.sentToPeer,
    );
    return _DeliveryRecord(
      state: state,
      timestampMs: (json['timestamp_ms'] as num?)?.toInt() ?? 0,
      groupIdHex: json['group_id_hex'] as String?,
      authorPersonaHex: json['author_persona_hex'] as String?,
      errorDetail: json['error_detail'] as String?,
      deliveryIdHex: json['delivery_id_hex'] as String?,
      forwardedAtSecs: (json['forwarded_at_secs'] as num?)?.toInt(),
      wireFrameChunks: (json['wire_frame_chunks'] as num?)?.toInt() ?? 0,
      textChunks: (json['text_chunks'] as num?)?.toInt() ?? 0,
      envelopeChunks: (json['envelope_chunks'] as num?)?.toInt() ?? 0,
      isContentJson: json['is_content_json'] as bool? ?? false,
      pendingPeersHex: (json['pending_peers_hex'] as List<Object?>? ?? const [])
          .cast<String>(),
    );
  }
}

/// Core vault & P2P state owner. Runs inside `VaultEngine`'s background isolate
/// in production, or directly in-process for deterministic tests.
///
/// All application metadata (display name, group titles/rosters, contact cards,
/// and outgoing delivery records) is persisted inside `ChatDevice`'s encrypted
/// `redb` vault using reserved `mc0:` key prefixes — never in plaintext files.
class VaultEngineCore {
  VaultEngineCore({
    this._transportFactory,
    AppTransportRegistry? transportRegistry,
    AppTransportMode initialTransportMode = AppTransportMode.lan,
  }) : _transportRegistry =
           transportRegistry ?? AppTransportRegistry.defaults(),
       _transportMode = initialTransportMode;

  static final Uint8List _appIndexKey = Uint8List.fromList(
    utf8.encode('mc0:app'),
  );
  static final Uint8List _webDavKey = Uint8List.fromList(
    utf8.encode('mc0:webdav'),
  );
  static const int _challengeWindowMs = 60 * 1000;
  static const int _maxChallengesPerWindow = 5;
  static const int _maxGlobalChallengesPerWindow = 30;
  static const int _welcomeWindowMs = 60 * 1000;
  static const int _unackedRetentionTtlSecs = 7 * 24 * 3600;
  static const int _maxIssuedKnockTokens = 64;
  static const int _maxPendingMsgIds = 64;
  static const int _wireChunkB64Len = 10000;
  static const int _maxBlobStoreBytes = 512 * 1024 * 1024;
  static const int _maxBlobRangeChunksPerRequest = 32;
  static const int _blobRateWindowMs = 10 * 1000;
  static const int _maxBlobRequestsPerWindow = 64;

  final AppP2pTransport Function(Uint8List p2pSeed)? _transportFactory;
  final AppTransportRegistry _transportRegistry;
  AppTransportMode _transportMode;
  Uint8List? _p2pSeed;
  String? _vaultDirPath;
  P2pCarrierCache? _carrierCache;
  final StreamController<VaultEvent> _eventsController =
      StreamController<VaultEvent>.broadcast();

  ChatDevice? _device;
  BackfillExporter? _backfillExporter;
  AppP2pTransport? _transport;
  StreamSubscription<P2pEvent>? _p2pSub;
  String _displayName = 'Me';
  int _nextDeviceIssuedSeq = 1;

  final Map<String, ChatGroupHandle> _groups = {};
  final Map<String, _StoredGroupMeta> _groupMeta = {};
  final Map<String, String> _contactCardB64ByPersona = {};
  final Map<String, _DeliveryRecord> _deliveryByMsgId = {};
  final Map<String, int> _issuedKnockTokens = {};
  final Map<String, ({String groupIdHex, int totalPlaintextBytes})>
  _blobMetaByHash = {};
  final Map<String, List<int>> _blobRequestTimestampsByPeer = {};
  final Map<String, List<int>> _groupFrameTimestampsByPeer = {};
  final List<({Uint8List fromPeerId, GroupFrameWire msg})>
  _deferredGroupFrames = [];
  static const int _maxDeferredGroupFrames = 64;
  final Map<int, ({String expectedPeerHex, Completer<Uint8List> completer})>
  _pendingBlobRequests = {};
  int _nextBlobReqId = 1;
  final Map<int, ({String expectedPeerHex, Completer<Uint8List> completer})>
  _pendingBackfillOffers = {};
  final Map<int, ({String expectedPeerHex, Completer<Uint8List> completer})>
  _pendingBackfillRanges = {};
  int _nextBackfillReqId = 1;
  final Map<String, String> _peerAddrByPeerId = {};
  final Map<
    String,
    List<({String fromHex, int expiresAtSecs, DeviceRouteWire msg})>
  >
  _pendingDeviceRoutes = {};
  final Map<String, Map<String, ({int expiresAtSecs, DeviceRouteWire msg})>>
  _verifiedDeviceRoutes = {};
  final Map<String, List<String>> _discoveredAddrsByPeer = {};
  final Set<String> _connectedPeers = {};
  static const int _maxPeerIdsPerPersona = 8;

  final Map<String, _PendingBootstrap> _pendingBootstraps = {};
  final Map<String, _PendingReconnect> _pendingReconnects = {};
  final Map<String, List<int>> _challengeTimestampsByPeer = {};
  final List<int> _globalChallengeTimestamps = [];
  final Map<String, int> _solicitedWelcomePeers = {};

  Future<void> _mutationQueue = Future<void>.value();
  Future<void> _transportSwitchQueue = Future<void>.value();
  int _transportEpoch = 0;
  AppTransportStatus _transportStatus = AppTransportStatus.starting;
  String? _transportError;
  bool _disposed = false;

  Stream<VaultEvent> get events => _eventsController.stream;

  void _emit(VaultEvent event) {
    if (!_disposed && !_eventsController.isClosed) {
      _eventsController.add(event);
    }
  }

  Future<T> _serialized<T>(Future<T> Function() op) {
    final completer = Completer<T>();
    _mutationQueue = _mutationQueue.then((_) async {
      try {
        completer.complete(await op());
      } catch (e, st) {
        completer.completeError(e, st);
      }
    });
    return completer.future;
  }

  Future<T> _serializedSwitch<T>(Future<T> Function() op) {
    final completer = Completer<T>();
    _transportSwitchQueue = _transportSwitchQueue.then((_) async {
      try {
        completer.complete(await op());
      } catch (e, st) {
        completer.completeError(e, st);
      }
    });
    return completer.future;
  }

  static Uint8List _prefixedKey(String prefix, Uint8List rawId) {
    final pBytes = utf8.encode(prefix);
    final out = Uint8List(pBytes.length + rawId.length);
    out.setRange(0, pBytes.length, pBytes);
    out.setRange(pBytes.length, out.length, rawId);
    return out;
  }

  void _pruneIssuedKnockTokens(int nowSecs) {
    _issuedKnockTokens.removeWhere((_, exp) => exp < nowSecs);
    while (_issuedKnockTokens.length > _maxIssuedKnockTokens) {
      _issuedKnockTokens.remove(_issuedKnockTokens.keys.first);
    }
  }

  void _saveAppIndex(ChatDevice device) {
    final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    _pruneIssuedKnockTokens(nowSecs);
    final payload = jsonEncode({
      'display_name': _displayName,
      'transport_mode': _transportMode.name,
      'next_device_issued_seq': _nextDeviceIssuedSeq,
      'group_ids': _groupMeta.keys.toList(),
      'card_personas': _contactCardB64ByPersona.keys.toList(),
      'issued_knock_tokens': _issuedKnockTokens,
    });
    device.saveDraft(groupId: _appIndexKey, text: payload);
  }

  void _saveGroupMeta(ChatDevice device, _StoredGroupMeta meta) {
    while (meta.pendingMsgIdsHex.length > _maxPendingMsgIds) {
      final evicted = meta.pendingMsgIdsHex.removeAt(0);
      _clearWireFrameChunks(device, evicted);
    }
    final key = _prefixedKey('mc0:grp:', decodeHex(meta.groupIdHex));
    device.saveDraft(groupId: key, text: jsonEncode(meta.toJson()));
  }

  void _saveContactCard(ChatDevice device, String personaHex, String cardB64) {
    final key = _prefixedKey('mc0:crd:', decodeHex(personaHex));
    device.saveDraft(groupId: key, text: cardB64);
  }

  void _saveDeliveryRecord(
    ChatDevice device,
    String msgIdHex,
    _DeliveryRecord rec,
  ) {
    final key = _prefixedKey('mc0:msg:', decodeHex(msgIdHex));
    final jsonMap = rec.toJson();
    final err = jsonMap['error_detail'];
    if (err is String && err.length > 512) {
      jsonMap['error_detail'] = err.substring(0, 512);
    }
    device.saveDraft(groupId: key, text: jsonEncode(jsonMap));
  }

  _DeliveryRecord? _loadDeliveryRecord(ChatDevice device, String msgIdHex) {
    final cached = _deliveryByMsgId[msgIdHex];
    if (cached != null) return cached;
    final msgRaw = device.loadDraft(
      groupId: _prefixedKey('mc0:msg:', decodeHex(msgIdHex)),
    );
    if (msgRaw == null) return null;
    final msgJson = jsonDecode(msgRaw);
    if (msgJson is! Map<String, Object?>) return null;
    final rec = _DeliveryRecord.fromJson(msgJson);
    _deliveryByMsgId[msgIdHex] = rec;
    return rec;
  }

  Uint8List _wireChunkKey(String msgIdHex, int chunkIndex) {
    return _prefixedKey('mc0:frm:$chunkIndex:', decodeHex(msgIdHex));
  }

  Uint8List _textChunkKey(String msgIdHex, int chunkIndex) {
    return _prefixedKey('mc0:txt:$chunkIndex:', decodeHex(msgIdHex));
  }

  Uint8List _envelopeChunkKey(String msgIdHex, int chunkIndex) {
    return _prefixedKey('mc0:env:$chunkIndex:', decodeHex(msgIdHex));
  }

  int _saveBase64Chunks(
    ChatDevice device,
    Uint8List Function(int chunkIndex) keyForChunk,
    Uint8List rawBytes,
  ) {
    final b64 = base64Encode(rawBytes);
    var chunkCount = 0;
    for (var offset = 0; offset < b64.length; offset += _wireChunkB64Len) {
      final end = (offset + _wireChunkB64Len < b64.length)
          ? offset + _wireChunkB64Len
          : b64.length;
      device.saveDraft(
        groupId: keyForChunk(chunkCount),
        text: b64.substring(offset, end),
      );
      chunkCount++;
    }
    return chunkCount;
  }

  Uint8List? _loadBase64Chunks(
    ChatDevice device,
    Uint8List Function(int chunkIndex) keyForChunk,
    int chunkCount,
  ) {
    if (chunkCount <= 0) return null;
    final buf = StringBuffer();
    for (var i = 0; i < chunkCount; i++) {
      final part = device.loadDraft(groupId: keyForChunk(i));
      if (part == null) return null;
      buf.write(part);
    }
    return Uint8List.fromList(base64Decode(buf.toString()));
  }

  int _saveEnvelopeChunks(
    ChatDevice device,
    String msgIdHex,
    ChatEnvelope envelope,
  ) {
    final jsonBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(envelope.toJson())),
    );
    return _saveBase64Chunks(
      device,
      (i) => _envelopeChunkKey(msgIdHex, i),
      jsonBytes,
    );
  }

  ChatEnvelope? _loadEnvelopeChunks(
    ChatDevice device,
    String msgIdHex,
    int chunkCount,
  ) {
    final bytes = _loadBase64Chunks(
      device,
      (i) => _envelopeChunkKey(msgIdHex, i),
      chunkCount,
    );
    if (bytes == null) return null;
    try {
      return ChatEnvelope.fromJson(
        jsonDecode(utf8.decode(bytes)) as Map<String, Object?>,
      );
    } catch (_) {
      return null;
    }
  }

  void _saveRestoredEnvelope(
    ChatDevice device,
    Uint8List groupId,
    int index,
    ChatEnvelope envelope,
  ) {
    final jsonBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(envelope.toJson())),
    );
    final count = _saveBase64Chunks(
      device,
      (c) => _prefixedKey('mc0:rst:$index:$c:', groupId),
      jsonBytes,
    );
    device.saveDraft(
      groupId: _prefixedKey('mc0:rstc:$index:', groupId),
      text: '$count',
    );
  }

  List<ChatEnvelope> _loadRestoredEnvelopes(
    ChatDevice device,
    Uint8List groupId,
  ) {
    final countStr = device.loadDraft(
      groupId: _prefixedKey('mc0:rstcnt:', groupId),
    );
    final total = int.tryParse(countStr ?? '') ?? 0;
    final out = <ChatEnvelope>[];
    for (var i = 0; i < total; i++) {
      final chunkCountStr = device.loadDraft(
        groupId: _prefixedKey('mc0:rstc:$i:', groupId),
      );
      if (chunkCountStr != null) {
        final chunkCount = int.tryParse(chunkCountStr) ?? 0;
        final bytes = _loadBase64Chunks(
          device,
          (c) => _prefixedKey('mc0:rst:$i:$c:', groupId),
          chunkCount,
        );
        if (bytes != null) {
          try {
            out.add(
              ChatEnvelope.fromJson(
                jsonDecode(utf8.decode(bytes)) as Map<String, Object?>,
              ),
            );
          } catch (_) {}
        }
        continue;
      }
      // Backward compatibility for unchunked single-draft restored envelopes.
      final legacyRaw = device.loadDraft(
        groupId: _prefixedKey('mc0:rst:$i:', groupId),
      );
      if (legacyRaw == null) continue;
      try {
        out.add(
          ChatEnvelope.fromJson(jsonDecode(legacyRaw) as Map<String, Object?>),
        );
      } catch (_) {}
    }
    return out;
  }

  Uint8List _outgoingPageKey(String groupIdHex, int pageIndex) {
    return _prefixedKey('mc0:pg:$pageIndex:', decodeHex(groupIdHex));
  }

  static const int _outgoingPageCapacity = 100;

  int _saveTextChunks(ChatDevice device, String msgIdHex, String text) {
    final b64 = base64Encode(utf8.encode(text));
    var chunkCount = 0;
    for (var offset = 0; offset < b64.length; offset += _wireChunkB64Len) {
      final end = (offset + _wireChunkB64Len < b64.length)
          ? offset + _wireChunkB64Len
          : b64.length;
      device.saveDraft(
        groupId: _textChunkKey(msgIdHex, chunkCount),
        text: b64.substring(offset, end),
      );
      chunkCount++;
    }
    return chunkCount;
  }

  String? _loadTextChunks(ChatDevice device, String msgIdHex, int chunkCount) {
    if (chunkCount <= 0) return '';
    final buf = StringBuffer();
    for (var i = 0; i < chunkCount; i++) {
      final part = device.loadDraft(groupId: _textChunkKey(msgIdHex, i));
      if (part == null) return null;
      buf.write(part);
    }
    return utf8.decode(base64Decode(buf.toString()));
  }

  void _appendOutgoingMsgId(
    ChatDevice device,
    _StoredGroupMeta meta,
    String msgIdHex,
  ) {
    if (meta.outgoingPageCount == 0) {
      meta.outgoingPageCount = 1;
      device.saveDraft(
        groupId: _outgoingPageKey(meta.groupIdHex, 0),
        text: jsonEncode([msgIdHex]),
      );
      return;
    }
    final lastPageIdx = meta.outgoingPageCount - 1;
    final raw = device.loadDraft(
      groupId: _outgoingPageKey(meta.groupIdHex, lastPageIdx),
    );
    final page = raw == null
        ? <String>[]
        : (jsonDecode(raw) as List<Object?>).cast<String>().toList();
    if (page.contains(msgIdHex)) return;
    if (page.length < _outgoingPageCapacity) {
      page.add(msgIdHex);
      device.saveDraft(
        groupId: _outgoingPageKey(meta.groupIdHex, lastPageIdx),
        text: jsonEncode(page),
      );
    } else {
      final nextIdx = meta.outgoingPageCount;
      meta.outgoingPageCount = nextIdx + 1;
      device.saveDraft(
        groupId: _outgoingPageKey(meta.groupIdHex, nextIdx),
        text: jsonEncode([msgIdHex]),
      );
    }
  }

  List<String> _loadOutgoingMsgIds(ChatDevice device, _StoredGroupMeta meta) {
    final ids = <String>[];
    for (var i = 0; i < meta.outgoingPageCount; i++) {
      final raw = device.loadDraft(
        groupId: _outgoingPageKey(meta.groupIdHex, i),
      );
      if (raw == null) continue;
      final page = (jsonDecode(raw) as List<Object?>).cast<String>();
      ids.addAll(page);
    }
    return ids;
  }

  int _saveWireFrameChunks(
    ChatDevice device,
    String msgIdHex,
    Uint8List wireFrame,
  ) {
    final b64 = base64Encode(wireFrame);
    var chunkCount = 0;
    for (var offset = 0; offset < b64.length; offset += _wireChunkB64Len) {
      final end = (offset + _wireChunkB64Len < b64.length)
          ? offset + _wireChunkB64Len
          : b64.length;
      device.saveDraft(
        groupId: _wireChunkKey(msgIdHex, chunkCount),
        text: b64.substring(offset, end),
      );
      chunkCount++;
    }
    return chunkCount;
  }

  Uint8List? _loadWireFrameChunks(
    ChatDevice device,
    String msgIdHex,
    int chunkCount,
  ) {
    if (chunkCount <= 0) return null;
    final buf = StringBuffer();
    for (var i = 0; i < chunkCount; i++) {
      final part = device.loadDraft(groupId: _wireChunkKey(msgIdHex, i));
      if (part == null) return null;
      buf.write(part);
    }
    return Uint8List.fromList(base64Decode(buf.toString()));
  }

  void _clearWireFrameChunks(ChatDevice device, String msgIdHex) {
    final rec = _deliveryByMsgId[msgIdHex];
    final count = rec?.wireFrameChunks ?? 0;
    for (var i = 0; i < count; i++) {
      device.clearDraft(groupId: _wireChunkKey(msgIdHex, i));
    }
    if (rec != null) {
      rec.wireFrameChunks = 0;
    }
  }

  void _addPendingMsgId(_StoredGroupMeta meta, String msgIdHex) {
    if (!meta.pendingMsgIdsHex.contains(msgIdHex)) {
      meta.pendingMsgIdsHex.add(msgIdHex);
    }
  }

  void _removePendingMsgId(
    ChatDevice device,
    _StoredGroupMeta meta,
    String msgIdHex,
  ) {
    _clearWireFrameChunks(device, msgIdHex);
    if (meta.pendingMsgIdsHex.remove(msgIdHex)) {
      _saveGroupMeta(device, meta);
    }
  }

  void _loadVaultMeta(ChatDevice device) {
    final indexStr = device.loadDraft(groupId: _appIndexKey);
    if (indexStr == null) return;
    final decoded = jsonDecode(indexStr);
    if (decoded is! Map<String, Object?>) return;
    _displayName = decoded['display_name'] as String? ?? _displayName;
    final storedSeq = decoded['next_device_issued_seq'];
    if (storedSeq is num && storedSeq.toInt() >= 1) {
      _nextDeviceIssuedSeq = storedSeq.toInt();
    }
    final storedMode = decoded['transport_mode'] as String?;
    if (storedMode != null && _transportFactory == null) {
      final parsed = AppTransportMode.values
          .where((m) => m.name == storedMode)
          .firstOrNull;
      if (parsed != null) {
        _transportMode = parsed;
      }
    }

    _issuedKnockTokens.clear();
    final tokensRaw = decoded['issued_knock_tokens'];
    if (tokensRaw is Map<String, Object?>) {
      for (final entry in tokensRaw.entries) {
        if (entry.value is num) {
          _issuedKnockTokens[entry.key] = (entry.value as num).toInt();
        }
      }
      _pruneIssuedKnockTokens(DateTime.now().millisecondsSinceEpoch ~/ 1000);
    }

    _groupMeta.clear();
    _deliveryByMsgId.clear();
    final groupIds = (decoded['group_ids'] as List<Object?>? ?? const [])
        .cast<String>();
    for (final gidHex in groupIds) {
      final raw = device.loadDraft(
        groupId: _prefixedKey('mc0:grp:', decodeHex(gidHex)),
      );
      if (raw == null) continue;
      final metaJson = jsonDecode(raw);
      if (metaJson is! Map<String, Object?>) continue;
      final meta = _StoredGroupMeta.fromJson(metaJson);
      _groupMeta[meta.groupIdHex] = meta;
      for (final msgIdHex in meta.pendingMsgIdsHex) {
        _loadDeliveryRecord(device, msgIdHex);
      }
    }

    _contactCardB64ByPersona.clear();
    final cardPersonas =
        (decoded['card_personas'] as List<Object?>? ?? const []).cast<String>();
    for (final pHex in cardPersonas) {
      final cardB64 = device.loadDraft(
        groupId: _prefixedKey('mc0:crd:', decodeHex(pHex)),
      );
      if (cardB64 != null) {
        _contactCardB64ByPersona[pHex] = cardB64;
      }
    }
  }

  T _guardDevice<T>(T Function(ChatDevice device) fn) {
    final device = _device;
    if (device == null) {
      throw const DisposedException('Vault is not open');
    }
    try {
      return fn(device);
    } on PoisonedHandleException catch (e) {
      _emit(DeviceRestartRequiredEvent(e.toString()));
      rethrow;
    } on NativePanicException catch (e) {
      _emit(DeviceRestartRequiredEvent(e.toString()));
      rethrow;
    } on DisposedException catch (e) {
      _emit(DeviceRestartRequiredEvent(e.toString()));
      rethrow;
    }
  }

  T _guardGroup<T>(String groupIdHex, T Function(ChatGroupHandle group) fn) {
    final group = _groups[groupIdHex];
    if (group == null) {
      throw InvalidArgumentsException('Unknown group: $groupIdHex');
    }
    try {
      return fn(group);
    } on PoisonedHandleException {
      _reloadGroupHandle(groupIdHex);
      rethrow;
    } on NativePanicException {
      _reloadGroupHandle(groupIdHex);
      rethrow;
    } on DisposedException {
      _reloadGroupHandle(groupIdHex);
      rethrow;
    }
  }

  void _reloadGroupHandle(String groupIdHex) {
    _emit(GroupHandleReloadRequiredEvent(groupIdHex));
    final device = _device;
    final meta = _groupMeta[groupIdHex];
    if (device == null || meta == null) return;
    try {
      _groups.remove(groupIdHex)?.dispose();
      final reloaded = ChatGroupHandle.load(
        device: device,
        groupId: decodeHex(groupIdHex),
        isOneToOne: meta.isOneToOne,
      );
      _groups[groupIdHex] = reloaded;
    } catch (_) {
      // Surface reload failure to UI via GroupHandleReloadRequiredEvent.
    }
  }

  Future<VaultIdentityInfo> openOrCreate({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
    required Uint8List personaSeed,
    required Uint8List p2pSeed,
    required String displayName,
  }) {
    return _serialized(() async {
      final masterCopy = Uint8List.fromList(masterKey);
      final seedCopy = Uint8List.fromList(personaSeed);
      final p2pCopy = Uint8List.fromList(p2pSeed);
      try {
        _displayName = displayName.trim().isEmpty ? 'Me' : displayName.trim();
        _vaultDirPath = p.dirname(dbPath);
        _transportRegistry.setDataDir(_vaultDirPath!);
        final device = ChatDevice.openOrCreate(
          dbPath: dbPath,
          anchorPath: anchorPath,
          masterKey: masterCopy,
          personaSeed: seedCopy,
        );
        _device = device;
        _carrierCache ??= P2pCarrierCache.create();
        _saveAppIndex(device);
        await _startTransport(p2pCopy);
        final info = identityInfo();
        _emit(VaultReadyEvent(info));
        return info;
      } finally {
        zeroizeBytes(masterCopy);
        zeroizeBytes(seedCopy);
        zeroizeBytes(p2pCopy);
      }
    });
  }

  Future<VaultIdentityInfo> openExisting({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
    required Uint8List p2pSeed,
    int? minCommitSeq,
  }) {
    return _serialized(() async {
      final masterCopy = Uint8List.fromList(masterKey);
      final p2pCopy = Uint8List.fromList(p2pSeed);
      try {
        _vaultDirPath = p.dirname(dbPath);
        _transportRegistry.setDataDir(_vaultDirPath!);
        final device = ChatDevice.openExisting(
          dbPath: dbPath,
          anchorPath: anchorPath,
          masterKey: masterCopy,
        );
        final dbSeq = device.commitSeq;
        if (minCommitSeq != null && dbSeq < minCommitSeq) {
          device.dispose();
          throw StorageException(
            'Vault rollback detected (db commit_seq $dbSeq < keystore anchor $minCommitSeq)',
          );
        }
        _device = device;
        _carrierCache ??= P2pCarrierCache.create();
        _loadVaultMeta(device);

        // Run lifecycle-independent startup recovery hooks.
        device.resumeOutbox();
        device.unroutedOutboxFrames();
        _retireExpiredUnackedRecords(device);

        for (final meta in _groupMeta.values) {
          try {
            _groups[meta.groupIdHex] = ChatGroupHandle.load(
              device: device,
              groupId: decodeHex(meta.groupIdHex),
              isOneToOne: meta.isOneToOne,
            );
          } catch (_) {
            _emit(GroupHandleReloadRequiredEvent(meta.groupIdHex));
          }
        }

        await _startTransport(p2pCopy);
        await _flushPendingReceipts();
        final info = identityInfo();
        _emit(VaultReadyEvent(info));
        return info;
      } finally {
        zeroizeBytes(masterCopy);
        zeroizeBytes(p2pCopy);
      }
    });
  }

  Future<void> _startTransport(Uint8List p2pSeed) async {
    final epoch = ++_transportEpoch;
    await _p2pSub?.cancel();
    await _transport?.dispose();
    if (_p2pSeed != null) {
      zeroizeBytes(_p2pSeed!);
    }
    _p2pSeed = Uint8List.fromList(p2pSeed);
    _discoveredAddrsByPeer.clear();
    _connectedPeers.clear();
    if (_transportFactory == null &&
        !_transportRegistry.isAvailable(_transportMode)) {
      _transport = null;
      _transportStatus = AppTransportStatus.failed;
      _transportError =
          '${_transportMode.name.toUpperCase()} transport is not supported on this platform. Switch to an available transport in Settings.';
      return;
    }
    final transport = _transportFactory != null
        ? _transportFactory(_p2pSeed!)
        : _transportRegistry.create(_transportMode, _p2pSeed!);
    _transport = transport;
    if (_transportMode == AppTransportMode.tor) {
      // Keep vault opening offline-first: Arti bootstrap can take up to 120s
      // or fail without network; run it in the background and fail closed.
      _transportStatus = AppTransportStatus.starting;
      _transportError = null;
      unawaited(_startTorTransportInBackground(transport, epoch));
      return;
    }
    _p2pSub = transport.events.listen(_handleP2pEvent);
    await transport.start();
    _transportStatus = AppTransportStatus.ready;
    _transportError = null;
    _syncAllGroupCommitPeers();
  }

  Future<void> _startTorTransportInBackground(
    AppP2pTransport transport,
    int epoch,
  ) async {
    try {
      await transport.start();
    } catch (e) {
      await _serialized(() async {
        await transport.dispose();
        if (_disposed || _transportEpoch != epoch) return;
        // Fail closed: never silently fall back to LAN when the user selected
        // Tor, so an identity associated with an onion service is not advertised
        // on the local network without explicit user action.
        _p2pSub = null;
        _transport = null;
        _transportStatus = AppTransportStatus.failed;
        _transportError = _sanitizeTransportError(e);
        final info = identityInfo();
        _emit(VaultReadyEvent(info));
        _emit(const PeersUpdatedEvent());
      });
      return;
    }

    await _serialized(() async {
      if (_disposed || _transportEpoch != epoch) {
        await transport.dispose();
        return;
      }
      _p2pSub = transport.events.listen(_handleP2pEvent);
      _transportStatus = AppTransportStatus.ready;
      _transportError = null;
      _syncAllGroupCommitPeers();
      final info = identityInfo();
      _emit(VaultReadyEvent(info));
      _emit(const PeersUpdatedEvent());
    });
  }

  static final RegExp _pathOrUrlPattern = RegExp(
    r'https?://[^\s<>"\)\]]+|(?:[A-Za-z]:\\(?:[^\s\\/:*?"<>|\r\n]+(?: [^\s\\/:*?"<>|\r\n]+)*\\)*[^\s\\/:*?"<>|\r\n]+)|(?:(?:/[^\s/:;,)\]]+(?: [^\s/:;,)\]]+(?=/))*){2,}|~/[^\s:;,)\]]+)',
  );

  static String _sanitizeTransportError(Object error) {
    return error.toString().replaceAllMapped(_pathOrUrlPattern, (m) {
      final text = m.group(0)!;
      if (text.startsWith('http://') || text.startsWith('https://')) {
        return text;
      }
      return '<path>';
    });
  }

  Future<VaultIdentityInfo> switchTransportMode(AppTransportMode mode) {
    return _serializedSwitch(() async {
      final prepared = await _serialized(() async {
        if (_transportFactory == null &&
            !_transportRegistry.isAvailable(mode)) {
          throw UnsupportedError(
            'Transport mode ${mode.name} is not registered',
          );
        }
        if (mode == _transportMode && _transport != null) {
          return (alreadyActive: identityInfo(), transport: null, epoch: 0);
        }
        final seed = _p2pSeed;
        if (seed == null) {
          throw const DisposedException('Vault transport is not initialized');
        }
        final seedCopy = Uint8List.fromList(seed);
        final newTransport = _transportFactory != null
            ? _transportFactory(seedCopy)
            : _transportRegistry.create(mode, seedCopy);
        zeroizeBytes(seedCopy);
        return (
          alreadyActive: null,
          transport: newTransport,
          epoch: _transportEpoch,
        );
      });

      if (prepared.alreadyActive != null) {
        return prepared.alreadyActive!;
      }
      final newTransport = prepared.transport!;
      try {
        await newTransport.start();
      } catch (_) {
        await newTransport.dispose();
        rethrow;
      }

      return _serialized(() async {
        if (_disposed || _transportEpoch != prepared.epoch) {
          await newTransport.dispose();
          throw const DisposedException('Transport switch superseded');
        }
        _transportEpoch++;
        await _p2pSub?.cancel();
        await _transport?.dispose();
        _discoveredAddrsByPeer.clear();
        _connectedPeers.clear();
        _transport = newTransport;
        _p2pSub = newTransport.events.listen(_handleP2pEvent);
        _transportMode = mode;
        _transportStatus = AppTransportStatus.ready;
        _transportError = null;
        _guardDevice(_saveAppIndex);
        _syncAllGroupCommitPeers();

        final info = identityInfo();
        _emit(VaultReadyEvent(info));
        _emit(const PeersUpdatedEvent());
        return info;
      });
    });
  }

  void _syncGroupCommitPeers(String groupIdHex) {
    final transport = _transport;
    final meta = _groupMeta[groupIdHex];
    if (transport == null || meta == null) return;
    transport.setGroupCommitPeers(
      groupId: decodeHex(groupIdHex),
      peerIds: meta.peerDevicePksHex.map(decodeHex).toList(),
    );
  }

  void _syncAllGroupCommitPeers() {
    for (final gidHex in _groupMeta.keys) {
      _syncGroupCommitPeers(gidHex);
    }
  }

  void _retireExpiredUnackedRecords(ChatDevice device) {
    final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    for (final entry in _deliveryByMsgId.entries) {
      final rec = entry.value;
      if (rec.state == DeliveryState.waitingForPeer &&
          rec.forwardedAtSecs != null &&
          nowSecs - rec.forwardedAtSecs! >= _unackedRetentionTtlSecs) {
        rec.state = DeliveryState.sentUnacknowledged;
        rec.errorDetail = null;
        _clearWireFrameChunks(device, entry.key);
        _saveDeliveryRecord(device, entry.key, rec);
        final meta = rec.groupIdHex == null
            ? null
            : _groupMeta[rec.groupIdHex!];
        if (meta != null) {
          _removePendingMsgId(device, meta, entry.key);
        }
      }
    }
  }

  VaultIdentityInfo identityInfo() {
    return _guardDevice((device) {
      final transport = _transport;
      return VaultIdentityInfo(
        personaPk: device.personaPk,
        deviceMlsPk: device.deviceMlsPk,
        displayName: _displayName,
        p2pPeerId: transport?.peerId ?? Uint8List(32),
        p2pLocalAddr: transport?.localAddr ?? '',
        transportMode: transport?.mode ?? _transportMode,
        endpointIdLabel: transport?.endpointIdLabel ?? '',
        transportStatus: _transportStatus,
        transportError: _transportError,
      );
    });
  }

  void _handleP2pEvent(P2pEvent event) {
    switch (event) {
      case PeerDiscoveredEvent():
        final hex = encodeHex(event.peerId);
        _discoveredAddrsByPeer[hex] = List<String>.unmodifiable(event.addrs);
        _emit(const PeersUpdatedEvent());
      case PeerConnectedEvent():
        final hex = encodeHex(event.peerId);
        _connectedPeers.add(hex);
        _emit(const PeersUpdatedEvent());
        unawaited(
          _serialized(() async {
            await _flushPendingReceipts();
            await _flushPendingOutboxForPeer(hex);
          }),
        );
      case PeerDisconnectedEvent():
        final hex = encodeHex(event.peerId);
        _connectedPeers.remove(hex);
        _emit(const PeersUpdatedEvent());
      case FrameReceivedEvent():
        unawaited(_processIncomingFrame(event));
    }
  }

  Future<void> _processIncomingFrame(FrameReceivedEvent event) async {
    try {
      final msg = P2pWireMessage.decode(event.frame);
      if (msg is BlobRangeRequestWire) {
        await _handleBlobRangeRequest(event.from, msg);
        return;
      }
      if (msg is BackfillOfferWire) {
        final fromHex = encodeHex(event.from);
        final pending = _pendingBackfillOffers[msg.requestId];
        if (pending != null &&
            pending.expectedPeerHex == fromHex &&
            !pending.completer.isCompleted) {
          _pendingBackfillOffers.remove(msg.requestId);
          if (msg.error != null) {
            pending.completer.completeError(ProtocolP2pException(msg.error!));
          } else if (msg.offerBytes != null) {
            pending.completer.complete(msg.offerBytes!);
          } else {
            pending.completer.completeError(
              const ProtocolP2pException('Empty backfill offer response'),
            );
          }
        }
        return;
      }
      if (msg is BackfillRangeResponseWire) {
        final fromHex = encodeHex(event.from);
        final pending = _pendingBackfillRanges[msg.requestId];
        if (pending != null &&
            pending.expectedPeerHex == fromHex &&
            !pending.completer.isCompleted) {
          _pendingBackfillRanges.remove(msg.requestId);
          if (msg.error != null) {
            pending.completer.completeError(ProtocolP2pException(msg.error!));
          } else if (msg.rangeBytes != null) {
            pending.completer.complete(msg.rangeBytes!);
          } else {
            pending.completer.completeError(
              const ProtocolP2pException('Empty backfill range response'),
            );
          }
        }
        return;
      }
      await _serialized(() async {
        switch (msg) {
          case AuthChallengeWire():
            await _handleAuthChallenge(event.from, msg);
          case AuthResponseWire():
            await _handleAuthResponse(event.from, msg);
          case AuthRejectWire():
            final peerHex = encodeHex(event.from);
            final pending = _pendingBootstraps.remove(peerHex);
            if (pending != null && !pending.completer.isCompleted) {
              pending.completer.completeError(
                AuthProofRejectedException(msg.reason),
              );
            }
            final pendingReconnect = _pendingReconnects.remove(peerHex);
            if (pendingReconnect != null &&
                !pendingReconnect.completer.isCompleted) {
              pendingReconnect.completer.completeError(
                AuthProofRejectedException(msg.reason),
              );
            }
            if (pending != null || pendingReconnect != null) {
              _emit(BootstrapFailedEvent(msg.reason));
            }
          case WelcomeWire():
            await _handleWelcome(event.from, msg);
          case GroupFrameWire():
            await _handleGroupFrame(event.from, msg);
          case PresenceWire():
            _handlePresence(event.from, msg);
          case BlobRangeRequestWire():
            break;
          case BlobRangeResponseWire():
            final fromHex = encodeHex(event.from);
            final pending = _pendingBlobRequests[msg.requestId];
            if (pending != null &&
                pending.expectedPeerHex == fromHex &&
                !pending.completer.isCompleted) {
              _pendingBlobRequests.remove(msg.requestId);
              if (msg.error != null) {
                pending.completer.completeError(
                  ProtocolP2pException(msg.error!),
                );
              } else if (msg.rangeBytes != null) {
                pending.completer.complete(msg.rangeBytes!);
              } else {
                pending.completer.completeError(
                  const ProtocolP2pException('Empty blob range response'),
                );
              }
            }
          case BackfillRequestWire():
            await _handleBackfillRequest(event.from, msg);
          case BackfillRangeRequestWire():
            await _handleBackfillRangeRequest(event.from, msg);
          case BackfillCompleteWire():
            _handleBackfillComplete(event.from, msg);
          case DeviceRouteWire():
            _handleDeviceRoute(event.from, msg);
          case BackfillOfferWire():
          case BackfillRangeResponseWire():
            break;
        }
      });
    } catch (_) {
      // Silently drop malformed unsolicited frames after returning credits.
    } finally {
      _transport?.grantCredits(
        generation: event.generation,
        frames: 1,
        bytes: event.frame.length,
      );
    }
  }

  bool _checkAndRecordPeerRateLimit(
    Map<String, List<int>> map,
    String peerHex,
    int nowMs, {
    required int windowMs,
    required int maxPerPeer,
    int maxPeers = 256,
  }) {
    final staleKeys = <String>[];
    map.forEach((k, list) {
      list.removeWhere((ts) => nowMs - ts > windowMs);
      if (list.isEmpty) {
        staleKeys.add(k);
      }
    });
    for (final k in staleKeys) {
      map.remove(k);
    }
    if (!map.containsKey(peerHex) && map.length >= maxPeers) {
      return false;
    }
    final history = map.putIfAbsent(peerHex, () => <int>[]);
    if (history.length >= maxPerPeer) {
      return false;
    }
    history.add(nowMs);
    return true;
  }

  Future<void> _handleAuthChallenge(
    Uint8List fromPeerId,
    AuthChallengeWire challenge,
  ) async {
    final transport = _transport;
    if (transport == null) return;

    final nowMs = DateTime.now().millisecondsSinceEpoch;
    _globalChallengeTimestamps.removeWhere(
      (ts) => nowMs - ts > _challengeWindowMs,
    );
    if (_globalChallengeTimestamps.length >= _maxGlobalChallengesPerWindow) {
      return;
    }
    _globalChallengeTimestamps.add(nowMs);
    final fromHex = encodeHex(fromPeerId);
    if (!_checkAndRecordPeerRateLimit(
      _challengeTimestampsByPeer,
      fromHex,
      nowMs,
      windowMs: _challengeWindowMs,
      maxPerPeer: _maxChallengesPerWindow,
    )) {
      return;
    }

    final nowSecs = nowMs ~/ 1000;
    _pruneIssuedKnockTokens(nowSecs);
    final token = challenge.knockToken;
    final tokenHex = token == null ? null : encodeHex(token);
    final tokenExpiry = tokenHex == null ? null : _issuedKnockTokens[tokenHex];
    final isInviteMatch = tokenExpiry != null && tokenExpiry >= nowSecs;
    var isReconnectMatch = false;
    if (!isInviteMatch && token != null && token.length == 16) {
      for (final entry in _groupMeta.entries) {
        if (entry.value.isRestoredArchive) continue;
        final group = _groups[entry.key];
        if (group == null) continue;
        try {
          final expected = _reconnectKnockToken(group, challenge.nonce);
          final matched = constantTimeEquals(token, expected);
          zeroizeBytes(expected);
          if (matched) {
            isReconnectMatch = true;
            break;
          }
        } catch (_) {}
      }
    }
    if (!isInviteMatch && !isReconnectMatch) {
      try {
        await transport.sendFrame(
          peerId: fromPeerId,
          frame: const AuthRejectWire(reason: 'Invalid or expired invite token')
              .encode(),
        );
      } catch (_) {}
      return;
    }

    if (isInviteMatch && tokenHex != null) {
      _issuedKnockTokens.remove(tokenHex);
      _guardDevice(_saveAppIndex);
    }

    // Derive canonical origin from transport-authenticated peer IDs rather
    // than trusting any challenger-supplied origin string.
    final canonicalOrigin = canonicalLanOrigin(fromPeerId, transport.peerId);
    final response = _guardDevice((device) {
      final proof = device.signAuthProof(
        nonce: challenge.nonce,
        relayOrigin: canonicalOrigin,
        expiresAt: nowSecs + 300,
      );
      final kp = isInviteMatch
          ? device.createKeyPackage()
          : Uint8List.fromList([0]);
      return AuthResponseWire(authProofCbor: proof, keyPackageBytes: kp);
    });

    if (isInviteMatch) {
      _solicitedWelcomePeers[fromHex] = nowMs + _welcomeWindowMs;
    }
    await transport.sendFrame(peerId: fromPeerId, frame: response.encode());
  }

  Future<void> _handleAuthResponse(
    Uint8List fromPeerId,
    AuthResponseWire resp,
  ) async {
    final peerHex = encodeHex(fromPeerId);
    final pending = _pendingBootstraps.remove(peerHex);
    if (pending == null) {
      final reconnect = _pendingReconnects.remove(peerHex);
      if (reconnect == null) return;
      Future<void> rejectReconnect(String reason) async {
        try {
          await _transport?.sendFrame(
            peerId: fromPeerId,
            frame: AuthRejectWire(reason: reason).encode(),
          );
        } catch (_) {}
        if (!reconnect.completer.isCompleted) {
          reconnect.completer.completeError(AuthProofRejectedException(reason));
        }
      }

      try {
        final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
        final proof = TransportProtocol.verifyAuthProof(
          authProofCbor: resp.authProofCbor,
          expectedOrigin: reconnect.origin,
        );
        if (!constantTimeEquals(proof.nonce, reconnect.nonce)) {
          await rejectReconnect('AuthProof nonce mismatch');
          return;
        }
        if (proof.expiresAt < nowSecs) {
          await rejectReconnect('AuthProof expired');
          return;
        }
        if (!reconnect.expectedDevicePksHex.contains(
          encodeHex(proof.devicePk),
        )) {
          await rejectReconnect('Peer is not an expected group member');
          return;
        }
        if (!reconnect.completer.isCompleted) {
          reconnect.completer.complete(proof.devicePk);
        }
      } catch (_) {
        await rejectReconnect('Authentication failed');
      }
      return;
    }

    Future<void> reject(String reason) async {
      try {
        await _transport?.sendFrame(
          peerId: fromPeerId,
          frame: AuthRejectWire(reason: reason).encode(),
        );
      } catch (_) {}
      final err = AuthProofRejectedException(reason);
      if (!pending.completer.isCompleted) {
        pending.completer.completeError(err);
      }
      _emit(BootstrapFailedEvent(reason));
    }

    ChatGroupHandle? createdHandle;
    String? createdGroupIdHex;

    try {
      final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final proof = TransportProtocol.verifyAuthProof(
        authProofCbor: resp.authProofCbor,
        expectedOrigin: pending.origin,
      );
      if (!constantTimeEquals(proof.nonce, pending.nonce)) {
        await reject('AuthProof nonce mismatch');
        return;
      }
      if (proof.expiresAt < nowSecs) {
        await reject('AuthProof expired');
        return;
      }
      if (!constantTimeEquals(proof.devicePk, pending.expectedCard.devicePk)) {
        await reject(
          'Endpoint device key does not match ContactCard device key',
        );
        return;
      }

      final claimed = _guardDevice((device) {
        return device.verifyClaimedKeyPackage(
          cardCbor: pending.cardCbor,
          keyPackageBytes: resp.keyPackageBytes,
          now: nowSecs,
        );
      });
      if (!constantTimeEquals(
            claimed.personaPk,
            pending.expectedCard.personaPk,
          ) ||
          !constantTimeEquals(
            claimed.deviceMlsPk,
            pending.expectedCard.devicePk,
          )) {
        await reject('Claimed KeyPackage does not match ContactCard keys');
        return;
      }

      final groupId = generateRandomBytes(16);
      final groupIdHex = encodeHex(groupId);
      createdGroupIdHex = groupIdHex;
      final roster = [
        _guardDevice((d) => d.personaPk),
        pending.contactPersonaPk,
      ];

      final addResult = _guardDevice((device) {
        final handle = ChatGroupHandle.create(
          device: device,
          groupId: groupId,
          isOneToOne: pending.isOneToOne,
          rosterPersonaPks: roster,
        );
        createdHandle = handle;
        return handle.addLeaves(
          keyPackages: [resp.keyPackageBytes],
          rosterPersonaPks: roster,
        );
      });

      final welcomeWire = WelcomeWire(
        groupId: groupId,
        title: pending.groupTitle,
        isOneToOne: pending.isOneToOne,
        rosterPersonaPks: roster,
        welcomeFrame: addResult.welcomeFrame,
      );
      await _transport!.sendFrame(
        peerId: fromPeerId,
        frame: welcomeWire.encode(),
      );

      final meta = _StoredGroupMeta(
        groupIdHex: groupIdHex,
        title: pending.groupTitle,
        isOneToOne: pending.isOneToOne,
        memberPersonaPksHex: roster.map(encodeHex).toList(),
        peerDevicePksHex: [peerHex],
        pendingMsgIdsHex: <String>[],
        peerIdByPersonaHex: {encodeHex(pending.contactPersonaPk): peerHex},
        peerIdsByPersonaHex: {
          encodeHex(pending.contactPersonaPk): [peerHex],
        },
        lastActivityMs: DateTime.now().millisecondsSinceEpoch,
      );
      _groups[groupIdHex] = createdHandle!;
      _groupMeta[groupIdHex] = meta;
      _guardDevice((device) {
        _saveGroupMeta(device, meta);
        _saveAppIndex(device);
      });
      _syncGroupCommitPeers(groupIdHex);
      unawaited(_announceOwnRouteToPeer(groupIdHex, fromPeerId));

      _emit(const GroupsUpdatedEvent());
      _emit(BootstrapCompletedEvent(groupIdHex));
      if (!pending.completer.isCompleted) {
        pending.completer.complete(groupIdHex);
      }
    } catch (_) {
      if (createdHandle != null) {
        createdHandle!.dispose();
      }
      if (createdGroupIdHex != null) {
        _groups.remove(createdGroupIdHex);
      }
      await reject('Authentication failed');
    }
  }

  Future<void> _handleWelcome(Uint8List fromPeerId, WelcomeWire msg) async {
    if (msg.groupId.length != 16 ||
        (msg.groupId[0] == 0x6D &&
            msg.groupId[1] == 0x63 &&
            msg.groupId[2] == 0x30 &&
            msg.groupId[3] == 0x3A)) {
      return;
    }
    final groupIdHex = encodeHex(msg.groupId);
    if (_groups.containsKey(groupIdHex) || _groupMeta.containsKey(groupIdHex)) {
      return;
    }

    final peerHex = encodeHex(fromPeerId);
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final expiresAtMs = _solicitedWelcomePeers[peerHex];
    if (expiresAtMs == null || nowMs > expiresAtMs) {
      _solicitedWelcomePeers.remove(peerHex);
      return;
    }

    final handle = _guardDevice((device) {
      return ChatGroupHandle.joinFromWelcome(
        device: device,
        welcomeFrame: msg.welcomeFrame,
        expectedGroupId: msg.groupId,
        isOneToOne: msg.isOneToOne,
        rosterPersonaPks: msg.rosterPersonaPks,
      );
    });
    _solicitedWelcomePeers.remove(peerHex);

    final sanitizedTitle = sanitizeDisplayText(
      msg.title,
      maxLen: maxWireTitleLength,
    );
    final title = msg.isOneToOne
        ? _resolvePeerTitle(msg.rosterPersonaPks)
        : (sanitizedTitle.isEmpty
              ? 'Group ${shortHex(msg.groupId)}'
              : sanitizedTitle);
    final selfHex = _guardDevice((d) => encodeHex(d.personaPk));
    final peerMap = <String, String>{};
    for (final pk in msg.rosterPersonaPks) {
      final pHex = encodeHex(pk);
      if (pHex != selfHex) {
        peerMap[pHex] = peerHex;
      }
    }
    final peerDevicePks = <String>[peerHex];
    final meta = _StoredGroupMeta(
      groupIdHex: groupIdHex,
      title: title,
      isOneToOne: msg.isOneToOne,
      memberPersonaPksHex: msg.rosterPersonaPks.map(encodeHex).toList(),
      peerDevicePksHex: peerDevicePks,
      pendingMsgIdsHex: <String>[],
      peerIdByPersonaHex: peerMap,
      peerIdsByPersonaHex: {
        for (final e in peerMap.entries) e.key: [e.value],
      },
      lastActivityMs: nowMs,
      joinEpoch: handle.epoch,
    );
    _groups[groupIdHex] = handle;
    _groupMeta[groupIdHex] = meta;
    _guardDevice((device) {
      _saveGroupMeta(device, meta);
      _saveAppIndex(device);
    });
    _syncGroupCommitPeers(groupIdHex);

    unawaited(_announceOwnRouteToPeer(groupIdHex, fromPeerId));

    _emit(const GroupsUpdatedEvent());
    _emit(BootstrapCompletedEvent(groupIdHex));
  }

  String _resolvePeerTitle(List<Uint8List> roster) {
    final selfHex = _guardDevice((d) => encodeHex(d.personaPk));
    final contacts = _guardDevice((d) => d.loadContacts());
    for (final pk in roster) {
      final hex = encodeHex(pk);
      if (hex == selfHex) continue;
      for (final c in contacts) {
        if (encodeHex(c.personaPk) == hex) {
          return c.displayName;
        }
      }
      return 'Peer ${shortHex(pk)}';
    }
    return 'Direct Chat';
  }

  Future<void> _handleGroupFrame(
    Uint8List fromPeerId,
    GroupFrameWire msg,
  ) async {
    final groupIdHex = encodeHex(msg.groupId);
    final meta = _groupMeta[groupIdHex];
    if (meta == null) return;
    final fromPeerHex = encodeHex(fromPeerId);
    if (!meta.peerDevicePksHex.contains(fromPeerHex)) return;
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    if (!_checkAndRecordPeerRateLimit(
      _groupFrameTimestampsByPeer,
      fromPeerHex,
      nowMs,
      windowMs: 10 * 1000,
      maxPerPeer: 600,
    )) {
      return;
    }
    final roster = meta.memberPersonaPksHex.map(decodeHex).toList();
    final P2pReceiveOutcome outcome;
    try {
      outcome = _guardGroup(groupIdHex, (group) {
        return group.receiveP2pFrame(
          frameBytes: msg.wireFrame,
          rosterPersonaPks: roster,
          sendReceipts: true,
        );
      });
    } on RetryableProtocolException {
      final alreadyQueued = _deferredGroupFrames.any(
        (d) => constantTimeEquals(d.msg.wireFrame, msg.wireFrame),
      );
      if (!alreadyQueued &&
          _deferredGroupFrames.length < _maxDeferredGroupFrames) {
        _deferredGroupFrames.add((fromPeerId: fromPeerId, msg: msg));
      }
      unawaited(_flushPendingReceipts());
      return;
    }

    var messagesDirty = false;
    if (outcome is P2pProcessedOutcome) {
      final processed = outcome;
      _guardDevice((device) {
        for (final event in processed.events) {
          if (event is ChatMessageReceivedEvent) {
            final msgIdHex = encodeHex(event.envelope.msgId);
            meta.lastMsgIdHex = msgIdHex;
            if (_loadDeliveryRecord(device, msgIdHex) == null) {
              final rec = _DeliveryRecord(
                state: DeliveryState.sentToPeer,
                timestampMs: nowMs,
                groupIdHex: groupIdHex,
              );
              _deliveryByMsgId[msgIdHex] = rec;
              _saveDeliveryRecord(device, msgIdHex, rec);
              messagesDirty = true;
            }
          } else if (event is ControlReceivedEvent) {
            if (_applyVerifiedReceiptControl(
              device: device,
              groupIdHex: groupIdHex,
              meta: meta,
              envelope: event.envelope,
              fromPeerHex: fromPeerHex,
            )) {
              messagesDirty = true;
            }
          }
        }
        meta.lastActivityMs = nowMs;
        if (processed.events.isNotEmpty) {
          _saveGroupMeta(device, meta);
        }
        if (processed.events.any(
          (e) => e is CommitMergedEvent || e is MemberJoinedEvent,
        )) {
          _drainPendingDeviceRoutes(groupIdHex);
        }
      });
    }

    if (outcome.receiptNeeded) {
      await _sendPendingReceipt(
        groupIdHex: groupIdHex,
        deliveryId: outcome.deliveryId,
      );
    }

    if (messagesDirty) {
      _emit(MessagesUpdatedEvent(groupIdHex));
      _emit(const GroupsUpdatedEvent());
    }
    if (outcome is P2pProcessedOutcome &&
        outcome.events.any(
          (e) => e is CommitMergedEvent || e is MemberJoinedEvent,
        )) {
      unawaited(_serialized(_replayDeferredGroupFrames));
    }
  }

  Future<void> _replayDeferredGroupFrames() async {
    if (_deferredGroupFrames.isEmpty) return;
    final batch = List<({Uint8List fromPeerId, GroupFrameWire msg})>.of(
      _deferredGroupFrames,
    );
    _deferredGroupFrames.clear();
    for (final entry in batch) {
      await _handleGroupFrame(entry.fromPeerId, entry.msg);
    }
  }

  bool _applyVerifiedReceiptControl({
    required ChatDevice device,
    required String groupIdHex,
    required _StoredGroupMeta meta,
    required ChatEnvelope envelope,
    required String fromPeerHex,
  }) {
    final VerifiedDeliveryReceipt verified;
    try {
      verified = ChatGroupHandle.verifyDeliveryReceiptEnvelope(envelope);
    } catch (_) {
      return false;
    }
    final targetDeliveryHex = encodeHex(verified.deliveryId);
    var updated = false;
    for (final entry in _deliveryByMsgId.entries) {
      final rec = entry.value;
      if (rec.groupIdHex == groupIdHex &&
          rec.deliveryIdHex == targetDeliveryHex &&
          rec.state != DeliveryState.recipientAcknowledged) {
        if (rec.pendingPeersHex.isNotEmpty) {
          final removed = rec.pendingPeersHex.remove(fromPeerHex);
          if (rec.pendingPeersHex.isEmpty) {
            rec.state = DeliveryState.recipientAcknowledged;
            rec.errorDetail = null;
            _removePendingMsgId(device, meta, entry.key);
            _saveDeliveryRecord(device, entry.key, rec);
            updated = true;
          } else if (removed) {
            rec.state = DeliveryState.waitingForPeer;
            _saveDeliveryRecord(device, entry.key, rec);
            updated = true;
          }
        } else {
          rec.state = DeliveryState.recipientAcknowledged;
          rec.errorDetail = null;
          _removePendingMsgId(device, meta, entry.key);
          _saveDeliveryRecord(device, entry.key, rec);
          updated = true;
        }
      }
    }
    return updated;
  }

  Future<void> _sendPendingReceipt({
    required String groupIdHex,
    required Uint8List deliveryId,
  }) async {
    final transport = _transport;
    final meta = _groupMeta[groupIdHex];
    if (transport == null || meta == null || meta.peerDevicePksHex.isEmpty) {
      return;
    }
    final Uint8List receiptFrame;
    try {
      receiptFrame = _guardGroup(
        groupIdHex,
        (group) => group.sendDeliveryReceipt(deliveryId: deliveryId),
      );
    } catch (_) {
      return;
    }
    final gid = decodeHex(groupIdHex);
    final wire = GroupFrameWire(groupId: gid, wireFrame: receiptFrame).encode();
    var sentAny = false;
    for (final peerHex in meta.peerDevicePksHex) {
      try {
        await transport.sendFrame(peerId: decodeHex(peerHex), frame: wire);
        sentAny = true;
      } catch (_) {}
    }
    if (sentAny) {
      _guardDevice((device) {
        device.acknowledgeReceiptSent(groupId: gid, deliveryId: deliveryId);
      });
    }
  }

  Future<void> _flushPendingReceipts() async {
    final device = _device;
    if (device == null || _transport == null) return;
    final List<PendingReceiptObligation> obligations;
    try {
      obligations = device.pendingReceiptObligations();
    } catch (_) {
      return;
    }
    for (final ob in obligations) {
      await _sendPendingReceipt(
        groupIdHex: encodeHex(ob.groupId),
        deliveryId: ob.deliveryId,
      );
    }
    if (obligations.isNotEmpty && _deferredGroupFrames.isNotEmpty) {
      unawaited(_serialized(_replayDeferredGroupFrames));
    }
  }

  Future<void> _flushPendingOutboxForPeer(String peerHex) async {
    final device = _device;
    if (device == null || _transport == null) return;
    for (final meta in _groupMeta.values.toList()) {
      if (!meta.peerDevicePksHex.contains(peerHex)) continue;
      for (final msgIdHex in meta.pendingMsgIdsHex.toList()) {
        final rec = _loadDeliveryRecord(device, msgIdHex);
        if (rec == null || rec.wireFrameChunks <= 0) continue;
        if (rec.state != DeliveryState.queuedLocally &&
            rec.state != DeliveryState.waitingForPeer &&
            rec.state != DeliveryState.failed) {
          continue;
        }
        if (rec.pendingPeersHex.isNotEmpty &&
            !rec.pendingPeersHex.contains(peerHex)) {
          continue;
        }
        final wireFrame = _loadWireFrameChunks(
          device,
          msgIdHex,
          rec.wireFrameChunks,
        );
        if (wireFrame == null) continue;
        await _dispatchWireFrame(
          groupIdHex: meta.groupIdHex,
          msgIdHex: msgIdHex,
          wireFrame: wireFrame,
          onlyPeerHex: peerHex,
        );
      }
    }
  }

  void cacheGroupCommit({
    required String groupIdHex,
    required int epoch,
    required Uint8List commitBytes,
  }) {
    final transport = _transport;
    if (transport == null) {
      throw const ProtocolP2pException('P2P transport is not started');
    }
    transport.cacheCommit(
      groupId: decodeHex(groupIdHex),
      epoch: epoch,
      commitBytes: commitBytes,
    );
  }

  Future<int> syncGroupCommits({
    required String groupIdHex,
    required Uint8List peerId,
  }) async {
    final (transport, gid, currentEpoch) = await _serialized(() async {
      final t = _transport;
      if (t == null) {
        throw const ProtocolP2pException('P2P transport is not started');
      }
      if (_groupMeta[groupIdHex] == null) {
        throw InvalidArgumentsException('Unknown group: $groupIdHex');
      }
      final epoch = _guardGroup(groupIdHex, (g) => g.epoch);
      return (t, decodeHex(groupIdHex), epoch);
    });

    final commits = await transport.fetchCommits(
      peerId: peerId,
      groupId: gid,
      fromEpoch: currentEpoch + 1,
    );
    if (commits.isEmpty) return 0;

    return _serialized(() async {
      final meta = _groupMeta[groupIdHex];
      if (meta == null) return 0;
      final roster = meta.memberPersonaPksHex.map(decodeHex).toList();
      var applied = 0;
      for (final entry in commits) {
        final outcome = _guardGroup(
          groupIdHex,
          (g) => g.receiveP2pFrame(
            frameBytes: entry.commitBytes,
            rosterPersonaPks: roster,
            sendReceipts: false,
          ),
        );
        if (outcome is P2pProcessedOutcome) {
          applied++;
        }
      }
      if (applied > 0) {
        _emit(const GroupsUpdatedEvent());
        _emit(MessagesUpdatedEvent(groupIdHex));
      }
      return applied;
    });
  }

  String generateInviteUri({
    required Uint8List personaSeed,
    int ttlSeconds = 7 * 24 * 3600,
  }) {
    final seedCopy = Uint8List.fromList(personaSeed);
    try {
      final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final knockToken = generateRandomBytes(16);
      final expiresAt = nowSecs + ttlSeconds;
      final cardCbor = _guardDevice((device) {
        final card = TransportProtocol.signContactCard(
          personaSeed: seedCopy,
          devicePk: device.deviceMlsPk,
          displayHint: _displayName,
          relayHints: const ['https://local.mesh'],
          knockToken: knockToken,
          expiresAt: expiresAt,
        );
        _pruneIssuedKnockTokens(nowSecs);
        _issuedKnockTokens[encodeHex(knockToken)] = expiresAt;
        _saveAppIndex(device);
        return card;
      });
      return TransportProtocol.contactCardToInviteUri(cardCbor, now: nowSecs);
    } finally {
      zeroizeBytes(seedCopy);
    }
  }

  int commitSeq() => _guardDevice((d) => d.commitSeq);

  Future<ContactView> importInviteUri(String uri) {
    return _serialized(() async {
      final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final ContactCard card;
      try {
        card = TransportProtocol.contactCardFromInviteUri(
          uri.trim(),
          now: nowSecs,
        );
      } on MeshChatException catch (e) {
        final msg = e.toString().toLowerCase();
        if (msg.contains('expir')) {
          throw const InviteExpiredException();
        }
        rethrow;
      }

      final personaHex = encodeHex(card.personaPk);
      final cardB64 = base64Encode(card.cborBytes);
      final sanitizedHint = sanitizeDisplayText(
        card.displayHint,
        maxLen: maxWireTitleLength,
      );
      final resolvedHint = sanitizedHint.isEmpty
          ? 'Peer ${shortHex(card.personaPk)}'
          : sanitizedHint;
      final safety = _guardDevice((device) {
        final existing = device.loadContacts().where(
          (c) => encodeHex(c.personaPk) == personaHex,
        );
        final trust = existing.isNotEmpty
            ? existing.first.trustLevel
            : TrustLevel.unverifiedTofu;
        device.upsertContact(
          ContactProfile(
            personaPk: card.personaPk,
            displayName: resolvedHint,
            trustLevel: trust,
            relayHints: card.relayHints,
            knockToken: card.knockToken,
          ),
        );
        _contactCardB64ByPersona[personaHex] = cardB64;
        _saveContactCard(device, personaHex, cardB64);
        _saveAppIndex(device);
        return SafetyNumber.compute(device.personaPk, card.personaPk);
      });

      _emit(const ContactsUpdatedEvent());

      final contacts = loadContacts();
      return contacts.firstWhere(
        (c) => c.personaPkHex == personaHex,
        orElse: () => ContactView(
          profile: ContactProfile(
            personaPk: card.personaPk,
            displayName: resolvedHint,
          ),
          personaPkHex: personaHex,
          safetyNumberFormatted: formatSafetyNumber(safety.numeric),
          devicePkHex: encodeHex(card.devicePk),
          cardCbor: card.cborBytes,
        ),
      );
    });
  }

  List<ContactView> loadContacts() {
    return _guardDevice((device) {
      final profiles = device.loadContacts();
      return profiles.map((p) {
        final hex = encodeHex(p.personaPk);
        final safety = SafetyNumber.compute(device.personaPk, p.personaPk);
        final cardB64 = _contactCardB64ByPersona[hex];
        Uint8List? cardCbor;
        String? devicePkHex;
        if (cardB64 != null) {
          cardCbor = Uint8List.fromList(base64Decode(cardB64));
          try {
            final card = TransportProtocol.contactCardFromBytes(
              cardCbor,
              now: 0,
            );
            devicePkHex = encodeHex(card.devicePk);
          } catch (_) {
            // Card may be expired; keep raw bytes only if valid.
          }
        }
        final peerIds = <String>{};
        for (final meta in _groupMeta.values) {
          final groupPeers = meta.peerIdsByPersonaHex[hex];
          if (groupPeers != null) {
            peerIds.addAll(groupPeers);
          }
          final single = meta.peerIdByPersonaHex[hex];
          if (single != null && single.isNotEmpty) {
            peerIds.add(single);
          }
        }
        return ContactView(
          profile: p,
          personaPkHex: hex,
          safetyNumberFormatted: formatSafetyNumber(safety.numeric),
          devicePkHex: devicePkHex,
          peerIdsHex: peerIds.toList(growable: false),
          cardCbor: cardCbor,
        );
      }).toList();
    });
  }

  Future<void> setContactTrustLevel(
    Uint8List personaPk,
    TrustLevel trustLevel,
  ) {
    return _serialized(() async {
      _guardDevice((d) => d.setContactTrustLevel(personaPk, trustLevel));
      _emit(const ContactsUpdatedEvent());
    });
  }

  Future<String> connectAndBootstrapContact({
    required String addr,
    required Uint8List contactPersonaPk,
    required String groupTitle,
    bool isOneToOne = true,
  }) async {
    final transport = _transport;
    if (transport == null) {
      throw const ProtocolP2pException('P2P transport is not started');
    }
    final contactHex = encodeHex(contactPersonaPk);
    final cardB64 = _contactCardB64ByPersona[contactHex];
    if (cardB64 == null) {
      throw const InvalidArgumentsException(
        'Contact has no stored invite card; import their invite link first',
      );
    }
    final cardCbor = Uint8List.fromList(base64Decode(cardB64));
    final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final ContactCard expectedCard;
    try {
      expectedCard = TransportProtocol.contactCardFromBytes(
        cardCbor,
        now: nowSecs,
      );
    } on MeshChatException catch (e) {
      if (e.toString().toLowerCase().contains('expir')) {
        throw const InviteExpiredException();
      }
      rethrow;
    }

    final remotePeerId = await transport.connect(addr.trim());
    final remotePeerHex = encodeHex(remotePeerId);
    _peerAddrByPeerId[remotePeerHex] = addr.trim();
    final nonce = generateRandomBytes(32);
    final origin = canonicalLanOrigin(transport.peerId, remotePeerId);
    final completer = Completer<String>();

    _pendingBootstraps[remotePeerHex] = _PendingBootstrap(
      nonce: nonce,
      origin: origin,
      cardCbor: cardCbor,
      expectedCard: expectedCard,
      contactPersonaPk: contactPersonaPk,
      groupTitle: groupTitle,
      isOneToOne: isOneToOne,
      completer: completer,
    );

    try {
      await transport.sendFrame(
        peerId: remotePeerId,
        frame: AuthChallengeWire(
          nonce: nonce,
          origin: origin,
          knockToken: expectedCard.knockToken,
        ).encode(),
      );
      return await completer.future.timeout(
        const Duration(seconds: 15),
        onTimeout: () {
          _pendingBootstraps.remove(remotePeerHex);
          throw const TimeoutP2pException(
            'Timed out waiting for peer authentication',
          );
        },
      );
    } catch (_) {
      _pendingBootstraps.remove(remotePeerHex);
      rethrow;
    }
  }

  Future<GroupSummary> createLocalGroup({
    required String title,
    bool isOneToOne = false,
  }) {
    return _serialized(() async {
      final groupId = generateRandomBytes(16);
      final groupIdHex = encodeHex(groupId);
      final cleanTitle = title.trim().isEmpty ? 'Local Group' : title.trim();
      final meta = _guardDevice((device) {
        final handle = ChatGroupHandle.create(
          device: device,
          groupId: groupId,
          isOneToOne: isOneToOne,
          rosterPersonaPks: [device.personaPk],
        );
        _groups[groupIdHex] = handle;
        final stored = _StoredGroupMeta(
          groupIdHex: groupIdHex,
          title: cleanTitle,
          isOneToOne: isOneToOne,
          memberPersonaPksHex: [encodeHex(device.personaPk)],
          peerDevicePksHex: const [],
          pendingMsgIdsHex: <String>[],
          lastActivityMs: DateTime.now().millisecondsSinceEpoch,
        );
        _groupMeta[groupIdHex] = stored;
        _saveGroupMeta(device, stored);
        _saveAppIndex(device);
        return stored;
      });
      _emit(const GroupsUpdatedEvent());
      _syncGroupCommitPeers(groupIdHex);
      return listGroups().firstWhere((g) => g.groupIdHex == meta.groupIdHex);
    });
  }

  List<GroupSummary> listGroups() {
    return _guardDevice((device) {
      final summaries = <GroupSummary>[];
      for (final meta in _groupMeta.values) {
        final handle = _groups[meta.groupIdHex];
        if (handle == null) continue;
        final gid = decodeHex(meta.groupIdHex);
        final archive = handle.chatArchive();
        String? preview;
        if (archive.isNotEmpty) {
          preview = archive.last.text ?? '(message)';
        } else if (meta.lastMsgIdHex != null) {
          final lastRec = _loadDeliveryRecord(device, meta.lastMsgIdHex!);
          if (lastRec != null) {
            preview = _loadTextChunks(
              device,
              meta.lastMsgIdHex!,
              lastRec.textChunks,
            );
          }
        }
        final draft = device.loadDraft(groupId: gid);
        summaries.add(
          GroupSummary(
            groupId: gid,
            groupIdHex: meta.groupIdHex,
            title: meta.title,
            isOneToOne: meta.isOneToOne,
            epoch: handle.epoch,
            memberPersonaPks: meta.memberPersonaPksHex.map(decodeHex).toList(),
            peerDevicePks: meta.peerDevicePksHex.map(decodeHex).toList(),
            lastMessagePreview: preview,
            lastActivityMs: meta.lastActivityMs,
            draftText: draft,
            isArchived: handle.isArchived,
            isRestoredArchive: meta.isRestoredArchive,
            backfillOptIn: meta.backfillOptIn,
            backfillHistoryFromEpoch: meta.backfillHistoryFromEpoch,
            joinEpoch: meta.joinEpoch,
          ),
        );
      }
      summaries.sort(
        (a, b) => (b.lastActivityMs ?? 0).compareTo(a.lastActivityMs ?? 0),
      );
      return summaries;
    });
  }

  List<ChatMessageItem> loadMessages(String groupIdHex) {
    final selfHex = _guardDevice((d) => encodeHex(d.personaPk));
    final device = _device!;
    final meta = _groupMeta[groupIdHex];
    return _guardGroup(groupIdHex, (group) {
      final archive = group.chatArchive();
      final seenIds = <String>{};
      final rawEntries =
          <
            ({
              String msgIdHex,
              String authorHex,
              int timestampMs,
              bool isOutgoing,
              DeliveryState deliveryState,
              String? errorDetail,
              String? text,
              ChatContent? content,
            })
          >[];

      for (final env in archive) {
        final msgIdHex = encodeHex(env.msgId);
        seenIds.add(msgIdHex);
        final authorHex = encodeHex(env.authorPersona);
        final isOutgoing = authorHex == selfHex;
        final rec = _loadDeliveryRecord(device, msgIdHex);
        rawEntries.add((
          msgIdHex: msgIdHex,
          authorHex: authorHex,
          timestampMs: rec?.timestampMs ?? 0,
          isOutgoing: isOutgoing,
          deliveryState: rec?.state ?? DeliveryState.sentToPeer,
          errorDetail: rec?.errorDetail,
          text: env.text,
          content: env.content,
        ));
      }

      if (meta != null) {
        final restoredEnvelopes = _loadRestoredEnvelopes(
          device,
          decodeHex(groupIdHex),
        );
        for (var i = 0; i < restoredEnvelopes.length; i++) {
          final env = restoredEnvelopes[i];
          final msgIdHex = encodeHex(env.msgId);
          if (!seenIds.add(msgIdHex)) continue;
          final authorHex = encodeHex(env.authorPersona);
          final rec = _loadDeliveryRecord(device, msgIdHex);
          rawEntries.add((
            msgIdHex: msgIdHex,
            authorHex: authorHex,
            timestampMs: rec?.timestampMs ?? (i + 1),
            isOutgoing: authorHex == selfHex,
            deliveryState: rec?.state ?? DeliveryState.sentToPeer,
            errorDetail: rec?.errorDetail,
            text: env.text,
            content: env.content,
          ));
        }

        for (final msgIdHex in _loadOutgoingMsgIds(device, meta)) {
          if (seenIds.contains(msgIdHex)) continue;
          final rec = _loadDeliveryRecord(device, msgIdHex);
          if (rec == null || rec.groupIdHex != groupIdHex) continue;
          final rawStr = _loadTextChunks(device, msgIdHex, rec.textChunks);
          if (rawStr == null) continue;
          ChatContent? content;
          String? text;
          if (rec.isContentJson) {
            try {
              content = ChatContent.fromJson(
                jsonDecode(rawStr) as Map<String, Object?>,
              );
            } catch (_) {
              text = rawStr;
            }
          } else {
            text = rawStr;
          }
          rawEntries.add((
            msgIdHex: msgIdHex,
            authorHex: rec.authorPersonaHex ?? selfHex,
            timestampMs: rec.timestampMs,
            isOutgoing: true,
            deliveryState: rec.state,
            errorDetail: rec.errorDetail,
            text: text,
            content: content,
          ));
        }
      }

      rawEntries.sort((a, b) => a.timestampMs.compareTo(b.timestampMs));
      final orderedIds = <String>[];
      final byId = <String, _MutableMessageState>{};

      for (final entry in rawEntries) {
        final content = entry.content;
        switch (content) {
          case null:
          case TextContent():
            final body = content is TextContent
                ? content.body
                : (entry.text ?? '');
            orderedIds.add(entry.msgIdHex);
            byId[entry.msgIdHex] = _MutableMessageState(
              msgIdHex: entry.msgIdHex,
              groupIdHex: groupIdHex,
              authorPersonaHex: entry.authorHex,
              text: body,
              timestampMs: entry.timestampMs,
              isOutgoing: entry.isOutgoing,
              deliveryState: entry.deliveryState,
              errorDetail: entry.errorDetail,
            );
          case ReplyContent():
            orderedIds.add(entry.msgIdHex);
            byId[entry.msgIdHex] = _MutableMessageState(
              msgIdHex: entry.msgIdHex,
              groupIdHex: groupIdHex,
              authorPersonaHex: entry.authorHex,
              text: content.body,
              timestampMs: entry.timestampMs,
              isOutgoing: entry.isOutgoing,
              deliveryState: entry.deliveryState,
              errorDetail: entry.errorDetail,
              replyToMsgIdHex: encodeHex(content.targetMsgId),
            );
          case BlobContent():
            final ptrMeta = BlobEncoder.inspectPointer(content.pointerCbor);
            final blobHashHex = encodeHex(ptrMeta.blobHash);
            if (!_blobMetaByHash.containsKey(blobHashHex)) {
              _saveBlobMeta(
                device,
                blobHashHex,
                groupIdHex,
                ptrMeta.totalPlaintextBytes,
              );
            }
            final downloadPath = _downloadFilePath(blobHashHex);
            final blobPath = _blobFilePath(blobHashHex);
            final isDownloaded =
                (downloadPath != null && File(downloadPath).existsSync()) ||
                (entry.isOutgoing &&
                    blobPath != null &&
                    File(blobPath).existsSync());
            final resolvedLocalPath =
                (downloadPath != null && File(downloadPath).existsSync())
                ? downloadPath
                : (entry.isOutgoing &&
                          blobPath != null &&
                          File(blobPath).existsSync()
                      ? blobPath
                      : null);
            orderedIds.add(entry.msgIdHex);
            byId[entry.msgIdHex] = _MutableMessageState(
              msgIdHex: entry.msgIdHex,
              groupIdHex: groupIdHex,
              authorPersonaHex: entry.authorHex,
              text: content.caption ?? '',
              timestampMs: entry.timestampMs,
              isOutgoing: entry.isOutgoing,
              deliveryState: entry.deliveryState,
              errorDetail: entry.errorDetail,
              attachment: AttachmentInfo(
                blobHashHex: blobHashHex,
                mimeType: ptrMeta.mimeType,
                sizeBytes: ptrMeta.totalPlaintextBytes,
                pointerCbor: content.pointerCbor,
                caption: content.caption,
                isDownloaded: isDownloaded,
                localPath: resolvedLocalPath,
              ),
            );
          case EditContent():
          case DeleteContent():
          case ReactionContent():
            break;
        }
      }

      // Pass 2: apply edits, deletes, and reactions so out-of-order arrivals
      // are never dropped and edits/deletes enforce author equality.
      for (final entry in rawEntries) {
        final content = entry.content;
        switch (content) {
          case EditContent():
            final target = byId[encodeHex(content.targetMsgId)];
            if (target != null &&
                !target.isDeleted &&
                entry.authorHex == target.authorPersonaHex) {
              target.text = content.newBody;
              target.isEdited = true;
            }
          case DeleteContent():
            final target = byId[encodeHex(content.targetMsgId)];
            if (target != null && entry.authorHex == target.authorPersonaHex) {
              target.text = 'Message deleted';
              target.isDeleted = true;
              target.attachment = null;
            }
          case ReactionContent():
            final target = byId[encodeHex(content.targetMsgId)];
            if (target != null) {
              final list = target.reactions.putIfAbsent(
                content.emoji,
                () => <String>[],
              );
              if (content.add) {
                if (!list.contains(entry.authorHex)) {
                  list.add(entry.authorHex);
                }
              } else {
                list.remove(entry.authorHex);
                if (list.isEmpty) {
                  target.reactions.remove(content.emoji);
                }
              }
            }
          case null:
          case TextContent():
          case ReplyContent():
          case BlobContent():
            break;
        }
      }

      return [for (final id in orderedIds) byId[id]!.toItem()];
    });
  }

  void _assertGroupWritable(String groupIdHex) {
    if (_groupMeta[groupIdHex]?.isRestoredArchive == true ||
        _groups[groupIdHex]?.isArchived == true) {
      throw StateError('Cannot modify a read-only archived group');
    }
  }

  Future<ChatMessageItem> sendMessage({
    required String groupIdHex,
    required String text,
  }) {
    return _serialized(() async {
      _assertGroupWritable(groupIdHex);
      if (utf8.encode(text).length > ChatGroupHandle.maxEnvelopeBytes) {
        throw const TooLargeException('text exceeds maxEnvelopeBytes (64 KiB)');
      }
      final groupId = decodeHex(groupIdHex);
      final meta = _groupMeta[groupIdHex];
      final result = _guardGroup(groupIdHex, (group) {
        final List<Uint8List> parents;
        if (meta?.lastMsgIdHex != null) {
          parents = [decodeHex(meta!.lastMsgIdHex!)];
        } else {
          final archive = group.chatArchive();
          parents = archive.isEmpty
              ? const <Uint8List>[]
              : [archive.last.msgId];
        }
        return group.sendChat(text: text, parents: parents);
      });
      final msgIdHex = encodeHex(result.envelope.msgId);
      final authorHex = encodeHex(result.envelope.authorPersona);
      final effectiveText = result.envelope.text ?? text;
      final deliveryIdHex = encodeHex(
        ChatGroupHandle.computeP2pDeliveryId(
          groupId: groupId,
          frameBytes: result.wireFrame,
        ),
      );
      final nowMs = DateTime.now().millisecondsSinceEpoch;
      final hasPeers = meta != null && meta.peerDevicePksHex.isNotEmpty;
      final rec = _DeliveryRecord(
        state: DeliveryState.queuedLocally,
        timestampMs: nowMs,
        groupIdHex: groupIdHex,
        authorPersonaHex: authorHex,
        deliveryIdHex: deliveryIdHex,
        pendingPeersHex: hasPeers
            ? List<String>.of(meta.peerDevicePksHex)
            : const [],
      );
      _deliveryByMsgId[msgIdHex] = rec;

      _guardDevice((device) {
        device.clearDraft(groupId: groupId);
        rec.textChunks = _saveTextChunks(device, msgIdHex, effectiveText);
        rec.envelopeChunks = _saveEnvelopeChunks(
          device,
          msgIdHex,
          result.envelope,
        );
        if (hasPeers) {
          rec.wireFrameChunks = _saveWireFrameChunks(
            device,
            msgIdHex,
            result.wireFrame,
          );
          _addPendingMsgId(meta, msgIdHex);
        }
        if (meta != null) {
          meta.lastActivityMs = nowMs;
          meta.lastMsgIdHex = msgIdHex;
          _appendOutgoingMsgId(device, meta, msgIdHex);
          _saveGroupMeta(device, meta);
        }
        _saveDeliveryRecord(device, msgIdHex, rec);
      });

      _emit(MessagesUpdatedEvent(groupIdHex));
      _emit(const GroupsUpdatedEvent());

      await _dispatchWireFrame(
        groupIdHex: groupIdHex,
        msgIdHex: msgIdHex,
        wireFrame: result.wireFrame,
      );

      return ChatMessageItem(
        msgIdHex: msgIdHex,
        groupIdHex: groupIdHex,
        authorPersonaHex: authorHex,
        text: result.envelope.text ?? text,
        timestampMs: nowMs,
        isOutgoing: true,
        deliveryState: rec.state,
        errorDetail: rec.errorDetail,
      );
    });
  }

  Future<ChatMessageItem> _sendContentInternal({
    required String groupIdHex,
    required ChatContent content,
  }) {
    return _serialized(() async {
      _assertGroupWritable(groupIdHex);
      final groupId = decodeHex(groupIdHex);
      final meta = _groupMeta[groupIdHex];
      final result = _guardGroup(groupIdHex, (group) {
        final List<Uint8List> parents;
        if (meta?.lastMsgIdHex != null) {
          parents = [decodeHex(meta!.lastMsgIdHex!)];
        } else {
          final archive = group.chatArchive();
          parents = archive.isEmpty
              ? const <Uint8List>[]
              : [archive.last.msgId];
        }
        return group.sendContent(content: content, parents: parents);
      });
      final msgIdHex = encodeHex(result.envelope.msgId);
      final authorHex = encodeHex(result.envelope.authorPersona);
      final deliveryIdHex = encodeHex(
        ChatGroupHandle.computeP2pDeliveryId(
          groupId: groupId,
          frameBytes: result.wireFrame,
        ),
      );
      final nowMs = DateTime.now().millisecondsSinceEpoch;
      final hasPeers = meta != null && meta.peerDevicePksHex.isNotEmpty;
      final rec = _DeliveryRecord(
        state: DeliveryState.queuedLocally,
        timestampMs: nowMs,
        groupIdHex: groupIdHex,
        authorPersonaHex: authorHex,
        deliveryIdHex: deliveryIdHex,
        isContentJson: true,
        pendingPeersHex: hasPeers
            ? List<String>.of(meta.peerDevicePksHex)
            : const [],
      );
      _deliveryByMsgId[msgIdHex] = rec;

      _guardDevice((device) {
        rec.textChunks = _saveTextChunks(
          device,
          msgIdHex,
          jsonEncode(content.toJson()),
        );
        rec.envelopeChunks = _saveEnvelopeChunks(
          device,
          msgIdHex,
          result.envelope,
        );
        if (hasPeers) {
          rec.wireFrameChunks = _saveWireFrameChunks(
            device,
            msgIdHex,
            result.wireFrame,
          );
          _addPendingMsgId(meta, msgIdHex);
        }
        if (meta != null) {
          meta.lastActivityMs = nowMs;
          meta.lastMsgIdHex = msgIdHex;
          _appendOutgoingMsgId(device, meta, msgIdHex);
          _saveGroupMeta(device, meta);
        }
        _saveDeliveryRecord(device, msgIdHex, rec);
      });

      _emit(MessagesUpdatedEvent(groupIdHex));
      _emit(const GroupsUpdatedEvent());

      await _dispatchWireFrame(
        groupIdHex: groupIdHex,
        msgIdHex: msgIdHex,
        wireFrame: result.wireFrame,
      );

      return ChatMessageItem(
        msgIdHex: msgIdHex,
        groupIdHex: groupIdHex,
        authorPersonaHex: authorHex,
        text: switch (content) {
          ReplyContent() => content.body,
          BlobContent() => content.caption ?? '',
          EditContent() => content.newBody,
          DeleteContent() => 'Message deleted',
          TextContent() => content.body,
          ReactionContent() => '',
        },
        timestampMs: nowMs,
        isOutgoing: true,
        deliveryState: rec.state,
        errorDetail: rec.errorDetail,
        replyToMsgIdHex: content is ReplyContent
            ? encodeHex(content.targetMsgId)
            : null,
      );
    });
  }

  Future<ChatMessageItem> sendReply({
    required String groupIdHex,
    required String targetMsgIdHex,
    required String text,
  }) => _sendContentInternal(
    groupIdHex: groupIdHex,
    content: ReplyContent(targetMsgId: decodeHex(targetMsgIdHex), body: text),
  );

  Future<void> sendReaction({
    required String groupIdHex,
    required String targetMsgIdHex,
    required String emoji,
    bool add = true,
  }) async {
    await _sendContentInternal(
      groupIdHex: groupIdHex,
      content: ReactionContent(
        targetMsgId: decodeHex(targetMsgIdHex),
        emoji: emoji,
        add: add,
      ),
    );
  }

  Future<void> editMessage({
    required String groupIdHex,
    required String targetMsgIdHex,
    required String newText,
  }) async {
    await _sendContentInternal(
      groupIdHex: groupIdHex,
      content: EditContent(
        targetMsgId: decodeHex(targetMsgIdHex),
        newBody: newText,
      ),
    );
  }

  Future<void> deleteMessage({
    required String groupIdHex,
    required String targetMsgIdHex,
  }) async {
    await _sendContentInternal(
      groupIdHex: groupIdHex,
      content: DeleteContent(targetMsgId: decodeHex(targetMsgIdHex)),
    );
  }

  String? _blobFilePath(String blobHashHex) {
    final dir = _vaultDirPath;
    if (dir == null) return null;
    return p.join(dir, 'blobs', '$blobHashHex.blob');
  }

  String? _downloadFilePath(String blobHashHex) {
    final dir = _vaultDirPath;
    if (dir == null) return null;
    return p.join(dir, 'downloads', blobHashHex);
  }

  void _saveBlobMeta(
    ChatDevice device,
    String blobHashHex,
    String groupIdHex,
    int totalPlaintextBytes,
  ) {
    _blobMetaByHash[blobHashHex] = (
      groupIdHex: groupIdHex,
      totalPlaintextBytes: totalPlaintextBytes,
    );
    device.saveDraft(
      groupId: _prefixedKey('mc0:blb:', decodeHex(blobHashHex)),
      text: jsonEncode({
        'group_id_hex': groupIdHex,
        'total_plaintext_bytes': totalPlaintextBytes,
      }),
    );
  }

  ({String groupIdHex, int totalPlaintextBytes})? _resolveBlobMeta(
    ChatDevice device,
    String blobHashHex,
  ) {
    final cached = _blobMetaByHash[blobHashHex];
    if (cached != null) return cached;
    final raw = device.loadDraft(
      groupId: _prefixedKey('mc0:blb:', decodeHex(blobHashHex)),
    );
    if (raw == null) return null;
    final json = jsonDecode(raw);
    if (json is! Map<String, Object?>) return null;
    final gid = json['group_id_hex'];
    final size = json['total_plaintext_bytes'];
    if (gid is! String || size is! num) return null;
    final meta = (groupIdHex: gid, totalPlaintextBytes: size.toInt());
    _blobMetaByHash[blobHashHex] = meta;
    return meta;
  }

  Future<void> _pruneBlobStoreIfNeeded() async {
    final dirPath = _vaultDirPath;
    if (dirPath == null) return;
    final dir = Directory(p.join(dirPath, 'blobs'));
    if (!await dir.exists()) return;
    final files = <({File file, int size, DateTime modified})>[];
    var total = 0;
    await for (final entity in dir.list()) {
      if (entity is! File) continue;
      final stat = await entity.stat();
      total += stat.size;
      files.add((file: entity, size: stat.size, modified: stat.modified));
    }
    if (total <= _maxBlobStoreBytes) return;
    files.sort((a, b) => a.modified.compareTo(b.modified));
    for (final entry in files) {
      if (total <= _maxBlobStoreBytes) break;
      await entry.file.delete();
      total -= entry.size;
    }
  }

  Future<ChatMessageItem> sendAttachment({
    required String groupIdHex,
    required Uint8List plaintext,
    required String mimeType,
    String? caption,
  }) async {
    final encoded = BlobEncoder.encodeBytes(
      plaintext: plaintext,
      mimeType: mimeType,
    );
    final ptrMeta = BlobEncoder.inspectPointer(encoded.pointerCbor);
    final blobHashHex = encodeHex(ptrMeta.blobHash);
    final blobPath = _blobFilePath(blobHashHex);
    if (blobPath != null) {
      final file = File(blobPath);
      await file.parent.create(recursive: true);
      await file.writeAsBytes(encoded.ciphertext, flush: true);
      await _pruneBlobStoreIfNeeded();
    }
    _guardDevice((device) {
      _saveBlobMeta(
        device,
        blobHashHex,
        groupIdHex,
        ptrMeta.totalPlaintextBytes,
      );
    });
    return _sendContentInternal(
      groupIdHex: groupIdHex,
      content: BlobContent(pointerCbor: encoded.pointerCbor, caption: caption),
    );
  }

  Future<Uint8List> downloadAttachment({
    required String groupIdHex,
    required Uint8List pointerCbor,
  }) async {
    final ptrMeta = BlobEncoder.inspectPointer(pointerCbor);
    if (ptrMeta.totalPlaintextBytes > BlobEncoder.maxBlobBytes) {
      throw const TooLargeException('Attachment exceeds maxBlobBytes (64 MiB)');
    }
    final blobHashHex = encodeHex(ptrMeta.blobHash);

    final (transport, peerIds, chunkDir, device) = await _serialized(() async {
      final t = _transport;
      if (t == null) {
        throw const ProtocolP2pException('P2P transport is not started');
      }
      final meta = _groupMeta[groupIdHex];
      if (meta == null || meta.peerDevicePksHex.isEmpty) {
        throw const ProtocolP2pException('No peers available for blob fetch');
      }
      final dev = _device;
      if (dev == null) {
        throw const DisposedException('Vault is not open');
      }
      final dir = _vaultDirPath == null
          ? null
          : p.join(_vaultDirPath!, 'blob_chunks');
      if (dir != null) {
        await Directory(dir).create(recursive: true);
      }
      return (t, meta.peerDevicePksHex.toList(), dir, dev);
    });

    final orderedPeers = <String>[
      ...peerIds.where((id) => _connectedPeers.contains(id)),
      ...peerIds.where((id) => !_connectedPeers.contains(id)),
    ];

    final useDiskChunks = !Platform.isWindows && chunkDir != null;
    final puller = BlobPuller.start(
      pointerCbor: pointerCbor,
      device: useDiskChunks ? device : null,
      chunkDir: useDiskChunks ? chunkDir : null,
    );
    try {
      while (!puller.isComplete) {
        final requests = puller.nextRequests(
          maxBatch: 4,
          maxChunksPerRange: _maxBlobRangeChunksPerRequest,
        );
        if (requests.isEmpty) break;
        for (final req in requests) {
          Uint8List? fetchedRange;
          Object? lastError;
          for (final peerHex in orderedPeers) {
            final reqId = _nextBlobReqId++;
            final completer = Completer<Uint8List>();
            _pendingBlobRequests[reqId] = (
              expectedPeerHex: peerHex,
              completer: completer,
            );
            try {
              await transport.sendFrame(
                peerId: decodeHex(peerHex),
                frame: BlobRangeRequestWire(
                  requestId: reqId,
                  groupId: decodeHex(groupIdHex),
                  blobHashHex: blobHashHex,
                  startChunk: req.startChunk,
                  chunkCount: req.chunkCount,
                ).encode(),
              );
              fetchedRange = await completer.future.timeout(
                const Duration(seconds: 15),
              );
              break;
            } catch (e) {
              lastError = e;
            } finally {
              _pendingBlobRequests.remove(reqId);
            }
          }
          if (fetchedRange == null) {
            throw lastError ??
                const ProtocolP2pException('Failed to fetch blob range');
          }
          puller.ingestRange(
            startChunk: req.startChunk,
            chunkCount: req.chunkCount,
            baoBytes: fetchedRange,
          );
        }
      }
      final plaintext = puller.finish();
      final downloadPath = _downloadFilePath(blobHashHex);
      if (downloadPath != null) {
        final file = File(downloadPath);
        await file.parent.create(recursive: true);
        await file.writeAsBytes(plaintext, flush: true);
        if (!Platform.isWindows) {
          try {
            Process.runSync('chmod', ['600', file.path]);
          } catch (_) {}
        }
      }
      _emit(MessagesUpdatedEvent(groupIdHex));
      return plaintext;
    } finally {
      puller.dispose();
    }
  }

  Future<void> _handleBlobRangeRequest(
    Uint8List fromPeerId,
    BlobRangeRequestWire req,
  ) async {
    final transport = _transport;
    if (transport == null) return;
    final fromHex = encodeHex(fromPeerId);
    final gidHex = encodeHex(req.groupId);

    Future<void> sendError(String err) async {
      final trimmed = err.length > maxWireReasonLength
          ? err.substring(0, maxWireReasonLength)
          : err;
      try {
        await transport.sendFrame(
          peerId: fromPeerId,
          frame: BlobRangeResponseWire(
            requestId: req.requestId,
            error: trimmed,
          ).encode(),
        );
      } catch (_) {}
    }

    final auth = await _serialized(() async {
      final nowMs = DateTime.now().millisecondsSinceEpoch;
      if (!_checkAndRecordPeerRateLimit(
        _blobRequestTimestampsByPeer,
        fromHex,
        nowMs,
        windowMs: _blobRateWindowMs,
        maxPerPeer: _maxBlobRequestsPerWindow,
      )) {
        return (
          allowed: false,
          error: 'Blob range rate limit exceeded',
          totalPlaintextBytes: 0,
          blobPath: null as String?,
        );
      }

      final meta = _groupMeta[gidHex];
      final device = _device;
      final blobMeta = device == null
          ? null
          : _resolveBlobMeta(device, req.blobHashHex);
      if (meta == null ||
          !meta.peerDevicePksHex.contains(fromHex) ||
          blobMeta == null ||
          blobMeta.groupIdHex != gidHex) {
        return (
          allowed: false,
          error: 'Unauthorized blob range request',
          totalPlaintextBytes: 0,
          blobPath: null as String?,
        );
      }
      return (
        allowed: true,
        error: null as String?,
        totalPlaintextBytes: blobMeta.totalPlaintextBytes,
        blobPath: _blobFilePath(req.blobHashHex),
      );
    });

    if (!auth.allowed) {
      await sendError(auth.error ?? 'Unauthorized blob range request');
      return;
    }
    if (auth.blobPath == null) {
      await sendError('Blob store unavailable');
      return;
    }
    final file = File(auth.blobPath!);
    if (!await file.exists()) {
      await sendError('Blob not found');
      return;
    }
    try {
      final rangeBytes = BlobEncoder.serveRangeFromFile(
        filePath: auth.blobPath!,
        blobHash: decodeHex(req.blobHashHex),
        totalPlaintextBytes: auth.totalPlaintextBytes,
        startChunk: req.startChunk,
        chunkCount: req.chunkCount,
        outboardPath: '${auth.blobPath!}.bao',
      );
      await transport.sendFrame(
        peerId: fromPeerId,
        frame: BlobRangeResponseWire(
          requestId: req.requestId,
          rangeBytes: rangeBytes,
        ).encode(),
      );
    } catch (_) {
      await sendError('Failed to serve blob range');
    }
  }

  NotificationPrefs loadNotificationPrefs() {
    return _guardDevice((d) => d.loadNotificationPrefs());
  }

  Future<void> saveNotificationPrefs(NotificationPrefs prefs) {
    return _serialized(() async {
      _guardDevice((d) => d.saveNotificationPrefs(prefs));
    });
  }

  Future<void> sendTyping({required String groupIdHex, required bool active}) =>
      _sendPresence(
        groupIdHex: groupIdHex,
        presence: TypingPresence(active: active),
      );

  Future<void> sendReadReceipt({
    required String groupIdHex,
    required String upToMsgIdHex,
  }) => _sendPresence(
    groupIdHex: groupIdHex,
    presence: ReadReceiptPresence(upToMsgId: decodeHex(upToMsgIdHex)),
  );

  Future<void> _sendPresence({
    required String groupIdHex,
    required PresenceControl presence,
  }) async {
    final transport = _transport;
    final meta = _groupMeta[groupIdHex];
    if (transport == null || meta == null || meta.peerDevicePksHex.isEmpty) {
      return;
    }
    final allowed = _guardDevice(
      (d) => presence.shouldSend(d.loadNotificationPrefs()),
    );
    if (!allowed) return;
    final cbor = PresenceCodec.encode(presence);
    final frame = PresenceWire(
      groupId: decodeHex(groupIdHex),
      presenceCbor: cbor,
    ).encode();
    for (final peerHex in meta.peerDevicePksHex) {
      try {
        await transport.sendFrame(peerId: decodeHex(peerHex), frame: frame);
      } catch (_) {}
    }
  }

  void _handlePresence(Uint8List fromPeerId, PresenceWire msg) {
    final groupIdHex = encodeHex(msg.groupId);
    final meta = _groupMeta[groupIdHex];
    final fromHex = encodeHex(fromPeerId);
    if (meta == null || !meta.peerDevicePksHex.contains(fromHex)) return;
    final presence = PresenceCodec.decode(msg.presenceCbor);
    switch (presence) {
      case TypingPresence():
        _emit(
          TypingUpdatedEvent(
            groupIdHex: groupIdHex,
            peerIdHex: fromHex,
            isTyping: presence.active,
          ),
        );
      case ReadReceiptPresence():
        _emit(
          ReadReceiptUpdatedEvent(
            groupIdHex: groupIdHex,
            peerIdHex: fromHex,
            upToMsgIdHex: encodeHex(presence.upToMsgId),
          ),
        );
    }
  }

  EncounterBindingPayload createEncounterBinding({
    required Uint8List encounterSeed,
    required Uint8List personaSeed,
    Uint8List? encounterPk,
    int ttlSeconds = 300,
  }) {
    final encCopy = Uint8List.fromList(encounterSeed);
    final perCopy = Uint8List.fromList(personaSeed);
    try {
      final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final knockToken = generateRandomBytes(16);
      final expiresAt = nowSecs + ttlSeconds;
      final cardCbor = _guardDevice((device) {
        final card = TransportProtocol.signContactCard(
          personaSeed: perCopy,
          devicePk: device.deviceMlsPk,
          displayHint: _displayName,
          relayHints: const ['https://local.mesh'],
          knockToken: knockToken,
          expiresAt: expiresAt,
        );
        _pruneIssuedKnockTokens(nowSecs);
        _issuedKnockTokens[encodeHex(knockToken)] = expiresAt;
        _saveAppIndex(device);
        return card;
      });
      final bindingCbor = ChatPersonaBinding.sign(
        encounterSeed: encCopy,
        personaSeed: perCopy,
        contactCardCbor: cardCbor,
        expiresAt: expiresAt,
      );
      return EncounterBindingPayload(
        bindingCbor: bindingCbor,
        contactCardCbor: cardCbor,
        encounterPk: encounterPk == null
            ? Uint8List(32)
            : Uint8List.fromList(encounterPk),
      );
    } finally {
      zeroizeBytes(encCopy);
      zeroizeBytes(perCopy);
    }
  }

  Future<ContactView> verifyAndImportEncounterBinding({
    required Uint8List bindingCbor,
    required Uint8List expectedEncounterPk,
    required Uint8List contactCardCbor,
  }) {
    return _serialized(() async {
      final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final verified = ChatPersonaBinding.verifyWithContactCard(
        bindingCbor: bindingCbor,
        expectedEncounterPk: expectedEncounterPk,
        contactCardCbor: contactCardCbor,
        now: nowSecs,
      );
      final card = TransportProtocol.contactCardFromBytes(
        contactCardCbor,
        now: nowSecs,
      );
      if (!constantTimeEquals(card.personaPk, verified.chatPersonaPk)) {
        throw const AuthProofRejectedException(
          'ContactCard persona does not match Encounter binding',
        );
      }

      final personaHex = encodeHex(card.personaPk);
      final cardB64 = base64Encode(card.cborBytes);
      final sanitizedHint = sanitizeDisplayText(
        card.displayHint,
        maxLen: maxWireTitleLength,
      );
      final resolvedHint = sanitizedHint.isEmpty
          ? 'Peer ${shortHex(card.personaPk)}'
          : sanitizedHint;
      _guardDevice((device) {
        device.upsertContact(
          ContactProfile(
            personaPk: card.personaPk,
            displayName: resolvedHint,
            trustLevel: TrustLevel.verifiedInPersonQr,
            relayHints: card.relayHints,
            knockToken: card.knockToken,
          ),
        );
        _contactCardB64ByPersona[personaHex] = cardB64;
        _saveContactCard(device, personaHex, cardB64);
        _saveAppIndex(device);
      });
      _emit(const ContactsUpdatedEvent());
      return loadContacts().firstWhere((c) => c.personaPkHex == personaHex);
    });
  }

  Future<void> removePersonaFromGroup({
    required String groupIdHex,
    required Uint8List targetPersonaPk,
  }) {
    return _serialized(() async {
      final meta = _groupMeta[groupIdHex];
      if (meta == null) {
        throw InvalidArgumentsException('Unknown group: $groupIdHex');
      }
      final targetHex = encodeHex(targetPersonaPk);
      final updatedRosterHex = meta.memberPersonaPksHex
          .where((p) => p != targetHex)
          .toList();
      final updatedRoster = updatedRosterHex.map(decodeHex).toList();
      final gid = decodeHex(groupIdHex);
      final (commitFrame, newEpoch) = _guardGroup(groupIdHex, (group) {
        final frame = group.removePersona(
          targetPersonaPk: targetPersonaPk,
          rosterPersonaPks: updatedRoster,
        );
        return (frame, group.epoch);
      });

      meta.memberPersonaPksHex
        ..clear()
        ..addAll(updatedRosterHex);
      final transport = _transport;
      if (transport != null) {
        transport.cacheCommit(
          groupId: gid,
          epoch: newEpoch,
          commitBytes: commitFrame,
        );
        final wire = GroupFrameWire(
          groupId: gid,
          wireFrame: commitFrame,
        ).encode();
        for (final peerHex in meta.peerDevicePksHex) {
          try {
            await transport.sendFrame(peerId: decodeHex(peerHex), frame: wire);
          } catch (_) {}
        }
      }
      final removedPeers = <String>{
        ...?meta.peerIdsByPersonaHex.remove(targetHex),
      };
      final singlePeer = meta.peerIdByPersonaHex.remove(targetHex);
      if (singlePeer != null) {
        removedPeers.add(singlePeer);
      }
      for (final removedPeerHex in removedPeers) {
        meta.peerDevicePksHex.remove(removedPeerHex);
        _carrierCache?.purgePeerInGroup(
          groupId: gid,
          peer: decodeHex(removedPeerHex),
        );
      }
      _guardDevice((d) {
        if (removedPeers.isNotEmpty) {
          for (final msgIdHex in meta.pendingMsgIdsHex.toList()) {
            final rec = _loadDeliveryRecord(d, msgIdHex);
            if (rec == null || rec.pendingPeersHex.isEmpty) continue;
            final before = rec.pendingPeersHex.length;
            rec.pendingPeersHex.removeWhere(removedPeers.contains);
            if (rec.pendingPeersHex.length != before) {
              if (rec.pendingPeersHex.isEmpty &&
                  rec.state != DeliveryState.recipientAcknowledged) {
                rec.state = meta.peerDevicePksHex.isEmpty
                    ? DeliveryState.sentToPeer
                    : DeliveryState.recipientAcknowledged;
                rec.errorDetail = null;
                _removePendingMsgId(d, meta, msgIdHex);
              }
              _saveDeliveryRecord(d, msgIdHex, rec);
            }
          }
        }
        _saveGroupMeta(d, meta);
      });
      _syncGroupCommitPeers(groupIdHex);
      _emit(const GroupsUpdatedEvent());
    });
  }

  Future<void> leaveGroup({required String groupIdHex}) {
    return _serialized(() async {
      final meta = _groupMeta[groupIdHex];
      if (meta == null) {
        throw InvalidArgumentsException('Unknown group: $groupIdHex');
      }
      final gid = decodeHex(groupIdHex);
      final leaveFrame = _guardGroup(groupIdHex, (g) => g.leaveGroup());
      final transport = _transport;
      if (transport != null) {
        final wire = GroupFrameWire(
          groupId: gid,
          wireFrame: leaveFrame,
        ).encode();
        for (final peerHex in meta.peerDevicePksHex) {
          try {
            await transport.sendFrame(peerId: decodeHex(peerHex), frame: wire);
          } catch (_) {}
        }
      }
      _emit(const GroupsUpdatedEvent());
    });
  }

  Future<void> retryMessage({
    required String groupIdHex,
    required String msgIdHex,
  }) {
    return _serialized(() async {
      _assertGroupWritable(groupIdHex);
      final device = _device;
      if (device == null) return;
      final rec = _loadDeliveryRecord(device, msgIdHex);
      if (rec == null || rec.wireFrameChunks <= 0) return;
      final wireFrame = _loadWireFrameChunks(
        device,
        msgIdHex,
        rec.wireFrameChunks,
      );
      if (wireFrame == null) return;
      await _dispatchWireFrame(
        groupIdHex: groupIdHex,
        msgIdHex: msgIdHex,
        wireFrame: wireFrame,
      );
    });
  }

  Future<void> _dispatchWireFrame({
    required String groupIdHex,
    required String msgIdHex,
    required Uint8List wireFrame,
    String? onlyPeerHex,
  }) async {
    final device = _device;
    if (device == null) return;
    final rec = _loadDeliveryRecord(device, msgIdHex);
    final meta = _groupMeta[groupIdHex];
    if (rec == null || meta == null) return;

    if (meta.peerDevicePksHex.isEmpty) {
      rec.state = DeliveryState.sentToPeer;
      rec.errorDetail = null;
      _removePendingMsgId(device, meta, msgIdHex);
      _saveDeliveryRecord(device, msgIdHex, rec);
      _emit(MessagesUpdatedEvent(groupIdHex));
      return;
    }

    final transport = _transport;
    if (transport == null) {
      rec.state = DeliveryState.failed;
      rec.errorDetail = 'P2P transport is not running';
      _saveDeliveryRecord(device, msgIdHex, rec);
      _emit(MessagesUpdatedEvent(groupIdHex));
      return;
    }

    final targetPeers = onlyPeerHex != null
        ? <String>[onlyPeerHex]
        : (rec.pendingPeersHex.isNotEmpty
              ? rec.pendingPeersHex
                    .where(meta.peerDevicePksHex.contains)
                    .toList()
              : meta.peerDevicePksHex);
    if (targetPeers.isEmpty) {
      targetPeers.addAll(meta.peerDevicePksHex);
    }

    final frame = GroupFrameWire(
      groupId: decodeHex(groupIdHex),
      wireFrame: wireFrame,
    ).encode();
    final errors = <String>[];
    var sentAny = false;
    for (final peerHex in targetPeers) {
      try {
        await transport.sendFrame(peerId: decodeHex(peerHex), frame: frame);
        sentAny = true;
      } catch (e) {
        errors.add(e.toString());
      }
    }
    if (errors.isNotEmpty && !sentAny) {
      rec.state = DeliveryState.failed;
      rec.errorDetail = errors.join('; ');
    } else if (rec.state != DeliveryState.recipientAcknowledged) {
      rec.state = DeliveryState.waitingForPeer;
      rec.forwardedAtSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      rec.errorDetail = null;
    }
    _saveDeliveryRecord(device, msgIdHex, rec);
    _emit(MessagesUpdatedEvent(groupIdHex));
  }

  void saveDraft({required String groupIdHex, required String text}) {
    final gid = decodeHex(groupIdHex);
    _guardDevice((d) {
      if (text.isEmpty) {
        d.clearDraft(groupId: gid);
      } else {
        d.saveDraft(groupId: gid, text: text);
      }
    });
  }

  String? loadDraft(String groupIdHex) {
    return _guardDevice((d) => d.loadDraft(groupId: decodeHex(groupIdHex)));
  }

  List<SearchHitView> searchMessages(String query) {
    if (query.trim().isEmpty) return const [];
    final hits = <SearchHitView>[];
    for (final entry in _groups.entries) {
      final meta = _groupMeta[entry.key];
      final title = meta?.title ?? 'Group';
      final groupHits = entry.value.searchMessages(query: query);
      for (final hit in groupHits) {
        hits.add(
          SearchHitView(
            groupIdHex: entry.key,
            groupTitle: title,
            msgIdHex: encodeHex(hit.envelope.msgId),
            authorPersonaHex: encodeHex(hit.envelope.authorPersona),
            effectiveText: hit.effectiveText,
          ),
        );
      }
    }
    return hits;
  }

  List<ActiveLeafView> activeLeaves(String groupIdHex) {
    return _guardGroup(groupIdHex, (group) {
      return group
          .activeLeaves()
          .map(
            (l) => ActiveLeafView(
              leafIndex: l.leafIndex,
              personaPk: l.personaPk,
              deviceMlsPk: l.deviceMlsPk,
              issuedSeq: l.issuedSeq,
            ),
          )
          .toList();
    });
  }

  List<DiscoveredPeerInfo> discoveredPeers() {
    return _discoveredAddrsByPeer.entries
        .map(
          (e) => DiscoveredPeerInfo(
            peerId: decodeHex(e.key),
            peerIdHex: e.key,
            addrs: e.value,
            isConnected: _connectedPeers.contains(e.key),
          ),
        )
        .toList();
  }

  BackfillExporter _ensureBackfillExporter(ChatDevice device) {
    return _backfillExporter ??= BackfillExporter.fromDevice(device);
  }

  Future<DelegatedEnrollmentRequest> prepareDelegatedEnrollment({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
  }) {
    return _serialized(() async {
      final masterCopy = Uint8List.fromList(masterKey);
      try {
        final pending = ChatDevice.prepareDelegatedEnrollment(
          dbPath: dbPath,
          anchorPath: anchorPath,
          masterKey: masterCopy,
        );
        return DelegatedEnrollmentRequest(
          deviceMlsPk: pending.deviceMlsPk,
          deviceNonce: pending.deviceNonce,
        );
      } finally {
        zeroizeBytes(masterCopy);
      }
    });
  }

  Future<DeviceAuthorizationBundle> authorizeSecondaryDevice({
    required Uint8List personaSeed,
    required Uint8List deviceMlsPk,
    required Uint8List deviceNonce,
  }) {
    return _serialized(() async {
      final seedCopy = Uint8List.fromList(personaSeed);
      try {
        final transport = _transport;
        if (transport == null) {
          throw const DisposedException('P2P transport is not started');
        }
        return _guardDevice<DeviceAuthorizationBundle>((device) {
          final seq = _nextDeviceIssuedSeq;
          _nextDeviceIssuedSeq = seq + 1;
          _saveAppIndex(device);
          final authCbor = ChatDevice.signDeviceAuthorization(
            personaSeed: seedCopy,
            deviceMlsPk: deviceMlsPk,
            deviceNonce: deviceNonce,
            issuedSeq: seq,
          );
          return DeviceAuthorizationBundle(
            authorizationCbor: authCbor,
            issuedSeq: seq,
            d1PeerId: transport.peerId,
            d1Addr: transport.localAddr,
          );
        });
      } finally {
        zeroizeBytes(seedCopy);
      }
    });
  }

  Future<VaultIdentityInfo> openWithAuthorization({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
    required Uint8List p2pSeed,
    required Uint8List authorizationCbor,
    required String displayName,
  }) {
    return _serialized(() async {
      final masterCopy = Uint8List.fromList(masterKey);
      final p2pCopy = Uint8List.fromList(p2pSeed);
      try {
        _displayName = displayName.trim().isEmpty ? 'Me' : displayName.trim();
        _vaultDirPath = p.dirname(dbPath);
        _transportRegistry.setDataDir(_vaultDirPath!);
        final device = ChatDevice.openWithAuthorization(
          dbPath: dbPath,
          anchorPath: anchorPath,
          masterKey: masterCopy,
          authorizationCbor: authorizationCbor,
        );
        _device = device;
        _carrierCache ??= P2pCarrierCache.create();
        _saveAppIndex(device);
        await _startTransport(p2pCopy);
        final info = identityInfo();
        _emit(VaultReadyEvent(info));
        return info;
      } finally {
        zeroizeBytes(masterCopy);
        zeroizeBytes(p2pCopy);
      }
    });
  }

  Uint8List createKeyPackage() => _guardDevice((d) => d.createKeyPackage());

  Future<void> expectWelcomeFromPeer({
    required Uint8List peerId,
    String? addr,
  }) async {
    await _serialized(() async {
      final peerHex = encodeHex(peerId);
      final nowMs = DateTime.now().millisecondsSinceEpoch;
      _solicitedWelcomePeers[peerHex] = nowMs + 5 * 60 * 1000;
    });
    if (addr != null && addr.isNotEmpty) {
      try {
        await _transport?.connect(addr, expectedPeerId: peerId);
      } catch (_) {}
    }
  }

  Future<void> linkSecondaryDeviceToGroup({
    required String groupIdHex,
    required Uint8List d2KeyPackage,
    required Uint8List d2PeerId,
    String? d2Addr,
  }) async {
    if (d2Addr != null && d2Addr.isNotEmpty) {
      try {
        await _transport?.connect(d2Addr, expectedPeerId: d2PeerId);
      } catch (_) {}
    }

    final prepared = await _serialized(() async {
      final meta = _groupMeta[groupIdHex];
      if (meta == null) {
        throw InvalidArgumentsException('Unknown group: $groupIdHex');
      }
      final groupId = decodeHex(groupIdHex);
      final roster = meta.memberPersonaPksHex.map(decodeHex).toList();
      final added = _guardGroup(groupIdHex, (group) {
        final res = group.addLeaves(
          keyPackages: [d2KeyPackage],
          rosterPersonaPks: roster,
        );
        _transport?.cacheCommit(
          groupId: groupId,
          epoch: group.epoch,
          commitBytes: res.commitFrame,
        );
        return res;
      });
      final d2PeerHex = encodeHex(d2PeerId);
      if (d2Addr != null && d2Addr.isNotEmpty) {
        _peerAddrByPeerId[d2PeerHex] = d2Addr;
      }
      final existingPeers = meta.peerDevicePksHex
          .where((pHex) => pHex != d2PeerHex)
          .toList();
      final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final cachedRoutes = _verifiedDeviceRoutes[groupIdHex];
      cachedRoutes?.removeWhere((_, entry) => entry.expiresAtSecs < nowSecs);
      final relayedRouteFrames = <Uint8List>[];
      final transport = _transport;
      if (transport != null) {
        final ownRoute = _guardDevice(
          (device) => _buildOwnDeviceRouteWire(device, groupId, transport),
        );
        relayedRouteFrames.add(ownRoute.encode());
      }
      if (cachedRoutes != null) {
        for (final pHex in existingPeers) {
          final cached = cachedRoutes[pHex];
          if (cached != null && cached.expiresAtSecs >= nowSecs) {
            relayedRouteFrames.add(cached.msg.encode());
          }
        }
      }
      if (!meta.peerDevicePksHex.contains(d2PeerHex)) {
        meta.peerDevicePksHex.add(d2PeerHex);
      }
      meta.lastActivityMs = DateTime.now().millisecondsSinceEpoch;
      _guardDevice((device) {
        _recordPeerForPersona(meta, encodeHex(device.personaPk), d2PeerHex);
        _saveGroupMeta(device, meta);
      });
      _syncGroupCommitPeers(groupIdHex);
      return (
        welcomeWire: WelcomeWire(
          groupId: groupId,
          title: meta.title,
          isOneToOne: meta.isOneToOne,
          rosterPersonaPks: roster,
          welcomeFrame: added.welcomeFrame,
        ).encode(),
        commitWire: GroupFrameWire(
          groupId: groupId,
          wireFrame: added.commitFrame,
        ).encode(),
        existingPeers: existingPeers,
        relayedRouteFrames: relayedRouteFrames,
      );
    });

    final transport = _transport;
    if (transport != null) {
      await transport.sendFrame(peerId: d2PeerId, frame: prepared.welcomeWire);
      for (final routeFrame in prepared.relayedRouteFrames) {
        try {
          await transport.sendFrame(peerId: d2PeerId, frame: routeFrame);
        } catch (_) {}
      }
      for (final peerHex in prepared.existingPeers) {
        try {
          await transport.sendFrame(
            peerId: decodeHex(peerHex),
            frame: prepared.commitWire,
          );
        } catch (_) {}
      }
    }
    _emit(const GroupsUpdatedEvent());
  }

  Uint8List _routeProofNonce(Uint8List groupId, Uint8List peerId, String addr) {
    return ChatGroupHandle.computeP2pDeliveryId(
      groupId: groupId,
      frameBytes: Uint8List.fromList(
        utf8.encode('mc0:route:${encodeHex(peerId)}:$addr'),
      ),
    );
  }

  String _routeProofOrigin(Uint8List groupId, Uint8List peerId) =>
      'mc0:route:${encodeHex(groupId)}:${encodeHex(peerId)}';

  DeviceRouteWire _buildOwnDeviceRouteWire(
    ChatDevice device,
    Uint8List groupId,
    AppP2pTransport transport,
  ) {
    final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final proof = device.signAuthProof(
      nonce: _routeProofNonce(groupId, transport.peerId, transport.localAddr),
      relayOrigin: _routeProofOrigin(groupId, transport.peerId),
      expiresAt: nowSecs + 300,
    );
    return DeviceRouteWire(
      groupId: groupId,
      peerId: transport.peerId,
      addr: transport.localAddr,
      authProofCbor: proof,
    );
  }

  Future<void> _announceOwnRouteToPeer(
    String groupIdHex,
    Uint8List targetPeerId,
  ) async {
    final prepared = await _serialized(() async {
      final t = _transport;
      final meta = _groupMeta[groupIdHex];
      if (t == null || meta == null || meta.isRestoredArchive) return null;
      if (constantTimeEquals(t.peerId, targetPeerId)) return null;
      final routeFrame = _guardDevice(
        (device) =>
            _buildOwnDeviceRouteWire(device, decodeHex(groupIdHex), t).encode(),
      );
      return (frame: routeFrame, t: t);
    });
    if (prepared == null) return;
    try {
      await prepared.t.sendFrame(peerId: targetPeerId, frame: prepared.frame);
    } catch (_) {}
  }

  bool _recordPeerForPersona(
    _StoredGroupMeta meta,
    String personaHex,
    String peerHex,
  ) {
    meta.peerIdByPersonaHex[personaHex] = peerHex;
    final list = meta.peerIdsByPersonaHex.putIfAbsent(
      personaHex,
      () => <String>[],
    );
    var changed = false;
    if (!list.contains(peerHex)) {
      list.add(peerHex);
      changed = true;
    }
    while (list.length > _maxPeerIdsPerPersona) {
      final evicted = list.removeAt(0);
      changed = true;
      final stillReferenced = meta.peerIdsByPersonaHex.entries.any(
        (e) => e.key != personaHex && e.value.contains(evicted),
      );
      if (!stillReferenced) {
        meta.peerDevicePksHex.remove(evicted);
      }
    }
    return changed;
  }

  void _handleDeviceRoute(Uint8List fromPeerId, DeviceRouteWire msg) {
    final gidHex = encodeHex(msg.groupId);
    final meta = _groupMeta[gidHex];
    final group = _groups[gidHex];
    if (meta == null || group == null) return;

    final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final AuthProofData proof;
    try {
      proof = TransportProtocol.verifyAuthProof(
        authProofCbor: msg.authProofCbor,
        expectedOrigin: _routeProofOrigin(msg.groupId, msg.peerId),
      );
    } catch (_) {
      return;
    }
    final expectedNonce = _routeProofNonce(msg.groupId, msg.peerId, msg.addr);
    if (!constantTimeEquals(proof.nonce, expectedNonce) ||
        proof.expiresAt < nowSecs) {
      return;
    }

    final matchingLeaves = group
        .activeLeaves()
        .where((leaf) => constantTimeEquals(leaf.deviceMlsPk, proof.devicePk))
        .toList();
    if (matchingLeaves.isEmpty) {
      final fromHex = encodeHex(fromPeerId);
      final buf = _pendingDeviceRoutes.putIfAbsent(
        gidHex,
        () => <({String fromHex, int expiresAtSecs, DeviceRouteWire msg})>[],
      );
      buf.removeWhere((e) => e.expiresAtSecs < nowSecs);
      final fromCount = buf.where((e) => e.fromHex == fromHex).length;
      if (fromCount < 2 && buf.length < 16) {
        buf.add((fromHex: fromHex, expiresAtSecs: proof.expiresAt, msg: msg));
      }
      return;
    }
    final matchedLeaf = matchingLeaves.first;

    final peerHex = encodeHex(msg.peerId);
    final selfPeerHex = _transport == null ? '' : encodeHex(_transport!.peerId);
    if (peerHex == selfPeerHex) return;

    final verifiedByGroup = _verifiedDeviceRoutes.putIfAbsent(
      gidHex,
      () => <String, ({int expiresAtSecs, DeviceRouteWire msg})>{},
    );
    verifiedByGroup.removeWhere((_, entry) => entry.expiresAtSecs < nowSecs);
    if (verifiedByGroup.containsKey(peerHex) ||
        verifiedByGroup.length < maxWireRosterEntries) {
      verifiedByGroup[peerHex] = (expiresAtSecs: proof.expiresAt, msg: msg);
    }

    final wasNewPeer = !meta.peerDevicePksHex.contains(peerHex);
    var changed = false;
    if (wasNewPeer && meta.peerDevicePksHex.length < maxWireRosterEntries) {
      meta.peerDevicePksHex.add(peerHex);
      changed = true;
    }
    if (_recordPeerForPersona(
      meta,
      encodeHex(matchedLeaf.personaPk),
      peerHex,
    )) {
      changed = true;
    }
    if (msg.addr.isNotEmpty) {
      _peerAddrByPeerId[peerHex] = msg.addr;
    }
    if (changed) {
      _guardDevice((device) => _saveGroupMeta(device, meta));
      _syncGroupCommitPeers(gidHex);
      _emit(const GroupsUpdatedEvent());
    }
    final transport = _transport;
    if (!wasNewPeer &&
        transport != null &&
        msg.addr.isNotEmpty &&
        !_connectedPeers.contains(peerHex)) {
      unawaited(
        transport
            .connect(msg.addr, expectedPeerId: msg.peerId)
            .catchError((_) => msg.peerId),
      );
    }
    if (wasNewPeer && transport != null) {
      final personaHex = encodeHex(matchedLeaf.personaPk);
      final personaPeers =
          meta.peerIdsByPersonaHex[personaHex] ?? const <String>[];
      _guardDevice((device) {
        for (final msgIdHex in meta.pendingMsgIdsHex) {
          final rec = _loadDeliveryRecord(device, msgIdHex);
          if (rec == null || rec.pendingPeersHex.isEmpty) continue;
          if (!rec.pendingPeersHex.contains(peerHex) &&
              rec.pendingPeersHex.any(personaPeers.contains)) {
            rec.pendingPeersHex.add(peerHex);
            _saveDeliveryRecord(device, msgIdHex, rec);
          }
        }
      });
      if (!meta.isRestoredArchive) {
        final ownRouteFrame = _guardDevice(
          (device) =>
              _buildOwnDeviceRouteWire(device, msg.groupId, transport).encode(),
        );
        unawaited(() async {
          if (msg.addr.isNotEmpty && !_connectedPeers.contains(peerHex)) {
            try {
              await transport.connect(msg.addr, expectedPeerId: msg.peerId);
            } catch (_) {}
          }
          try {
            await transport.sendFrame(peerId: msg.peerId, frame: ownRouteFrame);
          } catch (_) {}
        }());
      }
      unawaited(
        _serialized(() async {
          await _flushPendingReceipts();
          await _flushPendingOutboxForPeer(peerHex);
        }),
      );
    }
  }

  void _drainPendingDeviceRoutes(String groupIdHex) {
    final pending = _pendingDeviceRoutes.remove(groupIdHex);
    if (pending == null || pending.isEmpty) return;
    for (final entry in pending) {
      _handleDeviceRoute(decodeHex(entry.fromHex), entry.msg);
    }
  }

  Future<Uint8List> reconnectPeerAddress({
    required String addr,
    Uint8List? contactPersonaPk,
  }) async {
    final transport = _transport;
    if (transport == null) {
      throw const DisposedException('P2P transport is not started');
    }
    final trimmedAddr = addr.trim();
    if (trimmedAddr.isEmpty) {
      throw InvalidArgumentsException('Peer address cannot be empty');
    }

    final targetPersonaHex = contactPersonaPk == null
        ? null
        : encodeHex(contactPersonaPk);

    final nonce = generateRandomBytes(32);
    final prep = await _serialized(() async {
      final expectedDevicePksHex = <String>{};
      Uint8List? knockToken;
      _guardDevice((device) {
        final selfDeviceHex = encodeHex(device.deviceMlsPk);
        for (final entry in _groupMeta.entries) {
          final meta = entry.value;
          if (meta.isRestoredArchive) continue;
          if (targetPersonaHex != null &&
              !meta.memberPersonaPksHex.contains(targetPersonaHex)) {
            continue;
          }
          final group = _groups[entry.key];
          if (group == null) continue;
          final leaves = group.activeLeaves();
          var groupHasExpected = false;
          for (final leaf in leaves) {
            final devHex = encodeHex(leaf.deviceMlsPk);
            if (devHex == selfDeviceHex) continue;
            if (targetPersonaHex != null &&
                encodeHex(leaf.personaPk) != targetPersonaHex) {
              continue;
            }
            expectedDevicePksHex.add(devHex);
            groupHasExpected = true;
          }
          if (groupHasExpected && knockToken == null) {
            knockToken = _reconnectKnockToken(group, nonce);
          }
        }
      });
      if (knockToken == null || expectedDevicePksHex.isEmpty) {
        throw InvalidArgumentsException(
          'No active group members found to reconnect',
        );
      }
      return (
        knockToken: knockToken!,
        expectedDevicePksHex: expectedDevicePksHex,
      );
    });

    final remotePeerId = await transport.connect(trimmedAddr);
    final remotePeerHex = encodeHex(remotePeerId);
    final origin = canonicalLanOrigin(transport.peerId, remotePeerId);
    final knockToken = prep.knockToken;
    final completer = Completer<Uint8List>();
    _pendingReconnects[remotePeerHex] = _PendingReconnect(
      nonce: nonce,
      origin: origin,
      expectedDevicePksHex: prep.expectedDevicePksHex,
      completer: completer,
    );

    final Uint8List verifiedDevicePk;
    try {
      await transport.sendFrame(
        peerId: remotePeerId,
        frame: AuthChallengeWire(
          nonce: nonce,
          origin: origin,
          knockToken: knockToken,
        ).encode(),
      );
      verifiedDevicePk = await completer.future.timeout(
        const Duration(seconds: 15),
        onTimeout: () {
          _pendingReconnects.remove(remotePeerHex);
          throw const TimeoutP2pException(
            'Timed out waiting for peer authentication',
          );
        },
      );
    } catch (_) {
      _pendingReconnects.remove(remotePeerHex);
      rethrow;
    }

    _peerAddrByPeerId[remotePeerHex] = trimmedAddr;
    final verifiedDeviceHex = encodeHex(verifiedDevicePk);
    final routeFrames = await _serialized(() async {
      final t = _transport;
      if (t == null) return <Uint8List>[];
      final frames = <Uint8List>[];
      _guardDevice((device) {
        for (final entry in _groupMeta.entries) {
          final gidHex = entry.key;
          final meta = entry.value;
          if (meta.isRestoredArchive) continue;
          if (targetPersonaHex != null &&
              !meta.memberPersonaPksHex.contains(targetPersonaHex)) {
            continue;
          }
          final group = _groups[gidHex];
          if (group == null) continue;
          final matchingLeaves = group
              .activeLeaves()
              .where((leaf) => encodeHex(leaf.deviceMlsPk) == verifiedDeviceHex)
              .toList();
          if (matchingLeaves.isEmpty) continue;

          final personaHex = encodeHex(matchingLeaves.first.personaPk);
          var changed = false;
          if (!meta.peerDevicePksHex.contains(remotePeerHex) &&
              meta.peerDevicePksHex.length < maxWireRosterEntries) {
            meta.peerDevicePksHex.add(remotePeerHex);
            changed = true;
          }
          if (_recordPeerForPersona(meta, personaHex, remotePeerHex)) {
            changed = true;
          }
          final personaPeers =
              meta.peerIdsByPersonaHex[personaHex] ?? const <String>[];
          for (final msgIdHex in meta.pendingMsgIdsHex) {
            final rec = _loadDeliveryRecord(device, msgIdHex);
            if (rec == null || rec.pendingPeersHex.isEmpty) continue;
            if (!rec.pendingPeersHex.contains(remotePeerHex) &&
                rec.pendingPeersHex.any(personaPeers.contains)) {
              rec.pendingPeersHex.add(remotePeerHex);
              _saveDeliveryRecord(device, msgIdHex, rec);
            }
          }
          if (changed) {
            _saveGroupMeta(device, meta);
            _syncGroupCommitPeers(gidHex);
          }
          frames.add(
            _buildOwnDeviceRouteWire(device, decodeHex(gidHex), t).encode(),
          );
        }
      });
      if (frames.isNotEmpty) {
        _emit(const GroupsUpdatedEvent());
      }
      return frames;
    });

    for (final frame in routeFrames) {
      await transport.sendFrame(peerId: remotePeerId, frame: frame);
    }
    unawaited(
      _serialized(() async {
        await _flushPendingReceipts();
        await _flushPendingOutboxForPeer(remotePeerHex);
      }),
    );
    return remotePeerId;
  }

  Future<void> setBackfillGroupOptIn({
    required String groupIdHex,
    required bool enabled,
    int historyFromEpoch = 0,
  }) {
    return _serialized(() async {
      final meta = _groupMeta[groupIdHex];
      if (meta == null) {
        throw InvalidArgumentsException('Unknown group: $groupIdHex');
      }
      _guardDevice((device) {
        final exporter = _ensureBackfillExporter(device);
        exporter.setGroupOptIn(
          groupId: decodeHex(groupIdHex),
          enabled: enabled,
          historyFromEpoch: historyFromEpoch,
        );
        meta.backfillOptIn = enabled;
        meta.backfillHistoryFromEpoch = historyFromEpoch;
        _saveGroupMeta(device, meta);
      });
      _emit(const GroupsUpdatedEvent());
    });
  }

  Future<void> _handleBackfillRequest(
    Uint8List fromPeerId,
    BackfillRequestWire req,
  ) async {
    final transport = _transport;
    if (transport == null) return;
    final fromHex = encodeHex(fromPeerId);
    final gidHex = encodeHex(req.groupId);

    Future<void> sendError(String err) async {
      final trimmed = err.length > maxWireReasonLength
          ? err.substring(0, maxWireReasonLength)
          : err;
      try {
        await transport.sendFrame(
          peerId: fromPeerId,
          frame: BackfillOfferWire(
            requestId: req.requestId,
            error: trimmed,
          ).encode(),
        );
      } catch (_) {}
    }

    final nowMs = DateTime.now().millisecondsSinceEpoch;
    if (!_checkAndRecordPeerRateLimit(
      _blobRequestTimestampsByPeer,
      fromHex,
      nowMs,
      windowMs: _blobRateWindowMs,
      maxPerPeer: _maxBlobRequestsPerWindow,
    )) {
      await sendError('Backfill rate limit exceeded');
      return;
    }

    final meta = _groupMeta[gidHex];
    if (meta == null || !meta.peerDevicePksHex.contains(fromHex)) {
      await sendError('Unauthorized backfill request');
      return;
    }
    if (!meta.backfillOptIn) {
      await sendError('Backfill is not enabled for this group');
      return;
    }

    try {
      final offerBytes = _guardDevice((device) {
        final group = _groups[gidHex];
        if (group == null) {
          throw InvalidArgumentsException('Unknown group: $gidHex');
        }
        final exporter = _ensureBackfillExporter(device);
        final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
        exporter.pruneExpired(nowSecs);
        exporter.pushGroupArchive(group);
        final roster = meta.memberPersonaPksHex.map(decodeHex).toList();
        return exporter.serveRequest(
          group: group,
          requestBytes: req.requestBytes,
          rosterPersonaPks: roster,
          now: nowSecs,
          offerTtlSecs: 300,
        );
      });
      await transport.sendFrame(
        peerId: fromPeerId,
        frame: BackfillOfferWire(
          requestId: req.requestId,
          offerBytes: offerBytes,
        ).encode(),
      );
    } catch (_) {
      await sendError('Failed to serve backfill request');
    }
  }

  Future<void> _handleBackfillRangeRequest(
    Uint8List fromPeerId,
    BackfillRangeRequestWire req,
  ) async {
    final transport = _transport;
    if (transport == null) return;
    final fromHex = encodeHex(fromPeerId);
    final gidHex = encodeHex(req.groupId);

    Future<void> sendError(String err) async {
      final trimmed = err.length > maxWireReasonLength
          ? err.substring(0, maxWireReasonLength)
          : err;
      try {
        await transport.sendFrame(
          peerId: fromPeerId,
          frame: BackfillRangeResponseWire(
            requestId: req.requestId,
            error: trimmed,
          ).encode(),
        );
      } catch (_) {}
    }

    final nowMs = DateTime.now().millisecondsSinceEpoch;
    if (!_checkAndRecordPeerRateLimit(
      _blobRequestTimestampsByPeer,
      fromHex,
      nowMs,
      windowMs: _blobRateWindowMs,
      maxPerPeer: _maxBlobRequestsPerWindow,
    )) {
      await sendError('Backfill range rate limit exceeded');
      return;
    }

    final meta = _groupMeta[gidHex];
    final exporter = _backfillExporter;
    if (meta == null ||
        !meta.peerDevicePksHex.contains(fromHex) ||
        exporter == null) {
      await sendError('Unauthorized backfill range request');
      return;
    }

    try {
      final rangeBytes = exporter.serveRange(
        blobHash: decodeHex(req.blobHashHex),
        startChunk: req.startChunk,
        chunkCount: req.chunkCount,
      );
      await transport.sendFrame(
        peerId: fromPeerId,
        frame: BackfillRangeResponseWire(
          requestId: req.requestId,
          rangeBytes: rangeBytes,
        ).encode(),
      );
    } catch (_) {
      await sendError('Failed to serve backfill range');
    }
  }

  void _handleBackfillComplete(Uint8List fromPeerId, BackfillCompleteWire msg) {
    final fromHex = encodeHex(fromPeerId);
    final gidHex = encodeHex(msg.groupId);
    final meta = _groupMeta[gidHex];
    if (meta == null || !meta.peerDevicePksHex.contains(fromHex)) return;
    try {
      _backfillExporter?.completeOffer(decodeHex(msg.blobHashHex));
    } catch (_) {}
  }

  Future<BackfillImportResult> requestGroupBackfill({
    required String groupIdHex,
    required Uint8List d1PeerId,
    int personaJoinEpoch = 0,
    Uint8List? cursor,
  }) async {
    final prep = await _serialized(() async {
      final transport = _transport;
      if (transport == null) {
        throw const DisposedException('P2P transport is not started');
      }
      final meta = _groupMeta[groupIdHex];
      if (meta == null) {
        throw InvalidArgumentsException('Unknown group: $groupIdHex');
      }
      final groupId = decodeHex(groupIdHex);
      final d2JoinEpoch = meta.joinEpoch > 0
          ? meta.joinEpoch
          : _guardGroup(groupIdHex, (g) => g.epoch);
      final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final created = _guardDevice(
        (device) => PendingBackfillRequest.createForDevice(
          device: device,
          groupId: groupId,
          d2JoinEpoch: d2JoinEpoch,
          expiresAt: nowSecs + 300,
          cursor: cursor,
        ),
      );
      final reqId = _nextBackfillReqId++;
      final offerCompleter = Completer<Uint8List>();
      _pendingBackfillOffers[reqId] = (
        expectedPeerHex: encodeHex(d1PeerId),
        completer: offerCompleter,
      );
      return (
        transport: transport,
        groupId: groupId,
        created: created,
        reqId: reqId,
        offerCompleter: offerCompleter,
      );
    });

    try {
      await prep.transport.sendFrame(
        peerId: d1PeerId,
        frame: BackfillRequestWire(
          requestId: prep.reqId,
          groupId: prep.groupId,
          requestBytes: prep.created.requestBytes,
        ).encode(),
      );
      final offerBytes = await prep.offerCompleter.future.timeout(
        const Duration(seconds: 20),
        onTimeout: () {
          throw const TimeoutP2pException(
            'Timed out waiting for backfill offer',
          );
        },
      );

      final pullInit = await _serialized(() async {
        final pointerCbor = prep.created.pending.unsealOffer(
          offerBytes: offerBytes,
          now: DateTime.now().millisecondsSinceEpoch ~/ 1000,
        );
        try {
          final ptrMeta = BlobEncoder.inspectPointer(pointerCbor);
          final blobHashHex = encodeHex(ptrMeta.blobHash);
          final chunkDir = _vaultDirPath == null
              ? null
              : p.join(_vaultDirPath!, 'blob_chunks');
          if (chunkDir != null) {
            await Directory(chunkDir).create(recursive: true);
          }
          final useDiskChunks = !Platform.isWindows && chunkDir != null;
          final puller = _guardDevice(
            (device) => BlobPuller.start(
              pointerCbor: pointerCbor,
              device: useDiskChunks ? device : null,
              chunkDir: useDiskChunks ? chunkDir : null,
            ),
          );
          return (puller: puller, blobHashHex: blobHashHex);
        } finally {
          zeroizeBytes(pointerCbor);
        }
      });

      try {
        while (!await _serialized(() async => pullInit.puller.isComplete)) {
          final requests = await _serialized(
            () async => pullInit.puller.nextRequests(
              maxBatch: 4,
              maxChunksPerRange: _maxBlobRangeChunksPerRequest,
            ),
          );
          if (requests.isEmpty) break;
          for (final r in requests) {
            final rangeReqId = _nextBackfillReqId++;
            final rangeCompleter = Completer<Uint8List>();
            _pendingBackfillRanges[rangeReqId] = (
              expectedPeerHex: encodeHex(d1PeerId),
              completer: rangeCompleter,
            );
            try {
              await prep.transport.sendFrame(
                peerId: d1PeerId,
                frame: BackfillRangeRequestWire(
                  requestId: rangeReqId,
                  groupId: prep.groupId,
                  blobHashHex: pullInit.blobHashHex,
                  startChunk: r.startChunk,
                  chunkCount: r.chunkCount,
                ).encode(),
              );
              final rangeBytes = await rangeCompleter.future.timeout(
                const Duration(seconds: 20),
                onTimeout: () {
                  throw const TimeoutP2pException(
                    'Timed out waiting for backfill range',
                  );
                },
              );
              await _serialized(() async {
                pullInit.puller.ingestRange(
                  startChunk: r.startChunk,
                  chunkCount: r.chunkCount,
                  baoBytes: rangeBytes,
                );
              });
            } finally {
              _pendingBackfillRanges.remove(rangeReqId);
            }
          }
        }

        final applied = await _serialized(() async {
          final bundleBytes = pullInit.puller.finish();
          try {
            final res = _guardGroup(
              groupIdHex,
              (group) => group.importHistoryBundle(
                personaJoinEpoch: personaJoinEpoch,
                bundleBytes: bundleBytes,
              ),
            );
            final meta = _groupMeta[groupIdHex];
            if (meta != null) {
              meta.lastActivityMs = DateTime.now().millisecondsSinceEpoch;
              _guardDevice((device) => _saveGroupMeta(device, meta));
            }
            return res;
          } finally {
            zeroizeBytes(bundleBytes);
          }
        });

        try {
          await prep.transport.sendFrame(
            peerId: d1PeerId,
            frame: BackfillCompleteWire(
              groupId: prep.groupId,
              blobHashHex: pullInit.blobHashHex,
            ).encode(),
          );
        } catch (_) {}

        _emit(MessagesUpdatedEvent(groupIdHex));
        _emit(const GroupsUpdatedEvent());

        return BackfillImportResult(
          importedCount: applied.importedCount,
          deduplicatedCount: applied.deduplicatedCount,
          nextCursor: applied.nextCursor,
        );
      } finally {
        pullInit.puller.dispose();
      }
    } finally {
      _pendingBackfillOffers.remove(prep.reqId);
      prep.created.pending.dispose();
    }
  }

  List<ChatEnvelope> _orderEnvelopesForBackup(
    ChatDevice device,
    List<ChatEnvelope> envelopes,
  ) {
    if (envelopes.length <= 1) return envelopes;
    final ids = <String>[];
    final byId = <String, ChatEnvelope>{};
    final indexById = <String, int>{};
    final tsById = <String, int>{};
    for (var i = 0; i < envelopes.length; i++) {
      final env = envelopes[i];
      final idHex = encodeHex(env.msgId);
      if (byId.containsKey(idHex)) continue;
      ids.add(idHex);
      byId[idHex] = env;
      indexById[idHex] = i;
      tsById[idHex] = _loadDeliveryRecord(device, idHex)?.timestampMs ?? 0;
    }

    final children = <String, List<String>>{};
    final inDegree = <String, int>{for (final id in ids) id: 0};
    for (final id in ids) {
      final env = byId[id]!;
      final seenParents = <String>{};
      for (final parent in env.parents) {
        final parentHex = encodeHex(parent);
        if (parentHex == id ||
            !byId.containsKey(parentHex) ||
            !seenParents.add(parentHex)) {
          continue;
        }
        children.putIfAbsent(parentHex, () => <String>[]).add(id);
        inDegree[id] = (inDegree[id] ?? 0) + 1;
      }
    }

    int compareNodes(String a, String b) {
      final tsA = tsById[a] ?? 0;
      final tsB = tsById[b] ?? 0;
      if (tsA > 0 && tsB > 0 && tsA != tsB) {
        return tsA.compareTo(tsB);
      }
      return (indexById[a] ?? 0).compareTo(indexById[b] ?? 0);
    }

    final ready = <String>[
      for (final id in ids)
        if ((inDegree[id] ?? 0) == 0) id,
    ]..sort(compareNodes);
    final ordered = <ChatEnvelope>[];
    final visited = <String>{};

    while (ready.isNotEmpty) {
      final current = ready.removeAt(0);
      if (!visited.add(current)) continue;
      ordered.add(byId[current]!);
      for (final child in children[current] ?? const <String>[]) {
        final nextDeg = (inDegree[child] ?? 0) - 1;
        inDegree[child] = nextDeg;
        if (nextDeg == 0) {
          ready.add(child);
        }
      }
      if (ready.length > 1) {
        ready.sort(compareNodes);
      }
    }

    if (ordered.length < ids.length) {
      final remaining = [
        for (final id in ids)
          if (!visited.contains(id)) id,
      ]..sort(compareNodes);
      for (final id in remaining) {
        ordered.add(byId[id]!);
      }
    }
    return ordered;
  }

  Future<BackupExportResult> exportMeshBackup({
    String? recoveryKeyBase32,
    Uint8List? personaSeed,
    int? maxMessagesPerGroup,
  }) {
    return _serialized(() async {
      final seedCopy = personaSeed == null
          ? null
          : Uint8List.fromList(personaSeed);
      final key =
          (recoveryKeyBase32 == null || recoveryKeyBase32.trim().isEmpty)
          ? RecoveryKey.generate()
          : RecoveryKey.fromBase32(recoveryKeyBase32.trim());
      try {
        return _guardDevice<BackupExportResult>((device) {
          final contacts = device.loadContacts();
          final prefs = device.loadNotificationPrefs();
          final groups = <BackupGroupMetadata>[];
          final messages = <ChatEnvelope>[];
          for (final meta in _groupMeta.values) {
            final gid = decodeHex(meta.groupIdHex);
            final handle = _groups[meta.groupIdHex];
            groups.add(
              BackupGroupMetadata(
                groupId: gid,
                title: meta.title,
                mute: prefs.muteSetting(gid),
              ),
            );
            if (handle != null) {
              final merged = <ChatEnvelope>[];
              final seenMsgIds = <String>{};
              void addIfNew(ChatEnvelope env) {
                if (seenMsgIds.add(encodeHex(env.msgId))) {
                  merged.add(env);
                }
              }

              for (final env in handle.chatArchive()) {
                addIfNew(env);
              }
              for (final env in _loadRestoredEnvelopes(device, gid)) {
                addIfNew(env);
              }
              for (final msgIdHex in _loadOutgoingMsgIds(device, meta)) {
                if (seenMsgIds.contains(msgIdHex)) continue;
                final rec = _loadDeliveryRecord(device, msgIdHex);
                if (rec == null ||
                    rec.groupIdHex != meta.groupIdHex ||
                    rec.envelopeChunks <= 0) {
                  continue;
                }
                final env = _loadEnvelopeChunks(
                  device,
                  msgIdHex,
                  rec.envelopeChunks,
                );
                if (env != null) {
                  addIfNew(env);
                }
              }

              var groupMessages = _orderEnvelopesForBackup(device, merged);
              if (maxMessagesPerGroup != null &&
                  maxMessagesPerGroup >= 0 &&
                  groupMessages.length > maxMessagesPerGroup) {
                groupMessages = groupMessages.sublist(
                  groupMessages.length - maxMessagesPerGroup,
                );
              }
              messages.addAll(groupMessages);
            }
          }
          final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
          final archive = BackupArchive(
            exportedAt: nowSecs,
            personaSeed: seedCopy,
            contacts: contacts,
            groups: groups,
            messages: messages,
            notificationPrefs: prefs,
          );
          final meshbakBytes = key.exportBackup(archive);
          return BackupExportResult(
            meshbakBytes: meshbakBytes,
            recoveryKeyBase32: key.toBase32(),
            includedPersonaSeed: seedCopy != null,
            contactsCount: contacts.length,
            groupsCount: groups.length,
            messagesCount: messages.length,
          );
        });
      } finally {
        key.zeroize();
        if (seedCopy != null) zeroizeBytes(seedCopy);
      }
    });
  }

  Future<
    ({
      VaultIdentityInfo identity,
      BackupRestoreResult summary,
      Uint8List? restoredPersonaSeed,
    })
  >
  restoreFromMeshBackup({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
    required Uint8List p2pSeed,
    required Uint8List meshbakBytes,
    required String recoveryKeyBase32,
    required String displayName,
    Uint8List? fallbackPersonaSeed,
  }) {
    return _serialized(() async {
      final masterCopy = Uint8List.fromList(masterKey);
      final p2pCopy = Uint8List.fromList(p2pSeed);
      final fallbackCopy = fallbackPersonaSeed == null
          ? null
          : Uint8List.fromList(fallbackPersonaSeed);
      final key = RecoveryKey.fromBase32(recoveryKeyBase32.trim());
      Uint8List? archiveSeed;
      Uint8List? effectiveSeed;
      try {
        final archive = key.restoreBackup(meshbakBytes);
        archiveSeed = archive.personaSeed;
        final restoredSeed = archiveSeed != null;
        effectiveSeed = restoredSeed
            ? Uint8List.fromList(archiveSeed)
            : (fallbackCopy != null
                  ? Uint8List.fromList(fallbackCopy)
                  : generateRandomBytes(32));

        _displayName = displayName.trim().isEmpty ? 'Me' : displayName.trim();
        _vaultDirPath = p.dirname(dbPath);
        _transportRegistry.setDataDir(_vaultDirPath!);
        final device = ChatDevice.openOrCreate(
          dbPath: dbPath,
          anchorPath: anchorPath,
          masterKey: masterCopy,
          personaSeed: effectiveSeed,
        );
        _device = device;
        _carrierCache ??= P2pCarrierCache.create();

        for (final contact in archive.contacts) {
          device.upsertContact(contact);
        }
        device.saveNotificationPrefs(archive.notificationPrefs);

        final msgsByGroupHex = <String, List<ChatEnvelope>>{};
        for (final env in archive.messages) {
          msgsByGroupHex
              .putIfAbsent(encodeHex(env.groupId), () => <ChatEnvelope>[])
              .add(env);
        }

        var restoredMessages = 0;
        for (final gMeta in archive.groups) {
          final gidHex = encodeHex(gMeta.groupId);
          final handle = ChatGroupHandle.create(
            device: device,
            groupId: gMeta.groupId,
            isOneToOne: false,
            rosterPersonaPks: [device.personaPk],
          );
          _groups[gidHex] = handle;
          final stored = _StoredGroupMeta(
            groupIdHex: gidHex,
            title: (gMeta.title == null || gMeta.title!.trim().isEmpty)
                ? 'Restored Group'
                : gMeta.title!.trim(),
            isOneToOne: false,
            memberPersonaPksHex: [encodeHex(device.personaPk)],
            peerDevicePksHex: const [],
            pendingMsgIdsHex: <String>[],
            lastActivityMs: DateTime.now().millisecondsSinceEpoch,
            isRestoredArchive: true,
          );
          final groupMsgs = msgsByGroupHex[gidHex] ?? const <ChatEnvelope>[];
          for (var i = 0; i < groupMsgs.length; i++) {
            _saveRestoredEnvelope(device, gMeta.groupId, i, groupMsgs[i]);
            restoredMessages++;
          }
          device.saveDraft(
            groupId: _prefixedKey('mc0:rstcnt:', gMeta.groupId),
            text: '${groupMsgs.length}',
          );
          _groupMeta[gidHex] = stored;
          _saveGroupMeta(device, stored);
        }
        final safeSeqFloor = DateTime.now().millisecondsSinceEpoch ~/ 1000;
        if (_nextDeviceIssuedSeq < safeSeqFloor) {
          _nextDeviceIssuedSeq = safeSeqFloor;
        }
        _saveAppIndex(device);
        await _startTransport(p2pCopy);
        final info = identityInfo();
        _emit(VaultReadyEvent(info));
        _emit(const ContactsUpdatedEvent());
        _emit(const GroupsUpdatedEvent());

        return (
          identity: info,
          summary: BackupRestoreResult(
            restoredPersonaSeed: restoredSeed,
            contactsRestored: archive.contacts.length,
            groupsRestored: archive.groups.length,
            messagesRestored: restoredMessages,
          ),
          restoredPersonaSeed: restoredSeed
              ? Uint8List.fromList(archiveSeed)
              : null,
        );
      } finally {
        key.zeroize();
        zeroizeBytes(masterCopy);
        zeroizeBytes(p2pCopy);
        if (fallbackCopy != null) zeroizeBytes(fallbackCopy);
        if (archiveSeed != null) zeroizeBytes(archiveSeed);
        if (effectiveSeed != null) zeroizeBytes(effectiveSeed);
      }
    });
  }

  WebDavConfig? _loadWebDavConfig(ChatDevice device) {
    final raw = device.loadDraft(groupId: _webDavKey);
    if (raw == null || raw.isEmpty) return null;
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! Map<String, Object?>) return null;
      return WebDavConfig.fromJson(decoded);
    } catch (_) {
      return null;
    }
  }

  WebDavStatus loadWebDavStatus() {
    return _guardDevice((device) {
      final cfg = _loadWebDavConfig(device);
      if (cfg == null) return WebDavStatus.disconnected;
      return WebDavStatus(
        isConnected: true,
        baseUrl: cfg.baseUrl,
        username: cfg.username,
        remoteFileName: cfg.remoteFileName,
      );
    });
  }

  Future<void> saveWebDavConfig(WebDavConfig config) {
    config.resolveBackupUri();
    return _serialized(() async {
      _guardDevice((device) {
        device.saveDraft(
          groupId: _webDavKey,
          text: jsonEncode(config.toJson()),
        );
      });
    });
  }

  Future<void> clearWebDavConfig() {
    return _serialized(() async {
      _guardDevice((device) {
        device.clearDraft(groupId: _webDavKey);
      });
    });
  }

  Future<BackupExportResult> uploadBackupToWebDav({
    String? recoveryKeyBase32,
    Uint8List? personaSeed,
    int? maxMessagesPerGroup,
  }) async {
    final cfg = await _serialized(
      () async => _guardDevice((d) => _loadWebDavConfig(d)),
    );
    if (cfg == null) {
      throw StateError('WebDAV backup is not configured');
    }
    final exported = await exportMeshBackup(
      recoveryKeyBase32: recoveryKeyBase32,
      personaSeed: personaSeed,
      maxMessagesPerGroup: maxMessagesPerGroup,
    );
    await WebDavBackupClient().uploadBackup(cfg, exported.meshbakBytes);
    return exported;
  }

  Future<Uint8List> downloadBackupFromWebDav(WebDavConfig config) {
    return WebDavBackupClient().downloadBackup(config);
  }

  Future<int> importContacts(List<ContactProfile> contacts) {
    return _serialized(() async {
      var imported = 0;
      _guardDevice((device) {
        final existingByHex = {
          for (final c in device.loadContacts()) encodeHex(c.personaPk): c,
        };
        var totalCount = existingByHex.length;
        for (final c in contacts) {
          final pHex = encodeHex(c.personaPk);
          final existing = existingByHex[pHex];
          if (existing != null) {
            final merged = ContactProfile(
              personaPk: existing.personaPk,
              displayName: existing.displayName.isNotEmpty
                  ? existing.displayName
                  : c.displayName,
              nickname: existing.nickname ?? c.nickname,
              notes: existing.notes.isNotEmpty ? existing.notes : c.notes,
              trustLevel: existing.trustLevel,
              relayHints: existing.relayHints,
              knockToken: existing.knockToken,
            );
            device.upsertContact(merged);
            existingByHex[pHex] = merged;
            imported++;
          } else {
            if (totalCount >= ChatDevice.maxContacts) break;
            final inserted = ContactProfile(
              personaPk: c.personaPk,
              displayName: c.displayName,
              nickname: c.nickname,
              notes: c.notes,
              trustLevel: TrustLevel.unverifiedTofu,
              relayHints: c.relayHints,
              knockToken: c.knockToken,
            );
            device.upsertContact(inserted);
            existingByHex[pHex] = inserted;
            totalCount++;
            imported++;
          }
        }
      });
      if (imported > 0) {
        _emit(const ContactsUpdatedEvent());
      }
      return imported;
    });
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    _transportEpoch++;
    for (final pending in _pendingBootstraps.values) {
      if (!pending.completer.isCompleted) {
        pending.completer.completeError(
          const DisposedException('VaultEngine disposed'),
        );
      }
    }
    _pendingBootstraps.clear();
    for (final pending in _pendingBlobRequests.values) {
      if (!pending.completer.isCompleted) {
        pending.completer.completeError(
          const DisposedException('VaultEngine disposed'),
        );
      }
    }
    _pendingBlobRequests.clear();
    for (final pending in _pendingReconnects.values) {
      if (!pending.completer.isCompleted) {
        pending.completer.completeError(
          const DisposedException('VaultEngine disposed'),
        );
      }
    }
    _pendingReconnects.clear();
    for (final pending in _pendingBackfillOffers.values) {
      if (!pending.completer.isCompleted) {
        pending.completer.completeError(
          const DisposedException('VaultEngine disposed'),
        );
      }
    }
    _pendingBackfillOffers.clear();
    for (final pending in _pendingBackfillRanges.values) {
      if (!pending.completer.isCompleted) {
        pending.completer.completeError(
          const DisposedException('VaultEngine disposed'),
        );
      }
    }
    _pendingBackfillRanges.clear();
    await _p2pSub?.cancel();
    _p2pSub = null;
    await _transport?.dispose();
    _transport = null;
    _carrierCache?.dispose();
    _carrierCache = null;
    if (_p2pSeed != null) {
      zeroizeBytes(_p2pSeed!);
      _p2pSeed = null;
    }
    _backfillExporter?.dispose();
    _backfillExporter = null;
    for (final group in _groups.values) {
      group.dispose();
    }
    _groups.clear();
    _device?.dispose();
    _device = null;
    await _eventsController.close();
  }
}

/// Public facade that runs [VaultEngineCore] in a dedicated background [Isolate]
/// in production, or in-process for fast deterministic tests.
class VaultEngine {
  static String sanitizeErrorMessage(Object error) =>
      VaultEngineCore._sanitizeTransportError(error);

  VaultEngine._inProcess(this._core)
    : _isIsolate = false,
      _sendPort = null,
      _isolate = null,
      _receivePort = null,
      _errorPort = null,
      _exitPort = null;

  VaultEngine._isolate({
    required SendPort this._sendPort,
    required Isolate this._isolate,
    required ReceivePort this._receivePort,
    required ReceivePort this._errorPort,
    required ReceivePort this._exitPort,
    required this._eventsController,
    required this._pendingRpc,
  }) : _core = null,
       _isIsolate = true;

  final VaultEngineCore? _core;
  final bool _isIsolate;
  final SendPort? _sendPort;
  final Isolate? _isolate;
  final ReceivePort? _receivePort;
  final ReceivePort? _errorPort;
  final ReceivePort? _exitPort;

  StreamController<VaultEvent> _eventsController =
      StreamController<VaultEvent>.broadcast();
  Map<int, Completer<Object?>> _pendingRpc = {};
  int _nextRpcId = 1;
  bool _disposing = false;
  bool _disposed = false;
  bool _isolateExited = false;
  Future<void>? _disposeFuture;

  /// Creates an in-process [VaultEngine] (intended for deterministic tests).
  factory VaultEngine.inProcess({
    AppP2pTransport Function(Uint8List p2pSeed)? transportFactory,
    AppTransportRegistry? transportRegistry,
    AppTransportMode initialTransportMode = AppTransportMode.lan,
  }) {
    final core = VaultEngineCore(
      transportFactory: transportFactory,
      transportRegistry: transportRegistry,
      initialTransportMode: initialTransportMode,
    );
    final engine = VaultEngine._inProcess(core);
    core.events.listen((event) {
      if (!engine._eventsController.isClosed) {
        engine._eventsController.add(event);
      }
    });
    return engine;
  }

  static Object _reconstructError(String? kind, String message) {
    return switch (kind) {
      'InviteExpiredException' => InviteExpiredException(message),
      'AuthProofRejectedException' => AuthProofRejectedException(message),
      'DisposedException' => DisposedException(message),
      _ => StateError(message),
    };
  }

  /// Spawns a dedicated background `VaultEngineIsolate` owning all native
  /// `mesh_chat_dart` and `mesh_chat_p2p_dart` handles.
  static Future<VaultEngine> spawn() async {
    final receivePort = ReceivePort();
    final errorPort = ReceivePort();
    final exitPort = ReceivePort();
    final readyCompleter = Completer<SendPort>();
    final eventsController = StreamController<VaultEvent>.broadcast();
    final pendingRpc = <int, Completer<Object?>>{};

    final isolate = await Isolate.spawn(
      _vaultIsolateMain,
      receivePort.sendPort,
      onError: errorPort.sendPort,
      onExit: exitPort.sendPort,
      debugName: 'VaultEngineIsolate',
    );

    void failAllPending(Object error) {
      final pending = Map<int, Completer<Object?>>.of(pendingRpc);
      pendingRpc.clear();
      for (final completer in pending.values) {
        if (!completer.isCompleted) {
          completer.completeError(error);
        }
      }
    }

    errorPort.listen((dynamic err) {
      final message = err.toString();
      failAllPending(StateError('VaultEngineIsolate error: $message'));
      if (!eventsController.isClosed) {
        eventsController.add(DeviceRestartRequiredEvent(message));
      }
    });

    VaultEngine? engineRef;
    exitPort.listen((_) {
      engineRef?._isolateExited = true;
      failAllPending(const DisposedException('VaultEngineIsolate exited'));
      if (!eventsController.isClosed) {
        eventsController.add(
          const DeviceRestartRequiredEvent(
            'Vault background isolate exited unexpectedly',
          ),
        );
      }
    });

    receivePort.listen((message) {
      if (message is SendPort && !readyCompleter.isCompleted) {
        readyCompleter.complete(message);
        return;
      }
      if (message is VaultEvent) {
        if (!eventsController.isClosed) {
          eventsController.add(message);
        }
        return;
      }
      if (message is Map<String, Object?> && message.containsKey('id')) {
        final id = message['id']! as int;
        final completer = pendingRpc.remove(id);
        if (completer == null || completer.isCompleted) return;
        if (message['ok'] == true) {
          completer.complete(message['result']);
        } else {
          completer.completeError(
            _reconstructError(
              message['errorKind'] as String?,
              message['error'] as String? ?? 'Vault error',
            ),
          );
        }
      }
    });

    final workerPort = await readyCompleter.future;
    final engine = VaultEngine._isolate(
      sendPort: workerPort,
      isolate: isolate,
      receivePort: receivePort,
      errorPort: errorPort,
      exitPort: exitPort,
      eventsController: eventsController,
      pendingRpc: pendingRpc,
    );
    engineRef = engine;
    return engine;
  }

  Stream<VaultEvent> get events => _eventsController.stream;

  Future<T> _call<T>(
    String method,
    Map<String, Object?> args, {
    bool allowDuringDispose = false,
  }) async {
    if (_isolateExited) {
      throw const DisposedException('VaultEngineIsolate exited');
    }
    if (_disposed || (_disposing && !allowDuringDispose)) {
      throw const DisposedException('VaultEngine has been disposed');
    }
    final id = _nextRpcId++;
    final completer = Completer<Object?>();
    _pendingRpc[id] = completer;
    _sendPort!.send({'id': id, 'method': method, 'args': args});
    final res = await completer.future;
    return res as T;
  }

  Future<VaultIdentityInfo> openOrCreate({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
    required Uint8List personaSeed,
    required Uint8List p2pSeed,
    required String displayName,
  }) async {
    if (!_isIsolate) {
      return _core!.openOrCreate(
        dbPath: dbPath,
        anchorPath: anchorPath,
        masterKey: masterKey,
        personaSeed: personaSeed,
        p2pSeed: p2pSeed,
        displayName: displayName,
      );
    }
    return _call<VaultIdentityInfo>('openOrCreate', {
      'dbPath': dbPath,
      'anchorPath': anchorPath,
      'masterKey': masterKey,
      'personaSeed': personaSeed,
      'p2pSeed': p2pSeed,
      'displayName': displayName,
    });
  }

  Future<VaultIdentityInfo> openExisting({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
    required Uint8List p2pSeed,
    int? minCommitSeq,
  }) async {
    if (!_isIsolate) {
      return _core!.openExisting(
        dbPath: dbPath,
        anchorPath: anchorPath,
        masterKey: masterKey,
        p2pSeed: p2pSeed,
        minCommitSeq: minCommitSeq,
      );
    }
    return _call<VaultIdentityInfo>('openExisting', {
      'dbPath': dbPath,
      'anchorPath': anchorPath,
      'masterKey': masterKey,
      'p2pSeed': p2pSeed,
      'minCommitSeq': minCommitSeq,
    });
  }

  Future<VaultIdentityInfo> identityInfo() async {
    if (!_isIsolate) return _core!.identityInfo();
    return _call<VaultIdentityInfo>('identityInfo', const {});
  }

  Future<String> generateInviteUri({
    required Uint8List personaSeed,
    int ttlSeconds = 7 * 24 * 3600,
  }) async {
    if (!_isIsolate) {
      return _core!.generateInviteUri(
        personaSeed: personaSeed,
        ttlSeconds: ttlSeconds,
      );
    }
    return _call<String>('generateInviteUri', {
      'personaSeed': personaSeed,
      'ttlSeconds': ttlSeconds,
    });
  }

  Future<ContactView> importInviteUri(String uri) async {
    if (!_isIsolate) return _core!.importInviteUri(uri);
    return _call<ContactView>('importInviteUri', {'uri': uri});
  }

  Future<int> commitSeq() async {
    if (!_isIsolate) return _core!.commitSeq();
    return _call<int>('commitSeq', const {});
  }

  Future<List<ContactView>> loadContacts() async {
    if (!_isIsolate) return _core!.loadContacts();
    return _call<List<ContactView>>('loadContacts', const {});
  }

  Future<void> setContactTrustLevel(
    Uint8List personaPk,
    TrustLevel trustLevel,
  ) async {
    if (!_isIsolate) {
      return _core!.setContactTrustLevel(personaPk, trustLevel);
    }
    await _call<Object?>('setContactTrustLevel', {
      'personaPk': personaPk,
      'trustLevel': trustLevel.wireName,
    });
  }

  Future<String> connectAndBootstrapContact({
    required String addr,
    required Uint8List contactPersonaPk,
    required String groupTitle,
    bool isOneToOne = true,
  }) async {
    if (!_isIsolate) {
      return _core!.connectAndBootstrapContact(
        addr: addr,
        contactPersonaPk: contactPersonaPk,
        groupTitle: groupTitle,
        isOneToOne: isOneToOne,
      );
    }
    return _call<String>('connectAndBootstrapContact', {
      'addr': addr,
      'contactPersonaPk': contactPersonaPk,
      'groupTitle': groupTitle,
      'isOneToOne': isOneToOne,
    });
  }

  Future<Uint8List> reconnectPeerAddress({
    required String addr,
    Uint8List? contactPersonaPk,
  }) async {
    if (!_isIsolate) {
      return _core!.reconnectPeerAddress(
        addr: addr,
        contactPersonaPk: contactPersonaPk,
      );
    }
    return _call<Uint8List>('reconnectPeerAddress', {
      'addr': addr,
      'contactPersonaPk': contactPersonaPk,
    });
  }

  Future<GroupSummary> createLocalGroup({
    required String title,
    bool isOneToOne = false,
  }) async {
    if (!_isIsolate) {
      return _core!.createLocalGroup(title: title, isOneToOne: isOneToOne);
    }
    return _call<GroupSummary>('createLocalGroup', {
      'title': title,
      'isOneToOne': isOneToOne,
    });
  }

  Future<List<GroupSummary>> listGroups() async {
    if (!_isIsolate) return _core!.listGroups();
    return _call<List<GroupSummary>>('listGroups', const {});
  }

  Future<List<ChatMessageItem>> loadMessages(String groupIdHex) async {
    if (!_isIsolate) return _core!.loadMessages(groupIdHex);
    return _call<List<ChatMessageItem>>('loadMessages', {
      'groupIdHex': groupIdHex,
    });
  }

  Future<ChatMessageItem> sendMessage({
    required String groupIdHex,
    required String text,
  }) async {
    if (!_isIsolate) {
      return _core!.sendMessage(groupIdHex: groupIdHex, text: text);
    }
    return _call<ChatMessageItem>('sendMessage', {
      'groupIdHex': groupIdHex,
      'text': text,
    });
  }

  Future<void> retryMessage({
    required String groupIdHex,
    required String msgIdHex,
  }) async {
    if (!_isIsolate) {
      return _core!.retryMessage(groupIdHex: groupIdHex, msgIdHex: msgIdHex);
    }
    await _call<Object?>('retryMessage', {
      'groupIdHex': groupIdHex,
      'msgIdHex': msgIdHex,
    });
  }

  Future<void> saveDraft({
    required String groupIdHex,
    required String text,
  }) async {
    if (!_isIsolate) {
      _core!.saveDraft(groupIdHex: groupIdHex, text: text);
      return;
    }
    await _call<Object?>('saveDraft', {'groupIdHex': groupIdHex, 'text': text});
  }

  Future<String?> loadDraft(String groupIdHex) async {
    if (!_isIsolate) return _core!.loadDraft(groupIdHex);
    return _call<String?>('loadDraft', {'groupIdHex': groupIdHex});
  }

  Future<List<SearchHitView>> searchMessages(String query) async {
    if (!_isIsolate) return _core!.searchMessages(query);
    return _call<List<SearchHitView>>('searchMessages', {'query': query});
  }

  Future<List<ActiveLeafView>> activeLeaves(String groupIdHex) async {
    if (!_isIsolate) return _core!.activeLeaves(groupIdHex);
    return _call<List<ActiveLeafView>>('activeLeaves', {
      'groupIdHex': groupIdHex,
    });
  }

  Future<List<DiscoveredPeerInfo>> discoveredPeers() async {
    if (!_isIsolate) return _core!.discoveredPeers();
    return _call<List<DiscoveredPeerInfo>>('discoveredPeers', const {});
  }

  Future<VaultIdentityInfo> switchTransportMode(AppTransportMode mode) async {
    if (!_isIsolate) return _core!.switchTransportMode(mode);
    return _call<VaultIdentityInfo>('switchTransportMode', {'mode': mode.name});
  }

  Future<void> cacheGroupCommit({
    required String groupIdHex,
    required int epoch,
    required Uint8List commitBytes,
  }) async {
    if (!_isIsolate) {
      _core!.cacheGroupCommit(
        groupIdHex: groupIdHex,
        epoch: epoch,
        commitBytes: commitBytes,
      );
      return;
    }
    await _call<Object?>('cacheGroupCommit', {
      'groupIdHex': groupIdHex,
      'epoch': epoch,
      'commitBytes': commitBytes,
    });
  }

  Future<int> syncGroupCommits({
    required String groupIdHex,
    required Uint8List peerId,
  }) async {
    if (!_isIsolate) {
      return _core!.syncGroupCommits(groupIdHex: groupIdHex, peerId: peerId);
    }
    return _call<int>('syncGroupCommits', {
      'groupIdHex': groupIdHex,
      'peerId': peerId,
    });
  }

  Future<ChatMessageItem> sendReply({
    required String groupIdHex,
    required String targetMsgIdHex,
    required String text,
  }) async {
    if (!_isIsolate) {
      return _core!.sendReply(
        groupIdHex: groupIdHex,
        targetMsgIdHex: targetMsgIdHex,
        text: text,
      );
    }
    return _call<ChatMessageItem>('sendReply', {
      'groupIdHex': groupIdHex,
      'targetMsgIdHex': targetMsgIdHex,
      'text': text,
    });
  }

  Future<void> sendReaction({
    required String groupIdHex,
    required String targetMsgIdHex,
    required String emoji,
    bool add = true,
  }) async {
    if (!_isIsolate) {
      return _core!.sendReaction(
        groupIdHex: groupIdHex,
        targetMsgIdHex: targetMsgIdHex,
        emoji: emoji,
        add: add,
      );
    }
    await _call<Object?>('sendReaction', {
      'groupIdHex': groupIdHex,
      'targetMsgIdHex': targetMsgIdHex,
      'emoji': emoji,
      'add': add,
    });
  }

  Future<void> editMessage({
    required String groupIdHex,
    required String targetMsgIdHex,
    required String newText,
  }) async {
    if (!_isIsolate) {
      return _core!.editMessage(
        groupIdHex: groupIdHex,
        targetMsgIdHex: targetMsgIdHex,
        newText: newText,
      );
    }
    await _call<Object?>('editMessage', {
      'groupIdHex': groupIdHex,
      'targetMsgIdHex': targetMsgIdHex,
      'newText': newText,
    });
  }

  Future<void> deleteMessage({
    required String groupIdHex,
    required String targetMsgIdHex,
  }) async {
    if (!_isIsolate) {
      return _core!.deleteMessage(
        groupIdHex: groupIdHex,
        targetMsgIdHex: targetMsgIdHex,
      );
    }
    await _call<Object?>('deleteMessage', {
      'groupIdHex': groupIdHex,
      'targetMsgIdHex': targetMsgIdHex,
    });
  }

  Future<ChatMessageItem> sendAttachment({
    required String groupIdHex,
    required Uint8List plaintext,
    required String mimeType,
    String? caption,
  }) async {
    if (!_isIsolate) {
      return _core!.sendAttachment(
        groupIdHex: groupIdHex,
        plaintext: plaintext,
        mimeType: mimeType,
        caption: caption,
      );
    }
    return _call<ChatMessageItem>('sendAttachment', {
      'groupIdHex': groupIdHex,
      'plaintext': plaintext,
      'mimeType': mimeType,
      'caption': caption,
    });
  }

  Future<Uint8List> downloadAttachment({
    required String groupIdHex,
    required Uint8List pointerCbor,
  }) async {
    if (!_isIsolate) {
      return _core!.downloadAttachment(
        groupIdHex: groupIdHex,
        pointerCbor: pointerCbor,
      );
    }
    return _call<Uint8List>('downloadAttachment', {
      'groupIdHex': groupIdHex,
      'pointerCbor': pointerCbor,
    });
  }

  Future<NotificationPrefs> loadNotificationPrefs() async {
    if (!_isIsolate) return _core!.loadNotificationPrefs();
    return _call<NotificationPrefs>('loadNotificationPrefs', const {});
  }

  Future<void> saveNotificationPrefs(NotificationPrefs prefs) async {
    if (!_isIsolate) return _core!.saveNotificationPrefs(prefs);
    await _call<Object?>('saveNotificationPrefs', {'prefs': prefs.toJson()});
  }

  Future<void> sendTyping({
    required String groupIdHex,
    required bool active,
  }) async {
    if (!_isIsolate) {
      return _core!.sendTyping(groupIdHex: groupIdHex, active: active);
    }
    await _call<Object?>('sendTyping', {
      'groupIdHex': groupIdHex,
      'active': active,
    });
  }

  Future<void> sendReadReceipt({
    required String groupIdHex,
    required String upToMsgIdHex,
  }) async {
    if (!_isIsolate) {
      return _core!.sendReadReceipt(
        groupIdHex: groupIdHex,
        upToMsgIdHex: upToMsgIdHex,
      );
    }
    await _call<Object?>('sendReadReceipt', {
      'groupIdHex': groupIdHex,
      'upToMsgIdHex': upToMsgIdHex,
    });
  }

  Future<EncounterBindingPayload> createEncounterBinding({
    required Uint8List encounterSeed,
    required Uint8List personaSeed,
    Uint8List? encounterPk,
    int ttlSeconds = 300,
  }) async {
    if (!_isIsolate) {
      return _core!.createEncounterBinding(
        encounterSeed: encounterSeed,
        personaSeed: personaSeed,
        encounterPk: encounterPk,
        ttlSeconds: ttlSeconds,
      );
    }
    return _call<EncounterBindingPayload>('createEncounterBinding', {
      'encounterSeed': encounterSeed,
      'personaSeed': personaSeed,
      'encounterPk': encounterPk,
      'ttlSeconds': ttlSeconds,
    });
  }

  Future<ContactView> verifyAndImportEncounterBinding({
    required Uint8List bindingCbor,
    required Uint8List expectedEncounterPk,
    required Uint8List contactCardCbor,
  }) async {
    if (!_isIsolate) {
      return _core!.verifyAndImportEncounterBinding(
        bindingCbor: bindingCbor,
        expectedEncounterPk: expectedEncounterPk,
        contactCardCbor: contactCardCbor,
      );
    }
    return _call<ContactView>('verifyAndImportEncounterBinding', {
      'bindingCbor': bindingCbor,
      'expectedEncounterPk': expectedEncounterPk,
      'contactCardCbor': contactCardCbor,
    });
  }

  Future<void> removePersonaFromGroup({
    required String groupIdHex,
    required Uint8List targetPersonaPk,
  }) async {
    if (!_isIsolate) {
      return _core!.removePersonaFromGroup(
        groupIdHex: groupIdHex,
        targetPersonaPk: targetPersonaPk,
      );
    }
    await _call<Object?>('removePersonaFromGroup', {
      'groupIdHex': groupIdHex,
      'targetPersonaPk': targetPersonaPk,
    });
  }

  Future<void> leaveGroup({required String groupIdHex}) async {
    if (!_isIsolate) {
      return _core!.leaveGroup(groupIdHex: groupIdHex);
    }
    await _call<Object?>('leaveGroup', {'groupIdHex': groupIdHex});
  }

  Future<DelegatedEnrollmentRequest> prepareDelegatedEnrollment({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
  }) async {
    if (!_isIsolate) {
      return _core!.prepareDelegatedEnrollment(
        dbPath: dbPath,
        anchorPath: anchorPath,
        masterKey: masterKey,
      );
    }
    return _call<DelegatedEnrollmentRequest>('prepareDelegatedEnrollment', {
      'dbPath': dbPath,
      'anchorPath': anchorPath,
      'masterKey': masterKey,
    });
  }

  Future<DeviceAuthorizationBundle> authorizeSecondaryDevice({
    required Uint8List personaSeed,
    required Uint8List deviceMlsPk,
    required Uint8List deviceNonce,
  }) async {
    if (!_isIsolate) {
      return _core!.authorizeSecondaryDevice(
        personaSeed: personaSeed,
        deviceMlsPk: deviceMlsPk,
        deviceNonce: deviceNonce,
      );
    }
    return _call<DeviceAuthorizationBundle>('authorizeSecondaryDevice', {
      'personaSeed': personaSeed,
      'deviceMlsPk': deviceMlsPk,
      'deviceNonce': deviceNonce,
    });
  }

  Future<VaultIdentityInfo> openWithAuthorization({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
    required Uint8List p2pSeed,
    required Uint8List authorizationCbor,
    required String displayName,
  }) async {
    if (!_isIsolate) {
      return _core!.openWithAuthorization(
        dbPath: dbPath,
        anchorPath: anchorPath,
        masterKey: masterKey,
        p2pSeed: p2pSeed,
        authorizationCbor: authorizationCbor,
        displayName: displayName,
      );
    }
    return _call<VaultIdentityInfo>('openWithAuthorization', {
      'dbPath': dbPath,
      'anchorPath': anchorPath,
      'masterKey': masterKey,
      'p2pSeed': p2pSeed,
      'authorizationCbor': authorizationCbor,
      'displayName': displayName,
    });
  }

  Future<Uint8List> createKeyPackage() async {
    if (!_isIsolate) return _core!.createKeyPackage();
    return _call<Uint8List>('createKeyPackage', const {});
  }

  Future<void> expectWelcomeFromPeer({
    required Uint8List peerId,
    String? addr,
  }) async {
    if (!_isIsolate) {
      return _core!.expectWelcomeFromPeer(peerId: peerId, addr: addr);
    }
    await _call<Object?>('expectWelcomeFromPeer', {
      'peerId': peerId,
      'addr': addr,
    });
  }

  Future<void> linkSecondaryDeviceToGroup({
    required String groupIdHex,
    required Uint8List d2KeyPackage,
    required Uint8List d2PeerId,
    String? d2Addr,
  }) async {
    if (!_isIsolate) {
      return _core!.linkSecondaryDeviceToGroup(
        groupIdHex: groupIdHex,
        d2KeyPackage: d2KeyPackage,
        d2PeerId: d2PeerId,
        d2Addr: d2Addr,
      );
    }
    await _call<Object?>('linkSecondaryDeviceToGroup', {
      'groupIdHex': groupIdHex,
      'd2KeyPackage': d2KeyPackage,
      'd2PeerId': d2PeerId,
      'd2Addr': d2Addr,
    });
  }

  Future<void> setBackfillGroupOptIn({
    required String groupIdHex,
    required bool enabled,
    int historyFromEpoch = 0,
  }) async {
    if (!_isIsolate) {
      return _core!.setBackfillGroupOptIn(
        groupIdHex: groupIdHex,
        enabled: enabled,
        historyFromEpoch: historyFromEpoch,
      );
    }
    await _call<Object?>('setBackfillGroupOptIn', {
      'groupIdHex': groupIdHex,
      'enabled': enabled,
      'historyFromEpoch': historyFromEpoch,
    });
  }

  Future<BackfillImportResult> requestGroupBackfill({
    required String groupIdHex,
    required Uint8List d1PeerId,
    int personaJoinEpoch = 0,
    Uint8List? cursor,
  }) async {
    if (!_isIsolate) {
      return _core!.requestGroupBackfill(
        groupIdHex: groupIdHex,
        d1PeerId: d1PeerId,
        personaJoinEpoch: personaJoinEpoch,
        cursor: cursor,
      );
    }
    return _call<BackfillImportResult>('requestGroupBackfill', {
      'groupIdHex': groupIdHex,
      'd1PeerId': d1PeerId,
      'personaJoinEpoch': personaJoinEpoch,
      'cursor': cursor,
    });
  }

  Future<BackupExportResult> exportMeshBackup({
    String? recoveryKeyBase32,
    Uint8List? personaSeed,
    int? maxMessagesPerGroup,
  }) async {
    if (!_isIsolate) {
      return _core!.exportMeshBackup(
        recoveryKeyBase32: recoveryKeyBase32,
        personaSeed: personaSeed,
        maxMessagesPerGroup: maxMessagesPerGroup,
      );
    }
    return _call<BackupExportResult>('exportMeshBackup', {
      'recoveryKeyBase32': recoveryKeyBase32,
      'personaSeed': personaSeed,
      'maxMessagesPerGroup': maxMessagesPerGroup,
    });
  }

  Future<
    ({
      VaultIdentityInfo identity,
      BackupRestoreResult summary,
      Uint8List? restoredPersonaSeed,
    })
  >
  restoreFromMeshBackup({
    required String dbPath,
    String? anchorPath,
    required Uint8List masterKey,
    required Uint8List p2pSeed,
    required Uint8List meshbakBytes,
    required String recoveryKeyBase32,
    required String displayName,
    Uint8List? fallbackPersonaSeed,
  }) async {
    if (!_isIsolate) {
      return _core!.restoreFromMeshBackup(
        dbPath: dbPath,
        anchorPath: anchorPath,
        masterKey: masterKey,
        p2pSeed: p2pSeed,
        meshbakBytes: meshbakBytes,
        recoveryKeyBase32: recoveryKeyBase32,
        displayName: displayName,
        fallbackPersonaSeed: fallbackPersonaSeed,
      );
    }
    return _call<
      ({
        VaultIdentityInfo identity,
        BackupRestoreResult summary,
        Uint8List? restoredPersonaSeed,
      })
    >('restoreFromMeshBackup', {
      'dbPath': dbPath,
      'anchorPath': anchorPath,
      'masterKey': masterKey,
      'p2pSeed': p2pSeed,
      'meshbakBytes': meshbakBytes,
      'recoveryKeyBase32': recoveryKeyBase32,
      'displayName': displayName,
      'fallbackPersonaSeed': fallbackPersonaSeed,
    });
  }

  Future<WebDavStatus> loadWebDavStatus() async {
    if (!_isIsolate) return _core!.loadWebDavStatus();
    return _call<WebDavStatus>('loadWebDavStatus', const {});
  }

  Future<void> saveWebDavConfig(WebDavConfig config) async {
    if (!_isIsolate) return _core!.saveWebDavConfig(config);
    await _call<Object?>('saveWebDavConfig', {'config': config.toJson()});
  }

  Future<void> clearWebDavConfig() async {
    if (!_isIsolate) return _core!.clearWebDavConfig();
    await _call<Object?>('clearWebDavConfig', const {});
  }

  Future<BackupExportResult> uploadBackupToWebDav({
    String? recoveryKeyBase32,
    Uint8List? personaSeed,
    int? maxMessagesPerGroup,
  }) async {
    if (!_isIsolate) {
      return _core!.uploadBackupToWebDav(
        recoveryKeyBase32: recoveryKeyBase32,
        personaSeed: personaSeed,
        maxMessagesPerGroup: maxMessagesPerGroup,
      );
    }
    return _call<BackupExportResult>('uploadBackupToWebDav', {
      'recoveryKeyBase32': recoveryKeyBase32,
      'personaSeed': personaSeed,
      'maxMessagesPerGroup': maxMessagesPerGroup,
    });
  }

  Future<Uint8List> downloadBackupFromWebDav(WebDavConfig config) async {
    if (!_isIsolate) return _core!.downloadBackupFromWebDav(config);
    return _call<Uint8List>('downloadBackupFromWebDav', {
      'config': config.toJson(),
    });
  }

  Future<int> importContacts(List<ContactProfile> contacts) async {
    if (!_isIsolate) return _core!.importContacts(contacts);
    return _call<int>('importContacts', {
      'contacts': contacts.map((c) => c.toJson()).toList(growable: false),
    });
  }

  Future<void> dispose() {
    if (_disposed) return Future<void>.value();
    return _disposeFuture ??= _disposeInternal();
  }

  Future<void> _disposeInternal() async {
    _disposing = true;
    if (!_isIsolate) {
      await _core!.dispose();
    } else {
      try {
        await _call<Object?>(
          'dispose',
          const {},
          allowDuringDispose: true,
        ).timeout(const Duration(seconds: 3));
      } catch (_) {}
      _receivePort?.close();
      _errorPort?.close();
      _exitPort?.close();
      _isolate?.kill(priority: Isolate.immediate);
    }
    await _eventsController.close();
    _disposed = true;
  }
}

Future<void> _vaultIsolateMain(SendPort mainPort) async {
  final commandPort = ReceivePort();
  mainPort.send(commandPort.sendPort);

  final core = VaultEngineCore();
  core.events.listen(mainPort.send);

  await for (final msg in commandPort) {
    if (msg is! Map<String, Object?>) continue;
    final id = msg['id']! as int;
    final method = msg['method']! as String;
    final args = msg['args']! as Map<String, Object?>;
    try {
      final result = await _dispatchIsolateMethod(core, method, args);
      mainPort.send({'id': id, 'ok': true, 'result': result});
      if (method == 'dispose') {
        commandPort.close();
        break;
      }
    } catch (e) {
      final String? kind = switch (e) {
        InviteExpiredException() => 'InviteExpiredException',
        AuthProofRejectedException() => 'AuthProofRejectedException',
        DisposedException() => 'DisposedException',
        _ => null,
      };
      mainPort.send({
        'id': id,
        'ok': false,
        'errorKind': kind,
        'error': e.toString(),
      });
    }
  }
}

Future<Object?> _dispatchIsolateMethod(
  VaultEngineCore core,
  String method,
  Map<String, Object?> args,
) async {
  return switch (method) {
    'openOrCreate' => () async {
      final masterKey = args['masterKey']! as Uint8List;
      final personaSeed = args['personaSeed']! as Uint8List;
      final p2pSeed = args['p2pSeed']! as Uint8List;
      try {
        return await core.openOrCreate(
          dbPath: args['dbPath']! as String,
          anchorPath: args['anchorPath'] as String?,
          masterKey: masterKey,
          personaSeed: personaSeed,
          p2pSeed: p2pSeed,
          displayName: args['displayName']! as String,
        );
      } finally {
        zeroizeBytes(masterKey);
        zeroizeBytes(personaSeed);
        zeroizeBytes(p2pSeed);
      }
    }(),
    'openExisting' => () async {
      final masterKey = args['masterKey']! as Uint8List;
      final p2pSeed = args['p2pSeed']! as Uint8List;
      try {
        return await core.openExisting(
          dbPath: args['dbPath']! as String,
          anchorPath: args['anchorPath'] as String?,
          masterKey: masterKey,
          p2pSeed: p2pSeed,
          minCommitSeq: args['minCommitSeq'] as int?,
        );
      } finally {
        zeroizeBytes(masterKey);
        zeroizeBytes(p2pSeed);
      }
    }(),
    'identityInfo' => core.identityInfo(),
    'generateInviteUri' => () {
      final personaSeed = args['personaSeed']! as Uint8List;
      try {
        return core.generateInviteUri(
          personaSeed: personaSeed,
          ttlSeconds: args['ttlSeconds']! as int,
        );
      } finally {
        zeroizeBytes(personaSeed);
      }
    }(),
    'importInviteUri' => await core.importInviteUri(args['uri']! as String),
    'commitSeq' => core._guardDevice((d) => d.commitSeq),
    'loadContacts' => core.loadContacts(),
    'setContactTrustLevel' => () async {
      await core.setContactTrustLevel(
        args['personaPk']! as Uint8List,
        TrustLevel.fromWire(args['trustLevel']! as String),
      );
      return null;
    }(),
    'connectAndBootstrapContact' => await core.connectAndBootstrapContact(
      addr: args['addr']! as String,
      contactPersonaPk: args['contactPersonaPk']! as Uint8List,
      groupTitle: args['groupTitle']! as String,
      isOneToOne: args['isOneToOne']! as bool,
    ),
    'reconnectPeerAddress' => await core.reconnectPeerAddress(
      addr: args['addr']! as String,
      contactPersonaPk: args['contactPersonaPk'] as Uint8List?,
    ),
    'createLocalGroup' => await core.createLocalGroup(
      title: args['title']! as String,
      isOneToOne: args['isOneToOne']! as bool,
    ),
    'listGroups' => core.listGroups(),
    'loadMessages' => core.loadMessages(args['groupIdHex']! as String),
    'sendMessage' => await core.sendMessage(
      groupIdHex: args['groupIdHex']! as String,
      text: args['text']! as String,
    ),
    'retryMessage' => () async {
      await core.retryMessage(
        groupIdHex: args['groupIdHex']! as String,
        msgIdHex: args['msgIdHex']! as String,
      );
      return null;
    }(),
    'saveDraft' => () {
      core.saveDraft(
        groupIdHex: args['groupIdHex']! as String,
        text: args['text']! as String,
      );
      return null;
    }(),
    'loadDraft' => core.loadDraft(args['groupIdHex']! as String),
    'searchMessages' => core.searchMessages(args['query']! as String),
    'activeLeaves' => core.activeLeaves(args['groupIdHex']! as String),
    'discoveredPeers' => core.discoveredPeers(),
    'switchTransportMode' => await core.switchTransportMode(
      AppTransportMode.values.byName(args['mode']! as String),
    ),
    'cacheGroupCommit' => () {
      core.cacheGroupCommit(
        groupIdHex: args['groupIdHex']! as String,
        epoch: args['epoch']! as int,
        commitBytes: args['commitBytes']! as Uint8List,
      );
      return null;
    }(),
    'syncGroupCommits' => await core.syncGroupCommits(
      groupIdHex: args['groupIdHex']! as String,
      peerId: args['peerId']! as Uint8List,
    ),
    'sendReply' => await core.sendReply(
      groupIdHex: args['groupIdHex']! as String,
      targetMsgIdHex: args['targetMsgIdHex']! as String,
      text: args['text']! as String,
    ),
    'sendReaction' => () async {
      await core.sendReaction(
        groupIdHex: args['groupIdHex']! as String,
        targetMsgIdHex: args['targetMsgIdHex']! as String,
        emoji: args['emoji']! as String,
        add: args['add']! as bool,
      );
      return null;
    }(),
    'editMessage' => () async {
      await core.editMessage(
        groupIdHex: args['groupIdHex']! as String,
        targetMsgIdHex: args['targetMsgIdHex']! as String,
        newText: args['newText']! as String,
      );
      return null;
    }(),
    'deleteMessage' => () async {
      await core.deleteMessage(
        groupIdHex: args['groupIdHex']! as String,
        targetMsgIdHex: args['targetMsgIdHex']! as String,
      );
      return null;
    }(),
    'sendAttachment' => await core.sendAttachment(
      groupIdHex: args['groupIdHex']! as String,
      plaintext: args['plaintext']! as Uint8List,
      mimeType: args['mimeType']! as String,
      caption: args['caption'] as String?,
    ),
    'downloadAttachment' => await core.downloadAttachment(
      groupIdHex: args['groupIdHex']! as String,
      pointerCbor: args['pointerCbor']! as Uint8List,
    ),
    'loadNotificationPrefs' => core.loadNotificationPrefs(),
    'saveNotificationPrefs' => () async {
      await core.saveNotificationPrefs(
        NotificationPrefs.fromJson(args['prefs']! as Map<String, Object?>),
      );
      return null;
    }(),
    'sendTyping' => () async {
      await core.sendTyping(
        groupIdHex: args['groupIdHex']! as String,
        active: args['active']! as bool,
      );
      return null;
    }(),
    'sendReadReceipt' => () async {
      await core.sendReadReceipt(
        groupIdHex: args['groupIdHex']! as String,
        upToMsgIdHex: args['upToMsgIdHex']! as String,
      );
      return null;
    }(),
    'createEncounterBinding' => () {
      final encSeed = args['encounterSeed']! as Uint8List;
      final perSeed = args['personaSeed']! as Uint8List;
      try {
        return core.createEncounterBinding(
          encounterSeed: encSeed,
          personaSeed: perSeed,
          encounterPk: args['encounterPk'] as Uint8List?,
          ttlSeconds: args['ttlSeconds']! as int,
        );
      } finally {
        zeroizeBytes(encSeed);
        zeroizeBytes(perSeed);
      }
    }(),
    'verifyAndImportEncounterBinding' =>
      await core.verifyAndImportEncounterBinding(
        bindingCbor: args['bindingCbor']! as Uint8List,
        expectedEncounterPk: args['expectedEncounterPk']! as Uint8List,
        contactCardCbor: args['contactCardCbor']! as Uint8List,
      ),
    'removePersonaFromGroup' => () async {
      await core.removePersonaFromGroup(
        groupIdHex: args['groupIdHex']! as String,
        targetPersonaPk: args['targetPersonaPk']! as Uint8List,
      );
      return null;
    }(),
    'leaveGroup' => () async {
      await core.leaveGroup(groupIdHex: args['groupIdHex']! as String);
      return null;
    }(),
    'prepareDelegatedEnrollment' => () async {
      final masterKey = args['masterKey']! as Uint8List;
      try {
        return await core.prepareDelegatedEnrollment(
          dbPath: args['dbPath']! as String,
          anchorPath: args['anchorPath'] as String?,
          masterKey: masterKey,
        );
      } finally {
        zeroizeBytes(masterKey);
      }
    }(),
    'authorizeSecondaryDevice' => () async {
      final personaSeed = args['personaSeed']! as Uint8List;
      try {
        return await core.authorizeSecondaryDevice(
          personaSeed: personaSeed,
          deviceMlsPk: args['deviceMlsPk']! as Uint8List,
          deviceNonce: args['deviceNonce']! as Uint8List,
        );
      } finally {
        zeroizeBytes(personaSeed);
      }
    }(),
    'openWithAuthorization' => () async {
      final masterKey = args['masterKey']! as Uint8List;
      final p2pSeed = args['p2pSeed']! as Uint8List;
      try {
        return await core.openWithAuthorization(
          dbPath: args['dbPath']! as String,
          anchorPath: args['anchorPath'] as String?,
          masterKey: masterKey,
          p2pSeed: p2pSeed,
          authorizationCbor: args['authorizationCbor']! as Uint8List,
          displayName: args['displayName']! as String,
        );
      } finally {
        zeroizeBytes(masterKey);
        zeroizeBytes(p2pSeed);
      }
    }(),
    'createKeyPackage' => core.createKeyPackage(),
    'expectWelcomeFromPeer' => () async {
      await core.expectWelcomeFromPeer(
        peerId: args['peerId']! as Uint8List,
        addr: args['addr'] as String?,
      );
      return null;
    }(),
    'linkSecondaryDeviceToGroup' => () async {
      await core.linkSecondaryDeviceToGroup(
        groupIdHex: args['groupIdHex']! as String,
        d2KeyPackage: args['d2KeyPackage']! as Uint8List,
        d2PeerId: args['d2PeerId']! as Uint8List,
        d2Addr: args['d2Addr'] as String?,
      );
      return null;
    }(),
    'setBackfillGroupOptIn' => () async {
      await core.setBackfillGroupOptIn(
        groupIdHex: args['groupIdHex']! as String,
        enabled: args['enabled']! as bool,
        historyFromEpoch: args['historyFromEpoch']! as int,
      );
      return null;
    }(),
    'requestGroupBackfill' => await core.requestGroupBackfill(
      groupIdHex: args['groupIdHex']! as String,
      d1PeerId: args['d1PeerId']! as Uint8List,
      personaJoinEpoch: args['personaJoinEpoch']! as int,
      cursor: args['cursor'] as Uint8List?,
    ),
    'exportMeshBackup' => () async {
      final seed = args['personaSeed'] as Uint8List?;
      try {
        return await core.exportMeshBackup(
          recoveryKeyBase32: args['recoveryKeyBase32'] as String?,
          personaSeed: seed,
          maxMessagesPerGroup: args['maxMessagesPerGroup'] as int?,
        );
      } finally {
        if (seed != null) zeroizeBytes(seed);
      }
    }(),
    'restoreFromMeshBackup' => () async {
      final masterKey = args['masterKey']! as Uint8List;
      final p2pSeed = args['p2pSeed']! as Uint8List;
      final fallback = args['fallbackPersonaSeed'] as Uint8List?;
      try {
        return await core.restoreFromMeshBackup(
          dbPath: args['dbPath']! as String,
          anchorPath: args['anchorPath'] as String?,
          masterKey: masterKey,
          p2pSeed: p2pSeed,
          meshbakBytes: args['meshbakBytes']! as Uint8List,
          recoveryKeyBase32: args['recoveryKeyBase32']! as String,
          displayName: args['displayName']! as String,
          fallbackPersonaSeed: fallback,
        );
      } finally {
        zeroizeBytes(masterKey);
        zeroizeBytes(p2pSeed);
        if (fallback != null) zeroizeBytes(fallback);
      }
    }(),
    'loadWebDavStatus' => core.loadWebDavStatus(),
    'saveWebDavConfig' => () async {
      await core.saveWebDavConfig(
        WebDavConfig.fromJson(args['config']! as Map<String, Object?>),
      );
      return null;
    }(),
    'clearWebDavConfig' => () async {
      await core.clearWebDavConfig();
      return null;
    }(),
    'uploadBackupToWebDav' => () async {
      final seed = args['personaSeed'] as Uint8List?;
      try {
        return await core.uploadBackupToWebDav(
          recoveryKeyBase32: args['recoveryKeyBase32'] as String?,
          personaSeed: seed,
          maxMessagesPerGroup: args['maxMessagesPerGroup'] as int?,
        );
      } finally {
        if (seed != null) zeroizeBytes(seed);
      }
    }(),
    'downloadBackupFromWebDav' => await core.downloadBackupFromWebDav(
      WebDavConfig.fromJson(args['config']! as Map<String, Object?>),
    ),
    'importContacts' => await core.importContacts(
      (args['contacts']! as List<Object?>)
          .cast<Map<String, Object?>>()
          .map(ContactProfile.fromJson)
          .toList(growable: false),
    ),
    'dispose' => () async {
      await core.dispose();
      return null;
    }(),
    _ => throw UnsupportedError('Unknown VaultEngine method: $method'),
  };
}

class _MutableMessageState {
  _MutableMessageState({
    required this.msgIdHex,
    required this.groupIdHex,
    required this.authorPersonaHex,
    required this.text,
    required this.timestampMs,
    required this.isOutgoing,
    required this.deliveryState,
    this.errorDetail,
    this.replyToMsgIdHex,
    this.attachment,
  });

  final String msgIdHex;
  final String groupIdHex;
  final String authorPersonaHex;
  String text;
  final int timestampMs;
  final bool isOutgoing;
  final DeliveryState deliveryState;
  final String? errorDetail;
  final String? replyToMsgIdHex;
  bool isEdited = false;
  bool isDeleted = false;
  final Map<String, List<String>> reactions = {};
  AttachmentInfo? attachment;

  ChatMessageItem toItem() => ChatMessageItem(
    msgIdHex: msgIdHex,
    groupIdHex: groupIdHex,
    authorPersonaHex: authorPersonaHex,
    text: text,
    timestampMs: timestampMs,
    isOutgoing: isOutgoing,
    deliveryState: deliveryState,
    errorDetail: errorDetail,
    replyToMsgIdHex: replyToMsgIdHex,
    isEdited: isEdited,
    isDeleted: isDeleted,
    reactions: reactions.map(
      (k, v) => MapEntry(k, List<String>.unmodifiable(v)),
    ),
    attachment: attachment,
  );
}
