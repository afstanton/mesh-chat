import 'dart:async';
import 'dart:convert';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:mesh_chat_dart/mesh_chat_dart.dart';
import 'package:mesh_chat_p2p_dart/mesh_chat_p2p_dart.dart';

import '../core/formatters.dart';
import 'p2p_transport.dart';
import 'p2p_wire.dart';
import 'vault_protocol.dart';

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
    required this.peerDevicePksHex,
    required this.pendingMsgIdsHex,
    this.outgoingPageCount = 0,
    this.lastMsgIdHex,
    this.lastActivityMs,
  });

  final String groupIdHex;
  String title;
  final bool isOneToOne;
  final List<String> memberPersonaPksHex;
  final List<String> peerDevicePksHex;
  final List<String> pendingMsgIdsHex;
  int outgoingPageCount;
  String? lastMsgIdHex;
  int? lastActivityMs;

  Map<String, Object?> toJson() => {
    'group_id_hex': groupIdHex,
    'title': title,
    'is_one_to_one': isOneToOne,
    'member_persona_pks_hex': memberPersonaPksHex,
    'peer_device_pks_hex': peerDevicePksHex,
    'pending_msg_ids_hex': pendingMsgIdsHex,
    'outgoing_page_count': outgoingPageCount,
    if (lastMsgIdHex != null) 'last_msg_id_hex': lastMsgIdHex,
    'last_activity_ms': lastActivityMs,
  };

  factory _StoredGroupMeta.fromJson(Map<String, Object?> json) {
    final pendingRaw =
        (json['pending_msg_ids_hex'] ?? json['msg_ids_hex'])
            as List<Object?>? ??
        const [];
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
      outgoingPageCount: (json['outgoing_page_count'] as num?)?.toInt() ?? 0,
      lastMsgIdHex: json['last_msg_id_hex'] as String?,
      lastActivityMs: (json['last_activity_ms'] as num?)?.toInt(),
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
  });

  DeliveryState state;
  int timestampMs;
  String? groupIdHex;
  String? authorPersonaHex;
  String? errorDetail;
  String? deliveryIdHex;
  int? forwardedAtSecs;
  int wireFrameChunks;
  int textChunks;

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
  static const int _challengeWindowMs = 60 * 1000;
  static const int _maxChallengesPerWindow = 5;
  static const int _welcomeWindowMs = 60 * 1000;
  static const int _unackedRetentionTtlSecs = 7 * 24 * 3600;
  static const int _maxIssuedKnockTokens = 64;
  static const int _maxPendingMsgIds = 64;
  static const int _wireChunkB64Len = 10000;

  final AppP2pTransport Function(Uint8List p2pSeed)? _transportFactory;
  final AppTransportRegistry _transportRegistry;
  AppTransportMode _transportMode;
  Uint8List? _p2pSeed;
  P2pCarrierCache? _carrierCache;
  final StreamController<VaultEvent> _eventsController =
      StreamController<VaultEvent>.broadcast();

  ChatDevice? _device;
  AppP2pTransport? _transport;
  StreamSubscription<P2pEvent>? _p2pSub;
  String _displayName = 'Me';

  final Map<String, ChatGroupHandle> _groups = {};
  final Map<String, _StoredGroupMeta> _groupMeta = {};
  final Map<String, String> _contactCardB64ByPersona = {};
  final Map<String, _DeliveryRecord> _deliveryByMsgId = {};
  final Map<String, int> _issuedKnockTokens = {};
  final Map<String, List<String>> _discoveredAddrsByPeer = {};
  final Set<String> _connectedPeers = {};
  final Map<String, _PendingBootstrap> _pendingBootstraps = {};
  final Map<String, List<int>> _challengeTimestampsByPeer = {};
  final Map<String, int> _solicitedWelcomePeers = {};

  Future<void> _mutationQueue = Future<void>.value();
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
    final storedMode = decoded['transport_mode'] as String?;
    if (storedMode != null && _transportFactory == null) {
      final parsed = AppTransportMode.values
          .where((m) => m.name == storedMode)
          .firstOrNull;
      if (parsed != null && _transportRegistry.isAvailable(parsed)) {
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
  }) {
    return _serialized(() async {
      final masterCopy = Uint8List.fromList(masterKey);
      final p2pCopy = Uint8List.fromList(p2pSeed);
      try {
        final device = ChatDevice.openExisting(
          dbPath: dbPath,
          anchorPath: anchorPath,
          masterKey: masterCopy,
        );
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
    await _p2pSub?.cancel();
    await _transport?.dispose();
    if (_p2pSeed != null) {
      zeroizeBytes(_p2pSeed!);
    }
    _p2pSeed = Uint8List.fromList(p2pSeed);
    _discoveredAddrsByPeer.clear();
    _connectedPeers.clear();
    final transport = _transportFactory != null
        ? _transportFactory(_p2pSeed!)
        : _transportRegistry.create(_transportMode, _p2pSeed!);
    _transport = transport;
    _p2pSub = transport.events.listen(_handleP2pEvent);
    await transport.start();
    _syncAllGroupCommitPeers();
  }

  Future<VaultIdentityInfo> switchTransportMode(AppTransportMode mode) {
    return _serialized(() async {
      if (_transportFactory == null && !_transportRegistry.isAvailable(mode)) {
        throw UnsupportedError(
          'Transport mode ${mode.name} is not yet available (Tor/arti is planned for Stage 3)',
        );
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
      try {
        await newTransport.start();
      } catch (_) {
        await newTransport.dispose();
        rethrow;
      }

      await _p2pSub?.cancel();
      await _transport?.dispose();
      _discoveredAddrsByPeer.clear();
      _connectedPeers.clear();
      _transport = newTransport;
      _p2pSub = newTransport.events.listen(_handleP2pEvent);
      _transportMode = mode;
      _guardDevice(_saveAppIndex);
      _syncAllGroupCommitPeers();

      final info = identityInfo();
      _emit(VaultReadyEvent(info));
      _emit(const PeersUpdatedEvent());
      return info;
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
      await _serialized(() async {
        switch (msg) {
          case AuthChallengeWire():
            await _handleAuthChallenge(event.from, msg);
          case AuthResponseWire():
            await _handleAuthResponse(event.from, msg);
          case AuthRejectWire():
            final pending = _pendingBootstraps.remove(encodeHex(event.from));
            if (pending != null && !pending.completer.isCompleted) {
              pending.completer.completeError(
                AuthProofRejectedException(msg.reason),
              );
            }
            _emit(BootstrapFailedEvent(msg.reason));
          case WelcomeWire():
            await _handleWelcome(event.from, msg);
          case GroupFrameWire():
            await _handleGroupFrame(msg);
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

  Future<void> _handleAuthChallenge(
    Uint8List fromPeerId,
    AuthChallengeWire challenge,
  ) async {
    final transport = _transport;
    if (transport == null) return;

    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final fromHex = encodeHex(fromPeerId);
    final history = _challengeTimestampsByPeer.putIfAbsent(
      fromHex,
      () => <int>[],
    );
    history.removeWhere((ts) => nowMs - ts > _challengeWindowMs);
    if (history.length >= _maxChallengesPerWindow) {
      return;
    }
    history.add(nowMs);

    final nowSecs = nowMs ~/ 1000;
    _pruneIssuedKnockTokens(nowSecs);
    final token = challenge.knockToken;
    final tokenHex = token == null ? null : encodeHex(token);
    final tokenExpiry = tokenHex == null ? null : _issuedKnockTokens[tokenHex];
    if (tokenExpiry == null || tokenExpiry < nowSecs) {
      try {
        await transport.sendFrame(
          peerId: fromPeerId,
          frame: const AuthRejectWire(reason: 'Invalid or expired invite token')
              .encode(),
        );
      } catch (_) {}
      return;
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
      final kp = device.createKeyPackage();
      return AuthResponseWire(authProofCbor: proof, keyPackageBytes: kp);
    });

    _solicitedWelcomePeers[fromHex] = nowMs + _welcomeWindowMs;
    await transport.sendFrame(peerId: fromPeerId, frame: response.encode());
  }

  Future<void> _handleAuthResponse(
    Uint8List fromPeerId,
    AuthResponseWire resp,
  ) async {
    final peerHex = encodeHex(fromPeerId);
    final pending = _pendingBootstraps.remove(peerHex);
    if (pending == null) return;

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
        lastActivityMs: DateTime.now().millisecondsSinceEpoch,
      );
      _groups[groupIdHex] = createdHandle!;
      _groupMeta[groupIdHex] = meta;
      _guardDevice((device) {
        _saveGroupMeta(device, meta);
        _saveAppIndex(device);
      });
      _syncGroupCommitPeers(groupIdHex);

      _emit(const GroupsUpdatedEvent());
      _emit(BootstrapCompletedEvent(groupIdHex));
      if (!pending.completer.isCompleted) {
        pending.completer.complete(groupIdHex);
      }
    } catch (e) {
      if (createdHandle != null) {
        createdHandle!.dispose();
      }
      if (createdGroupIdHex != null) {
        _groups.remove(createdGroupIdHex);
      }
      await reject(e.toString());
    }
  }

  Future<void> _handleWelcome(Uint8List fromPeerId, WelcomeWire msg) async {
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

    final title = msg.isOneToOne
        ? _resolvePeerTitle(msg.rosterPersonaPks)
        : msg.title;
    final meta = _StoredGroupMeta(
      groupIdHex: groupIdHex,
      title: title,
      isOneToOne: msg.isOneToOne,
      memberPersonaPksHex: msg.rosterPersonaPks.map(encodeHex).toList(),
      peerDevicePksHex: [peerHex],
      pendingMsgIdsHex: <String>[],
      lastActivityMs: nowMs,
    );
    _groups[groupIdHex] = handle;
    _groupMeta[groupIdHex] = meta;
    _guardDevice((device) {
      _saveGroupMeta(device, meta);
      _saveAppIndex(device);
    });
    _syncGroupCommitPeers(groupIdHex);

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

  Future<void> _handleGroupFrame(GroupFrameWire msg) async {
    final groupIdHex = encodeHex(msg.groupId);
    final meta = _groupMeta[groupIdHex];
    if (meta == null) return;
    final roster = meta.memberPersonaPksHex.map(decodeHex).toList();
    final outcome = _guardGroup(groupIdHex, (group) {
      return group.receiveP2pFrame(
        frameBytes: msg.wireFrame,
        rosterPersonaPks: roster,
        sendReceipts: true,
      );
    });

    final nowMs = DateTime.now().millisecondsSinceEpoch;
    var messagesDirty = false;
    if (outcome is P2pProcessedOutcome) {
      _guardDevice((device) {
        for (final event in outcome.events) {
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
            )) {
              messagesDirty = true;
            }
          }
        }
        meta.lastActivityMs = nowMs;
        if (outcome.events.isNotEmpty) {
          _saveGroupMeta(device, meta);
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
  }

  bool _applyVerifiedReceiptControl({
    required ChatDevice device,
    required String groupIdHex,
    required _StoredGroupMeta meta,
    required ChatEnvelope envelope,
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
        rec.state = DeliveryState.recipientAcknowledged;
        rec.errorDetail = null;
        _removePendingMsgId(device, meta, entry.key);
        _saveDeliveryRecord(device, entry.key, rec);
        updated = true;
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
            displayName: card.displayHint.isEmpty
                ? 'Peer ${shortHex(card.personaPk)}'
                : card.displayHint,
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
            displayName: card.displayHint,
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
        return ContactView(
          profile: p,
          personaPkHex: hex,
          safetyNumberFormatted: formatSafetyNumber(safety.numeric),
          devicePkHex: devicePkHex,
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
      final items = <ChatMessageItem>[];
      for (final env in archive) {
        final msgIdHex = encodeHex(env.msgId);
        seenIds.add(msgIdHex);
        final authorHex = encodeHex(env.authorPersona);
        final isOutgoing = authorHex == selfHex;
        final rec = _loadDeliveryRecord(device, msgIdHex);
        items.add(
          ChatMessageItem(
            msgIdHex: msgIdHex,
            groupIdHex: groupIdHex,
            authorPersonaHex: authorHex,
            text: env.text ?? '',
            timestampMs: rec?.timestampMs ?? 0,
            isOutgoing: isOutgoing,
            deliveryState: rec?.state ?? DeliveryState.sentToPeer,
            errorDetail: rec?.errorDetail,
          ),
        );
      }
      if (meta != null) {
        for (final msgIdHex in _loadOutgoingMsgIds(device, meta)) {
          if (seenIds.contains(msgIdHex)) continue;
          final rec = _loadDeliveryRecord(device, msgIdHex);
          if (rec == null || rec.groupIdHex != groupIdHex) continue;
          final text = _loadTextChunks(device, msgIdHex, rec.textChunks);
          if (text == null) continue;
          items.add(
            ChatMessageItem(
              msgIdHex: msgIdHex,
              groupIdHex: groupIdHex,
              authorPersonaHex: rec.authorPersonaHex ?? selfHex,
              text: text,
              timestampMs: rec.timestampMs,
              isOutgoing: true,
              deliveryState: rec.state,
              errorDetail: rec.errorDetail,
            ),
          );
        }
      }
      items.sort((a, b) => a.timestampMs.compareTo(b.timestampMs));
      return items;
    });
  }

  Future<ChatMessageItem> sendMessage({
    required String groupIdHex,
    required String text,
  }) {
    return _serialized(() async {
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
      );
      _deliveryByMsgId[msgIdHex] = rec;

      _guardDevice((device) {
        device.clearDraft(groupId: groupId);
        rec.textChunks = _saveTextChunks(device, msgIdHex, effectiveText);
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

  Future<void> retryMessage({
    required String groupIdHex,
    required String msgIdHex,
  }) {
    return _serialized(() async {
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

    final frame = GroupFrameWire(
      groupId: decodeHex(groupIdHex),
      wireFrame: wireFrame,
    ).encode();
    final errors = <String>[];
    for (final peerHex in meta.peerDevicePksHex) {
      try {
        await transport.sendFrame(peerId: decodeHex(peerHex), frame: frame);
      } catch (e) {
        errors.add(e.toString());
      }
    }
    if (errors.isNotEmpty) {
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

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    for (final pending in _pendingBootstraps.values) {
      if (!pending.completer.isCompleted) {
        pending.completer.completeError(
          const DisposedException('VaultEngine disposed'),
        );
      }
    }
    _pendingBootstraps.clear();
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
  }) async {
    if (!_isIsolate) {
      return _core!.openExisting(
        dbPath: dbPath,
        anchorPath: anchorPath,
        masterKey: masterKey,
        p2pSeed: p2pSeed,
      );
    }
    return _call<VaultIdentityInfo>('openExisting', {
      'dbPath': dbPath,
      'anchorPath': anchorPath,
      'masterKey': masterKey,
      'p2pSeed': p2pSeed,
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

  Future<void> dispose() async {
    if (_disposed || _disposing) return;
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
    _disposed = true;
    await _eventsController.close();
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
    'dispose' => () async {
      await core.dispose();
      return null;
    }(),
    _ => throw UnsupportedError('Unknown VaultEngine method: $method'),
  };
}
