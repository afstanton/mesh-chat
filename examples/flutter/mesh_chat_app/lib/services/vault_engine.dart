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
    required this.msgIdsHex,
    this.lastActivityMs,
  });

  final String groupIdHex;
  String title;
  final bool isOneToOne;
  final List<String> memberPersonaPksHex;
  final List<String> peerDevicePksHex;
  final List<String> msgIdsHex;
  int? lastActivityMs;

  Map<String, Object?> toJson() => {
    'group_id_hex': groupIdHex,
    'title': title,
    'is_one_to_one': isOneToOne,
    'member_persona_pks_hex': memberPersonaPksHex,
    'peer_device_pks_hex': peerDevicePksHex,
    'msg_ids_hex': msgIdsHex,
    'last_activity_ms': lastActivityMs,
  };

  factory _StoredGroupMeta.fromJson(Map<String, Object?> json) {
    return _StoredGroupMeta(
      groupIdHex: json['group_id_hex'] as String,
      title: json['title'] as String,
      isOneToOne: json['is_one_to_one'] as bool? ?? false,
      memberPersonaPksHex: (json['member_persona_pks_hex'] as List<Object?>)
          .cast<String>(),
      peerDevicePksHex:
          (json['peer_device_pks_hex'] as List<Object?>? ?? const [])
              .cast<String>(),
      msgIdsHex: (json['msg_ids_hex'] as List<Object?>? ?? const [])
          .cast<String>()
          .toList(),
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
    this.text,
    this.wireFrameB64,
    this.errorDetail,
  });

  DeliveryState state;
  int timestampMs;
  String? groupIdHex;
  String? authorPersonaHex;
  String? text;
  String? wireFrameB64;
  String? errorDetail;

  Map<String, Object?> toJson() => {
    'state': state.name,
    'timestamp_ms': timestampMs,
    if (groupIdHex != null) 'group_id_hex': groupIdHex,
    if (authorPersonaHex != null) 'author_persona_hex': authorPersonaHex,
    if (text != null) 'text': text,
    if (wireFrameB64 != null) 'wire_frame_b64': wireFrameB64,
    if (errorDetail != null) 'error_detail': errorDetail,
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
      text: json['text'] as String?,
      wireFrameB64: json['wire_frame_b64'] as String?,
      errorDetail: json['error_detail'] as String?,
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
    AppP2pTransport Function(Uint8List p2pSeed)? transportFactory,
  }) : _transportFactory =
           transportFactory ?? ((seed) => LanAppP2pTransport(seed: seed));

  static final Uint8List _appIndexKey = Uint8List.fromList(
    utf8.encode('mc0:app'),
  );
  static const int _challengeWindowMs = 60 * 1000;
  static const int _maxChallengesPerWindow = 5;
  static const int _welcomeWindowMs = 60 * 1000;

  final AppP2pTransport Function(Uint8List p2pSeed) _transportFactory;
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

  void _saveAppIndex(ChatDevice device) {
    final payload = jsonEncode({
      'display_name': _displayName,
      'group_ids': _groupMeta.keys.toList(),
      'card_personas': _contactCardB64ByPersona.keys.toList(),
    });
    device.saveDraft(groupId: _appIndexKey, text: payload);
  }

  void _saveGroupMeta(ChatDevice device, _StoredGroupMeta meta) {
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
    device.saveDraft(groupId: key, text: jsonEncode(rec.toJson()));
  }

  void _loadVaultMeta(ChatDevice device) {
    final indexStr = device.loadDraft(groupId: _appIndexKey);
    if (indexStr == null) return;
    final decoded = jsonDecode(indexStr);
    if (decoded is! Map<String, Object?>) return;
    _displayName = decoded['display_name'] as String? ?? _displayName;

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
      for (final msgIdHex in meta.msgIdsHex) {
        final msgRaw = device.loadDraft(
          groupId: _prefixedKey('mc0:msg:', decodeHex(msgIdHex)),
        );
        if (msgRaw == null) continue;
        final msgJson = jsonDecode(msgRaw);
        if (msgJson is Map<String, Object?>) {
          _deliveryByMsgId[msgIdHex] = _DeliveryRecord.fromJson(msgJson);
        }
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
        _loadVaultMeta(device);

        // Run lifecycle-independent startup recovery hooks.
        device.resumeOutbox();
        device.unroutedOutboxFrames();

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
    final transport = _transportFactory(p2pSeed);
    _transport = transport;
    _p2pSub = transport.events.listen(_handleP2pEvent);
    await transport.start();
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

    // Derive canonical origin from transport-authenticated peer IDs rather
    // than trusting any challenger-supplied origin string.
    final canonicalOrigin = canonicalLanOrigin(fromPeerId, transport.peerId);
    final nowSecs = nowMs ~/ 1000;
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
        msgIdsHex: <String>[],
        lastActivityMs: DateTime.now().millisecondsSinceEpoch,
      );
      _groups[groupIdHex] = createdHandle!;
      _groupMeta[groupIdHex] = meta;
      _guardDevice((device) {
        _saveGroupMeta(device, meta);
        _saveAppIndex(device);
      });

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
      msgIdsHex: <String>[],
      lastActivityMs: nowMs,
    );
    _groups[groupIdHex] = handle;
    _groupMeta[groupIdHex] = meta;
    _guardDevice((device) {
      _saveGroupMeta(device, meta);
      _saveAppIndex(device);
    });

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
    final events = _guardGroup(groupIdHex, (group) {
      return group.receiveFrame(frame: msg.wireFrame, rosterPersonaPks: roster);
    });

    final nowMs = DateTime.now().millisecondsSinceEpoch;
    var metaDirty = false;
    _guardDevice((device) {
      for (final event in events) {
        if (event is ChatMessageReceivedEvent) {
          final msgIdHex = encodeHex(event.envelope.msgId);
          if (!_deliveryByMsgId.containsKey(msgIdHex)) {
            final rec = _DeliveryRecord(
              state: DeliveryState.sentToPeer,
              timestampMs: nowMs,
              groupIdHex: groupIdHex,
            );
            _deliveryByMsgId[msgIdHex] = rec;
            _saveDeliveryRecord(device, msgIdHex, rec);
            if (!meta.msgIdsHex.contains(msgIdHex)) {
              meta.msgIdsHex.add(msgIdHex);
              metaDirty = true;
            }
          }
        }
      }
      meta.lastActivityMs = nowMs;
      if (metaDirty || events.isNotEmpty) {
        _saveGroupMeta(device, meta);
      }
    });

    _emit(MessagesUpdatedEvent(groupIdHex));
    _emit(const GroupsUpdatedEvent());
  }

  String generateInviteUri({
    required Uint8List personaSeed,
    int ttlSeconds = 7 * 24 * 3600,
  }) {
    final seedCopy = Uint8List.fromList(personaSeed);
    try {
      final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final devicePk = _guardDevice((d) => d.deviceMlsPk);
      final cardCbor = TransportProtocol.signContactCard(
        personaSeed: seedCopy,
        devicePk: devicePk,
        displayHint: _displayName,
        relayHints: const ['https://local.mesh'],
        knockToken: generateRandomBytes(16),
        expiresAt: nowSecs + ttlSeconds,
      );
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
        frame: AuthChallengeWire(nonce: nonce, origin: origin).encode(),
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
          msgIdsHex: <String>[],
          lastActivityMs: DateTime.now().millisecondsSinceEpoch,
        );
        _groupMeta[groupIdHex] = stored;
        _saveGroupMeta(device, stored);
        _saveAppIndex(device);
        return stored;
      });
      _emit(const GroupsUpdatedEvent());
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
        } else if (meta.msgIdsHex.isNotEmpty) {
          final lastRec = _deliveryByMsgId[meta.msgIdsHex.last];
          preview = lastRec?.text;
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
    return _guardGroup(groupIdHex, (group) {
      final archive = group.chatArchive();
      final seenIds = <String>{};
      final items = <ChatMessageItem>[];
      for (final env in archive) {
        final msgIdHex = encodeHex(env.msgId);
        seenIds.add(msgIdHex);
        final authorHex = encodeHex(env.authorPersona);
        final isOutgoing = authorHex == selfHex;
        final rec = _deliveryByMsgId[msgIdHex];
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
      for (final entry in _deliveryByMsgId.entries) {
        if (seenIds.contains(entry.key)) continue;
        final rec = entry.value;
        if (rec.groupIdHex != groupIdHex || rec.text == null) continue;
        items.add(
          ChatMessageItem(
            msgIdHex: entry.key,
            groupIdHex: groupIdHex,
            authorPersonaHex: rec.authorPersonaHex ?? selfHex,
            text: rec.text!,
            timestampMs: rec.timestampMs,
            isOutgoing: true,
            deliveryState: rec.state,
            errorDetail: rec.errorDetail,
          ),
        );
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
      final groupId = decodeHex(groupIdHex);
      final result = _guardGroup(
        groupIdHex,
        (group) => group.sendChat(text: text),
      );
      final msgIdHex = encodeHex(result.envelope.msgId);
      final authorHex = encodeHex(result.envelope.authorPersona);
      final nowMs = DateTime.now().millisecondsSinceEpoch;
      final rec = _DeliveryRecord(
        state: DeliveryState.queuedLocally,
        timestampMs: nowMs,
        groupIdHex: groupIdHex,
        authorPersonaHex: authorHex,
        text: result.envelope.text ?? text,
        wireFrameB64: base64Encode(result.wireFrame),
      );
      _deliveryByMsgId[msgIdHex] = rec;

      final meta = _groupMeta[groupIdHex];
      _guardDevice((device) {
        device.clearDraft(groupId: groupId);
        if (meta != null) {
          meta.lastActivityMs = nowMs;
          if (!meta.msgIdsHex.contains(msgIdHex)) {
            meta.msgIdsHex.add(msgIdHex);
          }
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
      final rec = _deliveryByMsgId[msgIdHex];
      if (rec?.wireFrameB64 == null) return;
      final wireFrame = Uint8List.fromList(base64Decode(rec!.wireFrameB64!));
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
    final rec = _deliveryByMsgId[msgIdHex];
    final meta = _groupMeta[groupIdHex];
    if (rec == null || meta == null) return;

    if (meta.peerDevicePksHex.isEmpty) {
      rec.state = DeliveryState.sentToPeer;
      rec.errorDetail = null;
      rec.wireFrameB64 = null;
      _guardDevice((d) => _saveDeliveryRecord(d, msgIdHex, rec));
      _emit(MessagesUpdatedEvent(groupIdHex));
      return;
    }

    final transport = _transport;
    if (transport == null) {
      rec.state = DeliveryState.failed;
      rec.errorDetail = 'P2P transport is not running';
      _guardDevice((d) => _saveDeliveryRecord(d, msgIdHex, rec));
      _emit(MessagesUpdatedEvent(groupIdHex));
      return;
    }

    try {
      final frame = GroupFrameWire(
        groupId: decodeHex(groupIdHex),
        wireFrame: wireFrame,
      ).encode();
      for (final peerHex in meta.peerDevicePksHex) {
        await transport.sendFrame(peerId: decodeHex(peerHex), frame: frame);
      }
      rec.state = DeliveryState.sentToPeer;
      rec.errorDetail = null;
      rec.wireFrameB64 = null;
    } catch (e) {
      rec.state = DeliveryState.failed;
      rec.errorDetail = e.toString();
    }
    _guardDevice((d) => _saveDeliveryRecord(d, msgIdHex, rec));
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

  /// Creates an in-process [VaultEngine] (intended for deterministic tests).
  factory VaultEngine.inProcess({
    AppP2pTransport Function(Uint8List p2pSeed)? transportFactory,
  }) {
    final core = VaultEngineCore(transportFactory: transportFactory);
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

    exitPort.listen((_) {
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
    return VaultEngine._isolate(
      sendPort: workerPort,
      isolate: isolate,
      receivePort: receivePort,
      errorPort: errorPort,
      exitPort: exitPort,
      eventsController: eventsController,
      pendingRpc: pendingRpc,
    );
  }

  Stream<VaultEvent> get events => _eventsController.stream;

  Future<T> _call<T>(
    String method,
    Map<String, Object?> args, {
    bool allowDuringDispose = false,
  }) async {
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
    'openOrCreate' => await core.openOrCreate(
      dbPath: args['dbPath']! as String,
      anchorPath: args['anchorPath'] as String?,
      masterKey: args['masterKey']! as Uint8List,
      personaSeed: args['personaSeed']! as Uint8List,
      p2pSeed: args['p2pSeed']! as Uint8List,
      displayName: args['displayName']! as String,
    ),
    'openExisting' => await core.openExisting(
      dbPath: args['dbPath']! as String,
      anchorPath: args['anchorPath'] as String?,
      masterKey: args['masterKey']! as Uint8List,
      p2pSeed: args['p2pSeed']! as Uint8List,
    ),
    'identityInfo' => core.identityInfo(),
    'generateInviteUri' => core.generateInviteUri(
      personaSeed: args['personaSeed']! as Uint8List,
      ttlSeconds: args['ttlSeconds']! as int,
    ),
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
    'dispose' => () async {
      await core.dispose();
      return null;
    }(),
    _ => throw UnsupportedError('Unknown VaultEngine method: $method'),
  };
}
