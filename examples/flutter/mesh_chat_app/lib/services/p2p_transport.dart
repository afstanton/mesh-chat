import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:mesh_chat_p2p_dart/mesh_chat_p2p_dart.dart';
import 'package:path/path.dart' as p;

import '../core/app_config.dart';
import '../core/formatters.dart';

/// Selectable P2P transport backend for `VaultEngineCore`.
enum AppTransportMode { lan, iroh, tor }

/// Capabilities advertised by an [AppP2pTransport] implementation.
enum TransportCapability {
  lanDiscovery,
  internetDirect,
  relayFallback,
  onionRouting,
  commitFetch,
  groupCommitAuth,
}

/// Abstract P2P transport consumed by `VaultEngineCore`.
///
/// Designed as a trait-like interface so Stage 1 (LAN), Stage 2 (`iroh`), and
/// Stage 3 (Tor / `arti`) backends can be swapped via [AppTransportRegistry]
/// without changing vault or UI logic.
abstract class AppP2pTransport {
  AppTransportMode get mode;
  Set<TransportCapability> get capabilities;
  Uint8List get peerId;
  String get localAddr;
  String get endpointIdLabel;
  Stream<P2pEvent> get events;

  Future<void> start();
  Future<Uint8List> connect(String addr, {Uint8List? expectedPeerId});
  Future<void> sendFrame({required Uint8List peerId, required Uint8List frame});
  void grantCredits({
    required int generation,
    required int frames,
    required int bytes,
  });

  void cacheCommit({
    required Uint8List groupId,
    required int epoch,
    required Uint8List commitBytes,
    int? now,
  });

  void setGroupCommitPeers({
    required Uint8List groupId,
    required List<Uint8List> peerIds,
  });

  Future<List<CommitEntry>> fetchCommits({
    required Uint8List peerId,
    required Uint8List groupId,
    required int fromEpoch,
  });

  Future<void> shutdown();
  Future<void> dispose();
}

/// Factory signature for constructing an [AppP2pTransport] from a 32-byte seed.
typedef AppTransportFactory = AppP2pTransport Function(Uint8List p2pSeed);

/// Pluggable registry mapping [AppTransportMode] to transport factories.
class AppTransportRegistry {
  AppTransportRegistry();

  String? _dataDir;

  /// Sets the vault data directory used by Stage 3 Tor (`arti`) state/cache.
  void setDataDir(String dir) {
    _dataDir = dir;
  }

  /// Creates a registry pre-populated with Stage 1 (`lan`), Stage 2 (`iroh`),
  /// and (unless disabled or running on iOS) Stage 3 (`tor`).
  factory AppTransportRegistry.defaults({
    List<String> irohRelayUrls = const [],
    String? dataDir,
    bool? includeTor,
  }) {
    final effectiveRelays = irohRelayUrls.isNotEmpty
        ? irohRelayUrls
        : AppConfig.irohRelayUrls
              .split(',')
              .map((s) => s.trim())
              .where((s) => s.isNotEmpty)
              .toList();

    final registry = AppTransportRegistry().._dataDir = dataDir;
    registry.register(
      AppTransportMode.lan,
      (seed) => LanAppP2pTransport(seed: seed),
    );
    registry.register(
      AppTransportMode.iroh,
      (seed) => IrohAppP2pTransport(
        seed: seed,
        relayMode: effectiveRelays.isEmpty
            ? IrohRelayMode.defaultRelays
            : IrohRelayMode.custom,
        customRelayUrls: effectiveRelays,
      ),
    );
    final enableTor = includeTor ?? !Platform.isIOS;
    if (enableTor) {
      registry.register(AppTransportMode.tor, (seed) {
        final baseDir = registry._dataDir;
        if (baseDir == null || baseDir.isEmpty) {
          throw StateError(
            'Tor transport requires a persistent vault data directory (call setDataDir first)',
          );
        }
        final torSeed = TorP2pTransport.deriveTorSeed(seed);
        try {
          return TorAppP2pTransport(
            seed: torSeed,
            stateDir: p.join(baseDir, 'tor_state'),
            cacheDir: p.join(baseDir, 'tor_cache'),
          );
        } finally {
          torSeed.fillRange(0, torSeed.length, 0);
        }
      });
    }
    return registry;
  }

  final Map<AppTransportMode, AppTransportFactory> _factories = {};

  void register(AppTransportMode mode, AppTransportFactory factory) {
    _factories[mode] = factory;
  }

  bool isAvailable(AppTransportMode mode) => _factories.containsKey(mode);

  Set<AppTransportMode> get availableModes =>
      Set<AppTransportMode>.unmodifiable(_factories.keys);

  AppP2pTransport create(AppTransportMode mode, Uint8List p2pSeed) {
    final factory = _factories[mode];
    if (factory == null) {
      throw UnsupportedError('Transport mode ${mode.name} is not registered');
    }
    return factory(p2pSeed);
  }
}

/// Production Stage 1 LAN transport backed by `mesh_chat_p2p_dart`.
class LanAppP2pTransport implements AppP2pTransport {
  LanAppP2pTransport({required Uint8List seed, String bindAddr = '0.0.0.0:0'})
    : _transport = LanP2pTransport.create(seed: seed, bindAddr: bindAddr) {
    _peerId = _transport.peerId;
  }

  final LanP2pTransport _transport;
  late final Uint8List _peerId;
  bool _started = false;

  @override
  AppTransportMode get mode => AppTransportMode.lan;

  @override
  Set<TransportCapability> get capabilities => const {
    TransportCapability.lanDiscovery,
    TransportCapability.commitFetch,
    TransportCapability.groupCommitAuth,
  };

  @override
  Uint8List get peerId => Uint8List.fromList(_peerId);

  @override
  String get localAddr => _started ? _transport.localAddr : '';

  @override
  String get endpointIdLabel => encodeHex(_peerId);

  @override
  Stream<P2pEvent> get events => _transport.events;

  @override
  Future<void> start() async {
    if (_started) return;
    _transport.start();
    _started = true;
  }

  @override
  Future<Uint8List> connect(String addr, {Uint8List? expectedPeerId}) {
    return _transport.connect(addr, expectedPeerId: expectedPeerId);
  }

  @override
  Future<void> sendFrame({
    required Uint8List peerId,
    required Uint8List frame,
  }) {
    return _transport.sendFrame(peerId: peerId, frame: frame);
  }

  @override
  void grantCredits({
    required int generation,
    required int frames,
    required int bytes,
  }) {
    _transport.grantCredits(
      generation: generation,
      frames: frames,
      bytes: bytes,
    );
  }

  @override
  void cacheCommit({
    required Uint8List groupId,
    required int epoch,
    required Uint8List commitBytes,
    int? now,
  }) {
    _transport.cacheCommit(
      groupId: groupId,
      epoch: epoch,
      commitBytes: commitBytes,
      now: now,
    );
  }

  @override
  void setGroupCommitPeers({
    required Uint8List groupId,
    required List<Uint8List> peerIds,
  }) {
    _transport.setGroupCommitPeers(groupId: groupId, peerIds: peerIds);
  }

  @override
  Future<List<CommitEntry>> fetchCommits({
    required Uint8List peerId,
    required Uint8List groupId,
    required int fromEpoch,
  }) {
    return _transport.fetchCommits(
      peerId: peerId,
      groupId: groupId,
      fromEpoch: fromEpoch,
    );
  }

  @override
  Future<void> shutdown() async {
    if (!_started) return;
    _started = false;
    _transport.shutdown();
  }

  @override
  Future<void> dispose() async {
    _started = false;
    _transport.dispose();
  }
}

/// Production Stage 2 Internet P2P transport backed by `IrohP2pTransport`.
class IrohAppP2pTransport implements AppP2pTransport {
  IrohAppP2pTransport({
    required Uint8List seed,
    IrohRelayMode relayMode = IrohRelayMode.defaultRelays,
    List<String> customRelayUrls = const [],
    bool enableDiscovery = false,
  }) : _transport = IrohP2pTransport.create(
         seed: seed,
         relayMode: relayMode,
         customRelayUrls: customRelayUrls,
         enableDiscovery: enableDiscovery,
       ) {
    _peerId = _transport.peerId;
  }

  final IrohP2pTransport _transport;
  late final Uint8List _peerId;
  bool _started = false;
  bool _disposed = false;

  @override
  AppTransportMode get mode => AppTransportMode.iroh;

  @override
  Set<TransportCapability> get capabilities => const {
    TransportCapability.internetDirect,
    TransportCapability.relayFallback,
    TransportCapability.commitFetch,
    TransportCapability.groupCommitAuth,
  };

  @override
  Uint8List get peerId => Uint8List.fromList(_peerId);

  @override
  String get localAddr =>
      _started && !_disposed ? _transport.endpointAddrJson : '';

  @override
  String get endpointIdLabel =>
      _started && !_disposed ? _transport.endpointIdHex : encodeHex(_peerId);

  @override
  Stream<P2pEvent> get events => _transport.events;

  @override
  Future<void> start() async {
    if (_disposed || _started) return;
    await _transport.start();
    _started = true;
  }

  @override
  Future<Uint8List> connect(String addr, {Uint8List? expectedPeerId}) {
    return _transport.connectPeer(
      endpointAddrJson: addr,
      expectedPeerId: expectedPeerId,
    );
  }

  @override
  Future<void> sendFrame({
    required Uint8List peerId,
    required Uint8List frame,
  }) {
    return _transport.sendFrame(peerId: peerId, frame: frame);
  }

  @override
  void grantCredits({
    required int generation,
    required int frames,
    required int bytes,
  }) {
    _transport.grantCredits(
      generation: generation,
      frames: frames,
      bytes: bytes,
    );
  }

  @override
  void cacheCommit({
    required Uint8List groupId,
    required int epoch,
    required Uint8List commitBytes,
    int? now,
  }) {
    _transport.cacheCommit(
      groupId: groupId,
      epoch: epoch,
      commitBytes: commitBytes,
      now: now,
    );
  }

  @override
  void setGroupCommitPeers({
    required Uint8List groupId,
    required List<Uint8List> peerIds,
  }) {
    _transport.setGroupCommitPeers(groupId: groupId, peerIds: peerIds);
  }

  @override
  Future<List<CommitEntry>> fetchCommits({
    required Uint8List peerId,
    required Uint8List groupId,
    required int fromEpoch,
  }) {
    return _transport.fetchCommits(
      peerId: peerId,
      groupId: groupId,
      fromEpoch: fromEpoch,
    );
  }

  @override
  Future<void> shutdown() async {
    if (!_started) return;
    _started = false;
  }

  @override
  Future<void> dispose() async {
    if (_disposed) return;
    _started = false;
    _disposed = true;
    _transport.dispose();
  }
}

/// Production Stage 3 anonymous Tor (`arti`) transport backed by
/// `mesh_chat_p2p_dart`.
class TorAppP2pTransport implements AppP2pTransport {
  TorAppP2pTransport({
    required Uint8List seed,
    required String stateDir,
    required String cacheDir,
    int onionPort = TorP2pTransport.defaultOnionPort,
    String hsNickname = 'mesh-chat',
    int connectTimeoutSecs = 60,
    this.startTimeout = TorP2pTransport.defaultStartTimeout,
  }) : _transport = _createTransport(
         seed: seed,
         stateDir: stateDir,
         cacheDir: cacheDir,
         onionPort: onionPort,
         hsNickname: hsNickname,
         connectTimeoutSecs: connectTimeoutSecs,
       ) {
    _peerId = _transport.peerId;
  }

  static TorP2pTransport _createTransport({
    required Uint8List seed,
    required String stateDir,
    required String cacheDir,
    required int onionPort,
    required String hsNickname,
    required int connectTimeoutSecs,
  }) {
    // mesh-chat-p2p 0.3.2 enforces 0o700 permissions and symlink rejection
    // natively in TorTransport::start().
    Directory(stateDir).createSync(recursive: true);
    Directory(cacheDir).createSync(recursive: true);
    return TorP2pTransport.create(
      seed: seed,
      stateDir: stateDir,
      cacheDir: cacheDir,
      onionPort: onionPort,
      hsNickname: hsNickname,
      connectTimeoutSecs: connectTimeoutSecs,
    );
  }

  final TorP2pTransport _transport;
  final Duration startTimeout;
  late final Uint8List _peerId;
  bool _started = false;
  bool _disposed = false;

  @override
  AppTransportMode get mode => AppTransportMode.tor;

  @override
  Set<TransportCapability> get capabilities => const {
    TransportCapability.onionRouting,
    TransportCapability.commitFetch,
    TransportCapability.groupCommitAuth,
  };

  @override
  Uint8List get peerId => Uint8List.fromList(_peerId);

  @override
  String get localAddr =>
      _started && !_disposed ? (_transport.localOnionAddr ?? '') : '';

  @override
  String get endpointIdLabel {
    if (_started && !_disposed) {
      final addr = _transport.localOnionAddr;
      if (addr != null && addr.isNotEmpty) return addr;
    }
    return encodeHex(_peerId);
  }

  @override
  Stream<P2pEvent> get events => _transport.events;

  @override
  Future<void> start() async {
    if (_disposed || _started) return;
    await _transport.start(timeout: startTimeout);
    _started = true;
  }

  @override
  Future<Uint8List> connect(String addr, {Uint8List? expectedPeerId}) {
    return _transport.connect(addr, expectedPeerId: expectedPeerId);
  }

  @override
  Future<void> sendFrame({
    required Uint8List peerId,
    required Uint8List frame,
  }) {
    return _transport.sendFrame(peerId: peerId, frame: frame);
  }

  @override
  void grantCredits({
    required int generation,
    required int frames,
    required int bytes,
  }) {
    _transport.grantCredits(
      generation: generation,
      frames: frames,
      bytes: bytes,
    );
  }

  @override
  void cacheCommit({
    required Uint8List groupId,
    required int epoch,
    required Uint8List commitBytes,
    int? now,
  }) {
    _transport.cacheCommit(
      groupId: groupId,
      epoch: epoch,
      commitBytes: commitBytes,
      now: now,
    );
  }

  @override
  void setGroupCommitPeers({
    required Uint8List groupId,
    required List<Uint8List> peerIds,
  }) {
    _transport.setGroupCommitPeers(groupId: groupId, peerIds: peerIds);
  }

  @override
  Future<List<CommitEntry>> fetchCommits({
    required Uint8List peerId,
    required Uint8List groupId,
    required int fromEpoch,
  }) {
    return _transport.fetchCommits(
      peerId: peerId,
      groupId: groupId,
      fromEpoch: fromEpoch,
    );
  }

  @override
  Future<void> shutdown() async {
    if (!_started || _disposed) return;
    _transport.shutdown();
    _started = false;
  }

  @override
  Future<void> dispose() async {
    if (_disposed) return;
    _started = false;
    _disposed = true;
    _transport.dispose();
  }
}

/// Shared in-memory hub for deterministic loopback testing without sockets.
class InMemoryP2pHub {
  final Map<String, LoopbackAppP2pTransport> _byAddr = {};
  final Map<String, LoopbackAppP2pTransport> _byPeerId = {};

  void _register(LoopbackAppP2pTransport node) {
    final idHex = encodeHex(node.peerId);
    _byAddr[node.localAddr] = node;
    _byPeerId[idHex] = node;

    for (final other in _byPeerId.values) {
      if (identical(other, node)) continue;
      other._emit(
        PeerDiscoveredEvent(
          peerId: node.peerId,
          kind: P2pTransportKind.inMemory,
          addrs: [node.localAddr],
        ),
      );
      node._emit(
        PeerDiscoveredEvent(
          peerId: other.peerId,
          kind: P2pTransportKind.inMemory,
          addrs: [other.localAddr],
        ),
      );
    }
  }

  void _unregister(LoopbackAppP2pTransport node) {
    _byAddr.remove(node.localAddr);
    _byPeerId.remove(encodeHex(node.peerId));
  }
}

/// Deterministic in-process [AppP2pTransport] connected through [InMemoryP2pHub].
class LoopbackAppP2pTransport implements AppP2pTransport {
  LoopbackAppP2pTransport({
    required this.hub,
    required Uint8List peerId,
    required this.localAddr,
    this.mode = AppTransportMode.lan,
    this.capabilities = const {
      TransportCapability.lanDiscovery,
      TransportCapability.commitFetch,
      TransportCapability.groupCommitAuth,
    },
  }) : _peerId = Uint8List.fromList(peerId);

  final InMemoryP2pHub hub;
  final Uint8List _peerId;
  @override
  final AppTransportMode mode;
  @override
  final Set<TransportCapability> capabilities;
  @override
  final String localAddr;
  final StreamController<P2pEvent> _controller =
      StreamController<P2pEvent>.broadcast();
  final Set<String> _connectedPeers = {};
  final Map<String, List<CommitEntry>> _cachedCommitsByGroup = {};
  final Map<String, Set<String>> _allowedCommitPeersByGroup = {};
  bool _started = false;
  bool _disposed = false;

  @override
  Uint8List get peerId => Uint8List.fromList(_peerId);

  @override
  String get endpointIdLabel => encodeHex(_peerId);

  @override
  Stream<P2pEvent> get events => _controller.stream;

  void _emit(P2pEvent event) {
    if (!_disposed && !_controller.isClosed) {
      _controller.add(event);
    }
  }

  @override
  Future<void> start() async {
    if (_disposed || _started) return;
    _started = true;
    hub._register(this);
  }

  @override
  Future<Uint8List> connect(String addr, {Uint8List? expectedPeerId}) async {
    if (_disposed || !_started) {
      throw const ProtocolP2pException('Transport is not started');
    }
    final target = hub._byAddr[addr];
    if (target == null || !target._started || target._disposed) {
      throw ProtocolP2pException('No peer listening at $addr');
    }
    if (expectedPeerId != null &&
        !constantTimeEquals(target.peerId, expectedPeerId)) {
      throw const ProtocolP2pException('Peer ID mismatch on connect');
    }
    final targetHex = encodeHex(target.peerId);
    final selfHex = encodeHex(_peerId);
    _connectedPeers.add(targetHex);
    target._connectedPeers.add(selfHex);

    _emit(
      PeerConnectedEvent(
        peerId: target.peerId,
        kind: P2pTransportKind.inMemory,
      ),
    );
    target._emit(
      PeerConnectedEvent(peerId: peerId, kind: P2pTransportKind.inMemory),
    );
    return target.peerId;
  }

  @override
  Future<void> sendFrame({
    required Uint8List peerId,
    required Uint8List frame,
  }) async {
    if (_disposed || !_started) {
      throw const ProtocolP2pException('Transport is not started');
    }
    final targetHex = encodeHex(peerId);
    final target = hub._byPeerId[targetHex];
    if (target == null || !target._started || target._disposed) {
      throw ProtocolP2pException('Peer $targetHex is offline');
    }
    if (!_connectedPeers.contains(targetHex)) {
      throw ProtocolP2pException('Peer $targetHex is not connected');
    }
    target._emit(
      FrameReceivedEvent(
        from: this.peerId,
        kind: P2pTransportKind.inMemory,
        generation: 1,
        frame: Uint8List.fromList(frame),
      ),
    );
  }

  @override
  void grantCredits({
    required int generation,
    required int frames,
    required int bytes,
  }) {
    // No native credit gate in loopback mode.
  }

  @override
  void cacheCommit({
    required Uint8List groupId,
    required int epoch,
    required Uint8List commitBytes,
    int? now,
  }) {
    final gidHex = encodeHex(groupId);
    final list = _cachedCommitsByGroup.putIfAbsent(
      gidHex,
      () => <CommitEntry>[],
    );
    list.removeWhere((e) => e.epoch == epoch);
    list.add(
      CommitEntry(epoch: epoch, commitBytes: Uint8List.fromList(commitBytes)),
    );
    list.sort((a, b) => a.epoch.compareTo(b.epoch));
  }

  @override
  void setGroupCommitPeers({
    required Uint8List groupId,
    required List<Uint8List> peerIds,
  }) {
    final gidHex = encodeHex(groupId);
    _allowedCommitPeersByGroup[gidHex] = peerIds.map(encodeHex).toSet();
  }

  @override
  Future<List<CommitEntry>> fetchCommits({
    required Uint8List peerId,
    required Uint8List groupId,
    required int fromEpoch,
  }) async {
    if (_disposed || !_started) {
      throw const ProtocolP2pException('Transport is not started');
    }
    final targetHex = encodeHex(peerId);
    final target = hub._byPeerId[targetHex];
    if (target == null || !target._started || target._disposed) {
      throw ProtocolP2pException('Peer $targetHex is offline');
    }
    if (!_connectedPeers.contains(targetHex)) {
      throw ProtocolP2pException('Peer $targetHex is not connected');
    }
    final gidHex = encodeHex(groupId);
    final allowed = target._allowedCommitPeersByGroup[gidHex];
    final selfHex = encodeHex(_peerId);
    if (allowed == null || !allowed.contains(selfHex)) {
      throw const ProtocolP2pException(
        'peer authentication failed: peer not authorized for group commits',
      );
    }
    final commits =
        target._cachedCommitsByGroup[gidHex] ?? const <CommitEntry>[];
    return commits.where((c) => c.epoch >= fromEpoch).toList();
  }

  @override
  Future<void> shutdown() async {
    if (!_started) return;
    _started = false;
    _connectedPeers.clear();
    hub._unregister(this);
  }

  @override
  Future<void> dispose() async {
    if (_disposed) return;
    await shutdown();
    _disposed = true;
    await _controller.close();
  }
}
