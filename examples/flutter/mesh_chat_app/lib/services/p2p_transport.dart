import 'dart:async';
import 'dart:typed_data';

import 'package:mesh_chat_p2p_dart/mesh_chat_p2p_dart.dart';

import '../core/formatters.dart';

/// Abstract P2P transport consumed by `VaultEngineCore`.
abstract class AppP2pTransport {
  Uint8List get peerId;
  String get localAddr;
  Stream<P2pEvent> get events;

  Future<void> start();
  Future<Uint8List> connect(String addr, {Uint8List? expectedPeerId});
  Future<void> sendFrame({required Uint8List peerId, required Uint8List frame});
  void grantCredits({
    required int generation,
    required int frames,
    required int bytes,
  });
  Future<void> shutdown();
  Future<void> dispose();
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
  Uint8List get peerId => Uint8List.fromList(_peerId);

  @override
  String get localAddr => _started ? _transport.localAddr : '';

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
  }) : _peerId = Uint8List.fromList(peerId);

  final InMemoryP2pHub hub;
  final Uint8List _peerId;
  @override
  final String localAddr;
  final StreamController<P2pEvent> _controller =
      StreamController<P2pEvent>.broadcast();
  final Set<String> _connectedPeers = {};
  bool _started = false;
  bool _disposed = false;

  @override
  Uint8List get peerId => Uint8List.fromList(_peerId);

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
