import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:mesh_chat_app/core/formatters.dart';
import 'package:mesh_chat_app/services/app_controller.dart';
import 'package:mesh_chat_app/services/keystore_service.dart';
import 'package:mesh_chat_app/services/p2p_transport.dart';
import 'package:mesh_chat_app/services/p2p_wire.dart';
import 'package:mesh_chat_app/services/vault_engine.dart';
import 'package:mesh_chat_app/services/vault_protocol.dart';
import 'package:mesh_chat_dart/mesh_chat_dart.dart';
import 'package:mesh_chat_p2p_dart/mesh_chat_p2p_dart.dart';

Uint8List _fill32(int byte) => Uint8List(32)..fillRange(0, 32, byte);

Future<void> _waitUntil(
  Future<bool> Function() condition, {
  Duration timeout = const Duration(seconds: 5),
}) async {
  final deadline = DateTime.now().add(timeout);
  while (DateTime.now().isBefore(deadline)) {
    if (await condition()) return;
    await Future<void>.delayed(const Duration(milliseconds: 25));
  }
  fail('Timed out waiting for condition');
}

void main() {
  late Directory tempDir;

  setUp(() {
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_app_m_b1_');
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  test('AppTransportRegistry swaps LAN, Iroh, and mock Tor transports without engine changes', () async {
    final hub = InMemoryP2pHub();
    final registry = AppTransportRegistry()
      ..register(
        AppTransportMode.lan,
        (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'lan://node',
          mode: AppTransportMode.lan,
        ),
      )
      ..register(
        AppTransportMode.tor,
        (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'tor://node.onion',
          mode: AppTransportMode.tor,
          capabilities: const {
            TransportCapability.onionRouting,
            TransportCapability.commitFetch,
            TransportCapability.groupCommitAuth,
          },
        ),
      );

    expect(registry.isAvailable(AppTransportMode.lan), isTrue);
    expect(registry.isAvailable(AppTransportMode.tor), isTrue);
    expect(registry.isAvailable(AppTransportMode.iroh), isFalse);
    expect(
      () => registry.create(AppTransportMode.iroh, _fill32(0x11)),
      throwsUnsupportedError,
    );

    final engine = VaultEngine.inProcess(
      transportRegistry: registry,
      initialTransportMode: AppTransportMode.lan,
    );
    final dbPath = '${tempDir.path}/switch.redb';
    final initialInfo = await engine.openOrCreate(
      dbPath: dbPath,
      masterKey: _fill32(0x11),
      personaSeed: _fill32(0x12),
      p2pSeed: _fill32(0x13),
      displayName: 'Alice',
    );
    expect(initialInfo.transportMode, AppTransportMode.lan);
    expect(initialInfo.p2pLocalAddr, 'lan://node');

    final switched = await engine.switchTransportMode(AppTransportMode.tor);
    expect(switched.transportMode, AppTransportMode.tor);
    expect(switched.p2pLocalAddr, 'tor://node.onion');
    await engine.dispose();

    // Reopen persists the selected transport mode.
    final reopened = VaultEngine.inProcess(transportRegistry: registry);
    final reopenedInfo = await reopened.openExisting(
      dbPath: dbPath,
      masterKey: _fill32(0x11),
      p2pSeed: _fill32(0x13),
    );
    expect(reopenedInfo.transportMode, AppTransportMode.tor);
    expect(reopenedInfo.p2pLocalAddr, 'tor://node.onion');
    await reopened.dispose();
  });

  test('multi-path delivery_id dedup, signed DeliveryReceipt, and replay receipt regeneration', () async {
    final hub = InMemoryP2pHub();
    late LoopbackAppP2pTransport bobTransport;
    final alice = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://alice',
      ),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) {
        bobTransport = LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://bob',
        );
        return bobTransport;
      },
    );

    final aliceDb = '${tempDir.path}/alice_dedup.redb';
    final bobDb = '${tempDir.path}/bob_dedup.redb';
    await alice.openOrCreate(
      dbPath: aliceDb,
      masterKey: _fill32(0x21),
      personaSeed: _fill32(0x22),
      p2pSeed: _fill32(0x23),
      displayName: 'Alice',
    );
    await bob.openOrCreate(
      dbPath: bobDb,
      masterKey: _fill32(0x31),
      personaSeed: _fill32(0x32),
      p2pSeed: _fill32(0x33),
      displayName: 'Bob',
    );

    final bobInvite = await bob.generateInviteUri(personaSeed: _fill32(0x32));
    final bobContact = await alice.importInviteUri(bobInvite);
    final groupIdHex = await alice.connectAndBootstrapContact(
      addr: 'loop://bob',
      contactPersonaPk: bobContact.profile.personaPk,
      groupTitle: 'Bob',
    );
    await _waitUntil(() async => (await bob.listGroups()).isNotEmpty);

    Uint8List? capturedMsgWire;
    final captureSub = bobTransport.events.listen((event) {
      if (event is FrameReceivedEvent && capturedMsgWire == null) {
        final decoded = P2pWireMessage.decode(event.frame);
        if (decoded is GroupFrameWire) {
          capturedMsgWire = Uint8List.fromList(event.frame);
        }
      }
    });

    final sent = await alice.sendMessage(
      groupIdHex: groupIdHex,
      text: 'Dedup + receipt test',
    );
    expect(
      sent.deliveryState,
      anyOf(
        equals(DeliveryState.waitingForPeer),
        equals(DeliveryState.recipientAcknowledged),
      ),
    );

    await _waitUntil(() async {
      final msgs = await alice.loadMessages(groupIdHex);
      return msgs.any(
        (m) =>
            m.msgIdHex == sent.msgIdHex &&
            m.deliveryState == DeliveryState.recipientAcknowledged,
      );
    });

    await captureSub.cancel();
    expect(capturedMsgWire, isNotNull);

    final bobMsgs = await bob.loadMessages(groupIdHex);
    expect(
      bobMsgs.where((m) => m.text == 'Dedup + receipt test').length,
      equals(1),
    );

    await alice.dispose();
    await bob.dispose();

    // Reopen Bob with a fresh transport, inject a duplicate frame, and verify
    // it is deduplicated while still regenerating a DeliveryReceipt.
    late LoopbackAppP2pTransport bobReopenTransport;
    final bobReopened = VaultEngine.inProcess(
      transportFactory: (seed) {
        bobReopenTransport = LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://bob-reopened',
        );
        return bobReopenTransport;
      },
    );
    final aliceSink = LoopbackAppP2pTransport(
      hub: hub,
      peerId: _fill32(0x23),
      localAddr: 'loop://alice-sink',
    );
    await aliceSink.start();
    await bobReopened.openExisting(
      dbPath: bobDb,
      masterKey: _fill32(0x31),
      p2pSeed: _fill32(0x33),
    );
    await aliceSink.connect('loop://bob-reopened');

    final receiptSeen = Completer<GroupFrameWire>();
    final sub = aliceSink.events.listen((event) {
      if (event is FrameReceivedEvent && !receiptSeen.isCompleted) {
        final decoded = P2pWireMessage.decode(event.frame);
        if (decoded is GroupFrameWire) {
          receiptSeen.complete(decoded);
        }
      }
    });

    await aliceSink.sendFrame(
      peerId: bobReopenTransport.peerId,
      frame: capturedMsgWire!,
    );
    await receiptSeen.future.timeout(const Duration(seconds: 5));

    final bobReopenedMsgs = await bobReopened.loadMessages(groupIdHex);
    expect(
      bobReopenedMsgs.where((m) => m.text == 'Dedup + receipt test').length,
      equals(1),
    );

    await bobReopened.dispose();
    await sub.cancel();
    await aliceSink.dispose();
  });

  test('default-deny setGroupCommitPeers and syncGroupCommits cross-epoch fetch', () async {
    final hub = InMemoryP2pHub();
    late LoopbackAppP2pTransport aliceTransport;
    late LoopbackAppP2pTransport bobTransport;

    final alice = VaultEngine.inProcess(
      transportFactory: (seed) {
        aliceTransport = LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://alice-commits',
        );
        return aliceTransport;
      },
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) {
        bobTransport = LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://bob-commits',
        );
        return bobTransport;
      },
    );

    await alice.openOrCreate(
      dbPath: '${tempDir.path}/alice_c.redb',
      masterKey: _fill32(0x41),
      personaSeed: _fill32(0x42),
      p2pSeed: _fill32(0x43),
      displayName: 'Alice',
    );
    await bob.openOrCreate(
      dbPath: '${tempDir.path}/bob_c.redb',
      masterKey: _fill32(0x51),
      personaSeed: _fill32(0x52),
      p2pSeed: _fill32(0x53),
      displayName: 'Bob',
    );

    final bobInvite = await bob.generateInviteUri(personaSeed: _fill32(0x52));
    final bobContact = await alice.importInviteUri(bobInvite);
    final groupIdHex = await alice.connectAndBootstrapContact(
      addr: 'loop://bob-commits',
      contactPersonaPk: bobContact.profile.personaPk,
      groupTitle: 'Bob',
    );
    await _waitUntil(() async => (await bob.listGroups()).isNotEmpty);

    // An unauthorized stranger peer must be denied commit fetch (default-deny).
    final stranger = LoopbackAppP2pTransport(
      hub: hub,
      peerId: _fill32(0x99),
      localAddr: 'loop://stranger',
    );
    await stranger.start();
    await stranger.connect('loop://alice-commits');
    await expectLater(
      stranger.fetchCommits(
        peerId: aliceTransport.peerId,
        groupId: decodeHex(groupIdHex),
        fromEpoch: 0,
      ),
      throwsA(isA<ProtocolP2pException>()),
    );
    await stranger.dispose();

    // Authorized group peer (Bob) can query syncGroupCommits cleanly.
    final applied = await bob.syncGroupCommits(
      groupIdHex: groupIdHex,
      peerId: aliceTransport.peerId,
    );
    expect(applied, equals(0));
    expect(
      bobTransport.capabilities,
      contains(TransportCapability.commitFetch),
    );

    await alice.dispose();
    await bob.dispose();
  });

  test(
    'Argon2id passphrase recovery unlocks vault after masterKey is cleared',
    () async {
      final keystore = InMemoryKeystoreService();
      final hub = InMemoryP2pHub();
      final controller = AppController(
        keystore: keystore,
        supportDirProvider: () async => tempDir,
        engineFactory: () async => VaultEngine.inProcess(
          transportFactory: (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://recovery',
          ),
        ),
      );

      await controller.initialize();
      expect(controller.phase, AppLifecyclePhase.onboarding);

      await controller.createIdentity(displayName: 'Recovery User');
      expect(controller.phase, AppLifecyclePhase.ready);
      expect(controller.hasPassphraseRecovery, isFalse);

      await controller.provisionPassphraseRecovery(
        'correct-horse-battery-staple',
        params: const Argon2Params.fastForTests(),
      );
      expect(controller.hasPassphraseRecovery, isTrue);

      // Simulate losing the OS keychain masterKey while wrapped key remains.
      final wrapped = await keystore.readWrappedMasterKey();
      expect(wrapped, isNotNull);
      controller.dispose();
      await Future<void>.delayed(const Duration(milliseconds: 50));

      // Recreate keystore with only wrappedMasterKey + p2pSeed.
      final recoveryKeystore = InMemoryKeystoreService();
      await recoveryKeystore.writeWrappedMasterKey(wrapped!);

      final recoveryController = AppController(
        keystore: recoveryKeystore,
        supportDirProvider: () async => tempDir,
        engineFactory: () async => VaultEngine.inProcess(
          transportFactory: (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://recovery-2',
          ),
        ),
      );
      await recoveryController.initialize();
      expect(recoveryController.phase, AppLifecyclePhase.error);
      expect(recoveryController.hasPassphraseRecovery, isTrue);

      await recoveryController.unlockWithPassphrase(
        'correct-horse-battery-staple',
      );
      expect(
        recoveryController.phase,
        AppLifecyclePhase.ready,
        reason: recoveryController.errorMessage,
      );
      expect(recoveryController.identity?.displayName, 'Recovery User');

      recoveryController.dispose();
      await Future<void>.delayed(const Duration(milliseconds: 50));
    },
  );

  test('2-device IrohAppP2pTransport loopback E2E: auth, MLS chat, and delivery receipt', () async {
    final alice = VaultEngine.inProcess(
      transportFactory: (seed) => IrohAppP2pTransport(
        seed: seed,
        relayMode: IrohRelayMode.disabled,
        enableDiscovery: false,
      ),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) => IrohAppP2pTransport(
        seed: seed,
        relayMode: IrohRelayMode.disabled,
        enableDiscovery: false,
      ),
    );

    final aliceInfo = await alice.openOrCreate(
      dbPath: '${tempDir.path}/alice_iroh.redb',
      masterKey: _fill32(0x61),
      personaSeed: _fill32(0x62),
      p2pSeed: _fill32(0x63),
      displayName: 'Alice Iroh',
    );
    final bobInfo = await bob.openOrCreate(
      dbPath: '${tempDir.path}/bob_iroh.redb',
      masterKey: _fill32(0x71),
      personaSeed: _fill32(0x72),
      p2pSeed: _fill32(0x73),
      displayName: 'Bob Iroh',
    );

    expect(aliceInfo.transportMode, AppTransportMode.iroh);
    expect(bobInfo.p2pLocalAddr, isNotEmpty);

    final bobInvite = await bob.generateInviteUri(personaSeed: _fill32(0x72));
    final bobContact = await alice.importInviteUri(bobInvite);

    final groupIdHex = await alice.connectAndBootstrapContact(
      addr: bobInfo.p2pLocalAddr,
      contactPersonaPk: bobContact.profile.personaPk,
      groupTitle: 'Bob Iroh',
    );
    await _waitUntil(() async => (await bob.listGroups()).isNotEmpty);

    final sent = await alice.sendMessage(
      groupIdHex: groupIdHex,
      text: 'Hello over Iroh!',
    );
    await _waitUntil(() async {
      final msgs = await bob.loadMessages(groupIdHex);
      return msgs.any((m) => m.text == 'Hello over Iroh!');
    });
    await _waitUntil(() async {
      final msgs = await alice.loadMessages(groupIdHex);
      return msgs.any(
        (m) =>
            m.msgIdHex == sent.msgIdHex &&
            m.deliveryState == DeliveryState.recipientAcknowledged,
      );
    });

    await alice.dispose();
    await bob.dispose();
  });

  test('stranger AuthChallenge without valid knockToken is rejected and cannot join group', () async {
    final hub = InMemoryP2pHub();
    late LoopbackAppP2pTransport victimTransport;
    final victim = VaultEngine.inProcess(
      transportFactory: (seed) {
        victimTransport = LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://victim',
        );
        return victimTransport;
      },
    );
    await victim.openOrCreate(
      dbPath: '${tempDir.path}/victim.redb',
      masterKey: _fill32(0x81),
      personaSeed: _fill32(0x82),
      p2pSeed: _fill32(0x83),
      displayName: 'Victim',
    );

    final stranger = LoopbackAppP2pTransport(
      hub: hub,
      peerId: _fill32(0x89),
      localAddr: 'loop://stranger-auth',
    );
    await stranger.start();
    await stranger.connect('loop://victim');

    final rejectCompleter = Completer<AuthRejectWire>();
    final sub = stranger.events.listen((event) {
      if (event is FrameReceivedEvent && !rejectCompleter.isCompleted) {
        final decoded = P2pWireMessage.decode(event.frame);
        if (decoded is AuthRejectWire) {
          rejectCompleter.complete(decoded);
        }
      }
    });

    await stranger.sendFrame(
      peerId: victimTransport.peerId,
      frame: AuthChallengeWire(
        nonce: _fill32(0x11),
        origin: 'stranger',
      ).encode(),
    );
    final rejected = await rejectCompleter.future.timeout(
      const Duration(seconds: 5),
    );
    expect(rejected.reason, contains('token'));
    expect(await victim.listGroups(), isEmpty);

    await sub.cancel();
    await stranger.dispose();
    await victim.dispose();
  });

  test('repeated identical messages, >250 messages, and 8000-char messages succeed', () async {
    final hub = InMemoryP2pHub();
    final engine = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://scale',
      ),
    );
    final dbPath = '${tempDir.path}/scale.redb';
    await engine.openOrCreate(
      dbPath: dbPath,
      masterKey: _fill32(0x91),
      personaSeed: _fill32(0x92),
      p2pSeed: _fill32(0x93),
      displayName: 'Scale',
    );
    final group = await engine.createLocalGroup(title: 'Scale Group');

    // Repeated identical messages must not collapse into one.
    await engine.sendMessage(groupIdHex: group.groupIdHex, text: 'hello');
    await engine.sendMessage(
      groupIdHex: group.groupIdHex,
      text: 'different message',
    );
    await engine.sendMessage(groupIdHex: group.groupIdHex, text: 'hello');
    final repeated = await engine.loadMessages(group.groupIdHex);
    expect(repeated.map((m) => m.text).toList(), [
      'hello',
      'different message',
      'hello',
    ]);

    // 8,000-character message must succeed.
    final longText = 'A' * 8000;
    await engine.sendMessage(groupIdHex: group.groupIdHex, text: longText);

    // >250 messages must not hit the 16 KiB group-meta ceiling.
    for (var i = 0; i < 260; i++) {
      await engine.sendMessage(groupIdHex: group.groupIdHex, text: 'msg-$i');
    }
    final allMsgs = await engine.loadMessages(group.groupIdHex);
    expect(allMsgs.length, equals(264));
    await engine.dispose();

    // Reopen and verify all messages & long message survive.
    final reopened = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://scale-reopened',
      ),
    );
    await reopened.openExisting(
      dbPath: dbPath,
      masterKey: _fill32(0x91),
      p2pSeed: _fill32(0x93),
    );
    final reloaded = await reopened.loadMessages(group.groupIdHex);
    expect(reloaded.length, equals(264));
    expect(reloaded.any((m) => m.text == longText), isTrue);
    await reopened.dispose();
  });

  test(
    'failed switchTransportMode preserves active transport and persisted mode',
    () async {
      final hub = InMemoryP2pHub();
      final registry = AppTransportRegistry()
        ..register(
          AppTransportMode.lan,
          (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'lan://ok',
            mode: AppTransportMode.lan,
          ),
        )
        ..register(
          AppTransportMode.iroh,
          (seed) => _FailingStartTransport(seed),
        );

      final dbPath = '${tempDir.path}/switch_fail.redb';
      final engine = VaultEngine.inProcess(
        transportRegistry: registry,
        initialTransportMode: AppTransportMode.lan,
      );
      await engine.openOrCreate(
        dbPath: dbPath,
        masterKey: _fill32(0xA1),
        personaSeed: _fill32(0xA2),
        p2pSeed: _fill32(0xA3),
        displayName: 'Alice',
      );

      await expectLater(
        engine.switchTransportMode(AppTransportMode.iroh),
        throwsA(isA<ProtocolP2pException>()),
      );
      final info = await engine.identityInfo();
      expect(info.transportMode, AppTransportMode.lan);
      expect(info.p2pLocalAddr, 'lan://ok');
      await engine.dispose();

      final reopened = VaultEngine.inProcess(transportRegistry: registry);
      final reopenedInfo = await reopened.openExisting(
        dbPath: dbPath,
        masterKey: _fill32(0xA1),
        p2pSeed: _fill32(0xA3),
      );
      expect(reopenedInfo.transportMode, AppTransportMode.lan);
      await reopened.dispose();
    },
  );

  test(
    'failed createIdentity cleans up partial DB and outbox drains on reconnect',
    () async {
      final keystore = InMemoryKeystoreService();
      final failingController = AppController(
        keystore: keystore,
        supportDirProvider: () async => tempDir,
        engineFactory: () async => VaultEngine.inProcess(
          transportFactory: (seed) => _FailingStartTransport(seed),
        ),
      );
      await failingController.initialize();
      await failingController.createIdentity(displayName: 'Fail User');
      expect(failingController.phase, AppLifecyclePhase.error);
      expect(File('${tempDir.path}/mesh_chat.redb').existsSync(), isFalse);
      failingController.dispose();
      await Future<void>.delayed(const Duration(milliseconds: 50));

      // Outbox drain on reconnect.
      final hub = InMemoryP2pHub();
      late LoopbackAppP2pTransport bobTransport;
      final alice = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://alice-drain',
        ),
      );
      final bob = VaultEngine.inProcess(
        transportFactory: (seed) {
          bobTransport = LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://bob-drain',
          );
          return bobTransport;
        },
      );
      await alice.openOrCreate(
        dbPath: '${tempDir.path}/alice_d.redb',
        masterKey: _fill32(0xB1),
        personaSeed: _fill32(0xB2),
        p2pSeed: _fill32(0xB3),
        displayName: 'Alice',
      );
      await bob.openOrCreate(
        dbPath: '${tempDir.path}/bob_d.redb',
        masterKey: _fill32(0xC1),
        personaSeed: _fill32(0xC2),
        p2pSeed: _fill32(0xC3),
        displayName: 'Bob',
      );
      final bobInvite = await bob.generateInviteUri(personaSeed: _fill32(0xC2));
      final bobContact = await alice.importInviteUri(bobInvite);
      final groupIdHex = await alice.connectAndBootstrapContact(
        addr: 'loop://bob-drain',
        contactPersonaPk: bobContact.profile.personaPk,
        groupTitle: 'Bob',
      );
      await _waitUntil(() async => (await bob.listGroups()).isNotEmpty);

      // Shut down Bob so Alice's send fails, then restart/reconnect Bob.
      await bobTransport.shutdown();
      final failedMsg = await alice.sendMessage(
        groupIdHex: groupIdHex,
        text: 'Queued while offline',
      );
      expect(failedMsg.deliveryState, DeliveryState.failed);

      await bobTransport.start();
      await bobTransport.connect('loop://alice-drain');
      await _waitUntil(() async {
        final msgs = await bob.loadMessages(groupIdHex);
        return msgs.any((m) => m.text == 'Queued while offline');
      });

      await alice.dispose();
      await bob.dispose();
    },
  );
}

class _FailingStartTransport implements AppP2pTransport {
  _FailingStartTransport(Uint8List seed) : _peerId = Uint8List.fromList(seed);
  final Uint8List _peerId;
  final StreamController<P2pEvent> _controller =
      StreamController<P2pEvent>.broadcast();

  @override
  AppTransportMode get mode => AppTransportMode.iroh;

  @override
  Set<TransportCapability> get capabilities => const {};

  @override
  Uint8List get peerId => Uint8List.fromList(_peerId);

  @override
  String get localAddr => '';

  @override
  String get endpointIdLabel => '';

  @override
  Stream<P2pEvent> get events => _controller.stream;

  @override
  Future<void> start() async {
    throw const ProtocolP2pException('Simulated transport start failure');
  }

  @override
  Future<Uint8List> connect(String addr, {Uint8List? expectedPeerId}) async =>
      throw const ProtocolP2pException('Not started');

  @override
  Future<void> sendFrame({
    required Uint8List peerId,
    required Uint8List frame,
  }) async => throw const ProtocolP2pException('Not started');

  @override
  void grantCredits({
    required int generation,
    required int frames,
    required int bytes,
  }) {}

  @override
  void cacheCommit({
    required Uint8List groupId,
    required int epoch,
    required Uint8List commitBytes,
    int? now,
  }) {}

  @override
  void setGroupCommitPeers({
    required Uint8List groupId,
    required List<Uint8List> peerIds,
  }) {}

  @override
  Future<List<CommitEntry>> fetchCommits({
    required Uint8List peerId,
    required Uint8List groupId,
    required int fromEpoch,
  }) async => const [];

  @override
  Future<void> shutdown() async {}

  @override
  Future<void> dispose() async {
    await _controller.close();
  }
}
