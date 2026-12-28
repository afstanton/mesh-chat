import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:mesh_chat_app/features/contacts/contacts_screen.dart';
import 'package:mesh_chat_app/features/settings/settings_screen.dart';
import 'package:mesh_chat_app/services/app_controller.dart';
import 'package:mesh_chat_app/services/keystore_service.dart';
import 'package:mesh_chat_app/services/p2p_transport.dart';
import 'package:mesh_chat_app/services/p2p_wire.dart';
import 'package:mesh_chat_app/services/vault_engine.dart';
import 'package:mesh_chat_app/services/vault_protocol.dart';
import 'package:mesh_chat_p2p_dart/mesh_chat_p2p_dart.dart';

Uint8List _fill32(int byte) => Uint8List(32)..fillRange(0, 32, byte);

class _FailingTorTransport extends LoopbackAppP2pTransport {
  _FailingTorTransport({
    required super.hub,
    required super.peerId,
    required super.localAddr,
    this.errorMessage = 'Simulated offline Tor bootstrap failure',
  }) : super(mode: AppTransportMode.tor);

  final String errorMessage;

  @override
  Future<void> start() async {
    throw ProtocolP2pException(errorMessage);
  }
}

class _BlockingTorTransport extends LoopbackAppP2pTransport {
  _BlockingTorTransport({
    required super.hub,
    required super.peerId,
    required super.localAddr,
    required this.gate,
  }) : super(mode: AppTransportMode.tor);

  final Completer<void> gate;

  @override
  Future<void> start() => gate.future;
}

void main() {
  late Directory tempDir;

  setUp(() {
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_app_m_c3_');
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  test('AppTransportRegistry.defaults advertises lan, iroh, and tor', () {
    final registry = AppTransportRegistry.defaults(dataDir: tempDir.path);
    expect(registry.availableModes, {
      AppTransportMode.lan,
      AppTransportMode.iroh,
      AppTransportMode.tor,
    });
    expect(registry.isAvailable(AppTransportMode.tor), isTrue);
  });

  test('TorAppP2pTransport creates Arti dirs, validates onion addrs, and disposes cleanly', () async {
    final registry = AppTransportRegistry.defaults(dataDir: tempDir.path);
    final t1 = registry.create(AppTransportMode.tor, _fill32(0x11));
    final t2 = registry.create(AppTransportMode.tor, _fill32(0x11));
    final lan = registry.create(AppTransportMode.lan, _fill32(0x11));
    try {
      expect(t1, isA<TorAppP2pTransport>());
      expect(t1.mode, AppTransportMode.tor);
      expect(
        t1.capabilities,
        containsAll([
          TransportCapability.onionRouting,
          TransportCapability.commitFetch,
          TransportCapability.groupCommitAuth,
        ]),
      );
      expect(t1.peerId, t2.peerId);
      expect(t1.peerId, isNot(equals(lan.peerId)));
      expect(t1.localAddr, isEmpty);
      expect(Directory('${tempDir.path}/tor_state').existsSync(), isTrue);
      expect(Directory('${tempDir.path}/tor_cache').existsSync(), isTrue);

      await expectLater(
        t1.connect('example.com:9471'),
        throwsA(isA<InvalidArgumentsP2pException>()),
      );
      await expectLater(
        t1.connect(
          'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9471',
        ),
        throwsA(isA<ProtocolP2pException>()),
      );

      final parsed = TorP2pTransport.parseOnionAddr(
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9471',
      );
      expect(parsed.port, 9471);
    } finally {
      await t1.dispose();
      await t2.dispose();
      await lan.dispose();
    }
  });

  test(
    'AppTransportRegistry.defaults without dataDir rejects Tor creation',
    () {
      final registry = AppTransportRegistry.defaults();
      expect(
        () => registry.create(AppTransportMode.tor, _fill32(0x11)),
        throwsStateError,
      );
    },
  );

  test('persisted Tor mode opens vault offline when Tor start fails without falling back to LAN', () async {
    final hub = InMemoryP2pHub();
    var lanCreated = 0;
    final registry = AppTransportRegistry()
      ..register(AppTransportMode.lan, (seed) {
        lanCreated++;
        return LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://explicit-lan',
        );
      })
      ..register(
        AppTransportMode.tor,
        (seed) => _FailingTorTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://failing-tor',
        ),
      );

    final engine = VaultEngine.inProcess(
      transportRegistry: registry,
      initialTransportMode: AppTransportMode.tor,
    );
    try {
      final info = await engine.openOrCreate(
        dbPath: '${tempDir.path}/offline_tor.redb',
        anchorPath: '${tempDir.path}/offline_tor.redb.anchor',
        masterKey: _fill32(0x51),
        personaSeed: _fill32(0x61),
        p2pSeed: _fill32(0x71),
        displayName: 'Offline Alice',
      );
      expect(info.displayName, 'Offline Alice');

      // Give the background Tor start task time to fail.
      await Future<void>.delayed(const Duration(milliseconds: 100));
      final afterFailure = await engine.identityInfo();
      expect(afterFailure.transportMode, AppTransportMode.tor);
      expect(afterFailure.transportStatus, AppTransportStatus.failed);
      expect(
        afterFailure.transportError,
        contains('Simulated offline Tor bootstrap failure'),
      );
      expect(afterFailure.p2pLocalAddr, isEmpty);
      expect(lanCreated, 0);

      // Explicit transport switch to LAN still works cleanly.
      final switched = await engine.switchTransportMode(AppTransportMode.lan);
      expect(switched.transportMode, AppTransportMode.lan);
      expect(switched.transportStatus, AppTransportStatus.ready);
      expect(switched.p2pLocalAddr, 'loop://explicit-lan');
      expect(lanCreated, 1);
    } finally {
      await engine.dispose();
    }
  });

  test('slow Tor switchTransportMode does not block vault mutations', () async {
    final hub = InMemoryP2pHub();
    final torGate = Completer<void>();
    final registry = AppTransportRegistry()
      ..register(
        AppTransportMode.lan,
        (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://switch-lan',
        ),
      )
      ..register(
        AppTransportMode.tor,
        (seed) => _BlockingTorTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://switch-tor',
          gate: torGate,
        ),
      );

    final engine = VaultEngine.inProcess(
      transportRegistry: registry,
      initialTransportMode: AppTransportMode.lan,
    );
    try {
      await engine.openOrCreate(
        dbPath: '${tempDir.path}/nonblock.redb',
        anchorPath: '${tempDir.path}/nonblock.redb.anchor',
        masterKey: _fill32(0x52),
        personaSeed: _fill32(0x62),
        p2pSeed: _fill32(0x72),
        displayName: 'Alice',
      );

      final switchFuture = engine.switchTransportMode(AppTransportMode.tor);
      await Future<void>.delayed(const Duration(milliseconds: 20));

      // While Tor bootstrap is pending, local vault mutations must not block.
      final group = await engine.createLocalGroup(title: 'Offline Group');
      final msg = await engine.sendMessage(
        groupIdHex: group.groupIdHex,
        text: 'sent while Tor starting',
      );
      expect(msg.text, 'sent while Tor starting');

      torGate.complete();
      final switched = await switchFuture;
      expect(switched.transportMode, AppTransportMode.tor);
    } finally {
      if (!torGate.isCompleted) torGate.complete();
      await engine.dispose();
    }
  });

  test(
    'VaultEngine.switchTransportMode to already-active mode is a safe no-op',
    () async {
      final hub = InMemoryP2pHub();
      var factoryCalls = 0;
      final engine = VaultEngine.inProcess(
        transportFactory: (seed) {
          factoryCalls++;
          return LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://c3-noop',
          );
        },
      );
      try {
        await engine.openOrCreate(
          dbPath: '${tempDir.path}/vault.redb',
          anchorPath: '${tempDir.path}/vault.redb.anchor',
          masterKey: _fill32(0x21),
          personaSeed: _fill32(0x31),
          p2pSeed: _fill32(0x41),
          displayName: 'Alice',
        );
        expect(factoryCalls, 1);

        final info = await engine.switchTransportMode(AppTransportMode.lan);
        expect(info.transportMode, AppTransportMode.lan);
        expect(factoryCalls, 1);
      } finally {
        await engine.dispose();
      }
    },
  );

  test('existing LAN conversation continues after switching to Tor with derived PeerId', () async {
    final lanHub = InMemoryP2pHub();
    final torHub = InMemoryP2pHub();
    AppTransportRegistry buildRegistry(String tag) {
      final reg = AppTransportRegistry();
      reg.register(AppTransportMode.lan, (seed) {
        return LoopbackAppP2pTransport(
          hub: lanHub,
          peerId: seed,
          localAddr: 'loop://lan-$tag',
          mode: AppTransportMode.lan,
        );
      });
      reg.register(AppTransportMode.tor, (seed) {
        final torSeed = TorP2pTransport.deriveTorSeed(seed);
        try {
          return LoopbackAppP2pTransport(
            hub: torHub,
            peerId: torSeed,
            localAddr: 'loop://tor-$tag',
            mode: AppTransportMode.tor,
          );
        } finally {
          torSeed.fillRange(0, torSeed.length, 0);
        }
      });
      return reg;
    }

    final alice = VaultEngine.inProcess(
      transportRegistry: buildRegistry('alice'),
    );
    final bob = VaultEngine.inProcess(transportRegistry: buildRegistry('bob'));
    try {
      final aliceLan = await alice.openOrCreate(
        dbPath: '${tempDir.path}/alice.redb',
        anchorPath: '${tempDir.path}/alice.redb.anchor',
        masterKey: _fill32(0x11),
        personaSeed: _fill32(0x12),
        p2pSeed: _fill32(0x13),
        displayName: 'Alice',
      );
      final bobLan = await bob.openOrCreate(
        dbPath: '${tempDir.path}/bob.redb',
        anchorPath: '${tempDir.path}/bob.redb.anchor',
        masterKey: _fill32(0x21),
        personaSeed: _fill32(0x22),
        p2pSeed: _fill32(0x23),
        displayName: 'Bob',
      );

      final bobInvite = await bob.generateInviteUri(personaSeed: _fill32(0x22));
      final bobContact = await alice.importInviteUri(bobInvite);

      Future<void> waitUntil(
        Future<bool> Function() predicate,
        String reason,
      ) async {
        final deadline = DateTime.now().add(const Duration(seconds: 3));
        while (DateTime.now().isBefore(deadline)) {
          if (await predicate()) return;
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        fail('Timed out waiting for: $reason');
      }

      final groupIdHex = await alice.connectAndBootstrapContact(
        addr: bobLan.p2pLocalAddr,
        contactPersonaPk: bobContact.profile.personaPk,
        groupTitle: 'Bob',
        isOneToOne: true,
      );
      await alice.sendMessage(groupIdHex: groupIdHex, text: 'hello over lan');
      await waitUntil(() async {
        final msgs = await bob.loadMessages(groupIdHex);
        return msgs.any((m) => m.text == 'hello over lan');
      }, 'hello over lan');

      // Switch both devices to Tor (which uses deriveTorSeed -> new PeerId).
      final aliceTor = await alice.switchTransportMode(AppTransportMode.tor);
      final bobTor = await bob.switchTransportMode(AppTransportMode.tor);
      expect(aliceTor.p2pPeerId, isNot(equals(aliceLan.p2pPeerId)));
      expect(bobTor.p2pPeerId, isNot(equals(bobLan.p2pPeerId)));

      // Reconnect over Tor and exchange DeviceRouteWire so allowlists update.
      await alice.reconnectPeerAddress(
        addr: bobTor.p2pLocalAddr,
        contactPersonaPk: bobTor.personaPk,
      );

      await alice.sendMessage(groupIdHex: groupIdHex, text: 'hello over tor');
      await waitUntil(() async {
        final msgs = await bob.loadMessages(groupIdHex);
        return msgs.any((m) => m.text == 'hello over tor');
      }, 'hello over tor');

      await bob.sendMessage(groupIdHex: groupIdHex, text: 'reply over tor');
      await waitUntil(() async {
        final msgs = await alice.loadMessages(groupIdHex);
        return msgs.any((m) => m.text == 'reply over tor');
      }, 'reply over tor');

      // Verify commit-fetch allowlist on Bob was updated with Alice's Tor PeerId.
      final synced = await alice.syncGroupCommits(
        groupIdHex: groupIdHex,
        peerId: bobTor.p2pPeerId,
      );
      expect(synced, isNonNegative);
    } finally {
      await alice.dispose();
      await bob.dispose();
    }
  });

  test(
    'Tor failure redacts local filesystem paths from transportError',
    () async {
      final hub = InMemoryP2pHub();
      final registry = AppTransportRegistry()
        ..register(
          AppTransportMode.lan,
          (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://lan-path',
          ),
        )
        ..register(
          AppTransportMode.tor,
          (seed) => _FailingTorTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://tor-path',
            errorMessage: r'Failed at /Users/alice/Library/Application Support/tor_state and C:\Users\Alice Smith\AppData\tor_state (see https://example.org/status/check)',
          ),
        );

      final engine = VaultEngine.inProcess(
        transportRegistry: registry,
        initialTransportMode: AppTransportMode.tor,
      );
      try {
        await engine.openOrCreate(
          dbPath: '${tempDir.path}/path_redact.redb',
          anchorPath: '${tempDir.path}/path_redact.redb.anchor',
          masterKey: _fill32(0x11),
          personaSeed: _fill32(0x12),
          p2pSeed: _fill32(0x13),
          displayName: 'Alice',
        );

        final deadline = DateTime.now().add(const Duration(seconds: 2));
        while (DateTime.now().isBefore(deadline)) {
          final cur = await engine.identityInfo();
          if (cur.transportStatus == AppTransportStatus.failed) {
            break;
          }
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }

        final info = await engine.identityInfo();
        expect(info.transportStatus, AppTransportStatus.failed);
        expect(info.transportError, isNotNull);
        expect(info.transportError, isNot(contains('/Users/alice')));
        expect(info.transportError, isNot(contains(r'Alice Smith')));
        expect(
          info.transportError,
          contains('https://example.org/status/check'),
        );
        expect(info.transportError, contains('<path>'));
      } finally {
        await engine.dispose();
      }
    },
  );

  testWidgets(
    'ContactDetailScreen shows Reconnect for existing group and calls reconnectPeerAddress',
    (tester) async {
      final lanHub = InMemoryP2pHub();
      final torHub = InMemoryP2pHub();
      AppTransportRegistry buildRegistry(String tag) {
        final reg = AppTransportRegistry();
        reg.register(AppTransportMode.lan, (seed) {
          return LoopbackAppP2pTransport(
            hub: lanHub,
            peerId: seed,
            localAddr: 'loop://lan-ui-$tag',
            mode: AppTransportMode.lan,
          );
        });
        reg.register(AppTransportMode.tor, (seed) {
          final torSeed = TorP2pTransport.deriveTorSeed(seed);
          try {
            return LoopbackAppP2pTransport(
              hub: torHub,
              peerId: torSeed,
              localAddr: 'loop://tor-ui-$tag',
              mode: AppTransportMode.tor,
            );
          } finally {
            torSeed.fillRange(0, torSeed.length, 0);
          }
        });
        return reg;
      }

      late final VaultEngine bobEngine;
      final aliceCtrl = AppController(
        keystore: InMemoryKeystoreService(),
        supportDirProvider: () async =>
            Directory('${tempDir.path}/ui_alice_dir')
              ..createSync(recursive: true),
        engineFactory: () async =>
            VaultEngine.inProcess(transportRegistry: buildRegistry('alice')),
      );

      await tester.runAsync(() async {
        bobEngine = VaultEngine.inProcess(
          transportRegistry: buildRegistry('bob'),
        );
        await aliceCtrl.initialize();
        await aliceCtrl.createIdentity(displayName: 'Alice');
        final bobLan = await bobEngine.openOrCreate(
          dbPath: '${tempDir.path}/ui_bob.redb',
          anchorPath: '${tempDir.path}/ui_bob.redb.anchor',
          masterKey: _fill32(0x51),
          personaSeed: _fill32(0x52),
          p2pSeed: _fill32(0x53),
          displayName: 'Bob',
        );
        final bobInvite = await bobEngine.generateInviteUri(
          personaSeed: _fill32(0x52),
        );
        final bobContact = await aliceCtrl.importInviteUri(bobInvite);
        await aliceCtrl.connectAndBootstrapContact(
          addr: bobLan.p2pLocalAddr,
          contact: bobContact,
        );
        await aliceCtrl.switchTransportMode(AppTransportMode.tor);
        await bobEngine.switchTransportMode(AppTransportMode.tor);
      });

      final bobHex = aliceCtrl.contacts.first.personaPkHex;
      await tester.pumpWidget(
        MaterialApp(
          home: ContactDetailScreen(
            controller: aliceCtrl,
            personaPkHex: bobHex,
            onStartedChat: (_) {},
          ),
        ),
      );

      await tester.drag(find.byType(ListView), const Offset(0, -300));
      await tester.pump();
      expect(find.text('Reconnect'), findsOneWidget);
      await tester.enterText(find.byType(TextField), 'loop://tor-ui-bob');
      await tester.runAsync(() async {
        await tester.tap(find.text('Reconnect'));
        await Future<void>.delayed(const Duration(milliseconds: 100));
      });
      await tester.pump();
      expect(find.text('Reconnected to Bob'), findsOneWidget);

      await tester.runAsync(() async {
        final gid = aliceCtrl.groups.first.groupIdHex;
        await aliceCtrl.sendMessage(
          text: 'after ui reconnect',
          groupIdHex: gid,
        );
        final deadline = DateTime.now().add(const Duration(seconds: 3));
        var delivered = false;
        while (DateTime.now().isBefore(deadline)) {
          final msgs = await bobEngine.loadMessages(gid);
          if (msgs.any((m) => m.text == 'after ui reconnect')) {
            delivered = true;
            break;
          }
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        expect(delivered, isTrue);
      });

      await tester.pumpWidget(const SizedBox.shrink());
      await tester.runAsync(() async {
        aliceCtrl.dispose();
        await bobEngine.dispose();
      });
    },
  );

  test('reconnectPeerAddress rejects unverified peer without sending DeviceRouteWire', () async {
    final lanHub = InMemoryP2pHub();
    final torHub = InMemoryP2pHub();
    LoopbackAppP2pTransport? carolTorTransport;
    AppTransportRegistry buildRegistry(String tag) {
      final reg = AppTransportRegistry();
      reg.register(AppTransportMode.lan, (seed) {
        return LoopbackAppP2pTransport(
          hub: lanHub,
          peerId: seed,
          localAddr: 'loop://lan-unv-$tag',
          mode: AppTransportMode.lan,
        );
      });
      reg.register(AppTransportMode.tor, (seed) {
        final torSeed = TorP2pTransport.deriveTorSeed(seed);
        try {
          final t = LoopbackAppP2pTransport(
            hub: torHub,
            peerId: torSeed,
            localAddr: 'loop://tor-unv-$tag',
            mode: AppTransportMode.tor,
          );
          if (tag == 'carol') {
            carolTorTransport = t;
          }
          return t;
        } finally {
          torSeed.fillRange(0, torSeed.length, 0);
        }
      });
      return reg;
    }

    final alice = VaultEngine.inProcess(
      transportRegistry: buildRegistry('alice'),
    );
    final bob = VaultEngine.inProcess(transportRegistry: buildRegistry('bob'));
    final carol = VaultEngine.inProcess(
      transportRegistry: buildRegistry('carol'),
    );
    try {
      await alice.openOrCreate(
        dbPath: '${tempDir.path}/unv_alice.redb',
        anchorPath: '${tempDir.path}/unv_alice.redb.anchor',
        masterKey: _fill32(0x11),
        personaSeed: _fill32(0x12),
        p2pSeed: _fill32(0x13),
        displayName: 'Alice',
      );
      final bobLan = await bob.openOrCreate(
        dbPath: '${tempDir.path}/unv_bob.redb',
        anchorPath: '${tempDir.path}/unv_bob.redb.anchor',
        masterKey: _fill32(0x21),
        personaSeed: _fill32(0x22),
        p2pSeed: _fill32(0x23),
        displayName: 'Bob',
      );
      await carol.openOrCreate(
        dbPath: '${tempDir.path}/unv_carol.redb',
        anchorPath: '${tempDir.path}/unv_carol.redb.anchor',
        masterKey: _fill32(0x31),
        personaSeed: _fill32(0x32),
        p2pSeed: _fill32(0x33),
        displayName: 'Carol',
      );

      final bobInvite = await bob.generateInviteUri(personaSeed: _fill32(0x22));
      final bobContact = await alice.importInviteUri(bobInvite);
      await alice.connectAndBootstrapContact(
        addr: bobLan.p2pLocalAddr,
        contactPersonaPk: bobContact.profile.personaPk,
        groupTitle: 'Bob',
        isOneToOne: true,
      );

      await alice.switchTransportMode(AppTransportMode.tor);
      final carolTor = await carol.switchTransportMode(AppTransportMode.tor);

      final carolRouteFrames = <DeviceRouteWire>[];
      final sub = carolTorTransport!.events.listen((evt) {
        if (evt is FrameReceivedEvent) {
          try {
            final decoded = P2pWireMessage.decode(evt.frame);
            if (decoded is DeviceRouteWire) {
              carolRouteFrames.add(decoded);
            }
          } catch (_) {}
        }
      });
      try {
        await expectLater(
          alice.reconnectPeerAddress(
            addr: carolTor.p2pLocalAddr,
            contactPersonaPk: bobContact.profile.personaPk,
          ),
          throwsA(isA<AuthProofRejectedException>()),
        );
        expect(carolRouteFrames, isEmpty);
      } finally {
        await sub.cancel();
      }
    } finally {
      await alice.dispose();
      await bob.dispose();
      await carol.dispose();
    }
  });

  test('Persisted Tor vault opens offline with failed status when Tor is excluded (iOS gating)', () async {
    final hub = InMemoryP2pHub();
    final dbPath = '${tempDir.path}/ios_tor_gate.redb';
    final anchorPath = '$dbPath.anchor';
    final masterKey = _fill32(0x71);
    final personaSeed = _fill32(0x72);
    final p2pSeed = _fill32(0x73);

    // Step 1: Create vault in Tor mode on a desktop/Android-like registry.
    final desktopRegistry = AppTransportRegistry()
      ..register(
        AppTransportMode.lan,
        (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://lan-gate',
          mode: AppTransportMode.lan,
        ),
      )
      ..register(
        AppTransportMode.tor,
        (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: TorP2pTransport.deriveTorSeed(seed),
          localAddr: 'loop://tor-gate',
          mode: AppTransportMode.tor,
        ),
      );
    final desktopEngine = VaultEngine.inProcess(
      transportRegistry: desktopRegistry,
      initialTransportMode: AppTransportMode.tor,
    );
    try {
      await desktopEngine.openOrCreate(
        dbPath: dbPath,
        anchorPath: anchorPath,
        masterKey: masterKey,
        personaSeed: personaSeed,
        p2pSeed: p2pSeed,
        displayName: 'Alice',
      );
      final group = await desktopEngine.createLocalGroup(
        title: 'Local Note',
        isOneToOne: false,
      );
      await desktopEngine.sendMessage(
        groupIdHex: group.groupIdHex,
        text: 'readable offline on iOS',
      );
    } finally {
      await desktopEngine.dispose();
    }

    // Step 2: Reopen on an iOS-like registry (includeTor: false; LAN only).
    final iosRegistry = AppTransportRegistry.defaults(
      dataDir: tempDir.path,
      includeTor: false,
    );
    expect(iosRegistry.availableModes, isNot(contains(AppTransportMode.tor)));

    // Override LAN with loopback so switching to LAN does not bind real sockets.
    iosRegistry.register(
      AppTransportMode.lan,
      (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://lan-ios-recovered',
        mode: AppTransportMode.lan,
      ),
    );

    final iosEngine = VaultEngine.inProcess(transportRegistry: iosRegistry);
    try {
      final info = await iosEngine.openExisting(
        dbPath: dbPath,
        anchorPath: anchorPath,
        masterKey: masterKey,
        p2pSeed: p2pSeed,
      );
      // Vault opens cleanly offline; Tor is marked failed and no LAN starts.
      expect(info.transportMode, AppTransportMode.tor);
      expect(info.transportStatus, AppTransportStatus.failed);
      expect(info.transportError, contains('not supported'));
      final groups = await iosEngine.listGroups();
      expect(groups, hasLength(1));
      final msgs = await iosEngine.loadMessages(groups.single.groupIdHex);
      expect(msgs.single.text, 'readable offline on iOS');

      // Switching to Tor throws UnsupportedError; switching to LAN recovers.
      await expectLater(
        iosEngine.switchTransportMode(AppTransportMode.tor),
        throwsA(isA<UnsupportedError>()),
      );
      final recovered = await iosEngine.switchTransportMode(
        AppTransportMode.lan,
      );
      expect(recovered.transportMode, AppTransportMode.lan);
      expect(recovered.transportStatus, AppTransportStatus.ready);
    } finally {
      await iosEngine.dispose();
    }
  });

  testWidgets(
    'SettingsScreen hides Retry Tor and shows unsupported reason when Tor is unavailable',
    (tester) async {
      final hub = InMemoryP2pHub();
      final supportDir = Directory('${tempDir.path}/settings_ios_gate')
        ..createSync(recursive: true);
      final keystore = InMemoryKeystoreService();

      // Step 1: Initialize an identity in Tor mode and persist it.
      final desktopRegistry = AppTransportRegistry()
        ..register(
          AppTransportMode.lan,
          (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://lan-settings',
            mode: AppTransportMode.lan,
          ),
        )
        ..register(
          AppTransportMode.tor,
          (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: TorP2pTransport.deriveTorSeed(seed),
            localAddr: 'loop://tor-settings',
            mode: AppTransportMode.tor,
          ),
        );
      await tester.runAsync(() async {
        late final VaultEngine desktopEngine;
        final desktopCtrl = AppController(
          keystore: keystore,
          supportDirProvider: () async => supportDir,
          engineFactory: () async {
            desktopEngine = VaultEngine.inProcess(
              transportRegistry: desktopRegistry,
              initialTransportMode: AppTransportMode.tor,
            );
            return desktopEngine;
          },
        );
        await desktopCtrl.initialize();
        await desktopCtrl.createIdentity(displayName: 'Alice');
        await desktopEngine.dispose();
        desktopCtrl.dispose();
      });

      // Step 2: Reopen in AppController with an iOS-like registry (no Tor).
      final iosRegistry =
          AppTransportRegistry.defaults(
            dataDir: supportDir.path,
            includeTor: false,
          )..register(
            AppTransportMode.lan,
            (seed) => LoopbackAppP2pTransport(
              hub: hub,
              peerId: seed,
              localAddr: 'loop://lan-settings-ios',
              mode: AppTransportMode.lan,
            ),
          );
      final iosCtrl = AppController(
        keystore: keystore,
        supportDirProvider: () async => supportDir,
        availableTransportModes: iosRegistry.availableModes,
        engineFactory: () async =>
            VaultEngine.inProcess(transportRegistry: iosRegistry),
      );
      addTearDown(iosCtrl.dispose);

      await tester.runAsync(() => iosCtrl.initialize());

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(body: SettingsScreen(controller: iosCtrl)),
        ),
      );
      await tester.pumpAndSettle();

      expect(
        find.textContaining('not supported on this platform'),
        findsOneWidget,
      );
      expect(find.text('Retry Tor'), findsNothing);
      final lanChip = tester.widget<ChoiceChip>(
        find.widgetWithText(ChoiceChip, 'LAN (mDNS)'),
      );
      expect(lanChip.onSelected, isNotNull);
    },
  );

  test(
    'Overlapping VaultEngine.dispose calls share the same completion future',
    () async {
      final hub = InMemoryP2pHub();
      final disposeBlocker = Completer<void>();
      final engine = VaultEngine.inProcess(
        transportFactory: (seed) => _SlowDisposeTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://slow-dispose',
          disposeBlocker: disposeBlocker,
        ),
      );
      await engine.openOrCreate(
        dbPath: '${tempDir.path}/overlap_dispose.redb',
        anchorPath: '${tempDir.path}/overlap_dispose.redb.anchor',
        masterKey: _fill32(0x81),
        personaSeed: _fill32(0x82),
        p2pSeed: _fill32(0x83),
        displayName: 'Alice',
      );

      var firstDone = false;
      var secondDone = false;
      final f1 = engine.dispose().then((_) => firstDone = true);
      final f2 = engine.dispose().then((_) => secondDone = true);
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(firstDone, isFalse);
      expect(secondDone, isFalse);

      disposeBlocker.complete();
      await Future.wait([f1, f2]);
      expect(firstDone, isTrue);
      expect(secondDone, isTrue);
    },
  );
}

class _SlowDisposeTransport extends LoopbackAppP2pTransport {
  _SlowDisposeTransport({
    required super.hub,
    required super.peerId,
    required super.localAddr,
    required this.disposeBlocker,
  }) : super(mode: AppTransportMode.lan);

  final Completer<void> disposeBlocker;

  @override
  Future<void> dispose() async {
    await disposeBlocker.future;
    await super.dispose();
  }
}
