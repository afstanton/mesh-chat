import 'dart:convert';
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
import 'package:path/path.dart' as p;

void main() {
  late Directory tempDir;

  setUp(() {
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_sec_test_');
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  test('no plaintext sidecar or message plaintext on disk', () async {
    final engine = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: InMemoryP2pHub(),
        peerId: seed,
        localAddr: 'loopback://plain_check',
      ),
    );
    final dbPath = p.join(tempDir.path, 'vault.redb');
    await engine.openOrCreate(
      dbPath: dbPath,
      masterKey: generateRandomBytes(32),
      personaSeed: generateRandomBytes(32),
      p2pSeed: generateRandomBytes(32),
      displayName: 'PlainCheck',
    );
    final group = await engine.createLocalGroup(title: 'Secret Group');
    const secretPhrase = 'super-secret-canary-phrase-987654321';
    await engine.sendMessage(groupIdHex: group.groupIdHex, text: secretPhrase);
    await engine.dispose();

    expect(File('$dbPath.meta.json').existsSync(), isFalse);
    final needle = utf8.encode(secretPhrase);
    for (final entity in tempDir.listSync(recursive: true)) {
      if (entity is File) {
        final bytes = entity.readAsBytesSync();
        expect(
          _containsSublist(bytes, needle),
          isFalse,
          reason: 'Plaintext found in ${entity.path}',
        );
      }
    }
  });

  test('relay / MITM attack on endpoint auth is rejected', () async {
    final hub = InMemoryP2pHub();
    final alice = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://alice_mitm',
      ),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://bob_mitm',
      ),
    );

    final bobSeed = generateRandomBytes(32);
    await alice.openOrCreate(
      dbPath: p.join(tempDir.path, 'alice_mitm.redb'),
      masterKey: generateRandomBytes(32),
      personaSeed: generateRandomBytes(32),
      p2pSeed: generateRandomBytes(32),
      displayName: 'Alice',
    );
    await bob.openOrCreate(
      dbPath: p.join(tempDir.path, 'bob_mitm.redb'),
      masterKey: generateRandomBytes(32),
      personaSeed: bobSeed,
      p2pSeed: generateRandomBytes(32),
      displayName: 'Bob',
    );

    final bobInvite = await bob.generateInviteUri(personaSeed: bobSeed);
    final bobContact = await alice.importInviteUri(bobInvite);

    // Relay Mallory accepts Alice's connection and forwards Alice's challenge
    // to Bob over Mallory->Bob, then relays Bob's AuthResponse back to Alice.
    final mallory = LoopbackAppP2pTransport(
      hub: hub,
      peerId: generateRandomBytes(32),
      localAddr: 'loopback://mallory_mitm',
    );
    await mallory.start();
    final bobPeerId = await mallory.connect('loopback://bob_mitm');
    Uint8List? alicePeerId;

    final sub = mallory.events.listen((event) async {
      if (event is FrameReceivedEvent) {
        if (encodeHex(event.from) == encodeHex(bobPeerId)) {
          if (alicePeerId != null) {
            await mallory.sendFrame(peerId: alicePeerId!, frame: event.frame);
          }
        } else {
          alicePeerId = event.from;
          await mallory.sendFrame(peerId: bobPeerId, frame: event.frame);
        }
      }
    });

    await expectLater(
      alice.connectAndBootstrapContact(
        addr: 'loopback://mallory_mitm',
        contactPersonaPk: bobContact.profile.personaPk,
        groupTitle: 'Bob',
      ),
      throwsA(isA<AuthProofRejectedException>()),
    );
    expect(await alice.listGroups(), isEmpty);

    await sub.cancel();
    await mallory.dispose();
    await alice.dispose();
    await bob.dispose();
  });

  test('unsolicited and duplicate Welcome frames are rejected', () async {
    final hub = InMemoryP2pHub();
    final alice = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://alice_wel',
      ),
    );
    final aliceInfo = await alice.openOrCreate(
      dbPath: p.join(tempDir.path, 'alice_wel.redb'),
      masterKey: generateRandomBytes(32),
      personaSeed: generateRandomBytes(32),
      p2pSeed: generateRandomBytes(32),
      displayName: 'Alice',
    );
    final existing = await alice.createLocalGroup(title: 'Original Title');

    final attacker = LoopbackAppP2pTransport(
      hub: hub,
      peerId: generateRandomBytes(32),
      localAddr: 'loopback://attacker_wel',
    );
    await attacker.start();
    await attacker.connect('loopback://alice_wel');

    // 1. Unsolicited Welcome for a new group ID is ignored.
    await attacker.sendFrame(
      peerId: aliceInfo.p2pPeerId,
      frame: WelcomeWire(
        groupId: generateRandomBytes(16),
        title: 'Injected',
        isOneToOne: false,
        rosterPersonaPks: [aliceInfo.personaPk],
        welcomeFrame: Uint8List.fromList([1, 2, 3]),
      ).encode(),
    );

    // 2. Duplicate Welcome for an existing group ID does not overwrite title/routing.
    await attacker.sendFrame(
      peerId: aliceInfo.p2pPeerId,
      frame: WelcomeWire(
        groupId: existing.groupId,
        title: 'Hijacked Title',
        isOneToOne: false,
        rosterPersonaPks: [generateRandomBytes(32)],
        welcomeFrame: Uint8List.fromList([1, 2, 3]),
      ).encode(),
    );

    await Future<void>.delayed(const Duration(milliseconds: 50));
    final groups = await alice.listGroups();
    expect(groups.length, equals(1));
    expect(groups.first.title, equals('Original Title'));
    expect(groups.first.peerDevicePks, isEmpty);

    await attacker.dispose();
    await alice.dispose();
  });

  test('concurrent group creation and message sends do not race', () async {
    final engine = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: InMemoryP2pHub(),
        peerId: seed,
        localAddr: 'loopback://conc',
      ),
    );
    await engine.openOrCreate(
      dbPath: p.join(tempDir.path, 'conc.redb'),
      masterKey: generateRandomBytes(32),
      personaSeed: generateRandomBytes(32),
      p2pSeed: generateRandomBytes(32),
      displayName: 'Concurrent',
    );

    final created = await Future.wait(
      List.generate(5, (i) => engine.createLocalGroup(title: 'Group $i')),
    );
    expect(created.length, equals(5));

    await Future.wait(
      created.map(
        (g) => engine.sendMessage(
          groupIdHex: g.groupIdHex,
          text: 'Hello ${g.title}',
        ),
      ),
    );
    expect((await engine.listGroups()).length, equals(5));
    await engine.dispose();
  });

  test('existing vault with missing masterKey enters error state and refuses overwrite', () async {
    final keystore = InMemoryKeystoreService();
    final controller = AppController(
      keystore: keystore,
      supportDirProvider: () async => tempDir,
      engineFactory: () async => VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: InMemoryP2pHub(),
          peerId: seed,
          localAddr: 'loopback://rec',
        ),
      ),
    );

    await controller.initialize();
    expect(controller.phase, equals(AppLifecyclePhase.onboarding));

    await controller.createIdentity(displayName: 'First');
    expect(controller.phase, equals(AppLifecyclePhase.ready));
    controller.dispose();

    // Simulate missing master key while vault DB still exists on disk.
    await keystore.clearAll();
    final controller2 = AppController(
      keystore: keystore,
      supportDirProvider: () async => tempDir,
      engineFactory: () async => VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: InMemoryP2pHub(),
          peerId: seed,
          localAddr: 'loopback://rec2',
        ),
      ),
    );
    await controller2.initialize();
    expect(controller2.phase, equals(AppLifecyclePhase.error));

    await expectLater(
      controller2.createIdentity(displayName: 'Overwrite'),
      throwsStateError,
    );
    expect(await keystore.readMasterKey(), isNull);
    controller2.dispose();
  });

  test(
    'isolate preserves InviteExpiredException and cleans up on dispose',
    () async {
      final engine = await VaultEngine.spawn();
      final seed = generateRandomBytes(32);
      await engine.openOrCreate(
        dbPath: p.join(tempDir.path, 'iso_err.redb'),
        masterKey: generateRandomBytes(32),
        personaSeed: Uint8List.fromList(seed),
        p2pSeed: generateRandomBytes(32),
        displayName: 'IsoErr',
      );
      final info = await engine.identityInfo();
      final expiredCard = TransportProtocol.signContactCard(
        personaSeed: seed,
        devicePk: info.deviceMlsPk,
        displayHint: 'Expired',
        relayHints: const ['https://local.mesh'],
        knockToken: generateRandomBytes(16),
        expiresAt: 1,
      );
      final expiredUri = TransportProtocol.contactCardToInviteUri(
        expiredCard,
        now: 1,
      );

      await expectLater(
        engine.importInviteUri(expiredUri),
        throwsA(isA<InviteExpiredException>()),
      );

      await engine.dispose();
      await expectLater(engine.listGroups(), throwsA(isA<DisposedException>()));
    },
  );

  test(
    'AndroidManifest and iOS Info.plist include required P2P permissions',
    () {
      final manifest = File('android/app/src/main/AndroidManifest.xml')
          .readAsStringSync();
      expect(manifest, contains('android.permission.INTERNET'));
      expect(
        manifest,
        contains('android.permission.CHANGE_WIFI_MULTICAST_STATE'),
      );

      final plist = File('ios/Runner/Info.plist').readAsStringSync();
      expect(plist, contains('NSLocalNetworkUsageDescription'));
      expect(plist, contains('_meshchat._tcp'));
    },
  );
}

bool _containsSublist(Uint8List haystack, List<int> needle) {
  if (needle.isEmpty || haystack.length < needle.length) return false;
  for (var i = 0; i <= haystack.length - needle.length; i++) {
    var match = true;
    for (var j = 0; j < needle.length; j++) {
      if (haystack[i + j] != needle[j]) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}
