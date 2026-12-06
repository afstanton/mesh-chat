import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:mesh_chat_app/core/formatters.dart';
import 'package:mesh_chat_app/services/app_controller.dart';
import 'package:mesh_chat_app/services/contacts_codec.dart';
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

  test('spoofed BlobRangeResponseWire from unexpected peer is ignored and does not abort fetch', () async {
    final hub = InMemoryP2pHub();
    late final LoopbackAppP2pTransport bobTransport;
    final malloryTransport = LoopbackAppP2pTransport(
      hub: hub,
      peerId: Uint8List(32)..fillRange(0, 32, 0xEE),
      localAddr: 'loopback://mallory_blob',
    );

    final alice = VaultEngine.inProcess(
      transportFactory: (seed) => _DelayedBlobTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://alice_blob',
        delay: const Duration(milliseconds: 60),
      ),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) {
        bobTransport = LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://bob_blob',
        );
        return bobTransport;
      },
    );
    try {
      await alice.openOrCreate(
        dbPath: p.join(tempDir.path, 'blob_alice.redb'),
        masterKey: Uint8List(32)..fillRange(0, 32, 0x11),
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x12),
        p2pSeed: Uint8List(32)..fillRange(0, 32, 0x13),
        displayName: 'Alice',
      );
      final bobInfo = await bob.openOrCreate(
        dbPath: p.join(tempDir.path, 'blob_bob.redb'),
        masterKey: Uint8List(32)..fillRange(0, 32, 0x21),
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x22),
        p2pSeed: Uint8List(32)..fillRange(0, 32, 0x23),
        displayName: 'Bob',
      );
      await malloryTransport.start();
      await malloryTransport.connect('loopback://bob_blob');

      final bobInvite = await bob.generateInviteUri(
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x22),
      );
      final bobContact = await alice.importInviteUri(bobInvite);
      final gid = await alice.connectAndBootstrapContact(
        addr: bobInfo.p2pLocalAddr,
        contactPersonaPk: bobContact.profile.personaPk,
        groupTitle: 'Bob',
      );

      final payload = Uint8List.fromList(
        List<int>.generate(72000, (i) => (i * 13) & 0xff),
      );
      await alice.sendAttachment(
        groupIdHex: gid,
        plaintext: payload,
        mimeType: 'application/octet-stream',
        caption: 'big.bin',
      );

      Uint8List? pointerCbor;
      final deadline = DateTime.now().add(const Duration(seconds: 3));
      while (DateTime.now().isBefore(deadline)) {
        final msgs = await bob.loadMessages(gid);
        for (final m in msgs) {
          if (m.attachment != null) {
            pointerCbor = m.attachment!.pointerCbor;
            break;
          }
        }
        if (pointerCbor != null) break;
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect(pointerCbor, isNotNull);

      final downloadFuture = bob.downloadAttachment(
        groupIdHex: gid,
        pointerCbor: pointerCbor!,
      );
      // Mallory floods spoofed error responses for requestIds 1..4 immediately.
      for (var id = 1; id <= 4; id++) {
        await malloryTransport.sendFrame(
          peerId: bobInfo.p2pPeerId,
          frame: BlobRangeResponseWire(
            requestId: id,
            error: 'spoofed error from mallory',
          ).encode(),
        );
      }

      final downloaded = await downloadFuture;
      expect(downloaded, equals(payload));
    } finally {
      await malloryTransport.dispose();
      await alice.dispose();
      await bob.dispose();
    }
  });

  test(
    'unsolicited AuthRejectWire does not emit BootstrapFailedEvent',
    () async {
      final hub = InMemoryP2pHub();
      final alice = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://alice_rej',
        ),
      );
      final stranger = LoopbackAppP2pTransport(
        hub: hub,
        peerId: Uint8List(32)..fillRange(0, 32, 0xCC),
        localAddr: 'loopback://stranger_rej',
      );
      try {
        final aliceInfo = await alice.openOrCreate(
          dbPath: p.join(tempDir.path, 'rej_alice.redb'),
          masterKey: Uint8List(32)..fillRange(0, 32, 0x31),
          personaSeed: Uint8List(32)..fillRange(0, 32, 0x32),
          p2pSeed: Uint8List(32)..fillRange(0, 32, 0x33),
          displayName: 'Alice',
        );
        await stranger.start();
        await stranger.connect('loopback://alice_rej');

        final events = <VaultEvent>[];
        final sub = alice.events.listen(events.add);
        try {
          await stranger.sendFrame(
            peerId: aliceInfo.p2pPeerId,
            frame: const AuthRejectWire(reason: 'attacker banner').encode(),
          );
          await Future<void>.delayed(const Duration(milliseconds: 50));
          expect(events.whereType<BootstrapFailedEvent>(), isEmpty);
        } finally {
          await sub.cancel();
        }
      } finally {
        await stranger.dispose();
        await alice.dispose();
      }
    },
  );

  test('invite knock token is single-use and rejected on replay', () async {
    final hub = InMemoryP2pHub();
    final alice = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://alice_tok',
      ),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://bob_tok',
      ),
    );
    final carol = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://carol_tok',
      ),
    );
    try {
      await alice.openOrCreate(
        dbPath: p.join(tempDir.path, 'tok_alice.redb'),
        masterKey: Uint8List(32)..fillRange(0, 32, 0x41),
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x42),
        p2pSeed: Uint8List(32)..fillRange(0, 32, 0x43),
        displayName: 'Alice',
      );
      final bobInfo = await bob.openOrCreate(
        dbPath: p.join(tempDir.path, 'tok_bob.redb'),
        masterKey: Uint8List(32)..fillRange(0, 32, 0x51),
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x52),
        p2pSeed: Uint8List(32)..fillRange(0, 32, 0x53),
        displayName: 'Bob',
      );
      await carol.openOrCreate(
        dbPath: p.join(tempDir.path, 'tok_carol.redb'),
        masterKey: Uint8List(32)..fillRange(0, 32, 0x61),
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x62),
        p2pSeed: Uint8List(32)..fillRange(0, 32, 0x63),
        displayName: 'Carol',
      );

      final bobInvite = await bob.generateInviteUri(
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x52),
      );
      final bobForAlice = await alice.importInviteUri(bobInvite);
      await alice.connectAndBootstrapContact(
        addr: bobInfo.p2pLocalAddr,
        contactPersonaPk: bobForAlice.profile.personaPk,
        groupTitle: 'Bob',
      );

      final bobForCarol = await carol.importInviteUri(bobInvite);
      await expectLater(
        carol.connectAndBootstrapContact(
          addr: bobInfo.p2pLocalAddr,
          contactPersonaPk: bobForCarol.profile.personaPk,
          groupTitle: 'Bob',
        ),
        throwsA(isA<AuthProofRejectedException>()),
      );
    } finally {
      await alice.dispose();
      await bob.dispose();
      await carol.dispose();
    }
  });

  test('WelcomeWire.peerRoutes does not insert unauthenticated peers or leak DeviceRouteWire', () async {
    final hub = InMemoryP2pHub();
    final injectedPeerId = Uint8List(32)..fillRange(0, 32, 0x99);
    final injectedTarget = LoopbackAppP2pTransport(
      hub: hub,
      peerId: injectedPeerId,
      localAddr: 'loopback://injected_target',
    );
    final receivedByInjected = <Uint8List>[];
    final injectedSub = injectedTarget.events.listen((event) {
      if (event is FrameReceivedEvent) {
        receivedByInjected.add(event.frame);
      }
    });
    await injectedTarget.start();
    final alice = VaultEngine.inProcess(
      transportFactory: (seed) => _InjectingWelcomeRouteTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://alice_wr',
        injectedRoute: PeerRouteInfo(
          peerId: injectedPeerId,
          addr: 'loopback://injected_target',
        ),
      ),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://bob_wr',
      ),
    );
    try {
      await alice.openOrCreate(
        dbPath: p.join(tempDir.path, 'wr_alice.redb'),
        masterKey: Uint8List(32)..fillRange(0, 32, 0x71),
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x72),
        p2pSeed: Uint8List(32)..fillRange(0, 32, 0x73),
        displayName: 'Alice',
      );
      final bobInfo = await bob.openOrCreate(
        dbPath: p.join(tempDir.path, 'wr_bob.redb'),
        masterKey: Uint8List(32)..fillRange(0, 32, 0x81),
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x82),
        p2pSeed: Uint8List(32)..fillRange(0, 32, 0x83),
        displayName: 'Bob',
      );
      final aliceInvite = await alice.generateInviteUri(
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x72),
      );
      final aliceContact = await bob.importInviteUri(aliceInvite);
      await bob.connectAndBootstrapContact(
        addr: 'loopback://alice_wr',
        contactPersonaPk: aliceContact.profile.personaPk,
        groupTitle: 'Alice',
      );

      final deadline = DateTime.now().add(const Duration(seconds: 2));
      List<GroupSummary> aliceGroups = const [];
      while (DateTime.now().isBefore(deadline)) {
        aliceGroups = await alice.listGroups();
        if (aliceGroups.isNotEmpty) break;
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(aliceGroups, hasLength(1));
      final peerHexes = aliceGroups.first.peerDevicePks.map(encodeHex).toList();
      expect(peerHexes, equals([encodeHex(bobInfo.p2pPeerId)]));
      expect(receivedByInjected, isEmpty);
    } finally {
      await injectedSub.cancel();
      await injectedTarget.dispose();
      await alice.dispose();
      await bob.dispose();
    }
  });
  _registerAuditPolishTests(() => tempDir);
}

class _DelayedBlobTransport extends LoopbackAppP2pTransport {
  _DelayedBlobTransport({
    required super.hub,
    required super.peerId,
    required super.localAddr,
    required this.delay,
  });

  final Duration delay;

  @override
  Future<void> sendFrame({
    required Uint8List peerId,
    required Uint8List frame,
  }) async {
    try {
      if (P2pWireMessage.decode(frame) is BlobRangeResponseWire) {
        await Future<void>.delayed(delay);
      }
    } catch (_) {}
    await super.sendFrame(peerId: peerId, frame: frame);
  }
}

class _InjectingWelcomeRouteTransport extends LoopbackAppP2pTransport {
  _InjectingWelcomeRouteTransport({
    required super.hub,
    required super.peerId,
    required super.localAddr,
    required this.injectedRoute,
  });

  final PeerRouteInfo injectedRoute;

  @override
  Future<void> sendFrame({
    required Uint8List peerId,
    required Uint8List frame,
  }) async {
    try {
      final decoded = P2pWireMessage.decode(frame);
      if (decoded is WelcomeWire) {
        final modified = WelcomeWire(
          groupId: decoded.groupId,
          title: decoded.title,
          isOneToOne: decoded.isOneToOne,
          rosterPersonaPks: decoded.rosterPersonaPks,
          welcomeFrame: decoded.welcomeFrame,
          peerRoutes: [...decoded.peerRoutes, injectedRoute],
        );
        await super.sendFrame(peerId: peerId, frame: modified.encode());
        return;
      }
    } catch (_) {}
    await super.sendFrame(peerId: peerId, frame: frame);
  }
}

// Appended regression tests for ContactsCodec & P2pWireMessage JSON depth.
void _registerAuditPolishTests(Directory Function() getTempDir) {
  test('ContactsCodec strips bidi/control chars, caps lengths, and round-trips CSV formula prefixes', () {
    final pkHex = encodeHex(Uint8List(32)..fillRange(0, 32, 0xAB));
    final longName = 'A' * 200;
    final vcf = [
      'BEGIN:VCARD',
      'VERSION:3.0',
      'FN:\u202Eevil\u200F$longName',
      'NICKNAME:nick\u0007\u2066name',
      'NOTE:line1\\nline2\u202E',
      'X-MESH-PERSONA:$pkHex',
      'END:VCARD',
    ].join('\n');

    final parsedVcf = ContactsCodec.parseVcf(vcf);
    expect(parsedVcf, hasLength(1));
    expect(
      parsedVcf.first.displayName.length,
      ContactsCodec.maxDisplayNameLength,
    );
    expect(parsedVcf.first.displayName, isNot(contains('\u202E')));
    expect(parsedVcf.first.displayName, isNot(contains('\u200F')));
    expect(parsedVcf.first.nickname, 'nickname');
    expect(parsedVcf.first.notes, 'line1\nline2');
    expect(parsedVcf.first.trustLevel, TrustLevel.unverifiedTofu);

    final contact = ContactProfile(
      personaPk: Uint8List(32)..fillRange(0, 32, 0xCD),
      displayName: '+1-555-0100',
      nickname: '=SUM(A1)',
      notes: '@cmd',
    );
    final csv = ContactsCodec.exportCsv([contact]);
    expect(csv, contains("'+1-555-0100"));
    final reimported = ContactsCodec.parseCsv(csv);
    expect(reimported, hasLength(1));
    expect(reimported.first.displayName, '+1-555-0100');
    expect(reimported.first.nickname, '=SUM(A1)');
    expect(reimported.first.notes, '@cmd');
  });

  test('P2pWireMessage.decode rejects JSON exceeding max nesting depth', () {
    const depth = 24;
    final nested = '${'{"a":' * depth}1${'}' * depth}';
    final bytes = Uint8List.fromList([0x01, ...utf8.encode(nested)]);
    expect(() => P2pWireMessage.decode(bytes), throwsA(isA<FormatException>()));
  });

  test(
    'AuthRejectWire truncates oversized reason on encode and round-trips',
    () {
      final wire = AuthRejectWire(reason: 'x' * 500);
      final decoded = P2pWireMessage.decode(wire.encode()) as AuthRejectWire;
      expect(decoded.reason.length, maxWireReasonLength);
      expect(decoded.reason, 'x' * maxWireReasonLength);
    },
  );

  test(
    'sanitizeDisplayText and importInviteUri strip bidi and zero-width chars',
    () async {
      expect(
        sanitizeDisplayText(
          ' \u202EAlice\u200B\u2028\uFEFF\u0007 ',
          maxLen: 64,
        ),
        'Alice',
      );

      final tempDir = getTempDir();
      final hub = InMemoryP2pHub();
      final alice = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://alice_n3',
        ),
      );
      final bob = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://bob_n3',
        ),
      );
      final bobSeed = generateRandomBytes(32);
      await alice.openOrCreate(
        dbPath: p.join(tempDir.path, 'alice_n3.redb'),
        masterKey: generateRandomBytes(32),
        personaSeed: generateRandomBytes(32),
        p2pSeed: generateRandomBytes(32),
        displayName: 'Alice',
      );
      await bob.openOrCreate(
        dbPath: p.join(tempDir.path, 'bob_n3.redb'),
        masterKey: generateRandomBytes(32),
        personaSeed: bobSeed,
        p2pSeed: generateRandomBytes(32),
        displayName: '\u202EBob\u200B\uFEFF',
      );

      final bobInvite = await bob.generateInviteUri(personaSeed: bobSeed);
      final contact = await alice.importInviteUri(bobInvite);
      expect(contact.profile.displayName, 'Bob');

      await bob.dispose();
      await alice.dispose();
    },
  );

  test('WelcomeWire rejects non-16-byte and mc0:-prefixed group IDs', () async {
    final tempDir = getTempDir();
    final hub = InMemoryP2pHub();
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://bob_n5',
      ),
    );
    final bobSeed = generateRandomBytes(32);
    final bobInfo = await bob.openOrCreate(
      dbPath: p.join(tempDir.path, 'bob_n5.redb'),
      masterKey: generateRandomBytes(32),
      personaSeed: bobSeed,
      p2pSeed: generateRandomBytes(32),
      displayName: 'Bob',
    );
    final inviteUri = await bob.generateInviteUri(personaSeed: bobSeed);
    final card = TransportProtocol.contactCardFromInviteUri(
      inviteUri,
      now: DateTime.now().millisecondsSinceEpoch ~/ 1000,
    );

    final attacker = LoopbackAppP2pTransport(
      hub: hub,
      peerId: generateRandomBytes(32),
      localAddr: 'loopback://attacker_n5',
    );
    await attacker.start();
    await attacker.connect('loopback://bob_n5');

    // Solicit Welcome window using Bob's knock token.
    await attacker.sendFrame(
      peerId: bobInfo.p2pPeerId,
      frame: AuthChallengeWire(
        nonce: generateRandomBytes(32),
        knockToken: card.knockToken,
      ).encode(),
    );
    await Future<void>.delayed(const Duration(milliseconds: 50));

    // Short reserved key ('mc0:app') and 16-byte 'mc0:'-prefixed group ID.
    await attacker.sendFrame(
      peerId: bobInfo.p2pPeerId,
      frame: WelcomeWire(
        groupId: Uint8List.fromList(utf8.encode('mc0:app')),
        title: 'Bad Short',
        isOneToOne: false,
        rosterPersonaPks: [bobInfo.personaPk],
        welcomeFrame: Uint8List.fromList([1, 2, 3]),
      ).encode(),
    );
    await attacker.sendFrame(
      peerId: bobInfo.p2pPeerId,
      frame: WelcomeWire(
        groupId: Uint8List.fromList([
          ...utf8.encode('mc0:'),
          ...List<int>.filled(12, 0x11),
        ]),
        title: 'Bad Prefix',
        isOneToOne: false,
        rosterPersonaPks: [bobInfo.personaPk],
        welcomeFrame: Uint8List.fromList([1, 2, 3]),
      ).encode(),
    );

    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(await bob.listGroups(), isEmpty);

    await attacker.dispose();
    await bob.dispose();
  });

  test('_pendingDeviceRoutes caps entries per sender so one peer cannot starve others', () async {
    final tempDir = getTempDir();
    final hub = InMemoryP2pHub();
    final alice = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://alice_n6',
      ),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://bob_n6',
      ),
    );
    final alicePersonaSeed = generateRandomBytes(32);
    final aliceInfo = await alice.openOrCreate(
      dbPath: p.join(tempDir.path, 'alice_n6.redb'),
      masterKey: generateRandomBytes(32),
      personaSeed: alicePersonaSeed,
      p2pSeed: generateRandomBytes(32),
      displayName: 'Alice',
    );
    final bobPersonaSeed = generateRandomBytes(32);
    await bob.openOrCreate(
      dbPath: p.join(tempDir.path, 'bob_n6.redb'),
      masterKey: generateRandomBytes(32),
      personaSeed: bobPersonaSeed,
      p2pSeed: generateRandomBytes(32),
      displayName: 'Bob',
    );
    final aliceInvite = await alice.generateInviteUri(
      personaSeed: alicePersonaSeed,
    );
    final aliceContact = await bob.importInviteUri(aliceInvite);
    final groupIdHex = await bob.connectAndBootstrapContact(
      addr: 'loopback://alice_n6',
      contactPersonaPk: aliceContact.profile.personaPk,
      groupTitle: 'Route Cap Test',
    );
    final groupId = decodeHex(groupIdHex);

    // Wait until Alice has joined the group.
    final joinDeadline = DateTime.now().add(const Duration(seconds: 2));
    while (DateTime.now().isBefore(joinDeadline)) {
      if ((await alice.listGroups()).any((g) => g.groupIdHex == groupIdHex)) {
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }

    // Create an unrelated device to sign 20 unknown DeviceRouteWire messages
    // from a single sender.
    final dummyDevice = ChatDevice.openOrCreate(
      dbPath: p.join(tempDir.path, 'dummy_n6.redb'),
      anchorPath: p.join(tempDir.path, 'dummy_n6.anchor'),
      masterKey: generateRandomBytes(32),
      personaSeed: generateRandomBytes(32),
    );
    final senderA = LoopbackAppP2pTransport(
      hub: hub,
      peerId: generateRandomBytes(32),
      localAddr: 'loopback://senderA_n6',
    );
    await senderA.start();
    await senderA.connect('loopback://alice_n6');

    final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    for (var i = 0; i < 20; i++) {
      final peerId = generateRandomBytes(32);
      final addr = 'loopback://spam_$i';
      final nonce = ChatGroupHandle.computeP2pDeliveryId(
        groupId: groupId,
        frameBytes: Uint8List.fromList(
          utf8.encode('mc0:route:${encodeHex(peerId)}:$addr'),
        ),
      );
      final proof = dummyDevice.signAuthProof(
        nonce: nonce,
        relayOrigin: 'mc0:route:$groupIdHex:${encodeHex(peerId)}',
        expiresAt: nowSecs + 300,
      );
      await senderA.sendFrame(
        peerId: aliceInfo.p2pPeerId,
        frame: DeviceRouteWire(
          groupId: groupId,
          peerId: peerId,
          addr: addr,
          authProofCbor: proof,
        ).encode(),
      );
    }
    dummyDevice.dispose();

    // Pre-create Bob's secondary device so senderB can sign a valid route
    // for Bob2's device key before Bob2 is linked into the group.
    final bob2DbPath = p.join(tempDir.path, 'bob2_n6.redb');
    final bob2AnchorPath = '$bob2DbPath.anchor';
    final bob2MasterKey = generateRandomBytes(32);
    final bob2PreDevice = ChatDevice.openOrCreate(
      dbPath: bob2DbPath,
      anchorPath: bob2AnchorPath,
      masterKey: bob2MasterKey,
      personaSeed: bobPersonaSeed,
    );
    final bob2RoutedPeerId = generateRandomBytes(32);
    const bob2RoutedAddr = 'loopback://bob2_routed_n6';
    final bob2Nonce = ChatGroupHandle.computeP2pDeliveryId(
      groupId: groupId,
      frameBytes: Uint8List.fromList(
        utf8.encode('mc0:route:${encodeHex(bob2RoutedPeerId)}:$bob2RoutedAddr'),
      ),
    );
    final bob2Proof = bob2PreDevice.signAuthProof(
      nonce: bob2Nonce,
      relayOrigin: 'mc0:route:$groupIdHex:${encodeHex(bob2RoutedPeerId)}',
      expiresAt: nowSecs + 300,
    );
    bob2PreDevice.dispose();

    final senderB = LoopbackAppP2pTransport(
      hub: hub,
      peerId: generateRandomBytes(32),
      localAddr: 'loopback://senderB_n6',
    );
    await senderB.start();
    await senderB.connect('loopback://alice_n6');
    await senderB.sendFrame(
      peerId: aliceInfo.p2pPeerId,
      frame: DeviceRouteWire(
        groupId: groupId,
        peerId: bob2RoutedPeerId,
        addr: bob2RoutedAddr,
        authProofCbor: bob2Proof,
      ).encode(),
    );
    await Future<void>.delayed(const Duration(milliseconds: 50));

    // Open Bob2 and have Bob link Bob2 to the group; Alice processes the
    // commit and drains _pendingDeviceRoutes, surfacing bob2RoutedPeerId.
    final bob2 = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://bob2_n6',
      ),
    );
    final bob2Info = await bob2.openOrCreate(
      dbPath: bob2DbPath,
      masterKey: bob2MasterKey,
      personaSeed: bobPersonaSeed,
      p2pSeed: generateRandomBytes(32),
      displayName: 'Bob2',
    );
    final bob2Kp = await bob2.createKeyPackage();
    final bobInfo = await bob.identityInfo();
    await bob2.expectWelcomeFromPeer(
      peerId: bobInfo.p2pPeerId,
      addr: bobInfo.p2pLocalAddr,
    );
    await bob.linkSecondaryDeviceToGroup(
      groupIdHex: groupIdHex,
      d2KeyPackage: bob2Kp,
      d2PeerId: bob2Info.p2pPeerId,
      d2Addr: bob2Info.p2pLocalAddr,
    );

    final deadline = DateTime.now().add(const Duration(seconds: 2));
    var found = false;
    while (DateTime.now().isBefore(deadline)) {
      final aliceGroups = await alice.listGroups();
      final match = aliceGroups.where((g) => g.groupIdHex == groupIdHex);
      if (match.isNotEmpty &&
          match.first.peerDevicePks.any(
            (pk) => encodeHex(pk) == encodeHex(bob2RoutedPeerId),
          )) {
        found = true;
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(found, isTrue);

    await senderA.dispose();
    await senderB.dispose();
    await bob2.dispose();
    await bob.dispose();
    await alice.dispose();
  });

  test(
    'removed member cannot reconnect with stale epoch knock token',
    () async {
      final tempDir = getTempDir();
      final hub = InMemoryP2pHub();
      final alice = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://alice_n1',
        ),
      );
      final bob = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://bob_n1',
        ),
      );
      final alicePersonaSeed = generateRandomBytes(32);
      await alice.openOrCreate(
        dbPath: p.join(tempDir.path, 'alice_n1.redb'),
        masterKey: generateRandomBytes(32),
        personaSeed: alicePersonaSeed,
        p2pSeed: generateRandomBytes(32),
        displayName: 'Alice',
      );
      final bobPersonaSeed = generateRandomBytes(32);
      final bobInfo = await bob.openOrCreate(
        dbPath: p.join(tempDir.path, 'bob_n1.redb'),
        masterKey: generateRandomBytes(32),
        personaSeed: bobPersonaSeed,
        p2pSeed: generateRandomBytes(32),
        displayName: 'Bob',
      );
      final aliceInvite = await alice.generateInviteUri(
        personaSeed: alicePersonaSeed,
      );
      final aliceContact = await bob.importInviteUri(aliceInvite);
      final groupIdHex = await bob.connectAndBootstrapContact(
        addr: 'loopback://alice_n1',
        contactPersonaPk: aliceContact.profile.personaPk,
        groupTitle: 'Reconnect Secret Test',
      );

      final deadline = DateTime.now().add(const Duration(seconds: 2));
      while (DateTime.now().isBefore(deadline)) {
        if ((await alice.listGroups()).any((g) => g.groupIdHex == groupIdHex)) {
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }

      // Active member Bob can reconnect to Alice.
      final verifiedPk = await bob.reconnectPeerAddress(
        addr: 'loopback://alice_n1',
        contactPersonaPk: aliceContact.profile.personaPk,
      );
      expect(verifiedPk, isNotEmpty);

      // Alice removes Bob from the group, advancing Alice's MLS epoch.
      await alice.removePersonaFromGroup(
        groupIdHex: groupIdHex,
        targetPersonaPk: bobInfo.personaPk,
      );

      // Bob (still in the old epoch) can no longer compute Alice's knock token.
      await expectLater(
        () => bob.reconnectPeerAddress(
          addr: 'loopback://alice_n1',
          contactPersonaPk: aliceContact.profile.personaPk,
        ),
        throwsA(isA<AuthProofRejectedException>()),
      );

      await bob.dispose();
      await alice.dispose();
    },
  );

  test('AppController.initialize detects full DB + anchor rollback via keystore commitSeq', () async {
    final tempDir = getTempDir();
    final keystore = InMemoryKeystoreService();
    final hub = InMemoryP2pHub();

    final controller1 = AppController(
      keystore: keystore,
      supportDirProvider: () async => tempDir,
      engineFactory: () async => VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://r1_1',
        ),
      ),
    );
    await controller1.initialize();
    await controller1.createIdentity(displayName: 'Alice');
    controller1.dispose();
    await Future<void>.delayed(const Duration(milliseconds: 50));

    // Snapshot clean DB + .anchor before advancing commit_seq.
    final dbFile = File(p.join(tempDir.path, 'mesh_chat.redb'));
    final anchorFile = File('${dbFile.path}.anchor');
    final dbSnapshot = dbFile.readAsBytesSync();
    final anchorSnapshot = anchorFile.readAsBytesSync();

    // Reopen, advance DB and keystore commit_seq anchor, and close cleanly.
    final controller1b = AppController(
      keystore: keystore,
      supportDirProvider: () async => tempDir,
      engineFactory: () async => VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://r1_1b',
        ),
      ),
    );
    await controller1b.initialize();
    await controller1b.createLocalGroup('Advance Seq');
    controller1b.dispose();
    await Future<void>.delayed(const Duration(milliseconds: 50));

    // Roll back both DB and sibling .anchor file to the earlier snapshot.
    dbFile.writeAsBytesSync(dbSnapshot, flush: true);
    anchorFile.writeAsBytesSync(anchorSnapshot, flush: true);

    final controller2 = AppController(
      keystore: keystore,
      supportDirProvider: () async => tempDir,
      engineFactory: () async => VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://r1_2',
        ),
      ),
    );
    await controller2.initialize();
    expect(controller2.phase, AppLifecyclePhase.error);
    expect(controller2.errorMessage, contains('Vault rollback detected'));
    controller2.dispose();
  });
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
