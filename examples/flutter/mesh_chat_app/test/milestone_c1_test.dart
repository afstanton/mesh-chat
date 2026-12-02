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
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_app_m_c1_');
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  Future<
    ({
      VaultEngine d1,
      VaultEngine d2,
      InMemoryP2pHub hub,
      String d1DbPath,
      String d2DbPath,
      Uint8List d1MasterKey,
      Uint8List d2MasterKey,
      Uint8List d1PersonaSeed,
      Uint8List d1P2pSeed,
      Uint8List d2P2pSeed,
    })
  >
  setupLinkedDevices(String prefix) async {
    final hub = InMemoryP2pHub();
    final d1DbPath = '${tempDir.path}/${prefix}_d1.redb';
    final d2DbPath = '${tempDir.path}/${prefix}_d2.redb';
    final d1MasterKey = _fill32(0x11);
    final d2MasterKey = _fill32(0x22);
    final d1PersonaSeed = _fill32(0x31);
    final d1P2pSeed = _fill32(0x41);
    final d2P2pSeed = _fill32(0x52);

    final d1 = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://$prefix-d1',
      ),
    );
    final d2 = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://$prefix-d2',
      ),
    );

    await d1.openOrCreate(
      dbPath: d1DbPath,
      anchorPath: '$d1DbPath.anchor',
      masterKey: d1MasterKey,
      personaSeed: d1PersonaSeed,
      p2pSeed: d1P2pSeed,
      displayName: 'Primary D1',
    );

    final enrollReq = await d2.prepareDelegatedEnrollment(
      dbPath: d2DbPath,
      anchorPath: '$d2DbPath.anchor',
      masterKey: d2MasterKey,
    );
    final authBundle = await d1.authorizeSecondaryDevice(
      personaSeed: d1PersonaSeed,
      deviceMlsPk: enrollReq.deviceMlsPk,
      deviceNonce: enrollReq.deviceNonce,
    );
    await d2.openWithAuthorization(
      dbPath: d2DbPath,
      anchorPath: '$d2DbPath.anchor',
      masterKey: d2MasterKey,
      p2pSeed: d2P2pSeed,
      authorizationCbor: authBundle.authorizationCbor,
      displayName: 'Secondary D2',
    );

    return (
      d1: d1,
      d2: d2,
      hub: hub,
      d1DbPath: d1DbPath,
      d2DbPath: d2DbPath,
      d1MasterKey: d1MasterKey,
      d2MasterKey: d2MasterKey,
      d1PersonaSeed: d1PersonaSeed,
      d1P2pSeed: d1P2pSeed,
      d2P2pSeed: d2P2pSeed,
    );
  }

  test('delegated D1->D2 linking works without personaSeed on D2 and survives restart', () async {
    final ctx = await setupLinkedDevices('link');
    try {
      final id1 = await ctx.d1.identityInfo();
      final id2 = await ctx.d2.identityInfo();
      expect(id2.personaPk, id1.personaPk);
      expect(id2.deviceMlsPk, isNot(id1.deviceMlsPk));

      final group = await ctx.d1.createLocalGroup(title: 'Multi-Device Room');
      final d2Kp = await ctx.d2.createKeyPackage();
      await ctx.d2.expectWelcomeFromPeer(
        peerId: id1.p2pPeerId,
        addr: id1.p2pLocalAddr,
      );
      await ctx.d1.linkSecondaryDeviceToGroup(
        groupIdHex: group.groupIdHex,
        d2KeyPackage: d2Kp,
        d2PeerId: id2.p2pPeerId,
        d2Addr: id2.p2pLocalAddr,
      );

      await _waitUntil(() async {
        final groups = await ctx.d2.listGroups();
        return groups.any((g) => g.groupIdHex == group.groupIdHex);
      });

      await ctx.d1.sendMessage(
        groupIdHex: group.groupIdHex,
        text: 'hello from D1',
      );
      await _waitUntil(() async {
        final msgs = await ctx.d2.loadMessages(group.groupIdHex);
        return msgs.any((m) => m.text == 'hello from D1');
      });

      await ctx.d2.sendMessage(
        groupIdHex: group.groupIdHex,
        text: 'reply from D2',
      );
      await _waitUntil(() async {
        final msgs = await ctx.d1.loadMessages(group.groupIdHex);
        return msgs.any((m) => m.text == 'reply from D2');
      });

      // Restart D2 using only openExisting (no personaSeed).
      await ctx.d2.dispose();
      final d2Reopened = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: ctx.hub,
          peerId: seed,
          localAddr: 'loop://link-d2-reopened',
        ),
      );
      try {
        final reopenedId = await d2Reopened.openExisting(
          dbPath: ctx.d2DbPath,
          anchorPath: '${ctx.d2DbPath}.anchor',
          masterKey: ctx.d2MasterKey,
          p2pSeed: ctx.d2P2pSeed,
        );
        expect(reopenedId.personaPk, id1.personaPk);
        expect(reopenedId.deviceMlsPk, id2.deviceMlsPk);
        final msgs = await d2Reopened.loadMessages(group.groupIdHex);
        expect(msgs.any((m) => m.text == 'hello from D1'), isTrue);
      } finally {
        await d2Reopened.dispose();
      }
    } finally {
      await ctx.d1.dispose();
      await ctx.d2.dispose();
    }
  });

  test('D1->D2 HPKE history backfill transfers pre-join messages, replies, and edits', () async {
    final ctx = await setupLinkedDevices('backfill');
    try {
      final id1 = await ctx.d1.identityInfo();
      final id2 = await ctx.d2.identityInfo();
      final group = await ctx.d1.createLocalGroup(title: 'History Room');

      final first = await ctx.d1.sendMessage(
        groupIdHex: group.groupIdHex,
        text: 'pre-join original',
      );
      await ctx.d1.editMessage(
        groupIdHex: group.groupIdHex,
        targetMsgIdHex: first.msgIdHex,
        newText: 'pre-join edited',
      );
      await ctx.d1.sendReply(
        groupIdHex: group.groupIdHex,
        targetMsgIdHex: first.msgIdHex,
        text: 'pre-join reply',
      );

      await ctx.d1.setBackfillGroupOptIn(
        groupIdHex: group.groupIdHex,
        enabled: true,
        historyFromEpoch: 0,
      );

      final d2Kp = await ctx.d2.createKeyPackage();
      await ctx.d2.expectWelcomeFromPeer(
        peerId: id1.p2pPeerId,
        addr: id1.p2pLocalAddr,
      );
      await ctx.d1.linkSecondaryDeviceToGroup(
        groupIdHex: group.groupIdHex,
        d2KeyPackage: d2Kp,
        d2PeerId: id2.p2pPeerId,
        d2Addr: id2.p2pLocalAddr,
      );

      await _waitUntil(() async {
        final groups = await ctx.d2.listGroups();
        return groups.any((g) => g.groupIdHex == group.groupIdHex);
      });

      // Pre-backfill: D2 should not have D1's pre-join messages.
      expect(await ctx.d2.loadMessages(group.groupIdHex), isEmpty);

      final imported = await ctx.d2.requestGroupBackfill(
        groupIdHex: group.groupIdHex,
        d1PeerId: id1.p2pPeerId,
      );
      expect(imported.importedCount, greaterThan(0));

      final d2Msgs = await ctx.d2.loadMessages(group.groupIdHex);
      expect(
        d2Msgs.any((m) => m.text == 'pre-join edited' && m.isEdited),
        isTrue,
      );
      expect(
        d2Msgs.any(
          (m) =>
              m.text == 'pre-join reply' && m.replyToMsgIdHex == first.msgIdHex,
        ),
        isTrue,
      );
    } finally {
      await ctx.d1.dispose();
      await ctx.d2.dispose();
    }
  });

  test('D1 rejects backfill request when group is opted out', () async {
    final ctx = await setupLinkedDevices('optout');
    try {
      final id1 = await ctx.d1.identityInfo();
      final id2 = await ctx.d2.identityInfo();
      final group = await ctx.d1.createLocalGroup(title: 'Opted-Out Room');
      await ctx.d1.sendMessage(groupIdHex: group.groupIdHex, text: 'secret');

      final d2Kp = await ctx.d2.createKeyPackage();
      await ctx.d2.expectWelcomeFromPeer(
        peerId: id1.p2pPeerId,
        addr: id1.p2pLocalAddr,
      );
      await ctx.d1.linkSecondaryDeviceToGroup(
        groupIdHex: group.groupIdHex,
        d2KeyPackage: d2Kp,
        d2PeerId: id2.p2pPeerId,
        d2Addr: id2.p2pLocalAddr,
      );

      await _waitUntil(() async {
        final groups = await ctx.d2.listGroups();
        return groups.any((g) => g.groupIdHex == group.groupIdHex);
      });

      await expectLater(
        () => ctx.d2.requestGroupBackfill(
          groupIdHex: group.groupIdHex,
          d1PeerId: id1.p2pPeerId,
        ),
        throwsA(isA<ProtocolP2pException>()),
      );
    } finally {
      await ctx.d1.dispose();
      await ctx.d2.dispose();
    }
  });

  test('BackfillExporter replay protection survives D1 restart', () async {
    final ctx = await setupLinkedDevices('replay');
    try {
      final id1 = await ctx.d1.identityInfo();
      final id2 = await ctx.d2.identityInfo();
      final group = await ctx.d1.createLocalGroup(title: 'Replay Room');
      await ctx.d1.sendMessage(
        groupIdHex: group.groupIdHex,
        text: 'archived message',
      );
      await ctx.d1.setBackfillGroupOptIn(
        groupIdHex: group.groupIdHex,
        enabled: true,
        historyFromEpoch: 0,
      );

      final d2Kp = await ctx.d2.createKeyPackage();
      await ctx.d2.expectWelcomeFromPeer(
        peerId: id1.p2pPeerId,
        addr: id1.p2pLocalAddr,
      );
      await ctx.d1.linkSecondaryDeviceToGroup(
        groupIdHex: group.groupIdHex,
        d2KeyPackage: d2Kp,
        d2PeerId: id2.p2pPeerId,
        d2Addr: id2.p2pLocalAddr,
      );

      await _waitUntil(() async {
        final groups = await ctx.d2.listGroups();
        return groups.any((g) => g.groupIdHex == group.groupIdHex);
      });

      // Capture the signed BackfillRequestWire sent by D2.
      late BackfillRequestWire capturedReq;
      final spyBus = ctx.hub;
      // Build a synthetic raw request from D2's vault or intercept via a
      // helper: we open a temporary handle or send a raw BackfillRequestWire
      // by creating a PendingBackfillRequest from a reopened D2 ChatDevice
      // after running one backfill? Simpler: run a raw probe peer on the hub
      // or inspect D2's request! Let's run D2's backfill first? No, we want to
      // replay the exact same requestBytes after D1 restarts.
      // Instead, let's capture the wire frame on the hub using a lightweight
      // transport wrapper, or use a second D2 device? No, D2's requestBytes
      // is signed by D2's device key! Let's use a 5-line spy transport in
      // a dedicated hub or capture via D2's PendingBackfillRequest.
      // Wait: we can open D2's DB with ChatDevice.openExisting? Only after
      // disposing D2, or we can wrap D2's transport! Let's just create a
      // fresh group or use a spy in this test!
      expect(spyBus, isNotNull);

      // Close ctx.d2 briefly to mint a signed requestBytes with D2's key,
      // or better: we can just use a custom spy transport on D1 in this test.
      // Even simpler: dispose D2, mint a requestBytes via ChatDevice.openExisting
      // + PendingBackfillRequest.createForDevice, then reopen D2!
      await ctx.d2.dispose();
      final d2Groups = await ctx.d1.listGroups();
      final d2JoinEpoch = d2Groups
          .firstWhere((g) => g.groupIdHex == group.groupIdHex)
          .epoch;

      final d2Raw = ChatDevice.openExisting(
        dbPath: ctx.d2DbPath,
        anchorPath: '${ctx.d2DbPath}.anchor',
        masterKey: ctx.d2MasterKey,
      );
      final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final created = PendingBackfillRequest.createForDevice(
        device: d2Raw,
        groupId: decodeHex(group.groupIdHex),
        d2JoinEpoch: d2JoinEpoch,
        expiresAt: nowSecs + 300,
      );
      final reqBytes = Uint8List.fromList(created.requestBytes);
      created.pending.dispose();
      d2Raw.dispose();

      // Send reqBytes from a raw LoopbackAppP2pTransport using D2's peerId.
      final probeTransport = LoopbackAppP2pTransport(
        hub: ctx.hub,
        peerId: ctx.d2P2pSeed,
        localAddr: 'loop://replay-probe',
      );
      await probeTransport.start();
      await probeTransport.connect(
        id1.p2pLocalAddr,
        expectedPeerId: id1.p2pPeerId,
      );

      Future<BackfillOfferWire> sendAndAwaitOffer(int reqId) async {
        final completer = Completer<BackfillOfferWire>();
        final sub = probeTransport.events.listen((ev) {
          if (ev is FrameReceivedEvent) {
            final decoded = P2pWireMessage.decode(ev.frame);
            if (decoded is BackfillOfferWire && decoded.requestId == reqId) {
              if (!completer.isCompleted) completer.complete(decoded);
            }
          }
        });
        try {
          capturedReq = BackfillRequestWire(
            requestId: reqId,
            groupId: decodeHex(group.groupIdHex),
            requestBytes: reqBytes,
          );
          await probeTransport.sendFrame(
            peerId: id1.p2pPeerId,
            frame: capturedReq.encode(),
          );
          return await completer.future.timeout(const Duration(seconds: 5));
        } finally {
          await sub.cancel();
        }
      }

      // 1st attempt succeeds.
      final firstOffer = await sendAndAwaitOffer(1);
      expect(firstOffer.error, isNull);
      expect(firstOffer.offerBytes, isNotNull);

      // Restart D1 completely.
      await ctx.d1.dispose();
      final d1Restarted = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: ctx.hub,
          peerId: seed,
          localAddr: 'loop://replay-d1-restarted',
        ),
      );
      try {
        final id1Restarted = await d1Restarted.openExisting(
          dbPath: ctx.d1DbPath,
          anchorPath: '${ctx.d1DbPath}.anchor',
          masterKey: ctx.d1MasterKey,
          p2pSeed: ctx.d1P2pSeed,
        );
        await probeTransport.connect(
          id1Restarted.p2pLocalAddr,
          expectedPeerId: id1Restarted.p2pPeerId,
        );

        // 2nd attempt with the exact same requestBytes must be rejected!
        final replayOffer = await sendAndAwaitOffer(2);
        expect(replayOffer.offerBytes, isNull);
        expect(replayOffer.error, isNotNull);
      } finally {
        await d1Restarted.dispose();
        await probeTransport.dispose();
      }
    } finally {
      await ctx.d1.dispose();
      await ctx.d2.dispose();
    }
  });

  test(
    'AppController D2 onboarding never stores personaSeed in Keystore',
    () async {
      final hub = InMemoryP2pHub();
      final d1Dir = Directory('${tempDir.path}/ctrl_d1')..createSync();
      final d2Dir = Directory('${tempDir.path}/ctrl_d2')..createSync();

      final d1Keystore = InMemoryKeystoreService();
      final d2Keystore = InMemoryKeystoreService();

      final d1Ctrl = AppController(
        keystore: d1Keystore,
        supportDirProvider: () async => d1Dir,
        engineFactory: () async => VaultEngine.inProcess(
          transportFactory: (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://ctrl-d1',
          ),
        ),
      );
      final d2Ctrl = AppController(
        keystore: d2Keystore,
        supportDirProvider: () async => d2Dir,
        engineFactory: () async => VaultEngine.inProcess(
          transportFactory: (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://ctrl-d2',
          ),
        ),
      );

      try {
        await d1Ctrl.createIdentity(displayName: 'Alice D1');
        expect(d1Ctrl.phase, AppLifecyclePhase.ready);
        expect(await d1Keystore.readPersonaSeed(), isNotNull);

        final enrollReq = await d2Ctrl.prepareSecondaryDeviceLink();
        final authBundle = await d1Ctrl.authorizeSecondaryDevice(
          enrollmentToken: enrollReq.encodeToken(),
        );
        await d2Ctrl.completeSecondaryDeviceLink(
          authorizationToken: authBundle.encodeToken(),
          displayName: 'Alice D2',
        );

        expect(d2Ctrl.phase, AppLifecyclePhase.ready);
        expect(d2Ctrl.identity!.personaPk, d1Ctrl.identity!.personaPk);
        expect(await d2Keystore.readPersonaSeed(), isNull);
      } finally {
        d1Ctrl.dispose();
        d2Ctrl.dispose();
      }
    },
  );

  test('D1-Bob-D2 3-party messaging works directly after linking D2', () async {
    final ctx = await setupLinkedDevices('three_party');
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: ctx.hub,
        peerId: seed,
        localAddr: 'loop://three_party-bob',
      ),
    );
    try {
      final bobPersonaSeed = _fill32(0x77);
      await bob.openOrCreate(
        dbPath: '${tempDir.path}/three_party_bob.redb',
        anchorPath: '${tempDir.path}/three_party_bob.redb.anchor',
        masterKey: _fill32(0x78),
        personaSeed: bobPersonaSeed,
        p2pSeed: _fill32(0x79),
        displayName: 'Bob',
      );
      final bobInvite = await bob.generateInviteUri(
        personaSeed: bobPersonaSeed,
      );
      final bobContact = await ctx.d1.importInviteUri(bobInvite);
      final bobId = await bob.identityInfo();
      final gid = await ctx.d1.connectAndBootstrapContact(
        addr: bobId.p2pLocalAddr,
        contactPersonaPk: bobContact.profile.personaPk,
        groupTitle: 'Alice & Bob',
        isOneToOne: true,
      );
      await _waitUntil(() async {
        final groups = await bob.listGroups();
        return groups.any((g) => g.groupIdHex == gid);
      });

      // Now link Alice's secondary device D2 into the existing Alice-Bob group.
      final id1 = await ctx.d1.identityInfo();
      final id2 = await ctx.d2.identityInfo();
      final d2Kp = await ctx.d2.createKeyPackage();
      await ctx.d2.expectWelcomeFromPeer(
        peerId: id1.p2pPeerId,
        addr: id1.p2pLocalAddr,
      );
      await ctx.d1.linkSecondaryDeviceToGroup(
        groupIdHex: gid,
        d2KeyPackage: d2Kp,
        d2PeerId: id2.p2pPeerId,
        d2Addr: id2.p2pLocalAddr,
      );

      await _waitUntil(() async {
        final d2Groups = await ctx.d2.listGroups();
        return d2Groups.any((g) => g.groupIdHex == gid);
      });
      // Wait until Bob learns D2's authenticated device route.
      await _waitUntil(() async {
        final bobGroups = await bob.listGroups();
        final g = bobGroups.firstWhere((e) => e.groupIdHex == gid);
        return g.peerDevicePks.any(
          (p) => encodeHex(p) == encodeHex(id2.p2pPeerId),
        );
      });

      await ctx.d2.sendMessage(groupIdHex: gid, text: 'hello Bob from D2');
      await _waitUntil(() async {
        final msgs = await bob.loadMessages(gid);
        return msgs.any((m) => m.text == 'hello Bob from D2');
      });

      await bob.sendMessage(groupIdHex: gid, text: 'hello D2 from Bob');
      await _waitUntil(() async {
        final msgs = await ctx.d2.loadMessages(gid);
        return msgs.any((m) => m.text == 'hello D2 from Bob');
      });
    } finally {
      await bob.dispose();
      await ctx.d1.dispose();
      await ctx.d2.dispose();
    }
  });

  test(
    'unrelated peer cannot abort D2 backfill with spoofed response',
    () async {
      final ctx = await setupLinkedDevices('spoof_bf');
      final malloryTransport = LoopbackAppP2pTransport(
        hub: ctx.hub,
        peerId: _fill32(0x99),
        localAddr: 'loop://spoof_bf-mallory',
      );
      try {
        final id1 = await ctx.d1.identityInfo();
        final id2 = await ctx.d2.identityInfo();
        final group = await ctx.d1.createLocalGroup(title: 'Spoof Room');
        await ctx.d1.sendMessage(
          groupIdHex: group.groupIdHex,
          text: 'legitimate history',
        );
        await ctx.d1.setBackfillGroupOptIn(
          groupIdHex: group.groupIdHex,
          enabled: true,
          historyFromEpoch: 0,
        );

        final d2Kp = await ctx.d2.createKeyPackage();
        await ctx.d2.expectWelcomeFromPeer(
          peerId: id1.p2pPeerId,
          addr: id1.p2pLocalAddr,
        );
        await ctx.d1.linkSecondaryDeviceToGroup(
          groupIdHex: group.groupIdHex,
          d2KeyPackage: d2Kp,
          d2PeerId: id2.p2pPeerId,
          d2Addr: id2.p2pLocalAddr,
        );
        await _waitUntil(() async {
          final groups = await ctx.d2.listGroups();
          return groups.any((g) => g.groupIdHex == group.groupIdHex);
        });

        await malloryTransport.start();
        await malloryTransport.connect(
          id2.p2pLocalAddr,
          expectedPeerId: id2.p2pPeerId,
        );

        // Start backfill and have Mallory immediately race spoofed errors for
        // requestIds 1..4; D2 must ignore Mallory and succeed from D1.
        final backfillFuture = ctx.d2.requestGroupBackfill(
          groupIdHex: group.groupIdHex,
          d1PeerId: id1.p2pPeerId,
        );
        for (var reqId = 1; reqId <= 4; reqId++) {
          await malloryTransport.sendFrame(
            peerId: id2.p2pPeerId,
            frame: BackfillOfferWire(
              requestId: reqId,
              error: 'spoofed abort',
            ).encode(),
          );
        }

        final imported = await backfillFuture;
        expect(imported.importedCount, greaterThan(0));
        final msgs = await ctx.d2.loadMessages(group.groupIdHex);
        expect(msgs.any((m) => m.text == 'legitimate history'), isTrue);
      } finally {
        await malloryTransport.dispose();
        await ctx.d1.dispose();
        await ctx.d2.dispose();
      }
    },
  );

  test(
    'invalid authorization token preserves pending enrollment for retry',
    () async {
      final hub = InMemoryP2pHub();
      final d1Dir = Directory('${tempDir.path}/retry_d1')..createSync();
      final d2Dir = Directory('${tempDir.path}/retry_d2')..createSync();
      final d1Ctrl = AppController(
        keystore: InMemoryKeystoreService(),
        supportDirProvider: () async => d1Dir,
        engineFactory: () async => VaultEngine.inProcess(
          transportFactory: (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://retry-d1',
          ),
        ),
      );
      final d2Ctrl = AppController(
        keystore: InMemoryKeystoreService(),
        supportDirProvider: () async => d2Dir,
        engineFactory: () async => VaultEngine.inProcess(
          transportFactory: (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://retry-d2',
          ),
        ),
      );
      try {
        await d1Ctrl.createIdentity(displayName: 'Alice D1');
        final enrollReq = await d2Ctrl.prepareSecondaryDeviceLink();

        await expectLater(
          () => d2Ctrl.completeSecondaryDeviceLink(
            authorizationToken: 'not-a-valid-token',
            displayName: 'Alice D2',
          ),
          throwsFormatException,
        );
        expect(d2Ctrl.pendingEnrollment, isNotNull);

        final authBundle = await d1Ctrl.authorizeSecondaryDevice(
          enrollmentToken: enrollReq.encodeToken(),
        );
        await d2Ctrl.completeSecondaryDeviceLink(
          authorizationToken: authBundle.encodeToken(),
          displayName: 'Alice D2',
        );
        expect(d2Ctrl.phase, AppLifecyclePhase.ready);
        expect(d2Ctrl.pendingEnrollment, isNull);
        expect(d2Ctrl.identity!.personaPk, d1Ctrl.identity!.personaPk);
      } finally {
        d1Ctrl.dispose();
        d2Ctrl.dispose();
      }
    },
  );

  test(
    'restarting mid-enrollment resumes onboarding and cancel cleans up',
    () async {
      final hub = InMemoryP2pHub();
      final d1Dir = Directory('${tempDir.path}/restart_d1')..createSync();
      final d2Dir = Directory('${tempDir.path}/restart_d2')..createSync();
      final d2Keystore = InMemoryKeystoreService();

      final d1Ctrl = AppController(
        keystore: InMemoryKeystoreService(),
        supportDirProvider: () async => d1Dir,
        engineFactory: () async => VaultEngine.inProcess(
          transportFactory: (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://restart-d1',
          ),
        ),
      );
      final d2Ctrl1 = AppController(
        keystore: d2Keystore,
        supportDirProvider: () async => d2Dir,
        engineFactory: () async => VaultEngine.inProcess(
          transportFactory: (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://restart-d2-1',
          ),
        ),
      );
      final d2Ctrl2 = AppController(
        keystore: d2Keystore,
        supportDirProvider: () async => d2Dir,
        engineFactory: () async => VaultEngine.inProcess(
          transportFactory: (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://restart-d2-2',
          ),
        ),
      );

      try {
        await d1Ctrl.createIdentity(displayName: 'Alice D1');
        final enrollReq = await d2Ctrl1.prepareSecondaryDeviceLink();
        d2Ctrl1.dispose();

        // Simulate app restart before completing enrollment.
        await d2Ctrl2.initialize();
        expect(d2Ctrl2.phase, AppLifecyclePhase.onboarding);
        expect(d2Ctrl2.pendingEnrollment, isNotNull);
        expect(
          d2Ctrl2.pendingEnrollment!.encodeToken(),
          enrollReq.encodeToken(),
        );

        // Cancelling clears the pending vault and marker file.
        await d2Ctrl2.cancelSecondaryDeviceLink();
        expect(d2Ctrl2.pendingEnrollment, isNull);
        expect(File('${d2Dir.path}/mesh_chat.redb').existsSync(), isFalse);
        expect(
          File('${d2Dir.path}/mesh_chat.redb.enrolling').existsSync(),
          isFalse,
        );
      } finally {
        d1Ctrl.dispose();
        d2Ctrl2.dispose();
      }
    },
  );
}
