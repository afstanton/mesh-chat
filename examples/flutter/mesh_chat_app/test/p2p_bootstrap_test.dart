import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:mesh_chat_app/core/formatters.dart';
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
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_app_p2p_test_');
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  test('loopback E2E: invite, safety number, mutual auth, MLS chat, drafts & search', () async {
    final hub = InMemoryP2pHub();
    final alice = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://alice',
      ),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loopback://bob',
      ),
    );

    final alicePersonaSeed = generateRandomBytes(32);
    final bobPersonaSeed = generateRandomBytes(32);

    await alice.openOrCreate(
      dbPath: p.join(tempDir.path, 'alice.redb'),
      masterKey: generateRandomBytes(32),
      personaSeed: alicePersonaSeed,
      p2pSeed: generateRandomBytes(32),
      displayName: 'Alice',
    );
    await bob.openOrCreate(
      dbPath: p.join(tempDir.path, 'bob.redb'),
      masterKey: generateRandomBytes(32),
      personaSeed: bobPersonaSeed,
      p2pSeed: generateRandomBytes(32),
      displayName: 'Bob',
    );

    // Exchange ContactCard invite URIs and verify symmetric SafetyNumber.
    final bobInvite = await bob.generateInviteUri(personaSeed: bobPersonaSeed);
    final aliceInvite = await alice.generateInviteUri(
      personaSeed: alicePersonaSeed,
    );

    final bobAsSeenByAlice = await alice.importInviteUri(bobInvite);
    final aliceAsSeenByBob = await bob.importInviteUri(aliceInvite);
    expect(
      bobAsSeenByAlice.safetyNumberFormatted,
      equals(aliceAsSeenByBob.safetyNumberFormatted),
    );

    await alice.setContactTrustLevel(
      bobAsSeenByAlice.profile.personaPk,
      TrustLevel.verifiedSafetyNumber,
    );

    final bobBootstrapped = Completer<String>();
    final bobSub = bob.events.listen((event) {
      if (event is BootstrapCompletedEvent && !bobBootstrapped.isCompleted) {
        bobBootstrapped.complete(event.groupIdHex);
      }
    });

    final groupIdHex = await alice.connectAndBootstrapContact(
      addr: 'loopback://bob',
      contactPersonaPk: bobAsSeenByAlice.profile.personaPk,
      groupTitle: 'Bob',
    );
    expect(await bobBootstrapped.future, equals(groupIdHex));
    await bobSub.cancel();

    // Draft persistence & clearing.
    await alice.saveDraft(groupIdHex: groupIdHex, text: 'wip draft');
    expect(await alice.loadDraft(groupIdHex), equals('wip draft'));

    // Bidirectional encrypted chat.
    final bobGotMsg = Completer<void>();
    final sub2 = bob.events.listen((event) {
      if (event is MessagesUpdatedEvent &&
          event.groupIdHex == groupIdHex &&
          !bobGotMsg.isCompleted) {
        bobGotMsg.complete();
      }
    });
    final sent = await alice.sendMessage(
      groupIdHex: groupIdHex,
      text: 'Hello from Alice!',
    );
    expect(
      sent.deliveryState,
      anyOf(
        equals(DeliveryState.waitingForPeer),
        equals(DeliveryState.recipientAcknowledged),
      ),
    );
    expect(await alice.loadDraft(groupIdHex), isNull);

    await bobGotMsg.future;
    await sub2.cancel();

    final bobMsgs = await bob.loadMessages(groupIdHex);
    expect(bobMsgs.map((m) => m.text), contains('Hello from Alice!'));

    final aliceGotReply = Completer<void>();
    final sub3 = alice.events.listen((event) async {
      if (event is MessagesUpdatedEvent &&
          event.groupIdHex == groupIdHex &&
          !aliceGotReply.isCompleted) {
        final msgs = await alice.loadMessages(groupIdHex);
        if (msgs.any((m) => m.text == 'Hi Alice!')) {
          aliceGotReply.complete();
        }
      }
    });
    await bob.sendMessage(groupIdHex: groupIdHex, text: 'Hi Alice!');
    await aliceGotReply.future;
    await sub3.cancel();

    final hits = await alice.searchMessages('Hi Alice');
    expect(hits.length, equals(1));
    expect(hits.first.effectiveText, equals('Hi Alice!'));

    await alice.dispose();
    await bob.dispose();
  });

  test(
    'endpoint-substitution attack is rejected before Welcome or group creation',
    () async {
      final hub = InMemoryP2pHub();
      final alice = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://alice',
        ),
      );
      final bob = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://bob',
        ),
      );

      final aliceSeed = generateRandomBytes(32);
      final bobSeed = generateRandomBytes(32);
      await alice.openOrCreate(
        dbPath: p.join(tempDir.path, 'alice_atk.redb'),
        masterKey: generateRandomBytes(32),
        personaSeed: aliceSeed,
        p2pSeed: generateRandomBytes(32),
        displayName: 'Alice',
      );
      await bob.openOrCreate(
        dbPath: p.join(tempDir.path, 'bob_atk.redb'),
        masterKey: generateRandomBytes(32),
        personaSeed: bobSeed,
        p2pSeed: generateRandomBytes(32),
        displayName: 'Bob',
      );

      final bobInvite = await bob.generateInviteUri(personaSeed: bobSeed);
      final bobContact = await alice.importInviteUri(bobInvite);

      // Imposter Eve listens at loopback://eve with her own device key,
      // but tries to replay a valid KeyPackage/ContactCard belonging to Bob.
      final eveTransport = LoopbackAppP2pTransport(
        hub: hub,
        peerId: generateRandomBytes(32),
        localAddr: 'loopback://eve',
      );
      await eveTransport.start();

      // Create an imposter ChatDevice whose deviceMlsPk != Bob's devicePk.
      final eveDevice = ChatDevice.openOrCreate(
        dbPath: p.join(tempDir.path, 'eve.redb'),
        masterKey: generateRandomBytes(32),
        personaSeed: generateRandomBytes(32),
      );
      final eveSub = eveTransport.events.listen((event) async {
        if (event is FrameReceivedEvent) {
          final msg = P2pWireMessage.decode(event.frame);
          if (msg is AuthChallengeWire) {
            final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
            final wrongProof = eveDevice.signAuthProof(
              nonce: msg.nonce,
              relayOrigin: msg.origin,
              expiresAt: nowSecs + 300,
            );
            final eveKp = eveDevice.createKeyPackage();
            await eveTransport.sendFrame(
              peerId: event.from,
              frame: AuthResponseWire(
                authProofCbor: wrongProof,
                keyPackageBytes: eveKp,
              ).encode(),
            );
          }
        }
      });

      await expectLater(
        alice.connectAndBootstrapContact(
          addr: 'loopback://eve',
          contactPersonaPk: bobContact.profile.personaPk,
          groupTitle: 'Bob',
        ),
        throwsA(isA<AuthProofRejectedException>()),
      );

      expect(await alice.listGroups(), isEmpty);

      await eveSub.cancel();
      eveDevice.dispose();
      await eveTransport.dispose();
      await alice.dispose();
      await bob.dispose();
    },
  );

  test('real VaultEngineIsolate lifecycle and openExisting reload', () async {
    final engine = await VaultEngine.spawn();
    final dbPath = p.join(tempDir.path, 'iso.redb');
    final masterKey = generateRandomBytes(32);
    final personaSeed = generateRandomBytes(32);
    final p2pSeed = generateRandomBytes(32);

    final info = await engine.openOrCreate(
      dbPath: dbPath,
      anchorPath: '$dbPath.anchor',
      masterKey: Uint8List.fromList(masterKey),
      personaSeed: Uint8List.fromList(personaSeed),
      p2pSeed: Uint8List.fromList(p2pSeed),
      displayName: 'IsolateUser',
    );
    expect(info.displayName, equals('IsolateUser'));

    final group = await engine.createLocalGroup(title: 'Notes');
    await engine.sendMessage(
      groupIdHex: group.groupIdHex,
      text: 'Persisted in isolate',
    );
    await engine.dispose();

    // Reopen via openExisting in a fresh isolate without personaSeed.
    final engine2 = await VaultEngine.spawn();
    final info2 = await engine2.openExisting(
      dbPath: dbPath,
      anchorPath: '$dbPath.anchor',
      masterKey: masterKey,
      p2pSeed: p2pSeed,
    );
    expect(info2.personaPk, equals(info.personaPk));
    final groups = await engine2.listGroups();
    expect(groups.length, equals(1));
    expect(groups.first.title, equals('Notes'));
    final msgs = await engine2.loadMessages(group.groupIdHex);
    expect(msgs.single.text, equals('Persisted in isolate'));
    await engine2.dispose();
  });
}
