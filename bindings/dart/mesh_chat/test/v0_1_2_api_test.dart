import 'dart:io';
import 'dart:typed_data';

import 'package:mesh_chat_dart/mesh_chat_dart.dart';
import 'package:test/test.dart';

Uint8List _fill32(int byte) => Uint8List(32)..fillRange(0, 32, byte);
Uint8List _fill16(int byte) => Uint8List(16)..fillRange(0, 16, byte);

void main() {
  late Directory tempDir;

  setUp(() {
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_v0_1_2_test_');
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  group('mesh-chat 0.1.2 APIs', () {
    test(
      'outbox Forwarded lifecycle preserves across onEnqueued, partial confirm persists, and expires',
      () {
        final dbPath = '${tempDir.path}/outbox.redb';
        final dev = ChatDevice.openOrCreate(
          dbPath: dbPath,
          masterKey: _fill32(0x11),
          personaSeed: _fill32(0x22),
        );
        try {
          final mboxA = _fill32(0xA1);
          final mboxB = _fill32(0xB2);
          final capA = Uint8List.fromList([1, 2, 3, 4]);
          final capB = Uint8List.fromList([5, 6, 7, 8]);
          final frameId = _fill32(0x33);
          final deliveryIdA = _fill32(0x44);
          final deliveryIdB = _fill32(0x55);

          dev.registerOutboxObligation(
            outboxSeq: 1,
            frameClass: OutboxFrameClass.privateMessage,
            frameId: frameId,
            destinations: [
              OutboxDestinationInput(mailboxId: mboxA, capability: capA),
              OutboxDestinationInput(mailboxId: mboxB, capability: capB),
            ],
          );

          expect(
            dev.outboxMarkForwarded(
              outboxSeq: 1,
              mailboxId: mboxA,
              deliveryId: deliveryIdA,
              now: 1000,
            ),
            isTrue,
          );
          expect(
            dev.outboxMarkForwarded(
              outboxSeq: 1,
              mailboxId: mboxB,
              deliveryId: deliveryIdB,
              now: 1000,
            ),
            isTrue,
          );

          // Delayed relay onEnqueued must NOT retire Forwarded obligations.
          expect(
            dev.outboxOnEnqueued(
              outboxSeq: 1,
              mailboxId: mboxA,
              bootId: _fill16(0x99),
              relaySeq: 7,
            ),
            isFalse,
          );

          final forwarded = dev.outboxForwardedDestinations();
          expect(forwarded.length, 2);

          // Confirm only mboxA; obligation 1 is not yet retired.
          expect(
            dev.outboxConfirmDeliveredByDeliveryId(
              deliveryId: deliveryIdA,
              mailboxId: mboxA,
            ),
            isEmpty,
          );
          expect(dev.outboxForwardedDestinations().length, 1);
        } finally {
          dev.dispose();
        }

        // Reopen device: partial confirmation must have persisted.
        final reopened = ChatDevice.openExisting(
          dbPath: dbPath,
          masterKey: _fill32(0x11),
        );
        try {
          final remaining = reopened.outboxForwardedDestinations();
          expect(remaining.length, 1);
          expect(remaining.single.mailboxId, _fill32(0xB2));

          // Expire remaining Forwarded destination after maxAgeSecs.
          final retired = reopened.outboxExpireForwarded(
            now: 2000,
            maxAgeSecs: 500,
          );
          expect(retired, [1]);
          expect(reopened.outboxForwardedDestinations(), isEmpty);
        } finally {
          reopened.dispose();
        }
      },
    );

    test(
      'P2P receiveP2pFrame dedups across reopen and verifies delivery receipts',
      () {
        final alicePath = '${tempDir.path}/alice.redb';
        final bobPath = '${tempDir.path}/bob.redb';

        final alice = ChatDevice.openOrCreate(
          dbPath: alicePath,
          masterKey: _fill32(0x10),
          personaSeed: _fill32(0x20),
        );
        final bob = ChatDevice.openOrCreate(
          dbPath: bobPath,
          masterKey: _fill32(0x30),
          personaSeed: _fill32(0x40),
        );

        final groupId = Uint8List.fromList('p2p-receipt-group'.codeUnits);
        late Uint8List msgFrame;
        late Uint8List deliveryId;
        late Uint8List bobDevicePk;

        try {
          bobDevicePk = bob.deviceMlsPk;
          final aliceGroup = ChatGroupHandle.create(
            device: alice,
            groupId: groupId,
          );
          final added = aliceGroup.addLeaves(
            keyPackages: [bob.createKeyPackage()],
            rosterPersonaPks: [alice.personaPk, bob.personaPk],
          );
          final bobGroup = ChatGroupHandle.joinFromWelcome(
            device: bob,
            welcomeFrame: added.welcomeFrame,
            expectedGroupId: groupId,
            rosterPersonaPks: [alice.personaPk, bob.personaPk],
          );

          msgFrame = aliceGroup.sendChat(text: 'hello over p2p').wireFrame;
          deliveryId = ChatGroupHandle.computeP2pDeliveryId(
            groupId: groupId,
            frameBytes: msgFrame,
          );
          expect(deliveryId.length, 32);

          final outcome1 = bobGroup.receiveP2pFrame(
            frameBytes: msgFrame,
            rosterPersonaPks: [alice.personaPk, bob.personaPk],
            sendReceipts: true,
          );
          expect(outcome1, isA<P2pProcessedOutcome>());
          final processed = outcome1 as P2pProcessedOutcome;
          expect(processed.deliveryId, deliveryId);
          expect(processed.receiptNeeded, isTrue);
          expect(processed.event, isA<ChatMessageReceivedEvent>());

          final obligations = bob.pendingReceiptObligations();
          expect(obligations.length, 1);
          expect(obligations.single.deliveryId, deliveryId);
          expect(obligations.single.recipientDevicePk, bobDevicePk);

          final receiptFrame = bobGroup.sendDeliveryReceipt(
            deliveryId: deliveryId,
          );
          expect(
            bob.acknowledgeReceiptSent(
              groupId: groupId,
              deliveryId: deliveryId,
            ),
            isTrue,
          );
          expect(bob.pendingReceiptObligations(), isEmpty);

          // Alice receives and verifies Bob's delivery receipt.
          final receiptEvents = aliceGroup.receiveFrame(
            frame: receiptFrame,
            rosterPersonaPks: [alice.personaPk, bob.personaPk],
          );
          expect(receiptEvents.single, isA<ControlReceivedEvent>());
          final ctrlEnv =
              (receiptEvents.single as ControlReceivedEvent).envelope;
          final verified = ChatGroupHandle.verifyDeliveryReceiptEnvelope(
            ctrlEnv,
          );
          expect(verified.deliveryId, deliveryId);
          expect(verified.authorDeviceLeafPk, bobDevicePk);

          // Non-control envelope must be rejected by verifyDeliveryReceiptEnvelope.
          final chatEnv = aliceGroup
              .sendChat(text: 'not a control receipt')
              .envelope;
          expect(
            () => ChatGroupHandle.verifyDeliveryReceiptEnvelope(chatEnv),
            throwsA(isA<ProtocolException>()),
          );

          // Spoofed authorDeviceLeafPk must fail authentication.
          expect(
            () => ChatGroupHandle.verifyDeliveryReceipt(
              authorDeviceLeafPk: alice.deviceMlsPk,
              controlBody: ctrlEnv.body,
            ),
            throwsA(isA<AuthException>()),
          );

          aliceGroup.dispose();
          bobGroup.dispose();
        } finally {
          alice.dispose();
          bob.dispose();
        }

        // Reopen Bob and replay the same P2P frame -> AlreadyProcessed.
        final bobReopened = ChatDevice.openExisting(
          dbPath: bobPath,
          masterKey: _fill32(0x30),
        );
        try {
          final bobGroupReopened = ChatGroupHandle.load(
            device: bobReopened,
            groupId: groupId,
          );
          final outcome2 = bobGroupReopened.receiveP2pFrame(
            frameBytes: msgFrame,
            sendReceipts: true,
          );
          expect(outcome2, isA<P2pAlreadyProcessedOutcome>());
          expect(outcome2.deliveryId, deliveryId);
          expect(outcome2.receiptNeeded, isTrue);
          bobGroupReopened.dispose();
        } finally {
          bobReopened.dispose();
        }
      },
    );

    test(
      'ChatPersonaBinding sign, verifyWithContactCard, and verifyForPersona',
      () {
        final encounterSeed = _fill32(0x51);
        final personaSeed = _fill32(0x52);

        // Derive public keys via temporary devices.
        final encDev = ChatDevice.openOrCreate(
          dbPath: '${tempDir.path}/enc.redb',
          masterKey: _fill32(0x11),
          personaSeed: encounterSeed,
        );
        final perDev = ChatDevice.openOrCreate(
          dbPath: '${tempDir.path}/per.redb',
          masterKey: _fill32(0x12),
          personaSeed: personaSeed,
        );
        final encounterPk = encDev.personaPk;
        final personaPk = perDev.personaPk;
        final devicePk = perDev.deviceMlsPk;
        encDev.dispose();
        perDev.dispose();

        final cardCbor = TransportProtocol.signContactCard(
          personaSeed: personaSeed,
          devicePk: devicePk,
          displayHint: 'Alice',
          relayHints: const ['https://relay.example'],
          knockToken: _fill16(0xAA),
          expiresAt: 2000,
        );

        final bindingCbor = ChatPersonaBinding.sign(
          encounterSeed: encounterSeed,
          personaSeed: personaSeed,
          contactCardCbor: cardCbor,
          expiresAt: 2000,
        );

        final verified = ChatPersonaBinding.verifyWithContactCard(
          bindingCbor: bindingCbor,
          expectedEncounterPk: encounterPk,
          contactCardCbor: cardCbor,
          now: 1500,
        );
        expect(verified.chatPersonaPk, personaPk);
        expect(verified.encounterIdentityPk, encounterPk);
        expect(verified.expiresAt, 2000);

        final verifiedForPersona = ChatPersonaBinding.verifyForPersona(
          bindingCbor: bindingCbor,
          expectedEncounterPk: encounterPk,
          expectedPersonaPk: personaPk,
          contactCardCbor: cardCbor,
          now: 1500,
        );
        expect(verifiedForPersona.chatPersonaPk, personaPk);

        // Wrong persona or expired timestamp must fail with AuthException.
        expect(
          () => ChatPersonaBinding.verifyForPersona(
            bindingCbor: bindingCbor,
            expectedEncounterPk: encounterPk,
            expectedPersonaPk: encounterPk,
            contactCardCbor: cardCbor,
            now: 1500,
          ),
          throwsA(isA<AuthException>()),
        );
        expect(
          () => ChatPersonaBinding.verifyWithContactCard(
            bindingCbor: bindingCbor,
            expectedEncounterPk: encounterPk,
            contactCardCbor: cardCbor,
            now: 2500,
          ),
          throwsA(isA<AuthException>()),
        );

        // Wrong/tampered ContactCard CBOR must fail hash check with AuthException.
        final wrongCardCbor = TransportProtocol.signContactCard(
          personaSeed: personaSeed,
          devicePk: devicePk,
          displayHint: 'Mallory',
          relayHints: const ['https://relay.example'],
          knockToken: _fill16(0xBB),
          expiresAt: 2000,
        );
        expect(
          () => ChatPersonaBinding.verifyWithContactCard(
            bindingCbor: bindingCbor,
            expectedEncounterPk: encounterPk,
            contactCardCbor: wrongCardCbor,
            now: 1500,
          ),
          throwsA(isA<AuthException>()),
        );
      },
    );

    test(
      'MasterKeyWrapper wraps, unwraps, and rejects invalid passphrases',
      () async {
        final masterKey = _fill32(0x7A);
        const passphrase = 'correct-horse-battery-staple';

        final wrapped = MasterKeyWrapper.wrap(
          masterKey: masterKey,
          passphrase: passphrase,
          params: const Argon2Params.fastForTests(),
        );
        expect(wrapped.length, MasterKeyWrapper.wrappedMasterKeyBytes);

        final unwrapped = MasterKeyWrapper.unwrap(
          wrapped: wrapped,
          passphrase: passphrase,
        );
        expect(unwrapped, masterKey);

        final wrappedAsync = await MasterKeyWrapper.wrapAsync(
          masterKey: masterKey,
          passphrase: passphrase,
          params: const Argon2Params.fastForTests(),
        );
        expect(wrappedAsync.length, MasterKeyWrapper.wrappedMasterKeyBytes);
        final unwrappedAsync = await MasterKeyWrapper.unwrapAsync(
          wrapped: wrappedAsync,
          passphrase: passphrase,
        );
        expect(unwrappedAsync, masterKey);

        expect(
          () => MasterKeyWrapper.unwrap(
            wrapped: wrapped,
            passphrase: 'wrong-passphrase-for-sure',
          ),
          throwsA(isA<AuthException>()),
        );
        expect(
          () => MasterKeyWrapper.wrap(
            masterKey: masterKey,
            passphrase: 'too-short',
          ),
          throwsA(isA<InvalidArgumentsException>()),
        );
      },
    );

    test(
      'delegated D2 enrollment joins group without D2 holding personaSeed',
      () {
        final d1Path = '${tempDir.path}/d1.redb';
        final d2Path = '${tempDir.path}/d2.redb';
        final personaSeed = _fill32(0x61);

        final d1 = ChatDevice.openOrCreate(
          dbPath: d1Path,
          masterKey: _fill32(0x11),
          personaSeed: personaSeed,
        );
        final pending = ChatDevice.prepareDelegatedEnrollment(
          dbPath: d2Path,
          masterKey: _fill32(0x22),
        );
        final authCbor = ChatDevice.signDeviceAuthorization(
          personaSeed: personaSeed,
          deviceMlsPk: pending.deviceMlsPk,
          deviceNonce: pending.deviceNonce,
          issuedSeq: 1,
        );
        final d2 = ChatDevice.openWithAuthorization(
          dbPath: d2Path,
          masterKey: _fill32(0x22),
          authorizationCbor: authCbor,
        );

        final groupId = Uint8List.fromList('delegated-group'.codeUnits);
        try {
          expect(d2.personaPk, d1.personaPk);
          expect(d2.deviceMlsPk, pending.deviceMlsPk);

          final d1Group = ChatGroupHandle.create(device: d1, groupId: groupId);
          final added = d1Group.addLeaves(
            keyPackages: [d2.createKeyPackage()],
            rosterPersonaPks: [d1.personaPk],
          );
          final d2Group = ChatGroupHandle.joinFromWelcome(
            device: d2,
            welcomeFrame: added.welcomeFrame,
            expectedGroupId: groupId,
            rosterPersonaPks: [d1.personaPk],
          );
          final wire = d1Group.sendChat(text: 'hi d2').wireFrame;
          final events = d2Group.receiveFrame(
            frame: wire,
            rosterPersonaPks: [d1.personaPk],
          );
          expect(events.single, isA<ChatMessageReceivedEvent>());
          d1Group.dispose();
          d2Group.dispose();
        } finally {
          d1.dispose();
          d2.dispose();
        }

        // Reopen D2 with openExisting only.
        final d2Reopened = ChatDevice.openExisting(
          dbPath: d2Path,
          masterKey: _fill32(0x22),
        );
        try {
          expect(d2Reopened.deviceMlsPk, pending.deviceMlsPk);
        } finally {
          d2Reopened.dispose();
        }
      },
    );

    test(
      'BackfillExporter persists group opt-ins and replay table across restarts',
      () {
        final d1Path = '${tempDir.path}/bf_d1.redb';
        final d2Path = '${tempDir.path}/bf_d2.redb';
        final personaSeed = _fill32(0x81);
        final groupId = Uint8List.fromList('bf-persist-group'.codeUnits);

        final d1 = ChatDevice.openOrCreate(
          dbPath: d1Path,
          masterKey: _fill32(0x11),
          personaSeed: personaSeed,
          issuedSeq: 1,
        );
        final d2 = ChatDevice.openOrCreate(
          dbPath: d2Path,
          masterKey: _fill32(0x22),
          personaSeed: personaSeed,
          issuedSeq: 2,
        );

        late Uint8List reqBytes;
        late ChatGroupHandle d1Group;
        try {
          d1Group = ChatGroupHandle.create(device: d1, groupId: groupId);
          d1Group.sendChat(text: 'epoch-0 message');
          final added = d1Group.addLeaves(
            keyPackages: [d2.createKeyPackage()],
            rosterPersonaPks: [d1.personaPk],
          );
          final d2Group = ChatGroupHandle.joinFromWelcome(
            device: d2,
            welcomeFrame: added.welcomeFrame,
            expectedGroupId: groupId,
            rosterPersonaPks: [d1.personaPk],
          );
          d2Group.dispose();

          final reqCreated = PendingBackfillRequest.createForDevice(
            device: d2,
            groupId: groupId,
            d2JoinEpoch: 1,
            expiresAt: 2000,
          );
          reqBytes = reqCreated.requestBytes;
          reqCreated.pending.dispose();

          final staleExporter = BackfillExporter.fromDevice(d1);
          final exporter = BackfillExporter.fromDevice(d1);
          expect(
            () => staleExporter.setGroupOptIn(
              groupId: groupId,
              enabled: true,
              historyFromEpoch: 0,
            ),
            throwsA(isA<InvalidArgumentsException>()),
          );
          staleExporter.dispose();

          exporter.setGroupOptIn(
            groupId: groupId,
            enabled: true,
            historyFromEpoch: 0,
          );
          expect(exporter.pushGroupArchive(d1Group), 1);

          final offerBytes = exporter.serveRequest(
            group: d1Group,
            requestBytes: reqBytes,
            rosterPersonaPks: [d1.personaPk],
            now: 1000,
            offerTtlSecs: 300,
          );
          expect(offerBytes, isNotEmpty);

          exporter.dispose();
          d1Group.dispose();
        } finally {
          d1.dispose();
          d2.dispose();
        }

        // Reopen D1 and construct a fresh BackfillExporter: opt-in and
        // seen_requests replay protection must survive restart.
        final d1Reopened = ChatDevice.openExisting(
          dbPath: d1Path,
          masterKey: _fill32(0x11),
        );
        try {
          final d1GroupReopened = ChatGroupHandle.load(
            device: d1Reopened,
            groupId: groupId,
          );
          final exporterReopened = BackfillExporter.fromDevice(d1Reopened);
          expect(
            () => exporterReopened.serveRequest(
              group: d1GroupReopened,
              requestBytes: reqBytes,
              rosterPersonaPks: [d1Reopened.personaPk],
              now: 1100,
              offerTtlSecs: 300,
            ),
            throwsA(isA<ProtocolException>()),
          );
          exporterReopened.dispose();
          d1GroupReopened.dispose();
        } finally {
          d1Reopened.dispose();
        }
      },
    );

    test(
      'receiveP2pFrame drains all released causal events when parent arrives after child',
      () {
        final alice = ChatDevice.openOrCreate(
          dbPath: '${tempDir.path}/ooo_alice.redb',
          masterKey: _fill32(0x13),
          personaSeed: _fill32(0x23),
        );
        final bob = ChatDevice.openOrCreate(
          dbPath: '${tempDir.path}/ooo_bob.redb',
          masterKey: _fill32(0x33),
          personaSeed: _fill32(0x43),
        );
        final groupId = Uint8List.fromList('ooo-p2p-group'.codeUnits);

        try {
          final aliceGroup = ChatGroupHandle.create(
            device: alice,
            groupId: groupId,
          );
          final added = aliceGroup.addLeaves(
            keyPackages: [bob.createKeyPackage()],
            rosterPersonaPks: [alice.personaPk, bob.personaPk],
          );
          final bobGroup = ChatGroupHandle.joinFromWelcome(
            device: bob,
            welcomeFrame: added.welcomeFrame,
            expectedGroupId: groupId,
            rosterPersonaPks: [alice.personaPk, bob.personaPk],
          );

          final parent = aliceGroup.sendChat(text: 'parent');
          final child = aliceGroup.sendChat(
            text: 'child',
            parents: [parent.envelope.msgId],
          );

          // Deliver child first -> buffered.
          final childOutcome = bobGroup.receiveP2pFrame(
            frameBytes: child.wireFrame,
            rosterPersonaPks: [alice.personaPk, bob.personaPk],
          );
          expect(childOutcome, isA<P2pProcessedOutcome>());
          expect(
            (childOutcome as P2pProcessedOutcome).events.single,
            isA<MessageBufferedEvent>(),
          );

          // Deliver parent -> releases both parent and child in events!
          final parentOutcome = bobGroup.receiveP2pFrame(
            frameBytes: parent.wireFrame,
            rosterPersonaPks: [alice.personaPk, bob.personaPk],
          );
          expect(parentOutcome, isA<P2pProcessedOutcome>());
          final released = (parentOutcome as P2pProcessedOutcome).events;
          expect(released.length, 2);
          expect(released[0], isA<ChatMessageReceivedEvent>());
          expect(released[1], isA<ChatMessageReceivedEvent>());
          expect(
            (released[0] as ChatMessageReceivedEvent).envelope.text,
            'parent',
          );
          expect(
            (released[1] as ChatMessageReceivedEvent).envelope.text,
            'child',
          );

          aliceGroup.dispose();
          bobGroup.dispose();
        } finally {
          alice.dispose();
          bob.dispose();
        }
      },
    );
  });
}
