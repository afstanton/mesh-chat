import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:mesh_chat/mesh_chat.dart';
import 'package:test/test.dart';

Uint8List _fillKey(int seed) {
  final out = Uint8List(32);
  for (var i = 0; i < 32; i++) {
    out[i] = (seed + i * 17) & 0xFF;
  }
  return out;
}

void main() {
  late Directory tempDir;

  setUp(() {
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_dart_test_');
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  test('2-party device, group lifecycle, messaging, and persistence', () {
    final aliceDb = '${tempDir.path}/alice.redb';
    final bobDb = '${tempDir.path}/bob.redb';
    final aliceMaster = _fillKey(1);
    final aliceSeed = _fillKey(2);
    final bobMaster = _fillKey(3);
    final bobSeed = _fillKey(4);

    final alice = ChatDevice.openOrCreate(
      dbPath: aliceDb,
      masterKey: aliceMaster,
      personaSeed: aliceSeed,
    );
    final bob = ChatDevice.openOrCreate(
      dbPath: bobDb,
      masterKey: bobMaster,
      personaSeed: bobSeed,
    );

    expect(alice.personaPk.length, 32);
    expect(alice.deviceMlsPk.length, 32);
    expect(bob.personaPk.length, 32);

    final roster = [alice.personaPk, bob.personaPk];
    final groupId = Uint8List.fromList(utf8.encode('room-alpha'));

    final aliceGroup = ChatGroupHandle.create(
      device: alice,
      groupId: groupId,
      rosterPersonaPks: roster,
    );
    expect(aliceGroup.epoch, 0);
    expect(aliceGroup.groupId, groupId);

    final bobKp = bob.createKeyPackage();
    final added = aliceGroup.addLeaves(
      keyPackages: [bobKp],
      rosterPersonaPks: roster,
    );
    expect(aliceGroup.epoch, 1);

    final bobGroup = ChatGroupHandle.joinFromWelcome(
      device: bob,
      welcomeFrame: added.welcomeFrame,
      expectedGroupId: groupId,
      rosterPersonaPks: roster,
    );
    expect(bobGroup.epoch, 1);
    expect(bobGroup.groupId, groupId);

    // Send plain UTF-8 message
    final msg1 = aliceGroup.sendChat(text: 'Hello Bob!');
    final ev1 = bobGroup.receiveFrame(
      frame: msg1.wireFrame,
      rosterPersonaPks: roster,
    );
    expect(ev1.length, 1);
    expect(ev1.first, isA<ChatMessageReceivedEvent>());
    final recv1 = (ev1.first as ChatMessageReceivedEvent).envelope;
    expect(recv1.text, 'Hello Bob!');

    // Send typed ChatContent (reply, reaction, edit, delete)
    final reply = aliceGroup.sendContent(
      content: ReplyContent(targetMsgId: recv1.msgId, body: 'Replying!'),
      parents: [recv1.msgId],
    );
    final evReply = bobGroup.receiveFrame(
      frame: reply.wireFrame,
      rosterPersonaPks: roster,
    );
    final recvReply = (evReply.first as ChatMessageReceivedEvent).envelope;
    expect(recvReply.content, isA<ReplyContent>());
    expect((recvReply.content! as ReplyContent).body, 'Replying!');

    final reaction = bobGroup.sendContent(
      content: ReactionContent(
        targetMsgId: recv1.msgId,
        emoji: '👍',
        add: true,
      ),
      parents: [recvReply.msgId],
    );
    final evReaction = aliceGroup.receiveFrame(
      frame: reaction.wireFrame,
      rosterPersonaPks: roster,
    );
    final recvReaction =
        (evReaction.first as ChatMessageReceivedEvent).envelope;
    expect(recvReaction.content, isA<ReactionContent>());
    expect((recvReaction.content! as ReactionContent).emoji, '👍');

    final edit = aliceGroup.sendContent(
      content: EditContent(
        targetMsgId: recv1.msgId,
        newBody: 'Hello Bob (edited)!',
      ),
      parents: [recvReaction.msgId],
    );
    final evEdit = bobGroup.receiveFrame(
      frame: edit.wireFrame,
      rosterPersonaPks: roster,
    );
    final recvEdit = (evEdit.first as ChatMessageReceivedEvent).envelope;
    expect(recvEdit.content, isA<EditContent>());
    expect((recvEdit.content! as EditContent).newBody, 'Hello Bob (edited)!');

    final del = aliceGroup.sendContent(
      content: DeleteContent(targetMsgId: recv1.msgId),
      parents: [recvEdit.msgId],
    );
    final evDel = bobGroup.receiveFrame(
      frame: del.wireFrame,
      rosterPersonaPks: roster,
    );
    final recvDel = (evDel.first as ChatMessageReceivedEvent).envelope;
    expect(recvDel.content, isA<DeleteContent>());

    expect(bobGroup.chatArchive().length, 4);

    // Close and reopen from encrypted redb storage
    bobGroup.dispose();
    bob.dispose();
    aliceGroup.dispose();
    alice.dispose();

    final bobReopened = ChatDevice.openOrCreate(
      dbPath: bobDb,
      masterKey: bobMaster,
      personaSeed: bobSeed,
    );
    final bobGroupReopened = ChatGroupHandle.load(
      device: bobReopened,
      groupId: groupId,
    );
    expect(bobGroupReopened.epoch, 1);
    expect(bobGroupReopened.chatArchive().length, 5);

    bobGroupReopened.dispose();
    bobReopened.dispose();
  });

  test(
    'expectedGroupId mismatch rejects Welcome without consuming KeyPackage or mutating vault',
    () {
      final alice = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/alice_exp.redb',
        masterKey: _fillKey(1),
        personaSeed: _fillKey(2),
      );
      final bob = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/bob_exp.redb',
        masterKey: _fillKey(3),
        personaSeed: _fillKey(4),
      );

      final roster = [alice.personaPk, bob.personaPk];
      final actualGid = Uint8List.fromList(utf8.encode('group-actual'));
      final wrongGid = Uint8List.fromList(utf8.encode('group-wrong'));

      final aliceGroup = ChatGroupHandle.create(
        device: alice,
        groupId: actualGid,
        rosterPersonaPks: roster,
      );
      final bobKp = bob.createKeyPackage();
      final added = aliceGroup.addLeaves(
        keyPackages: [bobKp],
        rosterPersonaPks: roster,
      );

      expect(
        () => ChatGroupHandle.joinFromWelcome(
          device: bob,
          welcomeFrame: added.welcomeFrame,
          expectedGroupId: wrongGid,
          rosterPersonaPks: roster,
        ),
        throwsA(isA<ProtocolException>()),
      );

      // Vault must not have activated the group
      expect(
        () => ChatGroupHandle.load(device: bob, groupId: actualGid),
        throwsA(isA<NotFoundException>()),
      );

      // KeyPackage was not consumed, so joining with the matching expectedGroupId succeeds
      final bobGroup = ChatGroupHandle.joinFromWelcome(
        device: bob,
        welcomeFrame: added.welcomeFrame,
        expectedGroupId: actualGid,
        rosterPersonaPks: roster,
      );
      expect(bobGroup.groupId, actualGid);

      bobGroup.dispose();
      aliceGroup.dispose();
      bob.dispose();
      alice.dispose();
    },
  );

  test('SafetyNumber is symmetric and detects key mismatch', () {
    final pkA = _fillKey(10);
    final pkB = _fillKey(20);
    final pkC = _fillKey(30);

    final snAB = SafetyNumber.compute(pkA, pkB);
    final snBA = SafetyNumber.compute(pkB, pkA);
    final snAC = SafetyNumber.compute(pkA, pkC);

    expect(snAB.numeric.length, 71);
    expect(snAB.numeric.replaceAll(' ', '').length, 60);
    expect(snAB.numeric, snBA.numeric);
    expect(snAB.verifyMatch(snBA), isTrue);
    expect(snAB.verifyMatch(snAC), isFalse);
  });

  test('RecoveryKey Base32, zeroize guard, and .meshbak backup round-trip', () {
    final key = RecoveryKey.generate();
    final base32 = key.toBase32();
    final parsed = RecoveryKey.fromBase32(base32);
    expect(parsed.bytes, key.bytes);

    final contactPk = _fillKey(42);
    final groupId = Uint8List.fromList(utf8.encode('backup-group'));
    final archive = BackupArchive(
      exportedAt: 1732800000,
      personaSeed: _fillKey(99),
      contacts: [
        ContactProfile(
          personaPk: contactPk,
          displayName: 'Bob',
          nickname: 'bobby',
          notes: 'Met at summit',
          tags: const ['friend'],
          customFields: const {'org': 'mesh'},
          trustLevel: TrustLevel.verifiedSafetyNumber,
          relayHints: const ['https://relay.example.com'],
        ),
      ],
      groups: [
        BackupGroupMetadata(
          groupId: groupId,
          title: 'Summit',
          relayHints: const ['wss://relay.example.com/ws'],
          mute: MuteSetting.mentionsOnly,
          retentionSecs: 86400,
        ),
      ],
      notificationPrefs: const NotificationPrefs(
        globalMute: false,
        sendReadReceipts: true,
        sendTypingIndicators: false,
      ),
    );

    final blob = key.exportBackup(archive);
    final restored = parsed.restoreBackup(blob);
    expect(restored.exportedAt, 1732800000);
    expect(restored.personaSeed, archive.personaSeed);
    expect(restored.contacts.length, 1);
    expect(restored.contacts.first.displayName, 'Bob');
    expect(restored.groups.first.title, 'Summit');
    expect(restored.notificationPrefs.sendReadReceipts, isTrue);

    final wrongKey = RecoveryKey.generate();
    expect(() => wrongKey.restoreBackup(blob), throwsA(isA<QolException>()));

    key.zeroize();
    expect(() => key.bytes, throwsA(isA<DisposedException>()));
    expect(() => key.toBase32(), throwsA(isA<DisposedException>()));
    expect(() => key.exportBackup(archive), throwsA(isA<DisposedException>()));
    expect(() => key.restoreBackup(blob), throwsA(isA<DisposedException>()));

    parsed.zeroize();
    wrongKey.zeroize();
  });

  test('Contacts persistence, vCard/CSV export-import, and drafts', () {
    final dev = ChatDevice.openOrCreate(
      dbPath: '${tempDir.path}/qol.redb',
      masterKey: _fillKey(5),
      personaSeed: _fillKey(6),
    );

    final contacts = [
      ContactProfile(
        personaPk: _fillKey(77),
        displayName: 'Carol',
        nickname: 'carol',
        notes: 'Security lead',
        tags: const ['work'],
        trustLevel: TrustLevel.verifiedInPersonQr,
        relayHints: const ['https://relay.example.org'],
      ),
    ];

    dev.saveContacts(contacts);
    final loaded = dev.loadContacts();
    expect(loaded.length, 1);
    expect(loaded.first.displayName, 'Carol');
    expect(loaded.first.trustLevel, TrustLevel.verifiedInPersonQr);

    final vcard = ContactCodec.exportVcard(contacts);
    final fromVcard = ContactCodec.importVcard(vcard);
    expect(fromVcard.length, 1);
    expect(fromVcard.first.displayName, 'Carol');

    final csv = ContactCodec.exportCsv(contacts);
    final fromCsv = ContactCodec.importCsv(csv);
    expect(fromCsv.length, 1);
    expect(fromCsv.first.displayName, 'Carol');

    final gid = Uint8List.fromList(utf8.encode('draft-room'));
    expect(dev.loadDraft(groupId: gid), isNull);
    dev.saveDraft(groupId: gid, text: 'unsent message');
    expect(dev.loadDraft(groupId: gid), 'unsent message');
    dev.clearDraft(groupId: gid);
    expect(dev.loadDraft(groupId: gid), isNull);

    dev.dispose();
  });

  test(
    'hexToBytes rejects non-canonical signs, whitespace, and odd length',
    () {
      expect(() => hexToBytes('-1'), throwsA(isA<InvalidArgumentsException>()));
      expect(() => hexToBytes('+f'), throwsA(isA<InvalidArgumentsException>()));
      expect(() => hexToBytes(' f'), throwsA(isA<InvalidArgumentsException>()));
      expect(
        () => hexToBytes('abc'),
        throwsA(isA<InvalidArgumentsException>()),
      );
      expect(hexToBytes('0aFF'), Uint8List.fromList([0x0A, 0xFF]));
    },
  );

  test(
    'Defensive ceilings, DisposedException, and group-after-device disposal',
    () {
      expect(
        () => ChatDevice.openOrCreate(
          dbPath: '${tempDir.path}/bad.redb',
          masterKey: Uint8List(16),
          personaSeed: _fillKey(1),
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );
      expect(
        () => RecoveryKey.fromBase32('INVALID-RECOVERY-KEY'),
        throwsA(isA<QolException>()),
      );

      final dev = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/disposed.redb',
        masterKey: _fillKey(11),
        personaSeed: _fillKey(12),
      );
      final grp = ChatGroupHandle.create(
        device: dev,
        groupId: Uint8List.fromList(utf8.encode('room-dispose')),
      );

      // Pre-allocation ceiling checks
      expect(
        () => grp.receiveFrame(
          frame: Uint8List(ChatGroupHandle.maxWireFrameBytes + 1),
          rosterPersonaPks: const [],
        ),
        throwsA(isA<TooLargeException>()),
      );
      expect(
        () => grp.addLeaves(
          keyPackages: [Uint8List(ChatGroupHandle.maxKeyPackageBytes + 1)],
          rosterPersonaPks: const [],
        ),
        throwsA(isA<TooLargeException>()),
      );
      expect(
        () => ChatGroupHandle.joinFromWelcome(
          device: dev,
          welcomeFrame: Uint8List(ChatGroupHandle.maxWelcomeFrameBytes + 1),
        ),
        throwsA(isA<TooLargeException>()),
      );
      expect(
        () => dev.saveDraft(
          groupId: Uint8List(ChatDevice.maxGroupIdBytes + 1),
          text: 'hi',
        ),
        throwsA(isA<TooLargeException>()),
      );
      expect(
        () => dev.saveDraft(
          groupId: Uint8List.fromList([1]),
          text: 'a' * (ChatDevice.maxDraftBytes + 1),
        ),
        throwsA(isA<TooLargeException>()),
      );

      // Disposing device before group must not crash; group mutation fails with DisposedException
      dev.dispose();
      expect(() => dev.personaPk, throwsA(isA<DisposedException>()));
      expect(
        () => grp.sendChat(text: 'after device disposed'),
        throwsA(isA<DisposedException>()),
      );
      grp.dispose();
    },
  );

  test(
    'Group governance: activeLeaves, selfUpdateCommit, AppState, searchMessages, leave, removePersona, revokeDevice, rejoin',
    () {
      final aliceSeed = _fillKey(21);
      final bobSeed = _fillKey(22);
      final carolSeed = _fillKey(23);

      final alice = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/gov_alice.redb',
        masterKey: _fillKey(31),
        personaSeed: aliceSeed,
      );
      final bob = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/gov_bob.redb',
        masterKey: _fillKey(32),
        personaSeed: bobSeed,
      );
      final carol = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/gov_carol.redb',
        masterKey: _fillKey(33),
        personaSeed: carolSeed,
      );

      final roster = [alice.personaPk, bob.personaPk, carol.personaPk];
      final gid = Uint8List.fromList(utf8.encode('gov-room'));
      final aliceGroup = ChatGroupHandle.create(
        device: alice,
        groupId: gid,
        rosterPersonaPks: roster,
      );
      final added = aliceGroup.addLeaves(
        keyPackages: [bob.createKeyPackage(), carol.createKeyPackage()],
        rosterPersonaPks: roster,
      );
      final bobGroup = ChatGroupHandle.joinFromWelcome(
        device: bob,
        welcomeFrame: added.welcomeFrame,
        expectedGroupId: gid,
        rosterPersonaPks: roster,
      );
      final carolGroup = ChatGroupHandle.joinFromWelcome(
        device: carol,
        welcomeFrame: added.welcomeFrame,
        expectedGroupId: gid,
        rosterPersonaPks: roster,
      );

      expect(aliceGroup.isArchived, isFalse);
      expect(aliceGroup.activeLeaves().length, 3);

      // Self-update commit for PCS rotation
      final updateFrame = bobGroup.selfUpdateCommit(rosterPersonaPks: roster);
      aliceGroup.receiveFrame(frame: updateFrame, rosterPersonaPks: roster);
      carolGroup.receiveFrame(frame: updateFrame, rosterPersonaPks: roster);
      expect(aliceGroup.epoch, 2);

      // Signed AppArtifact delivery
      final artifact = AppArtifactSigner.sign(
        authorSeed: aliceSeed,
        groupId: gid,
        namespace: 'app.board/v1',
        payload: Uint8List.fromList(utf8.encode('{"tile":42}')),
      );
      final appMsg = aliceGroup.sendAppState(artifact: artifact);
      final appEv = bobGroup.receiveFrame(
        frame: appMsg.wireFrame,
        rosterPersonaPks: roster,
      );
      expect(appEv.first, isA<AppStateReceivedEvent>());
      expect(bobGroup.appArtifacts().length, 1);
      expect(bobGroup.appArtifacts().first.namespace, 'app.board/v1');

      // Search messages (case-insensitive, honoring edits and returning effectiveText)
      final m1 = aliceGroup.sendChat(text: 'Alpha Beta Gamma');
      bobGroup.receiveFrame(frame: m1.wireFrame, rosterPersonaPks: roster);
      final m2 = aliceGroup.sendContent(
        content: EditContent(
          targetMsgId: m1.envelope.msgId,
          newBody: 'Delta Epsilon',
        ),
        parents: [m1.envelope.msgId],
      );
      bobGroup.receiveFrame(frame: m2.wireFrame, rosterPersonaPks: roster);
      final hits = bobGroup.searchMessages(query: 'delta');
      expect(hits.length, 1);
      expect(hits.first.envelope.msgId, m1.envelope.msgId);
      expect(hits.first.effectiveText, 'Delta Epsilon');
      expect(bobGroup.searchMessages(query: 'alpha'), isEmpty);
      expect(bobGroup.searchMessages(query: 'delta', maxResults: 0), isEmpty);
      expect(
        () => bobGroup.searchMessages(
          query: 'delta',
          maxResults: ChatGroupHandle.maxSearchResults + 1,
        ),
        throwsA(isA<TooLargeException>()),
      );

      // Carol leaves -> Alice and Bob receive leave proposal, Alice commits it
      final leaveFrame = carolGroup.leaveGroup();
      aliceGroup.receiveFrame(frame: leaveFrame, rosterPersonaPks: roster);
      bobGroup.receiveFrame(frame: leaveFrame, rosterPersonaPks: roster);
      final commitLeave = aliceGroup.commitPendingProposals(
        rosterPersonaPks: roster,
      );
      bobGroup.receiveFrame(frame: commitLeave, rosterPersonaPks: roster);
      expect(aliceGroup.activeLeaves().length, 2);

      // Alice revokes Bob's device and records revocation on device
      final rev = DeviceRevocationSigner.sign(
        personaSeed: bobSeed,
        revokedDeviceMlsPk: bob.deviceMlsPk,
        revokedSeq: 1,
      );
      alice.recordRevocation(revocation: rev, rosterPersonaPks: roster);
      final revFrame = aliceGroup.revokeDevice(
        revocation: rev,
        rosterPersonaPks: roster,
      );
      expect(revFrame, isNotEmpty);
      expect(aliceGroup.activeLeaves().length, 1);
      final bobRevEvents = bobGroup.receiveFrame(
        frame: revFrame,
        rosterPersonaPks: roster,
      );
      expect(bobRevEvents.first, isA<CommitMergedEvent>());
      expect((bobRevEvents.first as CommitMergedEvent).selfRemoved, isTrue);

      // Re-add Carol and rejoinFromWelcome; older carolGroup handle must be invalidated
      final reAdded = aliceGroup.addLeaves(
        keyPackages: [carol.createKeyPackage()],
        rosterPersonaPks: [alice.personaPk, carol.personaPk],
      );
      final carolRejoined = ChatGroupHandle.rejoinFromWelcome(
        device: carol,
        welcomeFrame: reAdded.welcomeFrame,
        expectedGroupId: gid,
        rosterPersonaPks: [alice.personaPk, carol.personaPk],
      );
      expect(carolRejoined.groupId, gid);
      expect(
        () => carolGroup.sendChat(text: 'stale handle'),
        throwsA(isA<InvalidArgumentsException>()),
      );

      // Remove persona
      final rmFrame = aliceGroup.removePersona(
        targetPersonaPk: carol.personaPk,
        rosterPersonaPks: [alice.personaPk],
      );
      expect(rmFrame, isNotEmpty);
      expect(aliceGroup.activeLeaves().length, 1);

      carolRejoined.dispose();
      carolGroup.dispose();
      bobGroup.dispose();
      aliceGroup.dispose();
      carol.dispose();
      bob.dispose();
      alice.dispose();
    },
  );

  test('Incremental contacts, NotificationPrefs, and PresenceCodec', () {
    final dev = ChatDevice.openOrCreate(
      dbPath: '${tempDir.path}/qol2.redb',
      masterKey: _fillKey(41),
      personaSeed: _fillKey(42),
    );

    final pk = _fillKey(88);
    dev.upsertContact(
      ContactProfile(
        personaPk: pk,
        displayName: 'Dave',
        notes: 'Original note',
        trustLevel: TrustLevel.verifiedSafetyNumber,
      ),
    );
    dev.mergeImportedContact(
      ContactProfile(
        personaPk: pk,
        displayName: 'Dave Imported',
        notes: 'Imported note',
        trustLevel: TrustLevel.unverifiedTofu,
      ),
    );
    var contacts = dev.loadContacts();
    expect(contacts.length, 1);
    expect(contacts.first.displayName, 'Dave Imported');
    expect(contacts.first.trustLevel, TrustLevel.verifiedSafetyNumber);

    expect(dev.setContactTrustLevel(pk, TrustLevel.verifiedInPersonQr), isTrue);
    contacts = dev.loadContacts();
    expect(contacts.first.trustLevel, TrustLevel.verifiedInPersonQr);

    expect(dev.removeContact(pk), isTrue);
    expect(dev.removeContact(pk), isFalse);
    expect(dev.loadContacts(), isEmpty);

    final gid = Uint8List.fromList(utf8.encode('prefs-room'));
    final prefs = NotificationPrefs(
      globalMute: false,
      groupMutes: {bytesToHex(gid): MuteSetting.mentionsOnly},
      sendReadReceipts: true,
      sendTypingIndicators: false,
    );
    dev.saveNotificationPrefs(prefs);
    final loadedPrefs = dev.loadNotificationPrefs();
    expect(loadedPrefs.muteSetting(gid), MuteSetting.mentionsOnly);
    expect(loadedPrefs.isGroupMuted(gid), isFalse);

    const typing = TypingPresence(active: true);
    final receipt = ReadReceiptPresence(upToMsgId: _fillKey(99));
    expect(typing.shouldSend(loadedPrefs), isFalse);
    expect(receipt.shouldSend(loadedPrefs), isTrue);

    final encoded = PresenceCodec.encode(receipt);
    final decoded = PresenceCodec.decode(encoded);
    expect(decoded, isA<ReadReceiptPresence>());
    expect((decoded as ReadReceiptPresence).upToMsgId, receipt.upToMsgId);

    expect(
      () => PresenceCodec.decode(Uint8List(PresenceCodec.maxPresenceBytes + 1)),
      throwsA(isA<TooLargeException>()),
    );

    dev.dispose();
  });

  test(
    'Tampered AppArtifact signature, tampered .meshbak, and >16 MiB JSON backup round-trip',
    () {
      final seed = _fillKey(51);
      final dev = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/tamper.redb',
        masterKey: _fillKey(52),
        personaSeed: seed,
      );
      final gid = Uint8List.fromList(utf8.encode('tamper-room'));
      final grp = ChatGroupHandle.create(
        device: dev,
        groupId: gid,
        rosterPersonaPks: [dev.personaPk],
      );

      final validArtifact = AppArtifactSigner.sign(
        authorSeed: seed,
        groupId: gid,
        namespace: 'app/v1',
        payload: Uint8List.fromList([1, 2, 3]),
      );
      final badSig = Uint8List.fromList(validArtifact.signature)..[0] ^= 0xFF;
      final tamperedArtifact = AppArtifactRecord(
        groupId: validArtifact.groupId,
        namespace: validArtifact.namespace,
        authorPersona: validArtifact.authorPersona,
        payload: validArtifact.payload,
        signature: badSig,
      );
      expect(
        () => grp.sendAppState(artifact: tamperedArtifact),
        throwsA(isA<ProtocolException>()),
      );

      // Wrong author persona rejected at boundary
      final spoofedArtifact = AppArtifactRecord(
        groupId: validArtifact.groupId,
        namespace: validArtifact.namespace,
        authorPersona: _fillKey(77),
        payload: validArtifact.payload,
        signature: validArtifact.signature,
      );
      expect(
        () => grp.sendAppState(artifact: spoofedArtifact),
        throwsA(isA<AuthException>()),
      );

      // >16 MiB JSON backup round-trip (uses 65 MiB export bridge limit)
      final bigNotes = 'x' * 4000;
      final bigContacts = List.generate(
        4050,
        (i) => ContactProfile(
          personaPk: _fillKey((i % 250) + 1)
            ..[0] = i & 0xFF
            ..[1] = (i >> 8) & 0xFF,
          displayName: 'Contact $i',
          notes: bigNotes,
        ),
      );
      final bigArchive = BackupArchive(
        exportedAt: 1732800001,
        contacts: bigContacts,
      );
      final jsonLen = utf8.encode(jsonEncode(bigArchive.toJson())).length;
      expect(jsonLen, greaterThan(16 * 1024 * 1024));

      final key = RecoveryKey.generate();
      final blob = key.exportBackup(bigArchive);
      final restored = key.restoreBackup(blob);
      expect(restored.contacts.length, 4050);

      final tamperedBlob = Uint8List.fromList(blob)..[blob.length - 1] ^= 0xFF;
      expect(
        () => key.restoreBackup(tamperedBlob),
        throwsA(isA<QolException>()),
      );
      key.zeroize();

      grp.dispose();
      dev.dispose();
    },
  );

  test('File-backed anchorPath detects vault rollback', () {
    final dbPath = '${tempDir.path}/anchored.redb';
    final staleCopyPath = '${tempDir.path}/anchored_stale.redb';
    final anchorPath = '${tempDir.path}/anchored.anchor';
    final master = _fillKey(61);
    final seed = _fillKey(62);

    final dev1 = ChatDevice.openOrCreate(
      dbPath: dbPath,
      anchorPath: anchorPath,
      masterKey: master,
      personaSeed: seed,
    );
    final gid = Uint8List.fromList(utf8.encode('anchor-room'));
    final grp1 = ChatGroupHandle.create(
      device: dev1,
      groupId: gid,
      rosterPersonaPks: [dev1.personaPk],
    );
    grp1.dispose();
    dev1.dispose();

    // Save an older valid snapshot of the vault
    File(dbPath).copySync(staleCopyPath);

    // Advance the vault + monotonic anchor
    final dev2 = ChatDevice.openOrCreate(
      dbPath: dbPath,
      anchorPath: anchorPath,
      masterKey: master,
      personaSeed: seed,
    );
    final grp2 = ChatGroupHandle.load(device: dev2, groupId: gid);
    grp2.sendChat(text: 'advancing commit_seq');
    grp2.dispose();
    dev2.dispose();

    // Restore the older vault snapshot and reopen against the advanced anchor
    File(staleCopyPath).copySync(dbPath);
    expect(
      () => ChatDevice.openOrCreate(
        dbPath: dbPath,
        anchorPath: anchorPath,
        masterKey: master,
        personaSeed: seed,
      ),
      throwsA(
        isA<MeshChatException>().having(
          (e) => e.message,
          'message',
          contains('rollback detected'),
        ),
      ),
    );
  });

  test(
    'Lazy blob encode, inspect, BlobContent delivery, VaultChunkStore pull/resume, and tamper rejection',
    () {
      final alice = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/blob_alice.redb',
        masterKey: _fillKey(71),
        personaSeed: _fillKey(72),
      );
      final bob = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/blob_bob.redb',
        masterKey: _fillKey(73),
        personaSeed: _fillKey(74),
      );

      final roster = [alice.personaPk, bob.personaPk];
      final gid = Uint8List.fromList(utf8.encode('blob-room'));
      final aliceGroup = ChatGroupHandle.create(
        device: alice,
        groupId: gid,
        rosterPersonaPks: roster,
      );
      final added = aliceGroup.addLeaves(
        keyPackages: [bob.createKeyPackage()],
        rosterPersonaPks: roster,
      );
      final bobGroup = ChatGroupHandle.joinFromWelcome(
        device: bob,
        welcomeFrame: added.welcomeFrame,
        expectedGroupId: gid,
        rosterPersonaPks: roster,
      );

      // 100 KiB payload -> 7 chunks
      final plaintext = Uint8List.fromList(
        List.generate(100 * 1024, (i) => (i * 31 + 7) & 0xFF),
      );
      final encoded = BlobEncoder.encodeBytes(
        plaintext: plaintext,
        mimeType: 'application/octet-stream',
      );
      final meta = BlobEncoder.inspectPointer(encoded.pointerCbor);
      expect(meta.mimeType, 'application/octet-stream');
      expect(meta.totalPlaintextBytes, plaintext.length);
      expect(meta.totalChunks, greaterThanOrEqualTo(6));

      // Send BlobContent through the encrypted MLS group
      final sent = aliceGroup.sendContent(
        content: BlobContent(
          pointerCbor: encoded.pointerCbor,
          caption: 'attachment.bin',
        ),
      );
      final events = bobGroup.receiveFrame(
        frame: sent.wireFrame,
        rosterPersonaPks: roster,
      );
      final recvEnv = (events.first as ChatMessageReceivedEvent).envelope;
      expect(recvEnv.content, isA<BlobContent>());
      final recvPtr = (recvEnv.content! as BlobContent).pointerCbor;

      // Pull first 2 chunks into VaultChunkStore, save checkpoint, dispose, resume, and finish
      final chunkDir = '${tempDir.path}/bob_chunks';
      final puller1 = BlobPuller.start(
        pointerCbor: recvPtr,
        device: bob,
        chunkDir: chunkDir,
      );
      final firstReqs = puller1.nextRequests(maxBatch: 2, maxChunksPerRange: 1);
      expect(firstReqs.length, 2);

      // Tampered Bao range must be rejected
      final validBao0 = BlobEncoder.serveRange(
        ciphertext: encoded.ciphertext,
        blobHash: meta.blobHash,
        totalPlaintextBytes: meta.totalPlaintextBytes,
        startChunk: firstReqs.first.startChunk,
        chunkCount: firstReqs.first.chunkCount,
      );
      final badBao = Uint8List.fromList(validBao0)..[0] ^= 0xFF;
      expect(
        () => puller1.ingestRange(
          startChunk: firstReqs.first.startChunk,
          chunkCount: firstReqs.first.chunkCount,
          baoBytes: badBao,
        ),
        throwsA(isA<ProtocolException>()),
      );

      for (final req in firstReqs) {
        final bao = BlobEncoder.serveRange(
          ciphertext: encoded.ciphertext,
          blobHash: meta.blobHash,
          totalPlaintextBytes: meta.totalPlaintextBytes,
          startChunk: req.startChunk,
          chunkCount: req.chunkCount,
        );
        puller1.ingestRange(
          startChunk: req.startChunk,
          chunkCount: req.chunkCount,
          baoBytes: bao,
        );
      }
      expect(puller1.receivedChunks, 2);
      expect(puller1.isComplete, isFalse);

      final checkpoint = puller1.saveProgress();
      puller1.dispose();

      // Corrupted checkpoint must be rejected
      final badCheckpoint = Uint8List.fromList(checkpoint)..[0] ^= 0xFF;
      expect(
        () => BlobPuller.resume(
          pointerCbor: recvPtr,
          checkpoint: badCheckpoint,
          device: bob,
          chunkDir: chunkDir,
        ),
        throwsA(isA<ProtocolException>()),
      );

      final puller2 = BlobPuller.resume(
        pointerCbor: recvPtr,
        checkpoint: checkpoint,
        device: bob,
        chunkDir: chunkDir,
      );
      expect(puller2.receivedChunks, 2);
      while (!puller2.isComplete) {
        final reqs = puller2.nextRequests(maxBatch: 4, maxChunksPerRange: 2);
        for (final req in reqs) {
          final bao = BlobEncoder.serveRange(
            ciphertext: encoded.ciphertext,
            blobHash: meta.blobHash,
            totalPlaintextBytes: meta.totalPlaintextBytes,
            startChunk: req.startChunk,
            chunkCount: req.chunkCount,
          );
          puller2.ingestRange(
            startChunk: req.startChunk,
            chunkCount: req.chunkCount,
            baoBytes: bao,
          );
        }
      }
      expect(puller2.finish(), plaintext);
      puller2.dispose();

      // Two simultaneously live BlobPullers sharing the same chunkDir
      final ptA = Uint8List.fromList(List.generate(32 * 1024, (i) => i & 0xFF));
      final ptB = Uint8List.fromList(
        List.generate(32 * 1024, (i) => (i ^ 0x5A) & 0xFF),
      );
      final encA = BlobEncoder.encodeBytes(
        plaintext: ptA,
        mimeType: 'application/octet-stream',
      );
      final encB = BlobEncoder.encodeBytes(
        plaintext: ptB,
        mimeType: 'application/octet-stream',
      );
      final metaA = BlobEncoder.inspectPointer(encA.pointerCbor);
      final metaB = BlobEncoder.inspectPointer(encB.pointerCbor);
      final liveA = BlobPuller.start(
        pointerCbor: encA.pointerCbor,
        device: bob,
        chunkDir: chunkDir,
      );
      final liveB = BlobPuller.start(
        pointerCbor: encB.pointerCbor,
        device: bob,
        chunkDir: chunkDir,
      );
      final baoA = BlobEncoder.serveRange(
        ciphertext: encA.ciphertext,
        blobHash: metaA.blobHash,
        totalPlaintextBytes: metaA.totalPlaintextBytes,
        startChunk: 0,
        chunkCount: liveA.totalChunks,
      );
      final baoB = BlobEncoder.serveRange(
        ciphertext: encB.ciphertext,
        blobHash: metaB.blobHash,
        totalPlaintextBytes: metaB.totalPlaintextBytes,
        startChunk: 0,
        chunkCount: liveB.totalChunks,
      );
      liveA.ingestRange(
        startChunk: 0,
        chunkCount: liveA.totalChunks,
        baoBytes: baoA,
      );
      liveB.ingestRange(
        startChunk: 0,
        chunkCount: liveB.totalChunks,
        baoBytes: baoB,
      );
      expect(liveA.finish(), ptA);
      expect(liveB.finish(), ptB);
      liveA.dispose();
      liveB.dispose();

      // In-memory BlobPuller also works cleanly + argument bounds checks
      final memPuller = BlobPuller.start(pointerCbor: recvPtr);
      expect(
        () => memPuller.nextRequests(maxBatch: 1, maxChunksPerRange: 0),
        throwsA(isA<InvalidArgumentsException>()),
      );
      expect(
        () => memPuller.nextRequests(maxBatch: 1, maxChunksPerRange: 65),
        throwsA(isA<TooLargeException>()),
      );
      expect(
        () => memPuller.ingestRange(
          startChunk: -1,
          chunkCount: 1,
          baoBytes: Uint8List(1),
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );
      expect(
        () => memPuller.ingestRange(
          startChunk: 0,
          chunkCount: 0,
          baoBytes: Uint8List(1),
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );
      expect(
        () => BlobEncoder.serveRange(
          ciphertext: encoded.ciphertext,
          blobHash: meta.blobHash,
          totalPlaintextBytes: meta.totalPlaintextBytes,
          startChunk: -1,
          chunkCount: 1,
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );
      expect(
        () => BlobEncoder.serveRange(
          ciphertext: encoded.ciphertext,
          blobHash: meta.blobHash,
          totalPlaintextBytes: meta.totalPlaintextBytes,
          startChunk: 0,
          chunkCount: 0,
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );
      final memBao = BlobEncoder.serveRange(
        ciphertext: encoded.ciphertext,
        blobHash: meta.blobHash,
        totalPlaintextBytes: meta.totalPlaintextBytes,
        startChunk: 0,
        chunkCount: memPuller.totalChunks,
      );
      memPuller.ingestRange(
        startChunk: 0,
        chunkCount: memPuller.totalChunks,
        baoBytes: memBao,
      );
      expect(memPuller.finish(), plaintext);
      memPuller.dispose();

      // Pre-allocation ceiling checks
      expect(
        () => BlobEncoder.encodeBytes(
          plaintext: Uint8List(0),
          mimeType: 'a' * 129,
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );
      expect(
        () => BlobPuller.start(pointerCbor: Uint8List(513)),
        throwsA(isA<TooLargeException>()),
      );

      bobGroup.dispose();
      aliceGroup.dispose();
      bob.dispose();
      alice.dispose();
    },
  );
}
