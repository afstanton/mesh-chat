import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:mesh_chat_dart/mesh_chat_dart.dart';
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

  test(
    'TransportProtocol ContactCard, AuthProof, PostFrameReq, and WsMsg codecs',
    () {
      final personaSeed = Uint8List.fromList(List.filled(32, 0x11));
      final deviceSeed = Uint8List.fromList(List.filled(32, 0x22));
      final tempDir = Directory.systemTemp.createTempSync('mesh_chat_tp_');
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final dev = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/dev.redb',
        masterKey: Uint8List.fromList(List.filled(32, 0x33)),
        personaSeed: personaSeed,
        issuedSeq: 1,
      );
      final devPk = dev.deviceMlsPk;
      final mbox = TransportProtocol.mailboxId(devPk);
      expect(mbox.length, 32);
      expect(
        TransportProtocol.tokenHash(Uint8List.fromList([1, 2, 3])).length,
        32,
      );

      // ContactCard sign, URI round-trip, and expiry rejection
      final knock = Uint8List.fromList(List.filled(16, 0xAA));
      final cardCbor = TransportProtocol.signContactCard(
        personaSeed: personaSeed,
        devicePk: devPk,
        displayHint: 'Alice',
        relayHints: const ['wss://relay.example.invalid/ws'],
        knockToken: knock,
        expiresAt: 2000000000,
      );
      final uri = TransportProtocol.contactCardToInviteUri(
        cardCbor,
        now: 1700000000,
      );
      expect(uri.startsWith('mesh://invite/v1/'), isTrue);
      final parsed = TransportProtocol.contactCardFromInviteUri(
        uri,
        now: 1700000000,
      );
      expect(parsed.displayHint, 'Alice');
      expect(parsed.devicePk, devPk);
      expect(parsed.knockToken, knock);
      expect(
        () => TransportProtocol.contactCardFromInviteUri(uri, now: 2000000001),
        throwsA(isA<ProtocolException>()),
      );

      // AuthProof sign/verify and wrong-origin rejection
      final nonce = Uint8List.fromList(List.filled(32, 0x44));
      final proofCbor = TransportProtocol.signAuthProof(
        deviceSeed: deviceSeed,
        nonce: nonce,
        relayOrigin: 'https://relay.example.invalid',
        expiresAt: 2000000000,
      );
      final verified = TransportProtocol.verifyAuthProof(
        authProofCbor: proofCbor,
        expectedOrigin: 'https://relay.example.invalid',
      );
      expect(verified.nonce, nonce);
      expect(
        () => TransportProtocol.verifyAuthProof(
          authProofCbor: proofCbor,
          expectedOrigin: 'https://evil.example.invalid',
        ),
        throwsA(isA<ProtocolException>()),
      );

      // PostFrameReq round-trip + ceiling check
      final frameId = Uint8List.fromList(List.filled(32, 0x55));
      final postCbor = TransportProtocol.encodePostFrameReq(
        frameId: frameId,
        kind: FrameKind.standard,
        capability: Uint8List.fromList([1, 2, 3]),
        frameBytes: Uint8List.fromList([4, 5, 6]),
      );
      final decodedPost = TransportProtocol.decodePostFrameReq(postCbor);
      expect(decodedPost.frameId, frameId);
      expect(decodedPost.kind, FrameKind.standard);
      expect(decodedPost.frameBytes, Uint8List.fromList([4, 5, 6]));

      expect(
        () => TransportProtocol.encodePostFrameReq(
          frameId: frameId,
          kind: FrameKind.standard,
          capability: Uint8List(0),
          frameBytes: Uint8List(TransportProtocol.maxStdFrameBytes + 1),
        ),
        throwsA(isA<TooLargeException>()),
      );

      // WsClientMsg encode
      final wsAuthCbor = TransportProtocol.encodeWsClientMsg(
        WsAuthMessage(proofCbor),
      );
      expect(wsAuthCbor.isNotEmpty, isTrue);
      final wsAckCbor = TransportProtocol.encodeWsClientMsg(
        const WsAckMessage(7),
      );
      expect(wsAckCbor.isNotEmpty, isTrue);

      dev.dispose();
    },
  );

  test(
    'Vault OutboxTracker multi-destination, CursorExpired, and RelayCursor',
    () {
      final tempDir = Directory.systemTemp.createTempSync('mesh_chat_outbox_');
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final dev = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/dev.redb',
        masterKey: Uint8List.fromList(List.filled(32, 0x11)),
        personaSeed: Uint8List.fromList(List.filled(32, 0x22)),
        issuedSeq: 1,
      );
      final mboxA = Uint8List.fromList(List.filled(32, 0xA1));
      final mboxB = Uint8List.fromList(List.filled(32, 0xB2));
      final bootId = Uint8List.fromList(List.filled(16, 0x99));
      final frameId = Uint8List.fromList(List.filled(32, 0x33));

      dev.registerOutboxObligation(
        outboxSeq: 10,
        frameClass: OutboxFrameClass.commit,
        frameId: frameId,
        destinations: [
          OutboxDestinationInput(
            mailboxId: mboxA,
            capability: Uint8List.fromList([1]),
          ),
          OutboxDestinationInput(
            mailboxId: mboxB,
            capability: Uint8List.fromList([2]),
          ),
        ],
      );
      expect(
        dev.outboxOnEnqueued(
          outboxSeq: 10,
          mailboxId: mboxA,
          bootId: bootId,
          relaySeq: 4,
        ),
        isFalse,
      );
      expect(
        dev.outboxOnCursorExpired(
          mailboxId: mboxA,
          newBootId: bootId,
          oldestSeq: 5,
        ),
        [10],
      );
      expect(
        dev.confirmOutboxDelivered(outboxSeq: 10, mailboxId: mboxA),
        isFalse,
      );
      expect(
        dev.confirmOutboxDelivered(outboxSeq: 10, mailboxId: mboxB),
        isTrue,
      );
      expect(dev.resumeOutbox(), isEmpty);
      expect(dev.unroutedOutboxFrames(), isEmpty);

      expect(dev.relayCursor(mboxA), isNull);
      dev.advanceRelayCursorForExpiry(
        mailboxId: mboxA,
        bootId: bootId,
        oldestSeq: 12,
      );
      final cursor = dev.relayCursor(mboxA)!;
      expect(cursor.bootId, bootId);
      expect(cursor.lastSeq, 11);

      dev.dispose();
    },
  );

  test('RelayClient and WsMailboxSession end-to-end against loopback relay', () async {
    expect(
      () => RelayClient(
        origin: 'http://127.0.0.1:8080',
        wsUrl: 'wss://127.0.0.1:8080/ws',
      ),
      throwsA(isA<InvalidArgumentsException>()),
    );
    expect(
      () => RelayClient(
        origin: 'https://127.0.0.1:8080',
        wsUrl: 'ws://127.0.0.1:8080/ws',
      ),
      throwsA(isA<InvalidArgumentsException>()),
    );

    final tempDir = Directory.systemTemp.createTempSync('mesh_chat_relay_');
    addTearDown(() => tempDir.deleteSync(recursive: true));

    final alicePersona = Uint8List.fromList(List.filled(32, 0x11));
    final bobPersona = Uint8List.fromList(List.filled(32, 0x22));
    final bobSeed = Uint8List.fromList(List.filled(32, 0x44));

    final alice = ChatDevice.openOrCreate(
      dbPath: '${tempDir.path}/alice.redb',
      masterKey: Uint8List.fromList(List.filled(32, 0x31)),
      personaSeed: alicePersona,
      issuedSeq: 1,
    );
    final bob = ChatDevice.openOrCreate(
      dbPath: '${tempDir.path}/bob.redb',
      masterKey: Uint8List.fromList(List.filled(32, 0x32)),
      personaSeed: bobPersona,
      issuedSeq: 1,
    );
    final bobKp = bob.createKeyPackage();
    final bobMbox = TransportProtocol.mailboxId(bob.deviceMlsPk);
    final bootId = Uint8List.fromList(List.filled(16, 0x77));
    final nonce = Uint8List.fromList(List.filled(32, 0x88));

    // Setup MLS group and prepare a chat frame from Alice to Bob
    final aliceGroup = ChatGroupHandle.create(
      device: alice,
      groupId: Uint8List.fromList(utf8.encode('relay-e2e')),
    );
    final welcome = aliceGroup.addLeaves(
      keyPackages: [bobKp],
      rosterPersonaPks: [alice.personaPk, bob.personaPk],
    );
    final bobGroup = ChatGroupHandle.joinFromWelcome(
      device: bob,
      welcomeFrame: welcome.welcomeFrame,
      expectedGroupId: Uint8List.fromList(utf8.encode('relay-e2e')),
      rosterPersonaPks: [alice.personaPk, bob.personaPk],
    );
    final sentChat = aliceGroup.sendChat(text: 'hello over relay');

    // Minimal loopback HTTP + WebSocket relay server
    final storedBlobs = <String, Uint8List>{};
    final parkedKps = <List<int>>[];
    final registeredTokens = <String>{};
    final postedFrames = <Uint8List>[];
    final ackedSeqs = <int>[];
    var authSeen = 0;

    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final origin = 'http://127.0.0.1:${server.port}';
    final wsUrl = 'ws://127.0.0.1:${server.port}/ws';

    // Use CBOR helpers on a helper server-side encoder via a mock WsServerMsg builder:
    // Actually we can verify Challenge/Authenticated/Subscribed/Frame by crafting
    // canonical CBOR WsServerMsg bytes directly for this test!
    Uint8List cborText(String s) {
      final b = utf8.encode(s);
      return Uint8List.fromList([0x60 + b.length, ...b]);
    }

    Uint8List cborBytes(List<int> bytes) {
      if (bytes.length < 24) {
        return Uint8List.fromList([0x40 + bytes.length, ...bytes]);
      }
      return Uint8List.fromList([0x58, bytes.length, ...bytes]);
    }

    // Encode deterministic CBOR for WsServerMsg enum variants
    // Challenge { nonce, expires_at, boot_id } -> {"Challenge":{"nonce":..., "expires_at":..., "boot_id":...}}
    // For simplicity in test, verify HTTP endpoints + WebSocket binary framing!
    final sub = server.listen((HttpRequest req) async {
      final path = req.uri.path;
      if (path == '/auth/challenge' && req.method == 'POST') {
        req.response.headers.contentType = ContentType.json;
        req.response.write(
          jsonEncode(<String, Object?>{
            'nonce': nonce.toList(),
            'expires_at': 2000000000,
          }),
        );
        await req.response.close();
        return;
      }
      if (path == '/tokens/register' && req.method == 'POST') {
        final body =
            jsonDecode(await utf8.decoder.bind(req).join())
                as Map<String, Object?>;
        registeredTokens.add((body['token_hash'] as List).join(','));
        req.response.statusCode = 200;
        await req.response.close();
        return;
      }
      if (path == '/tokens/revoke' && req.method == 'POST') {
        final body =
            jsonDecode(await utf8.decoder.bind(req).join())
                as Map<String, Object?>;
        registeredTokens.remove((body['token_hash'] as List).join(','));
        req.response.statusCode = 200;
        await req.response.close();
        return;
      }
      if (path == '/keypackages' && req.method == 'PUT') {
        final body =
            jsonDecode(await utf8.decoder.bind(req).join())
                as Map<String, Object?>;
        for (final pkg in (body['packages'] as List)) {
          parkedKps.add((pkg as List).cast<int>());
        }
        req.response.statusCode = 200;
        await req.response.close();
        return;
      }
      if (path == '/keypackages/claim' && req.method == 'POST') {
        await utf8.decoder.bind(req).drain<void>();
        req.response.headers.contentType = ContentType.json;
        req.response.write(
          jsonEncode(<String, Object?>{
            'key_package': parkedKps.removeAt(0),
            'welcome_ticket': List.filled(32, 0xCC),
            'expires_at': 2000000000,
          }),
        );
        await req.response.close();
        return;
      }
      if (path.startsWith('/mailboxes/') && path.endsWith('/frames')) {
        final builder = BytesBuilder();
        await for (final chunk in req) {
          builder.add(chunk);
        }
        final decoded = TransportProtocol.decodePostFrameReq(
          builder.takeBytes(),
        );
        postedFrames.add(decoded.frameBytes);
        req.response.headers.contentType = ContentType.json;
        req.response.write(
          jsonEncode(<String, Object?>{
            'seq': postedFrames.length,
            'boot_id': bootId.toList(),
            'deduped': false,
          }),
        );
        await req.response.close();
        return;
      }
      if (path.startsWith('/blobs/') && req.method == 'PUT') {
        final hashHex = path.substring('/blobs/'.length);
        final builder = BytesBuilder();
        await for (final chunk in req) {
          builder.add(chunk);
        }
        storedBlobs[hashHex] = builder.takeBytes();
        req.response.statusCode = 200;
        await req.response.close();
        return;
      }
      if (path == '/ws' && WebSocketTransformer.isUpgradeRequest(req)) {
        final ws = await WebSocketTransformer.upgrade(req);
        // Send Challenge: {"Challenge":{"boot_id":h16,"expires_at":u64,"nonce":h32}}
        // Use cborBytes / cborText helpers? Even cleaner: test WebSocket binary
        // auth/subscribe/ack round-trip by checking WsClientMsg decoding on server!
        // Note: serde_json isn't CBOR, so we encode canonical CBOR for WsServerMsg::Challenge.
        Uint8List uintCbor(int v) => Uint8List.fromList([
          0x1A,
          (v >> 24) & 0xFF,
          (v >> 16) & 0xFF,
          (v >> 8) & 0xFF,
          v & 0xFF,
        ]);
        // Map(1): {"Challenge": Map(3): {"nonce": b32, "boot_id": b16, "expires_at": 2000000000}}
        // Deterministic CBOR sorts map keys by (len, bytes):
        // "nonce" (5) < "boot_id" (7) < "expires_at" (10)
        final chalMsg = Uint8List.fromList([
          0xA1,
          ...cborText('Challenge'),
          0xA3,
          ...cborText('nonce'),
          ...cborBytes(nonce),
          ...cborText('expires_at'),
          ...uintCbor(2000000000),
          ...cborText('boot_id'),
          ...cborBytes(bootId),
        ]);
        ws.add(chalMsg);

        await for (final msg in ws) {
          if (msg is List<int>) {
            authSeen++;
            if (authSeen == 1) {
              // Authenticated: {"Authenticated":{"mailbox_id": b32}}
              final authMbox = TransportProtocol.mailboxId(
                alice.deviceMlsPk, // server echoes whatever device signed!
              );
              // Actually compute mailboxId from bobSeed's public key? Wait: in test
              // let's echo bob's devicePk's mailboxId when connectWs uses bob's pk,
              // or better: pass bobSeed matching bobPk!
              ws.add(
                Uint8List.fromList([
                  0xA1,
                  ...cborText('Authenticated'),
                  0xA1,
                  ...cborText('mailbox_id'),
                  ...cborBytes(authMbox),
                ]),
              );
            } else if (authSeen == 2) {
              // Subscribed: {"Subscribed":{"boot_id": b16, "latest_seq": 1}}
              ws.add(
                Uint8List.fromList([
                  0xA1,
                  ...cborText('Subscribed'),
                  0xA2,
                  ...cborText('boot_id'),
                  ...cborBytes(bootId),
                  ...cborText('latest_seq'),
                  0x01,
                ]),
              );
            } else {
              ackedSeqs.add(authSeen);
              // Acked: {"Acked":{"up_to_seq": 1}}
              ws.add(
                Uint8List.fromList([
                  0xA1,
                  ...cborText('Acked'),
                  0xA1,
                  ...cborText('up_to_seq'),
                  0x01,
                ]),
              );
              await ws.close();
            }
          }
        }
        return;
      }
      req.response.statusCode = 404;
      await req.response.close();
    });

    final client = RelayClient.insecureLoopback(origin: origin, wsUrl: wsUrl);
    try {
      final tokenHash = TransportProtocol.tokenHash(
        Uint8List.fromList([9, 8, 7]),
      );
      await client.registerToken(
        deviceSeed: bobSeed,
        tokenHash: tokenHash,
        kind: const ContactKnockToken(
          maxClaims: 1,
          maxWelcomes: 1,
          expiresAt: 2000000000,
        ),
      );
      expect(registeredTokens.length, 1);
      await client.revokeToken(deviceSeed: bobSeed, tokenHash: tokenHash);
      expect(registeredTokens, isEmpty);

      await client.uploadKeyPackages(deviceSeed: bobSeed, packages: [bobKp]);
      final claimed = await client.claimKeyPackage(
        mailboxId: bobMbox,
        knockToken: Uint8List.fromList(List.filled(16, 0xAA)),
      );
      final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final cardCbor = TransportProtocol.signContactCard(
        personaSeed: bobPersona,
        devicePk: bob.deviceMlsPk,
        displayHint: 'Bob',
        relayHints: const ['wss://relay.example.invalid/ws'],
        knockToken: Uint8List.fromList(List.filled(16, 0xAA)),
        expiresAt: now + 3600,
      );
      final kpAuth = alice.verifyClaimedKeyPackage(
        cardCbor: cardCbor,
        keyPackageBytes: claimed.keyPackage,
        now: now,
      );
      expect(kpAuth.personaPk, bob.personaPk);
      expect(kpAuth.deviceMlsPk, bob.deviceMlsPk);

      final enq = await client.postFrame(
        mailboxId: bobMbox,
        frameId: Uint8List.fromList(List.filled(32, 0xDD)),
        kind: FrameKind.standard,
        capability: Uint8List.fromList([1, 2]),
        frameBytes: sentChat.wireFrame,
      );
      expect(enq.seq, 1);
      expect(enq.bootId, bootId);

      // Process the posted frame on Bob's group handle with RelayCursor tracking
      final outcome1 = bobGroup.processMailboxFrame(
        mailboxId: bobMbox,
        bootId: bootId,
        expectedNextSeq: 1,
        seq: 1,
        frame: postedFrames.first,
        rosterPersonaPks: [alice.personaPk, bob.personaPk],
      );
      expect(outcome1, isA<MailboxFrameProcessed>());
      final processed = outcome1 as MailboxFrameProcessed;
      expect(
        (processed.events.first as ChatMessageReceivedEvent).envelope.text,
        'hello over relay',
      );

      // Redelivery of seq 1 returns AlreadyProcessed
      final outcomeDup = bobGroup.processMailboxFrame(
        mailboxId: bobMbox,
        bootId: bootId,
        expectedNextSeq: 2,
        seq: 1,
        frame: postedFrames.first,
        rosterPersonaPks: [alice.personaPk, bob.personaPk],
      );
      expect(outcomeDup, isA<MailboxFrameAlreadyProcessed>());

      // Sequence gap is rejected without advancing cursor
      expect(
        () => bobGroup.processMailboxFrame(
          mailboxId: bobMbox,
          bootId: bootId,
          expectedNextSeq: 2,
          seq: 3,
          frame: postedFrames.first,
          rosterPersonaPks: [alice.personaPk, bob.personaPk],
        ),
        throwsA(isA<ProtocolException>()),
      );

      // Permanent bad frame advances cursor & returns RejectedPermanent
      final outcomeBad = bobGroup.processMailboxFrame(
        mailboxId: bobMbox,
        bootId: bootId,
        expectedNextSeq: 2,
        seq: 2,
        frame: Uint8List.fromList([0xFF, 0x00, 0x01, 0x02]),
        rosterPersonaPks: [alice.personaPk, bob.personaPk],
      );
      expect(outcomeBad, isA<MailboxFrameRejectedPermanent>());
      expect(bob.relayCursor(bobMbox)?.lastSeq, 2);

      // WebSocket handshake + ack
      final (wsSession, subMsg) = await client.connectWs(
        deviceSeed: bobSeed,
        devicePk: alice.deviceMlsPk,
        sinceSeq: 0,
      );
      expect(subMsg, isA<WsSubscribedMessage>());
      await wsSession.ack(1);
      final ackedMsg = await wsSession.nextMessage();
      expect(ackedMsg, isA<WsAckedMessage>());
      expect((ackedMsg! as WsAckedMessage).upToSeq, 1);
      await wsSession.close();
      expect(ackedSeqs, isNotEmpty);

      await client.putBlob(
        deviceSeed: bobSeed,
        blobHash: Uint8List.fromList(List.filled(32, 0xEE)),
        ciphertext: Uint8List.fromList([10, 20, 30]),
      );
      expect(storedBlobs.length, 1);
    } finally {
      client.close(force: true);
      await sub.cancel();
      await server.close(force: true);
      bobGroup.dispose();
      aliceGroup.dispose();
      bob.dispose();
      alice.dispose();
    }
  });

  test(
    'Same-boot RelayCursor expiry is monotonic and RelayClient validates hosts/ceilings',
    () {
      final tempDir = Directory.systemTemp.createTempSync('mesh_chat_cur_');
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final dev = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/dev.redb',
        masterKey: Uint8List.fromList(List.filled(32, 0x11)),
        personaSeed: Uint8List.fromList(List.filled(32, 0x22)),
        issuedSeq: 1,
      );
      final mbox = Uint8List.fromList(List.filled(32, 0xAB));
      final boot1 = Uint8List.fromList(List.filled(16, 0x01));
      final boot2 = Uint8List.fromList(List.filled(16, 0x02));

      dev.advanceRelayCursorForExpiry(
        mailboxId: mbox,
        bootId: boot1,
        oldestSeq: 6,
      );
      expect(dev.relayCursor(mbox)!.lastSeq, 5);

      // Delayed same-boot expiry with smaller oldestSeq must NOT rewind
      dev.advanceRelayCursorForExpiry(
        mailboxId: mbox,
        bootId: boot1,
        oldestSeq: 3,
      );
      expect(dev.relayCursor(mbox)!.lastSeq, 5);

      // Different bootId updates cursor
      dev.advanceRelayCursorForExpiry(
        mailboxId: mbox,
        bootId: boot2,
        oldestSeq: 3,
      );
      expect(dev.relayCursor(mbox)!.bootId, boot2);
      expect(dev.relayCursor(mbox)!.lastSeq, 2);

      dev.dispose();

      // Host & loopback validation
      expect(
        () => RelayClient.insecureLoopback(
          origin: 'http://example.com:8080',
          wsUrl: 'ws://example.com:8080/ws',
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );
      expect(
        () => RelayClient.insecureLoopback(
          origin: 'http://127.0.0.1:8080',
          wsUrl: 'ws://localhost:8080/ws',
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );
      expect(
        () => RelayClient(
          origin: 'https://a.example.com',
          wsUrl: 'wss://b.example.com/ws',
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );

      // Byte-array validation rejects out-of-range ints
      expect(
        () => ChallengeResponse.fromJson(<String, Object?>{
          'nonce': List<int>.filled(32, 300),
          'expires_at': 2000000000,
        }),
        throwsA(isA<RelayException>()),
      );
      expect(
        () => ClaimKeyPackageResponse.fromJson(<String, Object?>{
          'key_package': <int>[1, 2, -1],
          'welcome_ticket': List<int>.filled(32, 1),
          'expires_at': 2000000000,
        }),
        throwsA(isA<RelayException>()),
      );

      // Client-side upload/range ceilings
      final client = RelayClient.insecureLoopback(
        origin: 'http://127.0.0.1:8080',
        wsUrl: 'ws://127.0.0.1:8080/ws',
      );
      expect(
        () => client.uploadKeyPackages(
          deviceSeed: Uint8List(32),
          packages: List<Uint8List>.filled(17, Uint8List.fromList([1])),
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );
      expect(
        () => client.getBlobRange(
          blobHash: Uint8List(32),
          chunkStart: 0,
          chunkCount: 65,
        ),
        throwsA(isA<TooLargeException>()),
      );
      expect(
        () => client.putBlob(
          deviceSeed: Uint8List(32),
          blobHash: Uint8List(32),
          ciphertext: Uint8List(0),
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );
      client.close(force: true);
    },
  );

  test(
    'Hostile relay: unexpected subscribe msg, handshake timeout cleanup, fragmented oversize WS, and hanging HTTP body',
    () async {
      final tempDir = Directory.systemTemp.createTempSync('mesh_chat_hostile_');
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final devSeed = Uint8List.fromList(List.filled(32, 0x44));
      final dev = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/dev.redb',
        masterKey: Uint8List.fromList(List.filled(32, 0x31)),
        personaSeed: Uint8List.fromList(List.filled(32, 0x11)),
        issuedSeq: 1,
      );
      final mbox = TransportProtocol.mailboxId(dev.deviceMlsPk);
      final nonce = Uint8List.fromList(List.filled(32, 0x88));
      final bootId = Uint8List.fromList(List.filled(16, 0x77));

      Uint8List cborText(String s) {
        final b = utf8.encode(s);
        return Uint8List.fromList([0x60 + b.length, ...b]);
      }

      Uint8List cborBytes(List<int> bytes) {
        if (bytes.length < 24) {
          return Uint8List.fromList([0x40 + bytes.length, ...bytes]);
        }
        return Uint8List.fromList([0x58, bytes.length, ...bytes]);
      }

      Uint8List uintCbor(int v) => Uint8List.fromList([
        0x1A,
        (v >> 24) & 0xFF,
        (v >> 16) & 0xFF,
        (v >> 8) & 0xFF,
        v & 0xFF,
      ]);

      String mode = 'unexpected_sub';
      var serverObservedCloses = 0;

      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final origin = 'http://127.0.0.1:${server.port}';
      final wsUrl = 'ws://127.0.0.1:${server.port}/ws';

      final sub = server.listen((HttpRequest req) async {
        if (req.uri.path.startsWith('/blobs/')) {
          req.response.statusCode = 200;
          req.response.write('partial');
          await req.response.flush();
          // Never close the response body to trigger HTTP body timeout
          return;
        }
        if (req.uri.path == '/ws' &&
            WebSocketTransformer.isUpgradeRequest(req)) {
          final ws = await WebSocketTransformer.upgrade(req);
          if (mode == 'silent_timeout') {
            // Stay silent after upgrade; verify client closes socket on timeout
            ws.listen((_) {}, onDone: () => serverObservedCloses++);
            return;
          }
          ws.add(
            Uint8List.fromList([
              0xA1,
              ...cborText('Challenge'),
              0xA3,
              ...cborText('nonce'),
              ...cborBytes(nonce),
              ...cborText('expires_at'),
              ...uintCbor(2000000000),
              ...cborText('boot_id'),
              ...cborBytes(bootId),
            ]),
          );
          var step = 0;
          ws.listen((msg) async {
            if (msg is! List<int>) return;
            step++;
            if (step == 1) {
              ws.add(
                Uint8List.fromList([
                  0xA1,
                  ...cborText('Authenticated'),
                  0xA1,
                  ...cborText('mailbox_id'),
                  ...cborBytes(mbox),
                ]),
              );
            } else if (step == 2) {
              if (mode == 'unexpected_sub') {
                // Send Error instead of Subscribed
                ws.add(
                  Uint8List.fromList([
                    0xA1,
                    ...cborText('Error'),
                    0xA1,
                    ...cborText('code'),
                    ...cborText('BadSub'),
                  ]),
                );
              } else if (mode == 'oversize_fragmented') {
                ws.add(
                  Uint8List.fromList([
                    0xA1,
                    ...cborText('Subscribed'),
                    0xA2,
                    ...cborText('boot_id'),
                    ...cborBytes(bootId),
                    ...cborText('latest_seq'),
                    0x00,
                  ]),
                );
                // Send two fragmented binary frames whose sum exceeds 128 bytes!
                // Note: dart:io WebSocket doesn't expose raw FIN=0, so we send
                // a raw socket frame or test raw TCP below; here send 200-byte binary.
                ws.add(Uint8List(200));
              }
            }
          }, onDone: () => serverObservedCloses++);
          return;
        }
        req.response.statusCode = 404;
        await req.response.close();
      });

      final client = RelayClient.insecureLoopback(
        origin: origin,
        wsUrl: wsUrl,
        httpTimeout: const Duration(milliseconds: 120),
        wsHandshakeTimeout: const Duration(milliseconds: 120),
        maxWsMessageBytes: 128,
      );

      try {
        // 1. Unexpected WsErrorMessage during subscribe throws RelayException
        mode = 'unexpected_sub';
        await expectLater(
          client.connectWs(
            deviceSeed: devSeed,
            devicePk: dev.deviceMlsPk,
            sinceSeq: 5,
          ),
          throwsA(isA<RelayException>()),
        );

        // 2. Repeated timed-out handshakes throw retryable RelayException and close sockets
        mode = 'silent_timeout';
        final closesBefore = serverObservedCloses;
        for (var i = 0; i < 3; i++) {
          await expectLater(
            client.connectWs(
              deviceSeed: devSeed,
              devicePk: dev.deviceMlsPk,
              sinceSeq: 0,
            ),
            throwsA(
              isA<RelayException>().having(
                (e) => e.retryable,
                'retryable',
                true,
              ),
            ),
          );
        }
        await Future<void>.delayed(const Duration(milliseconds: 50));
        expect(serverObservedCloses, greaterThanOrEqualTo(closesBefore + 3));

        // 3. Oversized WS message (> maxWsMessageBytes = 128) is rejected before assembly
        mode = 'oversize_fragmented';
        final (wsSession, _) = await client.connectWs(
          deviceSeed: devSeed,
          devicePk: dev.deviceMlsPk,
          sinceSeq: 0,
        );
        await expectLater(
          wsSession.nextMessage(),
          throwsA(isA<RelayException>()),
        );

        // 4. Hanging HTTP response body times out with retryable RelayException
        await expectLater(
          client.getBlobRange(
            blobHash: Uint8List.fromList(List.filled(32, 0x11)),
            chunkStart: 0,
            chunkCount: 1,
          ),
          throwsA(
            isA<RelayException>().having((e) => e.retryable, 'retryable', true),
          ),
        );
      } finally {
        client.close(force: true);
        await sub.cancel();
        await server.close(force: true);
        dev.dispose();
      }
    },
  );

  test(
    'ChatDevice.openExisting reloads without personaSeed and leaves missing paths untouched',
    () {
      final tempDir = Directory.systemTemp.createTempSync('mesh_chat_open_ex_');
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final mk = Uint8List.fromList(List.filled(32, 0x11));
      final personaSeed = Uint8List.fromList(List.filled(32, 0x22));
      final missingPath = '${tempDir.path}/missing.redb';

      expect(
        () => ChatDevice.openExisting(dbPath: missingPath, masterKey: mk),
        throwsA(isA<RetryableProtocolException>()),
      );
      expect(File(missingPath).existsSync(), isFalse);

      final dbPath = '${tempDir.path}/dev.redb';
      final dev = ChatDevice.openOrCreate(
        dbPath: dbPath,
        masterKey: mk,
        personaSeed: personaSeed,
        issuedSeq: 1,
      );
      final personaPk = dev.personaPk;
      final devPk = dev.deviceMlsPk;
      dev.dispose();

      final reopened = ChatDevice.openExisting(dbPath: dbPath, masterKey: mk);
      expect(reopened.personaPk, personaPk);
      expect(reopened.deviceMlsPk, devPk);
      reopened.dispose();
    },
  );

  test(
    'RelayClient authenticates HTTP and WebSocket sessions using authDevice',
    () async {
      final tempDir = Directory.systemTemp.createTempSync(
        'mesh_chat_auth_dev_',
      );
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final dev = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/dev.redb',
        masterKey: Uint8List.fromList(List.filled(32, 0x31)),
        personaSeed: Uint8List.fromList(List.filled(32, 0x11)),
        issuedSeq: 1,
      );
      final mbox = TransportProtocol.mailboxId(dev.deviceMlsPk);
      final nonce = Uint8List.fromList(List.filled(32, 0x88));
      final bootId = Uint8List.fromList(List.filled(16, 0x77));

      Uint8List cborText(String s) {
        final b = utf8.encode(s);
        return Uint8List.fromList([0x60 + b.length, ...b]);
      }

      Uint8List cborBytes(List<int> bytes) {
        if (bytes.length < 24) {
          return Uint8List.fromList([0x40 + bytes.length, ...bytes]);
        }
        return Uint8List.fromList([0x58, bytes.length, ...bytes]);
      }

      Uint8List uintCbor(int v) => Uint8List.fromList([
        0x1A,
        (v >> 24) & 0xFF,
        (v >> 16) & 0xFF,
        (v >> 8) & 0xFF,
        v & 0xFF,
      ]);

      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final origin = 'http://127.0.0.1:${server.port}';
      final wsUrl = 'ws://127.0.0.1:${server.port}/ws';
      var registered = false;

      final sub = server.listen((HttpRequest req) async {
        if (req.uri.path == '/auth/challenge' && req.method == 'POST') {
          req.response.headers.contentType = ContentType.json;
          req.response.write(
            jsonEncode(<String, Object?>{
              'nonce': nonce.toList(),
              'expires_at': 2000000000,
            }),
          );
          await req.response.close();
          return;
        }
        if (req.uri.path == '/tokens/register' && req.method == 'POST') {
          final authHeader = req.headers.value('x-mesh-auth')!;
          final pad = (4 - authHeader.length % 4) % 4;
          final proofCbor = base64Url.decode('$authHeader${'=' * pad}');
          final verified = TransportProtocol.verifyAuthProof(
            authProofCbor: Uint8List.fromList(proofCbor),
            expectedOrigin: origin,
          );
          expect(verified.devicePk, dev.deviceMlsPk);
          registered = true;
          await req.drain<void>();
          req.response.statusCode = 200;
          await req.response.close();
          return;
        }
        if (req.uri.path == '/ws' &&
            WebSocketTransformer.isUpgradeRequest(req)) {
          final ws = await WebSocketTransformer.upgrade(req);
          ws.add(
            Uint8List.fromList([
              0xA1,
              ...cborText('Challenge'),
              0xA3,
              ...cborText('nonce'),
              ...cborBytes(nonce),
              ...cborText('expires_at'),
              ...uintCbor(2000000000),
              ...cborText('boot_id'),
              ...cborBytes(bootId),
            ]),
          );
          var step = 0;
          ws.listen((msg) async {
            if (msg is! List<int>) return;
            step++;
            if (step == 1) {
              ws.add(
                Uint8List.fromList([
                  0xA1,
                  ...cborText('Authenticated'),
                  0xA1,
                  ...cborText('mailbox_id'),
                  ...cborBytes(mbox),
                ]),
              );
            } else if (step == 2) {
              ws.add(
                Uint8List.fromList([
                  0xA1,
                  ...cborText('Subscribed'),
                  0xA2,
                  ...cborText('boot_id'),
                  ...cborBytes(bootId),
                  ...cborText('latest_seq'),
                  0x00,
                ]),
              );
            }
          });
          return;
        }
        req.response.statusCode = 404;
        await req.response.close();
      });

      final client = RelayClient.insecureLoopback(origin: origin, wsUrl: wsUrl);
      try {
        await client.registerToken(
          authDevice: dev,
          tokenHash: TransportProtocol.tokenHash(Uint8List.fromList([1, 2, 3])),
          kind: const ContactKnockToken(
            maxClaims: 1,
            maxWelcomes: 1,
            expiresAt: 2000000000,
          ),
        );
        expect(registered, isTrue);

        final (wsSession, subMsg) = await client.connectWs(
          authDevice: dev,
          sinceSeq: 0,
        );
        expect(subMsg, isA<WsSubscribedMessage>());
        expect(wsSession.mailboxId, mbox);
        await wsSession.close();
      } finally {
        client.close(force: true);
        await sub.cancel();
        await server.close(force: true);
        dev.dispose();
      }
    },
  );

  test(
    'End-to-end D1 -> D2 HPKE history backfill via BackfillExporter and PendingBackfillRequest',
    () {
      final tempDir = Directory.systemTemp.createTempSync(
        'mesh_chat_backfill_',
      );
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final persona = Uint8List.fromList(List.filled(32, 0x11));
      final peerPersona = Uint8List.fromList(List.filled(32, 0x22));
      final mk1 = Uint8List.fromList(List.filled(32, 0x31));
      final mk2 = Uint8List.fromList(List.filled(32, 0x32));
      final mkPeer = Uint8List.fromList(List.filled(32, 0x33));

      final d1 = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/d1.redb',
        masterKey: mk1,
        personaSeed: persona,
        issuedSeq: 1,
      );
      final d2 = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/d2.redb',
        masterKey: mk2,
        personaSeed: persona,
        issuedSeq: 2,
      );
      final peer = ChatDevice.openOrCreate(
        dbPath: '${tempDir.path}/peer.redb',
        masterKey: mkPeer,
        personaSeed: peerPersona,
        issuedSeq: 1,
      );

      final d2Kp = d2.createKeyPackage();
      final peerKp = peer.createKeyPackage();
      final groupId = Uint8List.fromList(utf8.encode('dart-backfill-e2e'));
      final roster = [d1.personaPk, peer.personaPk];

      final d1Group = ChatGroupHandle.create(
        device: d1,
        groupId: groupId,
        rosterPersonaPks: roster,
      );
      d1Group.addLeaves(keyPackages: [peerKp], rosterPersonaPks: roster);
      d1Group.sendChat(text: 'history message 1');
      d1Group.sendChat(text: 'history message 2');
      final addD2 = d1Group.addLeaves(
        keyPackages: [d2Kp],
        rosterPersonaPks: roster,
      );
      final d2JoinEpoch = d1Group.epoch;

      final d2Group = ChatGroupHandle.joinFromWelcome(
        device: d2,
        welcomeFrame: addD2.welcomeFrame,
        expectedGroupId: groupId,
        rosterPersonaPks: roster,
      );

      final exporter = BackfillExporter.fromDevice(d1);
      exporter.setGroupOptIn(
        groupId: groupId,
        enabled: true,
        historyFromEpoch: 0,
      );
      expect(exporter.pushGroupArchive(d1Group), 2);
      expect(exporter.pushGroupArchive(d1Group), 0);
      expect(
        () => exporter.pushGroupArchive(d2Group),
        throwsA(isA<InvalidArgumentsException>()),
      );

      const now = 1700000000;
      final createdReq = PendingBackfillRequest.createForDevice(
        device: d2,
        groupId: groupId,
        d2JoinEpoch: d2JoinEpoch,
        expiresAt: now + 600,
      );
      expect(
        () => exporter.serveRequest(
          group: d2Group,
          requestBytes: createdReq.requestBytes,
          rosterPersonaPks: roster,
          now: now,
          offerTtlSecs: 600,
        ),
        throwsA(isA<InvalidArgumentsException>()),
      );
      final offerBytes = exporter.serveRequest(
        group: d1Group,
        requestBytes: createdReq.requestBytes,
        rosterPersonaPks: roster,
        now: now,
        offerTtlSecs: 600,
      );
      final pointerCbor = createdReq.pending.unsealOffer(
        offerBytes: offerBytes,
        now: now,
      );
      final ptrMeta = BlobEncoder.inspectPointer(pointerCbor);

      final puller = BlobPuller.start(pointerCbor: pointerCbor);
      while (!puller.isComplete) {
        for (final req in puller.nextRequests(
          maxBatch: 4,
          maxChunksPerRange: 16,
        )) {
          final bao = exporter.serveRange(
            blobHash: ptrMeta.blobHash,
            startChunk: req.startChunk,
            chunkCount: req.chunkCount,
          );
          puller.ingestRange(
            startChunk: req.startChunk,
            chunkCount: req.chunkCount,
            baoBytes: bao,
          );
        }
      }
      final bundleBytes = puller.finish();
      final applied = d2Group.importHistoryBundle(
        personaJoinEpoch: 0,
        bundleBytes: bundleBytes,
      );
      expect(applied.importedCount, 2);
      expect(
        d2Group.chatArchive().map((e) => e.text).toList(),
        unorderedEquals(['history message 1', 'history message 2']),
      );

      exporter.completeOffer(ptrMeta.blobHash);
      expect(exporter.pruneExpired(now + 1000), 0);

      d1Group.sendChat(text: 'history message 3');
      expect(exporter.pushGroupArchive(d1Group), 1);
      expect(exporter.pushGroupArchive(d1Group), 0);

      final capReqs = <PendingBackfillRequest>[];
      for (var i = 0; i < 4; i++) {
        final req = PendingBackfillRequest.createForDevice(
          device: d2,
          groupId: groupId,
          d2JoinEpoch: d2JoinEpoch,
          expiresAt: now + 600,
        );
        capReqs.add(req.pending);
        exporter.serveRequest(
          group: d1Group,
          requestBytes: req.requestBytes,
          rosterPersonaPks: roster,
          now: now,
          offerTtlSecs: 600,
        );
      }
      final req5 = PendingBackfillRequest.createForDevice(
        device: d2,
        groupId: groupId,
        d2JoinEpoch: d2JoinEpoch,
        expiresAt: now + 1200,
      );
      expect(
        () => exporter.serveRequest(
          group: d1Group,
          requestBytes: req5.requestBytes,
          rosterPersonaPks: roster,
          now: now,
          offerTtlSecs: 600,
        ),
        throwsA(isA<TooLargeException>()),
      );
      // Advancing past offerTtlSecs prunes expired offers on serveRequest.
      final offer5AfterPrune = exporter.serveRequest(
        group: d1Group,
        requestBytes: req5.requestBytes,
        rosterPersonaPks: roster,
        now: now + 700,
        offerTtlSecs: 600,
      );
      final ptr5 = req5.pending.unsealOffer(
        offerBytes: offer5AfterPrune,
        now: now + 700,
      );
      final ptr5Meta = BlobEncoder.inspectPointer(ptr5);
      exporter.completeOffer(ptr5Meta.blobHash);

      req5.pending.dispose();
      for (final pending in capReqs) {
        pending.dispose();
      }
      puller.dispose();
      createdReq.pending.dispose();
      exporter.dispose();
      d2Group.dispose();
      d1Group.dispose();
      peer.dispose();
      d2.dispose();
      d1.dispose();
    },
  );

  test(
    'ChatGroupHandle.exportSecret matches in epoch and diverges on removal',
    () {
      final dir = Directory.systemTemp.createTempSync('mesh_chat_exp_');
      addTearDown(() => dir.deleteSync(recursive: true));

      final alice = ChatDevice.openOrCreate(
        dbPath: '${dir.path}/alice.redb',
        masterKey: Uint8List(32)..fillRange(0, 32, 0x11),
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x21),
      );
      final bob = ChatDevice.openOrCreate(
        dbPath: '${dir.path}/bob.redb',
        masterKey: Uint8List(32)..fillRange(0, 32, 0x12),
        personaSeed: Uint8List(32)..fillRange(0, 32, 0x22),
      );
      final roster = [alice.personaPk, bob.personaPk];
      final groupId = Uint8List.fromList(utf8.encode('exp-secret-test!'));
      final seqBefore = alice.commitSeq;
      final gAlice = ChatGroupHandle.create(
        device: alice,
        groupId: groupId,
        isOneToOne: false,
        rosterPersonaPks: roster,
      );
      expect(alice.commitSeq, greaterThan(seqBefore));
      final bobKp = bob.createKeyPackage();
      final addRes = gAlice.addLeaves(
        keyPackages: [bobKp],
        rosterPersonaPks: roster,
      );
      final gBob = ChatGroupHandle.joinFromWelcome(
        device: bob,
        welcomeFrame: addRes.welcomeFrame,
        expectedGroupId: groupId,
        isOneToOne: false,
        rosterPersonaPks: roster,
      );

      final ctx = Uint8List.fromList(utf8.encode('nonce-1'));
      final sAlice1 = gAlice.exportSecret(
        label: 'mesh-chat:reconnect-knock:v3',
        context: ctx,
        keyLength: 16,
      );
      final sBob1 = gBob.exportSecret(
        label: 'mesh-chat:reconnect-knock:v3',
        context: ctx,
        keyLength: 16,
      );
      expect(sAlice1.length, 16);
      expect(sAlice1, equals(sBob1));

      gAlice.removePersona(
        targetPersonaPk: bob.personaPk,
        rosterPersonaPks: [alice.personaPk],
      );
      final sAlice2 = gAlice.exportSecret(
        label: 'mesh-chat:reconnect-knock:v3',
        context: ctx,
        keyLength: 16,
      );
      expect(sAlice2, isNot(equals(sBob1)));

      gBob.dispose();
      gAlice.dispose();
      bob.dispose();
      alice.dispose();
    },
  );

  test('BlobEncoder.serveRangeFromFile matches serveRange and checks hash', () {
    final dir = Directory.systemTemp.createTempSync('mesh_chat_range_file_');
    addTearDown(() => dir.deleteSync(recursive: true));

    final plaintext = Uint8List.fromList(
      List<int>.generate(128 * 1024 + 77, (i) => i & 0xff),
    );
    final encoded = BlobEncoder.encodeBytes(
      plaintext: plaintext,
      mimeType: 'application/octet-stream',
    );
    final meta = BlobEncoder.inspectPointer(encoded.pointerCbor);
    final expected = BlobEncoder.serveRange(
      ciphertext: encoded.ciphertext,
      blobHash: meta.blobHash,
      totalPlaintextBytes: meta.totalPlaintextBytes,
      startChunk: 2,
      chunkCount: 3,
    );

    final ctFile = File('${dir.path}/blob.ct');
    ctFile.writeAsBytesSync(encoded.ciphertext);

    final obFile = File('${dir.path}/blob.bao');
    final actual = BlobEncoder.serveRangeFromFile(
      filePath: ctFile.path,
      blobHash: meta.blobHash,
      totalPlaintextBytes: meta.totalPlaintextBytes,
      startChunk: 2,
      chunkCount: 3,
      outboardPath: obFile.path,
    );
    expect(actual, equals(expected));
    expect(obFile.existsSync(), isTrue);

    final cached = BlobEncoder.serveRangeFromFile(
      filePath: ctFile.path,
      blobHash: meta.blobHash,
      totalPlaintextBytes: meta.totalPlaintextBytes,
      startChunk: 2,
      chunkCount: 3,
      outboardPath: obFile.path,
    );
    expect(cached, equals(expected));

    final badHash = Uint8List.fromList(meta.blobHash)..[0] ^= 0xff;
    expect(
      () => BlobEncoder.serveRangeFromFile(
        filePath: ctFile.path,
        blobHash: badHash,
        totalPlaintextBytes: meta.totalPlaintextBytes,
        startChunk: 2,
        chunkCount: 3,
      ),
      throwsA(isA<ProtocolException>()),
    );
  });
}
