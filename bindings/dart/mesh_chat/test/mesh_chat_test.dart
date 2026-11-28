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
        ),
        throwsA(isA<TooLargeException>()),
      );
      expect(
        () => grp.addLeaves(
          keyPackages: [Uint8List(ChatGroupHandle.maxKeyPackageBytes + 1)],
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
}
