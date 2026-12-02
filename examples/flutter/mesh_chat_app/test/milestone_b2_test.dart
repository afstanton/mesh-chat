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
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_app_m_b2_');
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  Future<
    ({
      VaultEngine alice,
      VaultEngine bob,
      LoopbackAppP2pTransport aliceTransport,
      LoopbackAppP2pTransport bobTransport,
      InMemoryP2pHub hub,
      String groupIdHex,
    })
  >
  setupTwoPeers(String prefix) async {
    final hub = InMemoryP2pHub();
    late LoopbackAppP2pTransport aliceTransport;
    late LoopbackAppP2pTransport bobTransport;
    final alice = VaultEngine.inProcess(
      transportFactory: (seed) {
        aliceTransport = LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://$prefix-alice',
        );
        return aliceTransport;
      },
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) {
        bobTransport = LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://$prefix-bob',
        );
        return bobTransport;
      },
    );
    await alice.openOrCreate(
      dbPath: '${tempDir.path}/${prefix}_alice.redb',
      masterKey: _fill32(0x11),
      personaSeed: _fill32(0x12),
      p2pSeed: _fill32(0x13),
      displayName: 'Alice',
    );
    await bob.openOrCreate(
      dbPath: '${tempDir.path}/${prefix}_bob.redb',
      masterKey: _fill32(0x21),
      personaSeed: _fill32(0x22),
      p2pSeed: _fill32(0x23),
      displayName: 'Bob',
    );
    final bobInvite = await bob.generateInviteUri(personaSeed: _fill32(0x22));
    final bobContact = await alice.importInviteUri(bobInvite);
    final groupIdHex = await alice.connectAndBootstrapContact(
      addr: 'loop://$prefix-bob',
      contactPersonaPk: bobContact.profile.personaPk,
      groupTitle: 'Bob',
    );
    await _waitUntil(() async => (await bob.listGroups()).isNotEmpty);
    return (
      alice: alice,
      bob: bob,
      aliceTransport: aliceTransport,
      bobTransport: bobTransport,
      hub: hub,
      groupIdHex: groupIdHex,
    );
  }

  test('rich messaging E2E: reply, reaction, edit, and delete', () async {
    final env = await setupTwoPeers('rich');
    final base = await env.alice.sendMessage(
      groupIdHex: env.groupIdHex,
      text: 'Original text',
    );
    await _waitUntil(
      () async =>
          (await env.bob.loadMessages(env.groupIdHex))
              .any((m) => m.msgIdHex == base.msgIdHex),
    );

    final reply = await env.bob.sendReply(
      groupIdHex: env.groupIdHex,
      targetMsgIdHex: base.msgIdHex,
      text: 'Reply text',
    );
    await env.bob.sendReaction(
      groupIdHex: env.groupIdHex,
      targetMsgIdHex: base.msgIdHex,
      emoji: '👍',
    );
    await env.alice.editMessage(
      groupIdHex: env.groupIdHex,
      targetMsgIdHex: base.msgIdHex,
      newText: 'Edited text',
    );

    await _waitUntil(() async {
      final msgs = await env.bob.loadMessages(env.groupIdHex);
      final updated = msgs
          .where((m) => m.msgIdHex == base.msgIdHex)
          .firstOrNull;
      final rep = msgs.where((m) => m.msgIdHex == reply.msgIdHex).firstOrNull;
      return updated != null &&
          updated.text == 'Edited text' &&
          updated.isEdited &&
          updated.reactions['👍']?.length == 1 &&
          rep?.replyToMsgIdHex == base.msgIdHex;
    });

    await env.alice.deleteMessage(
      groupIdHex: env.groupIdHex,
      targetMsgIdHex: base.msgIdHex,
    );
    await _waitUntil(() async {
      final msgs = await env.bob.loadMessages(env.groupIdHex);
      final deleted = msgs
          .where((m) => m.msgIdHex == base.msgIdHex)
          .firstOrNull;
      return deleted != null && deleted.isDeleted;
    });

    await env.alice.dispose();
    await env.bob.dispose();
  });

  test(
    'encrypted blob attachment E2E (>64 KiB) and unauthorized range denial',
    () async {
      final env = await setupTwoPeers('blob');
      final payload = Uint8List.fromList(
        List<int>.generate(90 * 1024, (i) => (i * 31) & 0xff),
      );
      final sent = await env.alice.sendAttachment(
        groupIdHex: env.groupIdHex,
        plaintext: payload,
        mimeType: 'application/octet-stream',
        caption: 'binary-file.bin',
      );
      expect(
        sent.attachment,
        isNull,
      ); // Returned item has caption; archive has full AttachmentInfo.

      await _waitUntil(() async {
        final msgs = await env.bob.loadMessages(env.groupIdHex);
        return msgs.any((m) => m.attachment != null);
      });

      final bobMsg = (await env.bob.loadMessages(env.groupIdHex))
          .firstWhere((m) => m.attachment != null);
      final ptr = bobMsg.attachment!.pointerCbor;
      expect(bobMsg.attachment!.sizeBytes, payload.length);

      final downloaded = await env.bob.downloadAttachment(
        groupIdHex: env.groupIdHex,
        pointerCbor: ptr,
      );
      expect(downloaded, payload);

      // Non-member stranger requesting a blob range must be rejected.
      final stranger = LoopbackAppP2pTransport(
        hub: env.hub,
        peerId: _fill32(0x99),
        localAddr: 'loop://blob-stranger',
      );
      await stranger.start();
      await stranger.connect('loop://blob-alice');
      final errCompleter = Completer<BlobRangeResponseWire>();
      final sub = stranger.events.listen((event) {
        if (event is FrameReceivedEvent && !errCompleter.isCompleted) {
          final decoded = P2pWireMessage.decode(event.frame);
          if (decoded is BlobRangeResponseWire) {
            errCompleter.complete(decoded);
          }
        }
      });
      await stranger.sendFrame(
        peerId: env.aliceTransport.peerId,
        frame: BlobRangeRequestWire(
          requestId: 99,
          groupId: decodeHex(env.groupIdHex),
          blobHashHex: bobMsg.attachment!.blobHashHex,
          startChunk: 0,
          chunkCount: 1,
        ).encode(),
      );
      final resp = await errCompleter.future.timeout(
        const Duration(seconds: 5),
      );
      expect(resp.error, contains('Unauthorized'));

      await sub.cancel();
      await stranger.dispose();
      await env.alice.dispose();
      await env.bob.dispose();
    },
  );

  test(
    'typing and read receipt presence round-trip over PresenceWire',
    () async {
      final env = await setupTwoPeers('presence');
      final typingCompleter = Completer<TypingUpdatedEvent>();
      final readCompleter = Completer<ReadReceiptUpdatedEvent>();
      final sub = env.bob.events.listen((event) {
        if (event is TypingUpdatedEvent && !typingCompleter.isCompleted) {
          typingCompleter.complete(event);
        } else if (event is ReadReceiptUpdatedEvent &&
            !readCompleter.isCompleted) {
          readCompleter.complete(event);
        }
      });

      await env.alice.saveNotificationPrefs(
        const NotificationPrefs(
          sendReadReceipts: true,
          sendTypingIndicators: true,
        ),
      );

      await env.alice.sendTyping(groupIdHex: env.groupIdHex, active: true);
      final typingEvt = await typingCompleter.future.timeout(
        const Duration(seconds: 5),
      );
      expect(typingEvt.isTyping, isTrue);

      final msg = await env.alice.sendMessage(
        groupIdHex: env.groupIdHex,
        text: 'Read me',
      );
      await env.alice.sendReadReceipt(
        groupIdHex: env.groupIdHex,
        upToMsgIdHex: msg.msgIdHex,
      );
      final readEvt = await readCompleter.future.timeout(
        const Duration(seconds: 5),
      );
      expect(readEvt.upToMsgIdHex, msg.msgIdHex);

      await sub.cancel();
      await env.alice.dispose();
      await env.bob.dispose();
    },
  );

  test('ChatPersonaBinding Encounter grants verifiedInPersonQr and rejects substitution', () async {
    final hub = InMemoryP2pHub();
    final alice = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://enc-alice',
      ),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://enc-bob',
      ),
    );
    await alice.openOrCreate(
      dbPath: '${tempDir.path}/enc_a.redb',
      masterKey: _fill32(0x31),
      personaSeed: _fill32(0x32),
      p2pSeed: _fill32(0x33),
      displayName: 'Alice',
    );
    await bob.openOrCreate(
      dbPath: '${tempDir.path}/enc_b.redb',
      masterKey: _fill32(0x41),
      personaSeed: _fill32(0x42),
      p2pSeed: _fill32(0x43),
      displayName: 'Bob',
    );

    final bobEncounterSeed = _fill32(0x44);
    // Derive Bob's encounter public key via a temporary ChatDevice.
    final encTmp = ChatDevice.openOrCreate(
      dbPath: '${tempDir.path}/enc_tmp.redb',
      masterKey: _fill32(0x99),
      personaSeed: bobEncounterSeed,
    );
    final bobEncounterPk = encTmp.personaPk;
    encTmp.dispose();

    final payload = await bob.createEncounterBinding(
      encounterSeed: bobEncounterSeed,
      personaSeed: _fill32(0x42),
      encounterPk: bobEncounterPk,
    );

    final verifiedContact = await alice.verifyAndImportEncounterBinding(
      bindingCbor: payload.bindingCbor,
      expectedEncounterPk: payload.encounterPk,
      contactCardCbor: payload.contactCardCbor,
    );
    expect(verifiedContact.profile.trustLevel, TrustLevel.verifiedInPersonQr);

    // Substituted ContactCard (different persona) must fail closed.
    final malloryCard = TransportProtocol.signContactCard(
      personaSeed: _fill32(0xAA),
      devicePk: _fill32(0xAB),
      displayHint: 'Mallory',
      relayHints: const ['https://local.mesh'],
      knockToken: Uint8List(16),
      expiresAt: DateTime.now().millisecondsSinceEpoch ~/ 1000 + 300,
    );
    await expectLater(
      alice.verifyAndImportEncounterBinding(
        bindingCbor: payload.bindingCbor,
        expectedEncounterPk: payload.encounterPk,
        contactCardCbor: malloryCard,
      ),
      throwsA(isA<AuthException>()),
    );

    await alice.dispose();
    await bob.dispose();
  });

  test('group governance: removePersonaFromGroup advances epoch and leaveGroup succeeds', () async {
    final env = await setupTwoPeers('gov');
    final bobInfo = await env.bob.identityInfo();
    final before = (await env.alice.listGroups()).single;

    await env.alice.removePersonaFromGroup(
      groupIdHex: env.groupIdHex,
      targetPersonaPk: bobInfo.personaPk,
    );
    final after = (await env.alice.listGroups()).single;
    expect(after.epoch, greaterThan(before.epoch));
    expect(after.memberPersonaPks.length, 1);
    expect(after.peerDevicePks, isEmpty);

    await env.bob.leaveGroup(groupIdHex: env.groupIdHex);

    await env.alice.dispose();
    await env.bob.dispose();
  });

  test('cross-author edit and delete from peer are ignored on both peers', () async {
    final env = await setupTwoPeers('auth-edit');
    final aliceMsg = await env.alice.sendMessage(
      groupIdHex: env.groupIdHex,
      text: 'Alice original',
    );
    await _waitUntil(
      () async =>
          (await env.bob.loadMessages(env.groupIdHex))
              .any((m) => m.msgIdHex == aliceMsg.msgIdHex),
    );

    // Bob attempts to edit and delete Alice's message.
    await env.bob.editMessage(
      groupIdHex: env.groupIdHex,
      targetMsgIdHex: aliceMsg.msgIdHex,
      newText: 'Hacked by Bob',
    );
    await env.bob.deleteMessage(
      groupIdHex: env.groupIdHex,
      targetMsgIdHex: aliceMsg.msgIdHex,
    );

    // Send a normal follow-up from Bob so we know his frames arrived at Alice.
    final bobFollowUp = await env.bob.sendMessage(
      groupIdHex: env.groupIdHex,
      text: 'Bob follow-up',
    );
    await _waitUntil(
      () async =>
          (await env.alice.loadMessages(env.groupIdHex))
              .any((m) => m.msgIdHex == bobFollowUp.msgIdHex),
    );

    final aliceView = (await env.alice.loadMessages(env.groupIdHex))
        .firstWhere((m) => m.msgIdHex == aliceMsg.msgIdHex);
    expect(aliceView.text, 'Alice original');
    expect(aliceView.isEdited, isFalse);
    expect(aliceView.isDeleted, isFalse);

    final bobView = (await env.bob.loadMessages(env.groupIdHex))
        .firstWhere((m) => m.msgIdHex == aliceMsg.msgIdHex);
    expect(bobView.text, 'Alice original');
    expect(bobView.isEdited, isFalse);
    expect(bobView.isDeleted, isFalse);

    await env.alice.dispose();
    await env.bob.dispose();
  });

  test(
    '1 MiB attachment download E2E persists file and survives sender restart',
    () async {
      final env = await setupTwoPeers('blob-1m');
      final payload = Uint8List.fromList(
        List<int>.generate(1024 * 1024, (i) => (i * 17 + 3) & 0xff),
      );
      await env.alice.sendAttachment(
        groupIdHex: env.groupIdHex,
        plaintext: payload,
        mimeType: 'application/octet-stream',
        caption: 'one-mib.bin',
      );

      await _waitUntil(
        () async =>
            (await env.bob.loadMessages(env.groupIdHex))
                .any((m) => m.attachment != null),
      );

      // Restart Alice without calling loadMessages(groupIdHex) on Alice.
      await env.alice.dispose();
      final aliceReopened = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: env.hub,
          peerId: seed,
          localAddr: 'loop://blob-1m-alice-reopened',
        ),
      );
      await aliceReopened.openExisting(
        dbPath: '${tempDir.path}/blob-1m_alice.redb',
        masterKey: _fill32(0x11),
        p2pSeed: _fill32(0x13),
      );
      await env.bobTransport.connect('loop://blob-1m-alice-reopened');

      final bobMsg = (await env.bob.loadMessages(env.groupIdHex))
          .firstWhere((m) => m.attachment != null);
      expect(bobMsg.attachment!.isDownloaded, isFalse);

      final downloaded = await env.bob.downloadAttachment(
        groupIdHex: env.groupIdHex,
        pointerCbor: bobMsg.attachment!.pointerCbor,
      );
      expect(downloaded, payload);

      final bobMsgAfter = (await env.bob.loadMessages(env.groupIdHex))
          .firstWhere((m) => m.attachment != null);
      expect(bobMsgAfter.attachment!.isDownloaded, isTrue);
      expect(bobMsgAfter.attachment!.localPath, isNotNull);
      expect(
        File(bobMsgAfter.attachment!.localPath!).readAsBytesSync(),
        payload,
      );

      await aliceReopened.dispose();
      await env.bob.dispose();
    },
  );
}
