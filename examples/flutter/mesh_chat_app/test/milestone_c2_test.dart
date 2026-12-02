import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:mesh_chat_app/core/formatters.dart';
import 'package:mesh_chat_app/services/app_controller.dart';
import 'package:mesh_chat_app/services/contacts_codec.dart';
import 'package:mesh_chat_app/services/keystore_service.dart';
import 'package:mesh_chat_app/services/p2p_transport.dart';
import 'package:mesh_chat_app/services/vault_engine.dart';
import 'package:mesh_chat_app/services/vault_protocol.dart';
import 'package:mesh_chat_app/services/webdav_client.dart';
import 'package:mesh_chat_dart/mesh_chat_dart.dart';

Uint8List _fill32(int byte) => Uint8List(32)..fillRange(0, 32, byte);

void main() {
  late Directory tempDir;

  setUp(() {
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_app_m_c2_');
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  AppController createController({
    required Directory dir,
    required KeystoreService keystore,
    required InMemoryP2pHub hub,
    required String label,
  }) {
    return AppController(
      keystore: keystore,
      supportDirProvider: () async => dir,
      engineFactory: () async => VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loop://$label',
        ),
      ),
    );
  }

  test('.meshbak export & restore with personaSeed preserves identity, contacts, prefs, and pruned messages', () async {
    final hub = InMemoryP2pHub();
    final srcDir = Directory('${tempDir.path}/src')..createSync();
    final dstDir = Directory('${tempDir.path}/dst')..createSync();
    final bobDir = Directory('${tempDir.path}/bob')..createSync();
    final bobCtrl = createController(
      dir: bobDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'c2-bob',
    );
    final srcCtrl = createController(
      dir: srcDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'c2-src',
    );
    final dstCtrl = createController(
      dir: dstDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'c2-dst',
    );

    try {
      await srcCtrl.createIdentity(displayName: 'Alice');
      await bobCtrl.createIdentity(displayName: 'Bob');
      final bobInvite = await bobCtrl.generateInviteUri();
      final bobContact = await srcCtrl.importInviteUri(bobInvite);
      final gid = await srcCtrl.connectAndBootstrapContact(
        contact: bobContact,
        addr: bobCtrl.identity!.p2pLocalAddr,
      );
      while (!bobCtrl.groups.any((g) => g.groupIdHex == gid)) {
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }

      await bobCtrl.sendMessage(groupIdHex: gid, text: 'message one');
      await bobCtrl.sendMessage(groupIdHex: gid, text: 'message two');
      while (srcCtrl.messagesFor(gid).length < 2) {
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }

      final exported = await srcCtrl.exportMeshBackup(
        includePersonaSeed: true,
        maxMessagesPerGroup: 1,
      );
      expect(exported.includedPersonaSeed, isTrue);
      expect(exported.contactsCount, 1);
      expect(exported.groupsCount, 1);
      expect(exported.messagesCount, 1);

      // Local vault must remain untouched after export-only pruning.
      expect(srcCtrl.messagesFor(gid).length, 2);

      final restored = await dstCtrl.restoreFromMeshBackup(
        meshbakBytes: exported.meshbakBytes,
        recoveryKeyBase32: exported.recoveryKeyBase32,
        displayName: 'Alice Restored',
      );
      expect(restored.restoredPersonaSeed, isTrue);
      expect(restored.contactsRestored, 1);
      expect(restored.groupsRestored, 1);
      expect(restored.messagesRestored, 1);

      expect(dstCtrl.phase, AppLifecyclePhase.ready);
      expect(dstCtrl.identity!.personaPk, srcCtrl.identity!.personaPk);
      expect(dstCtrl.contacts.length, 1);
      expect(dstCtrl.contacts.first.profile.displayName, 'Bob');

      dstCtrl.selectGroup(gid);
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final restoredMsgs = dstCtrl.messagesFor(gid);
      expect(restoredMsgs.length, 1);
      expect(restoredMsgs.first.text, 'message two');
    } finally {
      bobCtrl.dispose();
      srcCtrl.dispose();
      dstCtrl.dispose();
    }
  });

  test('.meshbak export & restore without personaSeed generates fresh persona while restoring data', () async {
    final hub = InMemoryP2pHub();
    final srcDir = Directory('${tempDir.path}/noseed_src')..createSync();
    final dstDir = Directory('${tempDir.path}/noseed_dst')..createSync();
    final srcCtrl = createController(
      dir: srcDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'c2-ns-src',
    );
    final dstCtrl = createController(
      dir: dstDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'c2-ns-dst',
    );

    try {
      await srcCtrl.createIdentity(displayName: 'Alice');
      await srcCtrl.importContactsCsv(
        'display_name,persona_pk_hex,nickname,notes\n'
        'Carol,${encodeHex(_fill32(0x55))},,\n',
      );
      final exported = await srcCtrl.exportMeshBackup(
        includePersonaSeed: false,
      );
      expect(exported.includedPersonaSeed, isFalse);

      final restored = await dstCtrl.restoreFromMeshBackup(
        meshbakBytes: exported.meshbakBytes,
        recoveryKeyBase32: exported.recoveryKeyBase32,
        displayName: 'Alice New Key',
      );
      expect(restored.restoredPersonaSeed, isFalse);
      expect(dstCtrl.phase, AppLifecyclePhase.ready);
      expect(dstCtrl.identity!.personaPk, isNot(srcCtrl.identity!.personaPk));
      expect(dstCtrl.contacts.length, 1);
      expect(dstCtrl.contacts.first.profile.displayName, 'Carol');
    } finally {
      srcCtrl.dispose();
      dstCtrl.dispose();
    }
  });

  test(
    'WebDAV upload, restore, one-tap Disconnect, and HTTPS enforcement',
    () async {
      final storage = <String, Uint8List>{};
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final expectedAuth = 'Basic ${base64Encode(utf8.encode('alice:secret'))}';

      server.listen((req) async {
        if (req.headers.value(HttpHeaders.authorizationHeader) !=
            expectedAuth) {
          req.response.statusCode = HttpStatus.unauthorized;
          await req.response.close();
          return;
        }
        final key = req.uri.path;
        if (req.method == 'PUT') {
          final builder = BytesBuilder();
          await for (final chunk in req) {
            builder.add(chunk);
          }
          storage[key] = builder.takeBytes();
          req.response.statusCode = HttpStatus.created;
          await req.response.close();
        } else if (req.method == 'GET') {
          final bytes = storage[key];
          if (bytes == null) {
            req.response.statusCode = HttpStatus.notFound;
          } else {
            req.response.statusCode = HttpStatus.ok;
            req.response.add(bytes);
          }
          await req.response.close();
        } else if (req.method == 'DELETE') {
          storage.remove(key);
          req.response.statusCode = HttpStatus.noContent;
          await req.response.close();
        } else {
          req.response.statusCode = HttpStatus.methodNotAllowed;
          await req.response.close();
        }
      });

      final hub = InMemoryP2pHub();
      final srcDir = Directory('${tempDir.path}/dav_src')..createSync();
      final dstDir = Directory('${tempDir.path}/dav_dst')..createSync();
      final srcKeystore = InMemoryKeystoreService();
      final srcCtrl = createController(
        dir: srcDir,
        keystore: srcKeystore,
        hub: hub,
        label: 'dav-src',
      );
      final dstCtrl = createController(
        dir: dstDir,
        keystore: InMemoryKeystoreService(),
        hub: hub,
        label: 'dav-dst',
      );

      try {
        // Non-localhost HTTP must be rejected.
        expect(
          () => const WebDavConfig(
            baseUrl: 'http://example.com/dav',
            username: 'u',
            password: 'p',
          ).resolveBackupUri(),
          throwsFormatException,
        );

        final cfg = WebDavConfig(
          baseUrl: 'http://127.0.0.1:${server.port}/dav',
          username: 'alice',
          password: 'secret',
        );

        await srcCtrl.createIdentity(displayName: 'Alice DAV');
        await srcCtrl.importContactsCsv(
          'display_name,persona_pk_hex,nickname,notes\n'
          'Dave,${encodeHex(_fill32(0x66))},,\n',
        );
        await srcCtrl.configureWebDav(cfg);
        expect(srcCtrl.webDavStatus.isConnected, isTrue);

        final exported = await srcCtrl.uploadBackupToWebDav(
          includePersonaSeed: true,
        );
        expect(storage['/dav/mesh_chat.meshbak'], isNotNull);
        expect(
          storage['/dav/mesh_chat.meshbak'],
          equals(exported.meshbakBytes),
        );

        final restored = await dstCtrl.restoreFromWebDav(
          config: cfg,
          recoveryKeyBase32: exported.recoveryKeyBase32,
          displayName: 'Alice Restored DAV',
        );
        expect(restored.restoredPersonaSeed, isTrue);
        expect(dstCtrl.identity!.personaPk, srcCtrl.identity!.personaPk);
        expect(dstCtrl.contacts.length, 1);

        // One-tap Disconnect clears stored WebDAV credentials across restart.
        await srcCtrl.disconnectWebDav();
        expect(srcCtrl.webDavStatus.isConnected, isFalse);
        await srcCtrl.restartVault();
        expect(srcCtrl.webDavStatus.isConnected, isFalse);
      } finally {
        srcCtrl.dispose();
        dstCtrl.dispose();
        await server.close(force: true);
      }
    },
  );

  test('one-way VCF and CSV contacts import/export round-trip', () async {
    final hub = InMemoryP2pHub();
    final dir = Directory('${tempDir.path}/contacts_io')..createSync();
    final ctrl = createController(
      dir: dir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'contacts-io',
    );

    try {
      await ctrl.createIdentity(displayName: 'Alice');
      final pk1 = _fill32(0x71);
      final pk2 = _fill32(0x72);

      final vcf = ContactsCodec.exportVcf([
        ContactProfile(
          personaPk: pk1,
          displayName: 'Eve',
          nickname: 'Evie',
          notes: 'Met at conference; verified later',
          trustLevel: TrustLevel.verifiedSafetyNumber,
        ),
      ]);
      final vcfCount = await ctrl.importContactsVcf(vcf);
      expect(vcfCount, 1);

      final csv = ContactsCodec.exportCsv([
        ContactProfile(
          personaPk: pk2,
          displayName: 'Frank, Jr.',
          notes: 'Line1\nLine2',
          trustLevel: TrustLevel.verifiedInPersonQr,
        ),
      ]);
      final csvCount = await ctrl.importContactsCsv(csv);
      expect(csvCount, 1);

      expect(ctrl.contacts.length, 2);
      // One-way import must always start at unverifiedTofu.
      for (final c in ctrl.contacts) {
        expect(c.profile.trustLevel, TrustLevel.unverifiedTofu);
      }
      expect(
        ctrl.contacts.any(
          (c) =>
              c.profile.displayName == 'Frank, Jr.' &&
              c.profile.notes == 'Line1\nLine2',
        ),
        isTrue,
      );
    } finally {
      ctrl.dispose();
    }
  });

  test('backup preserves outgoing local messages and previously restored history across re-backup', () async {
    final hub = InMemoryP2pHub();
    final srcDir = Directory('${tempDir.path}/re_src')..createSync();
    final midDir = Directory('${tempDir.path}/re_mid')..createSync();
    final dstDir = Directory('${tempDir.path}/re_dst')..createSync();
    final srcCtrl = createController(
      dir: srcDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 're-src',
    );
    final midCtrl = createController(
      dir: midDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 're-mid',
    );
    final dstCtrl = createController(
      dir: dstDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 're-dst',
    );

    try {
      await srcCtrl.createIdentity(displayName: 'Alice');
      final group = await srcCtrl.createLocalGroup('Solo Notes');
      await srcCtrl.sendMessage(
        groupIdHex: group.groupIdHex,
        text: 'outgoing solo note',
      );

      final firstBackup = await srcCtrl.exportMeshBackup();
      expect(firstBackup.messagesCount, 1);

      final midRes = await midCtrl.restoreFromMeshBackup(
        meshbakBytes: firstBackup.meshbakBytes,
        recoveryKeyBase32: firstBackup.recoveryKeyBase32,
        displayName: 'Alice Mid',
      );
      expect(midRes.messagesRestored, 1);

      // Re-export from the restored vault and restore a second time.
      final secondBackup = await midCtrl.exportMeshBackup();
      expect(secondBackup.messagesCount, 1);

      final dstRes = await dstCtrl.restoreFromMeshBackup(
        meshbakBytes: secondBackup.meshbakBytes,
        recoveryKeyBase32: secondBackup.recoveryKeyBase32,
        displayName: 'Alice Final',
      );
      expect(dstRes.messagesRestored, 1);

      dstCtrl.selectGroup(group.groupIdHex);
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final msgs = dstCtrl.messagesFor(group.groupIdHex);
      expect(msgs.length, 1);
      expect(msgs.first.text, 'outgoing solo note');
    } finally {
      srcCtrl.dispose();
      midCtrl.dispose();
      dstCtrl.dispose();
    }
  });

  test(
    'restore preserves large 8000-character messages alongside short messages',
    () async {
      final hub = InMemoryP2pHub();
      final srcDir = Directory('${tempDir.path}/big_src')..createSync();
      final dstDir = Directory('${tempDir.path}/big_dst')..createSync();
      final srcCtrl = createController(
        dir: srcDir,
        keystore: InMemoryKeystoreService(),
        hub: hub,
        label: 'big-src',
      );
      final dstCtrl = createController(
        dir: dstDir,
        keystore: InMemoryKeystoreService(),
        hub: hub,
        label: 'big-dst',
      );

      try {
        await srcCtrl.createIdentity(displayName: 'Alice');
        final group = await srcCtrl.createLocalGroup('Large Messages');
        final bigText = 'A' * 8000;
        await srcCtrl.sendMessage(groupIdHex: group.groupIdHex, text: 'short');
        await srcCtrl.sendMessage(groupIdHex: group.groupIdHex, text: bigText);

        final backup = await srcCtrl.exportMeshBackup();
        expect(backup.messagesCount, 2);

        final restored = await dstCtrl.restoreFromMeshBackup(
          meshbakBytes: backup.meshbakBytes,
          recoveryKeyBase32: backup.recoveryKeyBase32,
          displayName: 'Alice Restored',
        );
        expect(restored.messagesRestored, 2);

        dstCtrl.selectGroup(group.groupIdHex);
        await Future<void>.delayed(const Duration(milliseconds: 50));
        final msgs = dstCtrl.messagesFor(group.groupIdHex);
        expect(msgs.length, 2);
        expect(msgs.any((m) => m.text == 'short'), isTrue);
        expect(msgs.any((m) => m.text == bigText), isTrue);
      } finally {
        srcCtrl.dispose();
        dstCtrl.dispose();
      }
    },
  );

  test('WebDAV supports custom remoteFileName and rejects embedded URL credentials', () async {
    expect(
      () => const WebDavConfig(
        baseUrl: 'https://user:pass@example.com/dav',
        username: 'user',
        password: 'pass',
      ).resolveBackupUri(),
      throwsFormatException,
    );

    final storage = <String, Uint8List>{};
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) async {
      final key = req.uri.path;
      if (req.method == 'PUT') {
        final b = BytesBuilder();
        await for (final c in req) {
          b.add(c);
        }
        storage[key] = b.takeBytes();
        req.response.statusCode = HttpStatus.created;
      } else if (req.method == 'GET') {
        final bytes = storage[key];
        if (bytes == null) {
          req.response.statusCode = HttpStatus.notFound;
        } else {
          req.response.statusCode = HttpStatus.ok;
          req.response.add(bytes);
        }
      } else {
        req.response.statusCode = HttpStatus.methodNotAllowed;
      }
      await req.response.close();
    });

    final hub = InMemoryP2pHub();
    final srcDir = Directory('${tempDir.path}/custom_dav_src')..createSync();
    final dstDir = Directory('${tempDir.path}/custom_dav_dst')..createSync();
    final srcCtrl = createController(
      dir: srcDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'cdav-src',
    );
    final dstCtrl = createController(
      dir: dstDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'cdav-dst',
    );

    try {
      final cfg = WebDavConfig(
        baseUrl: 'http://127.0.0.1:${server.port}/dav',
        username: 'alice',
        password: 'secret',
        remoteFileName: 'custom_alice.meshbak',
      );
      await srcCtrl.createIdentity(displayName: 'Alice');
      await srcCtrl.configureWebDav(cfg);
      final uploaded = await srcCtrl.uploadBackupToWebDav(
        includePersonaSeed: true,
      );
      expect(storage['/dav/custom_alice.meshbak'], isNotNull);

      final restored = await dstCtrl.restoreFromWebDav(
        config: cfg,
        recoveryKeyBase32: uploaded.recoveryKeyBase32,
        displayName: 'Alice Restored',
      );
      expect(restored.restoredPersonaSeed, isTrue);
      expect(dstCtrl.identity!.personaPk, srcCtrl.identity!.personaPk);
    } finally {
      srcCtrl.dispose();
      dstCtrl.dispose();
      await server.close(force: true);
    }
  });

  test('contact import preserves verified trust level and metadata of existing contacts', () async {
    final hub = InMemoryP2pHub();
    final aliceDir = Directory('${tempDir.path}/imp_alice')..createSync();
    final bobDir = Directory('${tempDir.path}/imp_bob')..createSync();
    final aliceCtrl = createController(
      dir: aliceDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'imp-alice',
    );
    final bobCtrl = createController(
      dir: bobDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'imp-bob',
    );

    try {
      await aliceCtrl.createIdentity(displayName: 'Alice');
      await bobCtrl.createIdentity(displayName: 'Bob Verified');
      final invite = await bobCtrl.generateInviteUri();
      final importedBob = await aliceCtrl.importInviteUri(invite);
      await aliceCtrl.setContactTrustLevel(
        importedBob.profile.personaPk,
        TrustLevel.verifiedSafetyNumber,
      );

      final csv = ContactsCodec.exportCsv([
        ContactProfile(
          personaPk: importedBob.profile.personaPk,
          displayName: 'Spoofed Bob',
          notes: 'Imported note',
          trustLevel: TrustLevel.unverifiedTofu,
        ),
      ]);
      await aliceCtrl.importContactsCsv(csv);

      final after = aliceCtrl.contactByPersonaHex(importedBob.personaPkHex)!;
      expect(after.profile.trustLevel, TrustLevel.verifiedSafetyNumber);
      expect(after.profile.displayName, 'Bob Verified');
    } finally {
      aliceCtrl.dispose();
      bobCtrl.dispose();
    }
  });

  test(
    'ContactsCodec uses single-pass vCard unescape and CSV formula guard',
    () {
      final pkHex = encodeHex(_fill32(0x88));
      final vcf =
          'BEGIN:VCARD\n'
          'VERSION:3.0\n'
          'FN:Tester\n'
          'NOTE:literal \\\\n here\n'
          'X-MESH-PERSONA:$pkHex\n'
          'END:VCARD\n';
      final parsed = ContactsCodec.parseVcf(vcf);
      expect(parsed.length, 1);
      expect(parsed.first.notes, r'literal \n here');

      final csv = ContactsCodec.exportCsv([
        ContactProfile(
          personaPk: _fill32(0x88),
          displayName: '=CMD()',
          notes: '+SUM(A1)',
          trustLevel: TrustLevel.unverifiedTofu,
        ),
      ]);
      expect(csv, contains("'=CMD()"));
      expect(csv, contains("'+SUM(A1)"));
    },
  );

  test('multi-device receipt retention keeps retry ciphertext until offline D2 reconnects', () async {
    final hub = InMemoryP2pHub();
    final d1Dir = Directory('${tempDir.path}/rcpt_d1')..createSync();
    final d2Dir = Directory('${tempDir.path}/rcpt_d2')..createSync();
    final bobDir = Directory('${tempDir.path}/rcpt_bob')..createSync();
    final d2Keystore = InMemoryKeystoreService();
    final d2DbPath = '${d2Dir.path}/mesh_chat.redb';
    final d2MasterKey = _fill32(0x62);
    final d2P2pSeed = _fill32(0x72);

    final d1 = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://rcpt-d1',
      ),
    );
    var d2 = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://rcpt-d2',
      ),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://rcpt-bob',
      ),
    );

    Future<void> waitUntil(Future<bool> Function() cond) async {
      final deadline = DateTime.now().add(const Duration(seconds: 5));
      while (DateTime.now().isBefore(deadline)) {
        if (await cond()) return;
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }
      fail('Timed out waiting for condition');
    }

    try {
      final d1PersonaSeed = _fill32(0x51);
      await d1.openOrCreate(
        dbPath: '${d1Dir.path}/mesh_chat.redb',
        anchorPath: '${d1Dir.path}/mesh_chat.redb.anchor',
        masterKey: _fill32(0x61),
        personaSeed: d1PersonaSeed,
        p2pSeed: _fill32(0x71),
        displayName: 'Alice D1',
      );
      await bob.openOrCreate(
        dbPath: '${bobDir.path}/mesh_chat.redb',
        anchorPath: '${bobDir.path}/mesh_chat.redb.anchor',
        masterKey: _fill32(0x63),
        personaSeed: _fill32(0x53),
        p2pSeed: _fill32(0x73),
        displayName: 'Bob',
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
        displayName: 'Alice D2',
      );

      final bobId = await bob.identityInfo();
      final d2Id = await d2.identityInfo();
      final bobInvite = await bob.generateInviteUri(personaSeed: _fill32(0x53));
      final bobContact = await d1.importInviteUri(bobInvite);
      final gid = await d1.connectAndBootstrapContact(
        contactPersonaPk: bobContact.profile.personaPk,
        groupTitle: bobContact.profile.displayName,
        addr: bobId.p2pLocalAddr,
      );
      await waitUntil(
        () async => (await bob.listGroups()).any((g) => g.groupIdHex == gid),
      );

      final d2Kp = await d2.createKeyPackage();
      final d1Id = await d1.identityInfo();
      await d2.expectWelcomeFromPeer(
        peerId: d1Id.p2pPeerId,
        addr: d1Id.p2pLocalAddr,
      );
      await d1.linkSecondaryDeviceToGroup(
        groupIdHex: gid,
        d2KeyPackage: d2Kp,
        d2PeerId: d2Id.p2pPeerId,
        d2Addr: d2Id.p2pLocalAddr,
      );
      await waitUntil(
        () async => (await d2.listGroups()).any((g) => g.groupIdHex == gid),
      );
      await waitUntil(() async {
        final bobGroup = (await bob.listGroups()).firstWhere(
          (g) => g.groupIdHex == gid,
        );
        return bobGroup.peerDevicePks.length == 2;
      });

      // Take D2 offline before Bob sends.
      await d2.dispose();
      await Future<void>.delayed(const Duration(milliseconds: 50));

      final sent = await bob.sendMessage(
        groupIdHex: gid,
        text: 'for both devices',
      );
      await waitUntil(
        () async =>
            (await d1.loadMessages(gid))
                .any((m) => m.msgIdHex == sent.msgIdHex),
      );
      await Future<void>.delayed(const Duration(milliseconds: 100));

      // D1's receipt alone must NOT mark the message acknowledged while D2 is offline.
      final afterD1Ack = (await bob.loadMessages(gid))
          .firstWhere((m) => m.msgIdHex == sent.msgIdHex);
      expect(afterD1Ack.deliveryState, DeliveryState.waitingForPeer);

      // Reconnect D2; it must receive the pending message and then Bob reaches acknowledged.
      late LoopbackAppP2pTransport d2Transport;
      d2 = VaultEngine.inProcess(
        transportFactory: (seed) {
          d2Transport = LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loop://rcpt-d2',
          );
          return d2Transport;
        },
      );
      await d2.openExisting(
        dbPath: d2DbPath,
        anchorPath: '$d2DbPath.anchor',
        masterKey: d2MasterKey,
        p2pSeed: d2P2pSeed,
      );
      await d2Transport.connect(
        bobId.p2pLocalAddr,
        expectedPeerId: bobId.p2pPeerId,
      );

      await waitUntil(
        () async =>
            (await d2.loadMessages(gid))
                .any((m) => m.msgIdHex == sent.msgIdHex),
      );
      await waitUntil(() async {
        final msg = (await bob.loadMessages(gid))
            .firstWhere((m) => m.msgIdHex == sent.msgIdHex);
        return msg.deliveryState == DeliveryState.recipientAcknowledged;
      });
      expect(d2Keystore, isNotNull);
    } finally {
      await d1.dispose();
      await d2.dispose();
      await bob.dispose();
    }
  });

  test('backup pruning retains newest message across outgoing and incoming history', () async {
    final hub = InMemoryP2pHub();
    final aliceDir = Directory('${tempDir.path}/order_alice')..createSync();
    final bobDir = Directory('${tempDir.path}/order_bob')..createSync();
    final dstPrunedDir = Directory('${tempDir.path}/order_dst_pruned')
      ..createSync();
    final dstFullDir = Directory('${tempDir.path}/order_dst_full')
      ..createSync();

    final aliceCtrl = createController(
      dir: aliceDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'order-alice',
    );
    final bobCtrl = createController(
      dir: bobDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'order-bob',
    );
    final dstPrunedCtrl = createController(
      dir: dstPrunedDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'order-dst-pruned',
    );
    final dstFullCtrl = createController(
      dir: dstFullDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'order-dst-full',
    );

    try {
      await aliceCtrl.createIdentity(displayName: 'Alice');
      await bobCtrl.createIdentity(displayName: 'Bob');
      final bobInvite = await bobCtrl.generateInviteUri();
      final bobContact = await aliceCtrl.importInviteUri(bobInvite);
      final gid = await aliceCtrl.connectAndBootstrapContact(
        contact: bobContact,
        addr: bobCtrl.identity!.p2pLocalAddr,
      );
      while (!bobCtrl.groups.any((g) => g.groupIdHex == gid)) {
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }

      // Alice sends older outgoing M1, then Bob replies with newer M2.
      await aliceCtrl.sendMessage(groupIdHex: gid, text: 'M1 outgoing older');
      while (!bobCtrl
          .messagesFor(gid)
          .any((m) => m.text == 'M1 outgoing older')) {
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }
      await Future<void>.delayed(const Duration(milliseconds: 20));
      await bobCtrl.sendMessage(groupIdHex: gid, text: 'M2 incoming newer');
      while (!aliceCtrl
          .messagesFor(gid)
          .any((m) => m.text == 'M2 incoming newer')) {
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }

      final prunedExport = await aliceCtrl.exportMeshBackup(
        includePersonaSeed: true,
        maxMessagesPerGroup: 1,
      );
      await dstPrunedCtrl.restoreFromMeshBackup(
        meshbakBytes: prunedExport.meshbakBytes,
        recoveryKeyBase32: prunedExport.recoveryKeyBase32,
        displayName: 'Alice Pruned',
      );
      dstPrunedCtrl.selectGroup(gid);
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final prunedMsgs = dstPrunedCtrl.messagesFor(gid);
      expect(prunedMsgs.length, 1);
      expect(prunedMsgs.first.text, 'M2 incoming newer');

      final fullExport = await aliceCtrl.exportMeshBackup(
        includePersonaSeed: true,
      );
      await dstFullCtrl.restoreFromMeshBackup(
        meshbakBytes: fullExport.meshbakBytes,
        recoveryKeyBase32: fullExport.recoveryKeyBase32,
        displayName: 'Alice Full',
      );
      dstFullCtrl.selectGroup(gid);
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final fullMsgs = dstFullCtrl.messagesFor(gid);
      expect(fullMsgs.map((m) => m.text).toList(), [
        'M1 outgoing older',
        'M2 incoming newer',
      ]);
    } finally {
      aliceCtrl.dispose();
      bobCtrl.dispose();
      dstPrunedCtrl.dispose();
      dstFullCtrl.dispose();
    }
  });

  test('removing a persona revokes all linked secondary device routes and stops typing presence', () async {
    final hub = InMemoryP2pHub();
    final d1Dir = Directory('${tempDir.path}/rm_d1')..createSync();
    final d2Dir = Directory('${tempDir.path}/rm_d2')..createSync();
    final bobDir = Directory('${tempDir.path}/rm_bob')..createSync();

    final d1 = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://rm-d1',
      ),
    );
    final d2 = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://rm-d2',
      ),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) => LoopbackAppP2pTransport(
        hub: hub,
        peerId: seed,
        localAddr: 'loop://rm-bob',
      ),
    );

    Future<void> waitUntil(Future<bool> Function() cond) async {
      final deadline = DateTime.now().add(const Duration(seconds: 5));
      while (DateTime.now().isBefore(deadline)) {
        if (await cond()) return;
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }
      fail('Timed out waiting for condition');
    }

    try {
      final d1PersonaSeed = _fill32(0x81);
      await d1.openOrCreate(
        dbPath: '${d1Dir.path}/mesh_chat.redb',
        anchorPath: '${d1Dir.path}/mesh_chat.redb.anchor',
        masterKey: _fill32(0x91),
        personaSeed: d1PersonaSeed,
        p2pSeed: _fill32(0xA1),
        displayName: 'Alice D1',
      );
      await bob.openOrCreate(
        dbPath: '${bobDir.path}/mesh_chat.redb',
        anchorPath: '${bobDir.path}/mesh_chat.redb.anchor',
        masterKey: _fill32(0x93),
        personaSeed: _fill32(0x83),
        p2pSeed: _fill32(0xA3),
        displayName: 'Bob',
      );
      final enrollReq = await d2.prepareDelegatedEnrollment(
        dbPath: '${d2Dir.path}/mesh_chat.redb',
        anchorPath: '${d2Dir.path}/mesh_chat.redb.anchor',
        masterKey: _fill32(0x92),
      );
      final authBundle = await d1.authorizeSecondaryDevice(
        personaSeed: d1PersonaSeed,
        deviceMlsPk: enrollReq.deviceMlsPk,
        deviceNonce: enrollReq.deviceNonce,
      );
      await d2.openWithAuthorization(
        dbPath: '${d2Dir.path}/mesh_chat.redb',
        anchorPath: '${d2Dir.path}/mesh_chat.redb.anchor',
        masterKey: _fill32(0x92),
        p2pSeed: _fill32(0xA2),
        authorizationCbor: authBundle.authorizationCbor,
        displayName: 'Alice D2',
      );

      final d1Id = await d1.identityInfo();
      final d2Id = await d2.identityInfo();
      final bobId = await bob.identityInfo();
      final bobInvite = await bob.generateInviteUri(personaSeed: _fill32(0x83));
      final bobContact = await d1.importInviteUri(bobInvite);
      final gid = await d1.connectAndBootstrapContact(
        contactPersonaPk: bobContact.profile.personaPk,
        groupTitle: bobContact.profile.displayName,
        addr: bobId.p2pLocalAddr,
      );
      await waitUntil(
        () async => (await bob.listGroups()).any((g) => g.groupIdHex == gid),
      );

      final d2Kp = await d2.createKeyPackage();
      await d2.expectWelcomeFromPeer(
        peerId: d1Id.p2pPeerId,
        addr: d1Id.p2pLocalAddr,
      );
      await d1.linkSecondaryDeviceToGroup(
        groupIdHex: gid,
        d2KeyPackage: d2Kp,
        d2PeerId: d2Id.p2pPeerId,
        d2Addr: d2Id.p2pLocalAddr,
      );
      await waitUntil(() async {
        final bobGroup = (await bob.listGroups()).firstWhere(
          (g) => g.groupIdHex == gid,
        );
        return bobGroup.peerDevicePks.length == 2;
      });

      await bob.removePersonaFromGroup(
        groupIdHex: gid,
        targetPersonaPk: d1Id.personaPk,
      );
      final bobGroupAfter = (await bob.listGroups()).firstWhere(
        (g) => g.groupIdHex == gid,
      );
      expect(bobGroupAfter.peerDevicePks, isEmpty);

      var d2SawTyping = false;
      final sub = d2.events.listen((ev) {
        if (ev is TypingUpdatedEvent) d2SawTyping = true;
      });
      await bob.sendTyping(groupIdHex: gid, active: true);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      await sub.cancel();
      expect(d2SawTyping, isFalse);
    } finally {
      await d1.dispose();
      await d2.dispose();
      await bob.dispose();
    }
  });

  test('restored vault initializes nextDeviceIssuedSeq above 1 for secondary device authorization', () async {
    final hub = InMemoryP2pHub();
    final srcDir = Directory('${tempDir.path}/seq_src')..createSync();
    final dstDir = Directory('${tempDir.path}/seq_dst')..createSync();
    final d2Dir = Directory('${tempDir.path}/seq_d2')..createSync();

    final srcCtrl = createController(
      dir: srcDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'seq-src',
    );
    final dstCtrl = createController(
      dir: dstDir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'seq-dst',
    );
    final d2Ctrl = createController(
      dir: d2Dir,
      keystore: InMemoryKeystoreService(),
      hub: hub,
      label: 'seq-d2',
    );

    try {
      await srcCtrl.createIdentity(displayName: 'Alice');
      final exported = await srcCtrl.exportMeshBackup(includePersonaSeed: true);
      await dstCtrl.restoreFromMeshBackup(
        meshbakBytes: exported.meshbakBytes,
        recoveryKeyBase32: exported.recoveryKeyBase32,
        displayName: 'Alice Restored',
      );

      final enrollReq = await d2Ctrl.prepareSecondaryDeviceLink();
      final authBundle = await dstCtrl.authorizeSecondaryDevice(
        enrollmentToken: enrollReq.encodeToken(),
      );
      final decoded = DeviceAuthorizationBundle.decodeToken(
        authBundle.encodeToken(),
      );
      expect(decoded.issuedSeq, greaterThan(1));
    } finally {
      srcCtrl.dispose();
      dstCtrl.dispose();
      d2Ctrl.dispose();
    }
  });
}
