import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:mesh_chat_app/features/conversation/conversation_screen.dart';
import 'package:mesh_chat_app/features/settings/settings_screen.dart';
import 'package:mesh_chat_app/services/app_controller.dart';
import 'package:mesh_chat_app/services/clipboard_guard.dart';
import 'package:mesh_chat_app/services/keystore_service.dart';
import 'package:mesh_chat_app/services/p2p_transport.dart';
import 'package:mesh_chat_app/services/vault_engine.dart';
import 'package:mesh_chat_app/services/vault_protocol.dart';

Uint8List _fill(int length, int value) =>
    Uint8List(length)..fillRange(0, length, value);

void main() {
  group('Slice 2A: D2 verification fingerprint', () {
    test(
      'verificationFingerprint hashes complete deviceMlsPk and deviceNonce',
      () {
        final baseKey = _fill(32, 0xAA);
        final baseNonce = _fill(16, 0x11);
        final base = DelegatedEnrollmentRequest(
          deviceMlsPk: baseKey,
          deviceNonce: baseNonce,
        );

        final tailKey = Uint8List.fromList(baseKey)..[31] ^= 0x01;
        final tailNonce = Uint8List.fromList(baseNonce)..[15] ^= 0x01;
        final diffTailKey = DelegatedEnrollmentRequest(
          deviceMlsPk: tailKey,
          deviceNonce: baseNonce,
        );
        final diffTailNonce = DelegatedEnrollmentRequest(
          deviceMlsPk: baseKey,
          deviceNonce: tailNonce,
        );

        expect(
          base.verificationFingerprint(),
          matches(
            RegExp(r'^[0-9A-F]{4}(-[0-9A-F]{4}){3} • [0-9A-F]{4}-[0-9A-F]{4}$'),
          ),
        );
        expect(
          diffTailKey.verificationFingerprint(),
          isNot(base.verificationFingerprint()),
        );
        expect(
          diffTailNonce.verificationFingerprint(),
          isNot(base.verificationFingerprint()),
        );
      },
    );

    testWidgets(
      'Authorize Secondary Device requires fingerprint confirmation before signing',
      (WidgetTester tester) async {
        final tempDir = Directory.systemTemp.createTempSync('mesh_chat_s2a_');
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });
        final hub = InMemoryP2pHub();
        final controller = AppController(
          keystore: InMemoryKeystoreService(),
          supportDirProvider: () async => tempDir,
          engineFactory: () async => VaultEngine.inProcess(
            transportFactory: (seed) => LoopbackAppP2pTransport(
              hub: hub,
              peerId: seed,
              localAddr: 'loopback://s2a',
            ),
          ),
        );
        await tester.runAsync(() async {
          await controller.initialize();
          await controller.createIdentity(displayName: 'Primary');
        });
        addTearDown(controller.dispose);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(body: SettingsScreen(controller: controller)),
          ),
        );
        await tester.pump();

        await tester.scrollUntilVisible(
          find.text('Authorize D2'),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.ensureVisible(find.text('Authorize D2'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Authorize D2'));
        await tester.pumpAndSettle();

        final req = DelegatedEnrollmentRequest(
          deviceMlsPk: _fill(32, 0xAB),
          deviceNonce: _fill(16, 0xCD),
        );
        await tester.enterText(
          find.widgetWithText(TextField, 'Enrollment token'),
          req.encodeToken(),
        );
        await tester.pump();

        expect(
          find.text(
            'Target device fingerprint: ${req.verificationFingerprint()}',
          ),
          findsOneWidget,
        );

        FilledButton signButton() => tester.widget<FilledButton>(
          find.widgetWithText(FilledButton, 'Sign Authorization'),
        );
        expect(signButton().onPressed, isNull);

        await tester.tap(
          find.text('I verified this fingerprint matches my second device'),
        );
        await tester.pump();
        expect(signButton().onPressed, isNotNull);
      },
    );
  });

  group('Slice 2B: Restored archive read-only UX', () {
    testWidgets(
      'Restored group is marked isRestoredArchive and disables composer',
      (WidgetTester tester) async {
        final tempDir = Directory.systemTemp.createTempSync('mesh_chat_s2b_');
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });
        final srcDir = Directory('${tempDir.path}/src')..createSync();
        final dstDir = Directory('${tempDir.path}/dst')..createSync();
        final hub = InMemoryP2pHub();
        var idx = 0;

        AppController buildCtrl(Directory dir) => AppController(
          keystore: InMemoryKeystoreService(),
          supportDirProvider: () async => dir,
          engineFactory: () async => VaultEngine.inProcess(
            transportFactory: (seed) => LoopbackAppP2pTransport(
              hub: hub,
              peerId: seed,
              localAddr: 'loopback://s2b_${idx++}',
            ),
          ),
        );

        final src = buildCtrl(srcDir);
        final dst = buildCtrl(dstDir);
        late Uint8List backupBytes;
        late String recoveryKey;
        await tester.runAsync(() async {
          await src.initialize();
          await src.createIdentity(displayName: 'Alice');
          final grp = await src.createLocalGroup('Notes');
          await src.sendMessage(groupIdHex: grp.groupIdHex, text: 'Archived');
          final exported = await src.exportMeshBackup(includePersonaSeed: true);
          backupBytes = exported.meshbakBytes;
          recoveryKey = exported.recoveryKeyBase32;
          src.dispose();

          await dst.initialize();
          await dst.restoreFromMeshBackup(
            meshbakBytes: backupBytes,
            recoveryKeyBase32: recoveryKey,
            displayName: 'Alice Restored',
          );
        });
        addTearDown(dst.dispose);

        expect(dst.groups, hasLength(1));
        final restoredGroup = dst.groups.single;
        expect(restoredGroup.isRestoredArchive, isTrue);

        await tester.runAsync(() async {
          dst.selectGroup(restoredGroup.groupIdHex);
          for (
            var i = 0;
            i < 50 && dst.messagesFor(restoredGroup.groupIdHex).isEmpty;
            i++
          ) {
            await Future<void>.delayed(const Duration(milliseconds: 10));
          }
        });

        await tester.pumpWidget(
          MaterialApp(
            home: ConversationScreen(
              controller: dst,
              groupIdHex: restoredGroup.groupIdHex,
            ),
          ),
        );
        await tester.pump();

        expect(
          find.textContaining('Restored archive (read-only)'),
          findsOneWidget,
        );
        expect(find.textContaining('Read-only archive'), findsOneWidget);
        expect(find.byTooltip('Send'), findsNothing);
        expect(find.widgetWithText(TextField, 'Message'), findsNothing);
        expect(find.textContaining('1970'), findsNothing);

        // Long-pressing a restored message does not open Reply/Edit/Delete actions.
        await tester.longPress(find.text('Archived'));
        await tester.pumpAndSettle();
        expect(find.text('Reply'), findsNothing);
        expect(find.text('Delete'), findsNothing);

        // Engine also rejects mutations on read-only restored archives.
        final msg = dst.messagesFor(restoredGroup.groupIdHex).single;
        await tester.runAsync(() async {
          await expectLater(
            dst.sendMessage(groupIdHex: restoredGroup.groupIdHex, text: 'new'),
            throwsStateError,
          );
          await expectLater(
            dst.editMessage(
              groupIdHex: restoredGroup.groupIdHex,
              targetMsgIdHex: msg.msgIdHex,
              newText: 'edited',
            ),
            throwsStateError,
          );
          await expectLater(
            dst.deleteMessage(
              groupIdHex: restoredGroup.groupIdHex,
              targetMsgIdHex: msg.msgIdHex,
            ),
            throwsStateError,
          );
          await expectLater(
            dst.sendReaction(
              groupIdHex: restoredGroup.groupIdHex,
              targetMsgIdHex: msg.msgIdHex,
              emoji: '👍',
            ),
            throwsStateError,
          );
        });
        expect(
          dst.messagesFor(restoredGroup.groupIdHex).single.text,
          'Archived',
        );
      },
    );
  });

  group('Slice 2C: SensitiveClipboard hygiene', () {
    test('copySensitive clears clipboard after TTL if unchanged', () async {
      String current = '';
      final writes = <String>[];
      final guard = SensitiveClipboard(
        writeClipboard: (text) async {
          current = text;
          writes.add(text);
        },
        readClipboard: () async => current,
      );
      addTearDown(guard.dispose);

      await guard.copySensitive(
        'secret-recovery-key',
        ttl: const Duration(milliseconds: 25),
      );
      expect(current, 'secret-recovery-key');
      for (var i = 0; i < 50 && current.isNotEmpty; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect(current, isEmpty);
      expect(writes, ['secret-recovery-key', '']);
    });

    test('copySensitive does not overwrite newer clipboard content', () async {
      String current = '';
      final guard = SensitiveClipboard(
        writeClipboard: (text) async => current = text,
        readClipboard: () async => current,
      );
      addTearDown(guard.dispose);

      await guard.copySensitive(
        'secret-recovery-key',
        ttl: const Duration(milliseconds: 25),
      );
      current = 'user-copied-something-else';
      await Future<void>.delayed(const Duration(milliseconds: 60));
      expect(current, 'user-copied-something-else');
    });

    test('dispose immediately clears pending secret if unchanged', () async {
      String current = '';
      final guard = SensitiveClipboard(
        writeClipboard: (text) async => current = text,
        readClipboard: () async => current,
      );

      await guard.copySensitive(
        'secret-recovery-key',
        ttl: const Duration(seconds: 60),
      );
      expect(current, 'secret-recovery-key');
      guard.dispose();
      await Future<void>.delayed(Duration.zero);
      expect(current, isEmpty);
    });
  });
}
