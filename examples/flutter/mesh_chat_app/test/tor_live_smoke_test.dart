import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:mesh_chat_app/services/app_controller.dart';
import 'package:mesh_chat_app/services/keystore_service.dart';
import 'package:mesh_chat_app/services/p2p_transport.dart';
import 'package:mesh_chat_app/services/vault_engine.dart';
import 'package:mesh_chat_app/services/vault_protocol.dart';

void main() {
  final runLive = Platform.environment['MESH_CHAT_LIVE_TOR'] == '1';

  test(
    'live two-device Arti .onion bootstrap, invite, and MLS message',
    () async {
      final root = Directory.systemTemp.createTempSync('mesh_chat_live_tor_');
      addTearDown(() {
        try {
          if (root.existsSync()) {
            root.deleteSync(recursive: true);
          }
        } catch (_) {}
      });

      final dirA = Directory('${root.path}/alice')..createSync();
      final dirB = Directory('${root.path}/bob')..createSync();

      AppController buildTorController(Directory dir) => AppController(
        keystore: InMemoryKeystoreService(),
        supportDirProvider: () async => dir,
        engineFactory: () async =>
            VaultEngine.inProcess(initialTransportMode: AppTransportMode.tor),
      );

      final alice = buildTorController(dirA);
      final bob = buildTorController(dirB);
      addTearDown(alice.dispose);
      addTearDown(bob.dispose);

      await alice.initialize();
      await alice.createIdentity(displayName: 'Live Alice');
      await bob.initialize();
      await bob.createIdentity(displayName: 'Live Bob');

      Future<String> waitForOnion(AppController ctrl, String label) async {
        final deadline = DateTime.now().add(const Duration(seconds: 150));
        while (DateTime.now().isBefore(deadline)) {
          final id = ctrl.identity;
          if (id != null && id.transportStatus == AppTransportStatus.failed) {
            fail('$label Tor failed to start: ${id.transportError}');
          }
          if (id != null &&
              id.transportStatus == AppTransportStatus.ready &&
              id.p2pLocalAddr.contains('.onion:')) {
            return id.p2pLocalAddr;
          }
          await Future<void>.delayed(const Duration(milliseconds: 500));
        }
        fail('$label timed out waiting for .onion address');
      }

      final addrs = await Future.wait([
        waitForOnion(alice, 'Alice'),
        waitForOnion(bob, 'Bob'),
      ]);
      final bobOnionAddr = addrs[1];

      final bobInvite = await bob.generateInviteUri();
      final bobContact = await alice.importInviteUri(bobInvite);

      // Newly published v3 onion descriptors can take 20-60s to become reachable.
      late String groupIdHex;
      Object? lastErr;
      final dialDeadline = DateTime.now().add(const Duration(seconds: 120));
      var connected = false;
      while (DateTime.now().isBefore(dialDeadline)) {
        try {
          groupIdHex = await alice.connectAndBootstrapContact(
            addr: bobOnionAddr,
            contact: bobContact,
          );
          connected = true;
          break;
        } catch (e) {
          lastErr = e;
          await Future<void>.delayed(const Duration(seconds: 5));
        }
      }
      expect(
        connected,
        isTrue,
        reason: 'Failed to connect to Bob onion $bobOnionAddr: $lastErr',
      );

      await alice.sendMessage(
        groupIdHex: groupIdHex,
        text: 'Hello over live Tor!',
      );

      final recvDeadline = DateTime.now().add(const Duration(seconds: 45));
      var received = false;
      while (DateTime.now().isBefore(recvDeadline)) {
        if (bob.groups.any((g) => g.groupIdHex == groupIdHex)) {
          bob.selectGroup(groupIdHex);
          final msgs = bob.messagesFor(groupIdHex);
          if (msgs.any((m) => m.text == 'Hello over live Tor!')) {
            received = true;
            break;
          }
        }
        await Future<void>.delayed(const Duration(milliseconds: 500));
      }
      expect(received, isTrue);
    },
    skip: runLive ? false : 'Set MESH_CHAT_LIVE_TOR=1 to run live two-device Arti .onion smoke test',
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
