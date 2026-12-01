import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:mesh_chat_app/core/formatters.dart';
import 'package:mesh_chat_app/services/p2p_transport.dart';
import 'package:mesh_chat_app/services/vault_engine.dart';
import 'package:mesh_chat_app/services/vault_protocol.dart';
import 'package:path/path.dart' as p;

void main() {
  test('real LanAppP2pTransport bootstrap and bidirectional chat', () async {
    final tempDir = Directory.systemTemp.createTempSync('mesh_chat_lan_test_');
    addTearDown(() {
      if (tempDir.existsSync()) {
        tempDir.deleteSync(recursive: true);
      }
    });

    final alice = VaultEngine.inProcess(
      transportFactory: (seed) =>
          LanAppP2pTransport(seed: seed, bindAddr: '127.0.0.1:0'),
    );
    final bob = VaultEngine.inProcess(
      transportFactory: (seed) =>
          LanAppP2pTransport(seed: seed, bindAddr: '127.0.0.1:0'),
    );

    final aliceSeed = generateRandomBytes(32);
    final bobSeed = generateRandomBytes(32);

    await alice.openOrCreate(
      dbPath: p.join(tempDir.path, 'alice_lan.redb'),
      masterKey: generateRandomBytes(32),
      personaSeed: aliceSeed,
      p2pSeed: generateRandomBytes(32),
      displayName: 'AliceLAN',
    );
    final bobInfo = await bob.openOrCreate(
      dbPath: p.join(tempDir.path, 'bob_lan.redb'),
      masterKey: generateRandomBytes(32),
      personaSeed: bobSeed,
      p2pSeed: generateRandomBytes(32),
      displayName: 'BobLAN',
    );
    expect(bobInfo.p2pLocalAddr, isNotEmpty);

    final bobInvite = await bob.generateInviteUri(personaSeed: bobSeed);
    final bobContact = await alice.importInviteUri(bobInvite);

    final bobBootstrapped = Completer<String>();
    final sub1 = bob.events.listen((event) {
      if (event is BootstrapCompletedEvent && !bobBootstrapped.isCompleted) {
        bobBootstrapped.complete(event.groupIdHex);
      }
    });

    final groupIdHex = await alice.connectAndBootstrapContact(
      addr: bobInfo.p2pLocalAddr,
      contactPersonaPk: bobContact.profile.personaPk,
      groupTitle: 'BobLAN',
    );
    expect(await bobBootstrapped.future, equals(groupIdHex));
    await sub1.cancel();

    final bobGotMsg = Completer<void>();
    final sub2 = bob.events.listen((event) {
      if (event is MessagesUpdatedEvent &&
          event.groupIdHex == groupIdHex &&
          !bobGotMsg.isCompleted) {
        bobGotMsg.complete();
      }
    });
    await alice.sendMessage(groupIdHex: groupIdHex, text: 'Over real LAN!');
    await bobGotMsg.future;
    await sub2.cancel();

    final msgs = await bob.loadMessages(groupIdHex);
    expect(msgs.single.text, equals('Over real LAN!'));

    await alice.dispose();
    await bob.dispose();
  });
}
