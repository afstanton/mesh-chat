import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:mesh_chat_dart/mesh_chat_dart.dart';

void main() {
  final dir = Directory.systemTemp.createTempSync('mesh_chat_example_');
  try {
    final alice = ChatDevice.openOrCreate(
      dbPath: '${dir.path}/alice.redb',
      masterKey: Uint8List(32)..[0] = 1,
      personaSeed: Uint8List(32)..[0] = 2,
    );
    final bob = ChatDevice.openOrCreate(
      dbPath: '${dir.path}/bob.redb',
      masterKey: Uint8List(32)..[0] = 3,
      personaSeed: Uint8List(32)..[0] = 4,
    );

    final groupId = Uint8List.fromList(utf8.encode('example-room'));
    final aliceGroup = ChatGroupHandle.create(
      device: alice,
      groupId: groupId,
      rosterPersonaPks: [alice.personaPk, bob.personaPk],
    );

    final bobKp = bob.createKeyPackage();
    final added = aliceGroup.addLeaves(
      keyPackages: [bobKp],
      rosterPersonaPks: [alice.personaPk, bob.personaPk],
    );

    final bobGroup = ChatGroupHandle.joinFromWelcome(
      device: bob,
      welcomeFrame: added.welcomeFrame,
      expectedGroupId: groupId,
      rosterPersonaPks: [alice.personaPk, bob.personaPk],
    );

    final sent = aliceGroup.sendChat(text: 'Hello from Dart!');
    final events = bobGroup.receiveFrame(
      frame: sent.wireFrame,
      rosterPersonaPks: [alice.personaPk, bob.personaPk],
    );

    for (final ev in events) {
      if (ev is ChatMessageReceivedEvent) {
        print('Bob received: ${ev.envelope.text}');
      }
    }

    bobGroup.dispose();
    aliceGroup.dispose();
    bob.dispose();
    alice.dispose();
  } finally {
    dir.deleteSync(recursive: true);
  }
}
