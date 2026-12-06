import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:mesh_chat_app/core/formatters.dart';
import 'package:mesh_chat_app/features/contacts/contacts_screen.dart';
import 'package:mesh_chat_app/features/settings/settings_screen.dart';
import 'package:mesh_chat_app/services/app_controller.dart';
import 'package:mesh_chat_app/services/keystore_service.dart';
import 'package:mesh_chat_app/services/p2p_transport.dart';
import 'package:mesh_chat_app/services/vault_engine.dart';
import 'package:mesh_chat_app/services/vault_protocol.dart';

class _ToggleTorTransport extends LoopbackAppP2pTransport {
  _ToggleTorTransport({
    required super.hub,
    required super.peerId,
    required super.localAddr,
    required this.shouldFail,
  }) : super(mode: AppTransportMode.tor);

  final bool shouldFail;

  @override
  Future<void> start() async {
    if (shouldFail) {
      throw StateError('Simulated offline Tor bootstrap');
    }
    await super.start();
  }
}

void main() {
  late Directory tempDir;
  late InMemoryP2pHub hub;

  setUp(() {
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_slice1_');
    hub = InMemoryP2pHub();
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  testWidgets('Settings shows Tor failure and Retry Tor recovers', (
    WidgetTester tester,
  ) async {
    var failTor = true;
    final registry = AppTransportRegistry()
      ..register(
        AppTransportMode.tor,
        (seed) => _ToggleTorTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9471',
          shouldFail: failTor,
        ),
      );

    final controller = AppController(
      keystore: InMemoryKeystoreService(),
      supportDirProvider: () async => tempDir,
      engineFactory: () async => VaultEngine.inProcess(
        transportRegistry: registry,
        initialTransportMode: AppTransportMode.tor,
      ),
    );
    await tester.runAsync(() async {
      await controller.initialize();
      await controller.createIdentity(displayName: 'Tor Alice');
      for (
        var i = 0;
        i < 50 &&
            controller.identity?.transportStatus != AppTransportStatus.failed;
        i++
      ) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
    });
    addTearDown(controller.dispose);

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: ListenableBuilder(
            listenable: controller,
            builder: (context, _) => SettingsScreen(controller: controller),
          ),
        ),
      ),
    );
    await tester.pump();

    expect(find.textContaining('Tor failed to start'), findsOneWidget);
    expect(find.text('Retry Tor'), findsOneWidget);

    // Retrying while still offline catches the error and shows a SnackBar.
    await tester.runAsync(() async {
      await tester.tap(find.text('Retry Tor'));
      await Future<void>.delayed(const Duration(milliseconds: 50));
    });
    await tester.pump();
    expect(find.textContaining('Tor retry failed'), findsOneWidget);
    expect(find.text('Retry Tor'), findsOneWidget);

    failTor = false;
    await tester.runAsync(() async {
      await tester.tap(find.text('Retry Tor'));
      for (
        var i = 0;
        i < 50 &&
            controller.identity?.transportStatus != AppTransportStatus.ready;
        i++
      ) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
    });
    await tester.pumpAndSettle();

    expect(find.text('Retry Tor'), findsNothing);
    expect(
      find.text(
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9471',
      ),
      findsOneWidget,
    );
  });

  testWidgets(
    'ContactDetailPane autofills address when transport peerId differs from devicePkHex',
    (WidgetTester tester) async {
      final dirA = Directory('${tempDir.path}/a')..createSync();
      final dirB = Directory('${tempDir.path}/b')..createSync();

      AppController buildCtrl(Directory dir, String addr) {
        return AppController(
          keystore: InMemoryKeystoreService(),
          supportDirProvider: () async => dir,
          engineFactory: () async => VaultEngine.inProcess(
            transportFactory: (seed) => LoopbackAppP2pTransport(
              hub: hub,
              peerId: seed,
              localAddr: addr,
            ),
          ),
        );
      }

      final alice = buildCtrl(dirA, 'loopback://alice_autofill');
      final bob = buildCtrl(dirB, 'loopback://bob_autofill');

      await tester.runAsync(() async {
        await alice.initialize();
        await alice.createIdentity(displayName: 'Alice');
        await bob.initialize();
        await bob.createIdentity(displayName: 'Bob');
      });
      addTearDown(alice.dispose);
      addTearDown(bob.dispose);

      final bobInvite = await tester.runAsync(() => bob.generateInviteUri());
      final bobContact = await tester.runAsync(
        () => alice.importInviteUri(bobInvite!),
      );
      final bobTransportPeerHex = encodeHex(bob.identity!.p2pPeerId);
      expect(bobTransportPeerHex, isNot(bobContact!.devicePkHex));

      await tester.runAsync(() async {
        await alice.connectAndBootstrapContact(
          addr: 'loopback://bob_autofill',
          contact: bobContact,
        );
      });

      final refreshedBob = alice.contactByPersonaHex(bobContact.personaPkHex)!;
      expect(refreshedBob.peerIdsHex, contains(bobTransportPeerHex));

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: ContactDetailPane(
              controller: alice,
              personaPkHex: bobContact.personaPkHex,
              onStartedChat: (_) {},
            ),
          ),
        ),
      );
      await tester.pump();

      final field = tester.widget<TextField>(find.byType(TextField).first);
      expect(field.controller?.text, 'loopback://bob_autofill');
    },
  );

  testWidgets(
    'VaultEngine.sanitizeErrorMessage redacts paths and SettingsScreen ChoiceChip shows sanitized error SnackBar',
    (WidgetTester tester) async {
      final sanitized = VaultEngine.sanitizeErrorMessage(
        r'Failed at /Users/alice/tor_state and C:\Users\Alice Smith\tor_state (https://example.org/docs/tor)',
      );
      expect(sanitized, isNot(contains('/Users/alice')));
      expect(sanitized, isNot(contains('Alice Smith')));
      expect(sanitized, contains('<path>'));
      expect(sanitized, contains('https://example.org/docs/tor'));

      final registry = AppTransportRegistry()
        ..register(
          AppTransportMode.lan,
          (seed) => LoopbackAppP2pTransport(
            hub: hub,
            peerId: seed,
            localAddr: 'loopback://slice5_lan',
          ),
        )
        ..register(AppTransportMode.tor, (seed) {
          throw StateError(
            'Tor failed at /Users/alice/Library/Application Support/tor_state',
          );
        });

      final controller = AppController(
        keystore: InMemoryKeystoreService(),
        supportDirProvider: () async => tempDir,
        engineFactory: () async =>
            VaultEngine.inProcess(transportRegistry: registry),
      );

      await tester.runAsync(() async {
        await controller.initialize();
        await controller.createIdentity(displayName: 'Alice');
      });
      addTearDown(controller.dispose);

      await tester.pumpWidget(
        MaterialApp(home: SettingsScreen(controller: controller)),
      );
      await tester.pump();

      await tester.runAsync(() async {
        await tester.tap(find.text('Tor (Arti .onion)'));
        await Future<void>.delayed(const Duration(milliseconds: 50));
      });
      await tester.pump();

      expect(find.textContaining('<path>'), findsOneWidget);
      expect(find.textContaining('/Users/alice'), findsNothing);
    },
  );
}
