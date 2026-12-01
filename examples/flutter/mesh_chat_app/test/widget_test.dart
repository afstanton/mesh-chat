import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mesh_chat_app/core/formatters.dart';
import 'package:mesh_chat_app/main.dart';
import 'package:mesh_chat_app/services/app_controller.dart';
import 'package:mesh_chat_app/services/keystore_service.dart';
import 'package:mesh_chat_app/services/p2p_transport.dart';
import 'package:mesh_chat_app/services/vault_engine.dart';

void main() {
  late Directory tempDir;
  late InMemoryP2pHub hub;

  setUp(() {
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_widget_test_');
    hub = InMemoryP2pHub();
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  AppController buildTestController() {
    var idx = 0;
    return AppController(
      keystore: InMemoryKeystoreService(),
      supportDirProvider: () async => tempDir,
      engineFactory: () async => VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://test_${idx++}',
        ),
      ),
    );
  }

  testWidgets('onboarding creates identity and adapts between compact & wide', (
    WidgetTester tester,
  ) async {
    final controller = buildTestController();
    await tester.runAsync(() => controller.initialize());

    tester.view.physicalSize = const Size(420, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    await tester.pumpWidget(MeshChatApp(controller: controller));
    await tester.pump();

    expect(find.text('Create Identity'), findsOneWidget);

    await tester.enterText(find.byType(TextField), 'Tester');
    await tester.runAsync(() async {
      await controller.createIdentity(displayName: 'Tester');
    });
    await tester.pump();
    await tester.pump();

    // Compact layout shows NavigationBar.
    expect(find.byType(NavigationBar), findsOneWidget);
    expect(find.byType(NavigationRail), findsNothing);

    // Wide layout shows NavigationRail.
    tester.view.physicalSize = const Size(1000, 800);
    await tester.pump();
    expect(find.byType(NavigationRail), findsOneWidget);
    expect(find.byType(NavigationBar), findsNothing);

    controller.dispose();
  });

  testWidgets('contacts tab displays imported contact and safety number', (
    WidgetTester tester,
  ) async {
    final controller = buildTestController();
    late String invite;
    late VaultEngine bob;
    await tester.runAsync(() async {
      await controller.initialize();
      await controller.createIdentity(displayName: 'Alice');

      // Create a second in-process vault to generate a valid ContactCard invite.
      bob = VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://bob_widget',
        ),
      );
      final bobSeed = generateRandomBytes(32);
      await bob.openOrCreate(
        dbPath: '${tempDir.path}/bob_widget.redb',
        masterKey: generateRandomBytes(32),
        personaSeed: bobSeed,
        p2pSeed: generateRandomBytes(32),
        displayName: 'Bob',
      );
      invite = await bob.generateInviteUri(personaSeed: bobSeed);
      await controller.importInviteUri(invite);
    });

    tester.view.physicalSize = const Size(1000, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    await tester.pumpWidget(MeshChatApp(controller: controller));
    await tester.pump();

    await tester.tap(find.text('Contacts'));
    await tester.pump();

    expect(find.text('Bob'), findsWidgets);
    expect(find.text('Safety Number'), findsOneWidget);
    expect(find.text('Verified Safety Number'), findsOneWidget);

    await tester.runAsync(() => bob.dispose());
    controller.dispose();
  });
}
