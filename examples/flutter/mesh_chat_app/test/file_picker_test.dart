import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_selector_platform_interface/file_selector_platform_interface.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:mesh_chat_app/features/contacts/contacts_screen.dart';
import 'package:mesh_chat_app/features/onboarding/onboarding_screen.dart';
import 'package:mesh_chat_app/features/settings/settings_screen.dart';
import 'package:mesh_chat_app/services/app_controller.dart';
import 'package:mesh_chat_app/services/contacts_codec.dart';
import 'package:mesh_chat_app/services/file_picker_service.dart';
import 'package:mesh_chat_app/services/keystore_service.dart';
import 'package:mesh_chat_app/services/p2p_transport.dart';
import 'package:mesh_chat_app/services/vault_engine.dart';
import 'package:mesh_chat_dart/mesh_chat_dart.dart';

class FakeAppFilePicker extends AppFilePicker {
  String? nextSavePath;
  PickedFileData? nextOpenFile;

  Uint8List? lastSavedBytes;
  String? lastSuggestedName;
  List<String>? lastSaveExtensions;
  List<String>? lastSaveUtis;
  List<String>? lastSaveMimeTypes;
  int buildBytesCallCount = 0;

  int? lastOpenMaxBytes;
  List<String>? lastOpenExtensions;
  List<String>? lastOpenUtis;
  List<String>? lastOpenMimeTypes;

  @override
  Future<String?> saveBytes({
    required FutureOr<Uint8List> Function() buildBytes,
    required String suggestedName,
    String? dialogTitle,
    List<String> extensions = const [],
    List<String> uniformTypeIdentifiers = const [],
    List<String> mimeTypes = const [],
    String? typeLabel,
  }) async {
    lastSuggestedName = suggestedName;
    lastSaveExtensions = extensions;
    lastSaveUtis = uniformTypeIdentifiers;
    lastSaveMimeTypes = mimeTypes;
    if (nextSavePath == null) {
      return null;
    }
    buildBytesCallCount++;
    lastSavedBytes = await buildBytes();
    return nextSavePath;
  }

  @override
  Future<PickedFileData?> openBytes({
    required int maxBytes,
    String? dialogTitle,
    List<String> extensions = const [],
    List<String> uniformTypeIdentifiers = const [],
    List<String> mimeTypes = const [],
    String? typeLabel,
  }) async {
    lastOpenMaxBytes = maxBytes;
    lastOpenExtensions = extensions;
    lastOpenUtis = uniformTypeIdentifiers;
    lastOpenMimeTypes = mimeTypes;
    return nextOpenFile;
  }
}

class _FakeFileSelectorPlatform extends FileSelectorPlatform {
  List<XTypeGroup>? lastAcceptedTypeGroups;
  XFile? nextOpenFile;
  FileSaveLocation? nextSaveLocation;
  bool throwOnGetSaveLocation = false;

  @override
  Future<XFile?> openFile({
    List<XTypeGroup>? acceptedTypeGroups,
    String? initialDirectory,
    String? confirmButtonText,
  }) async {
    lastAcceptedTypeGroups = acceptedTypeGroups;
    return nextOpenFile;
  }

  @override
  Future<FileSaveLocation?> getSaveLocation({
    List<XTypeGroup>? acceptedTypeGroups,
    SaveDialogOptions options = const SaveDialogOptions(),
  }) async {
    if (throwOnGetSaveLocation) {
      throw UnimplementedError('getSaveLocation is unsupported on mobile');
    }
    lastAcceptedTypeGroups = acceptedTypeGroups;
    return nextSaveLocation;
  }
}

class _BoundedStreamXFile extends XFile {
  _BoundedStreamXFile({required this.reportedLength, required this.chunks})
    : super.fromData(Uint8List(0), name: 'test.bin');

  final int reportedLength;
  final List<Uint8List> chunks;
  bool streamReadStarted = false;

  @override
  Future<int> length() async => reportedLength;

  @override
  Stream<Uint8List> openRead([int? start, int? end]) async* {
    streamReadStarted = true;
    for (final chunk in chunks) {
      yield chunk;
    }
  }
}

void main() {
  late Directory tempDir;
  late InMemoryP2pHub hub;

  setUp(() {
    tempDir = Directory.systemTemp.createTempSync('mesh_chat_file_picker_');
    hub = InMemoryP2pHub();
  });

  tearDown(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  AppController buildController({
    required Directory dir,
    required FakeAppFilePicker picker,
  }) {
    var idx = 0;
    return AppController(
      keystore: InMemoryKeystoreService(),
      supportDirProvider: () async => dir,
      filePicker: picker,
      engineFactory: () async => VaultEngine.inProcess(
        transportFactory: (seed) => LoopbackAppP2pTransport(
          hub: hub,
          peerId: seed,
          localAddr: 'loopback://fp_${idx++}',
        ),
      ),
    );
  }

  testWidgets('backup export picks destination first and handles cancel', (
    WidgetTester tester,
  ) async {
    final picker = FakeAppFilePicker();
    final controller = buildController(dir: tempDir, picker: picker);
    await tester.runAsync(() async {
      await controller.initialize();
      await controller.createIdentity(displayName: 'Alice');
    });
    addTearDown(controller.dispose);

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: SettingsScreen(controller: controller)),
      ),
    );
    await tester.pump();

    await tester.scrollUntilVisible(
      find.text('Export .meshbak'),
      200,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.tap(find.text('Export .meshbak'));
    await tester.pumpAndSettle();

    expect(find.text('Destination .meshbak file path'), findsNothing);

    // Cancel save dialog: buildBytes is NOT invoked and no recovery key is generated.
    picker.nextSavePath = null;
    await tester.tap(find.text('Export'));
    await tester.pumpAndSettle();
    expect(picker.buildBytesCallCount, 0);
    expect(find.textContaining('Saved to '), findsNothing);
    expect(picker.lastSuggestedName, 'mesh_chat.meshbak');
    expect(picker.lastSaveExtensions, ['meshbak']);
    expect(picker.lastSaveUtis, isNotEmpty);

    // Confirm save dialog: invokes buildBytes and displays saved path.
    picker.nextSavePath = '/picked/mesh_chat.meshbak';
    picker.lastSavedBytes = null;
    await tester.runAsync(() async {
      await tester.tap(find.text('Export'));
      for (var i = 0; i < 100 && picker.lastSavedBytes == null; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
    });
    await tester.pumpAndSettle();

    expect(picker.buildBytesCallCount, 1);
    expect(find.text('Saved to /picked/mesh_chat.meshbak'), findsOneWidget);
    expect(picker.lastSavedBytes, isNotNull);
    expect(picker.lastSavedBytes, isNotEmpty);
  });

  testWidgets('backup restore passes maxBackupBytes and UTIs', (
    WidgetTester tester,
  ) async {
    final exportDir = Directory('${tempDir.path}/src')..createSync();
    final restoreDir = Directory('${tempDir.path}/dst')..createSync();

    final srcPicker = FakeAppFilePicker();
    final srcController = buildController(dir: exportDir, picker: srcPicker);
    late Uint8List backupBytes;
    late String recoveryKey;
    await tester.runAsync(() async {
      await srcController.initialize();
      await srcController.createIdentity(displayName: 'Alice');
      final exported = await srcController.exportMeshBackup(
        includePersonaSeed: true,
      );
      backupBytes = exported.meshbakBytes;
      recoveryKey = exported.recoveryKeyBase32;
      srcController.dispose();
    });

    final dstPicker = FakeAppFilePicker()
      ..nextOpenFile = (name: 'my_backup.meshbak', bytes: backupBytes);
    final dstController = buildController(dir: restoreDir, picker: dstPicker);
    await tester.runAsync(() => dstController.initialize());
    addTearDown(dstController.dispose);

    await tester.pumpWidget(
      MaterialApp(home: OnboardingScreen(controller: dstController)),
    );
    await tester.pump();

    await tester.tap(find.text('Restore from Backup (.meshbak)'));
    await tester.pumpAndSettle();

    expect(find.text('Path to .meshbak file'), findsNothing);
    expect(find.text('Choose .meshbak file'), findsOneWidget);

    await tester.tap(find.text('Choose .meshbak file'));
    await tester.pumpAndSettle();

    expect(dstPicker.lastOpenMaxBytes, RecoveryKey.maxBackupBytes);
    expect(dstPicker.lastOpenExtensions, ['meshbak']);
    expect(dstPicker.lastOpenUtis, isNotEmpty);
    expect(find.text('Selected: my_backup.meshbak'), findsOneWidget);

    await tester.enterText(
      find.widgetWithText(TextField, 'Recovery Key (Base32)'),
      recoveryKey,
    );

    final readyCompleter = Completer<void>();
    void onControllerChange() {
      if (dstController.phase == AppLifecyclePhase.ready &&
          !readyCompleter.isCompleted) {
        readyCompleter.complete();
      }
    }

    dstController.addListener(onControllerChange);
    addTearDown(() => dstController.removeListener(onControllerChange));

    await tester.runAsync(() async {
      await tester.tap(find.text('Restore'));
      for (
        var i = 0;
        i < 200 && dstController.phase != AppLifecyclePhase.ready;
        i++
      ) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
    });
    await tester.pumpAndSettle();

    expect(dstController.phase, AppLifecyclePhase.ready);
  });

  testWidgets('contacts dialog exports, imports, and handles malformed UTF-8', (
    WidgetTester tester,
  ) async {
    final picker = FakeAppFilePicker()..nextSavePath = '/picked/contacts.vcf';
    final controller = buildController(dir: tempDir, picker: picker);
    await tester.runAsync(() async {
      await controller.initialize();
      await controller.createIdentity(displayName: 'Alice');
    });
    addTearDown(controller.dispose);

    final bobPkHex = 'ab' * 32;

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: ContactsListView(controller: controller, onOpenContact: (_) {}),
        ),
      ),
    );
    await tester.pump();

    await tester.tap(find.byTooltip('Import / Export contacts'));
    await tester.pumpAndSettle();

    // Default format is VCF: test Save File.
    await tester.tap(find.text('Save File'));
    await tester.pumpAndSettle();

    expect(picker.lastSuggestedName, 'contacts.vcf');
    expect(picker.lastSaveExtensions, ['vcf']);
    expect(picker.lastSaveUtis, contains('public.vcard'));
    expect(picker.lastSaveMimeTypes, contains('text/vcard'));
    expect(find.text('Saved contacts to /picked/contacts.vcf'), findsOneWidget);

    // Switch to CSV and test malformed UTF-8 bytes shows error cleanly.
    await tester.tap(find.text('CSV'));
    await tester.pumpAndSettle();

    picker.nextOpenFile = (
      name: 'bad.csv',
      bytes: Uint8List.fromList([0xFF, 0xFE, 0x80]),
    );
    await tester.runAsync(() async {
      await tester.tap(find.text('Import from File'));
      for (var i = 0; i < 100 && controller.contacts.isEmpty; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
    });
    await tester.pumpAndSettle();

    expect(picker.lastOpenMaxBytes, ContactsCodec.maxImportBytes);
    expect(picker.lastOpenExtensions, ['csv']);
    expect(picker.lastOpenUtis, contains('public.comma-separated-values-text'));
    expect(picker.lastOpenMimeTypes, contains('text/csv'));
    expect(controller.contacts, isEmpty);
    expect(find.textContaining('Invalid UTF-8'), findsOneWidget);

    // Valid CSV import succeeds and adds Bob.
    final csvContent = 'display_name,persona_pk_hex,notes\nBob,$bobPkHex,\n';
    picker.nextOpenFile = (
      name: 'contacts.csv',
      bytes: Uint8List.fromList(utf8.encode(csvContent)),
    );
    await tester.runAsync(() async {
      await tester.tap(find.text('Import from File'));
      for (var i = 0; i < 100 && controller.contacts.isEmpty; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
    });
    await tester.pumpAndSettle();

    expect(
      controller.contacts.map((c) => c.profile.displayName),
      contains('Bob'),
    );
  });

  group('NativeAppFilePicker', () {
    late FileSelectorPlatform originalPlatform;
    late _FakeFileSelectorPlatform fakePlatform;

    setUp(() {
      originalPlatform = FileSelectorPlatform.instance;
      fakePlatform = _FakeFileSelectorPlatform();
      FileSelectorPlatform.instance = fakePlatform;
    });

    tearDown(() {
      FileSelectorPlatform.instance = originalPlatform;
    });

    test(
      'openBytes supplies uniformTypeIdentifiers for meshbak/csv/vcf',
      () async {
        const nativePicker = NativeAppFilePicker(isMobileOverride: false);
        fakePlatform.nextOpenFile = null;

        await nativePicker.openBytes(
          maxBytes: 1024,
          extensions: const ['meshbak'],
        );
        expect(
          fakePlatform.lastAcceptedTypeGroups?.single.uniformTypeIdentifiers,
          isNotEmpty,
        );

        await nativePicker.openBytes(
          maxBytes: 1024,
          extensions: const ['csv'],
          uniformTypeIdentifiers: const ['public.comma-separated-values-text'],
        );
        expect(
          fakePlatform.lastAcceptedTypeGroups?.single.uniformTypeIdentifiers,
          ['public.comma-separated-values-text'],
        );

        await nativePicker.openBytes(
          maxBytes: 1024,
          extensions: const ['vcf'],
          uniformTypeIdentifiers: const ['public.vcard'],
        );
        expect(
          fakePlatform.lastAcceptedTypeGroups?.single.uniformTypeIdentifiers,
          ['public.vcard'],
        );
      },
    );

    test(
      'openBytes rejects oversized length before reading stream data',
      () async {
        const nativePicker = NativeAppFilePicker(isMobileOverride: false);
        final oversized = _BoundedStreamXFile(
          reportedLength: 2048,
          chunks: [Uint8List(2048)],
        );
        fakePlatform.nextOpenFile = oversized;

        await expectLater(
          nativePicker.openBytes(maxBytes: 1024),
          throwsA(isA<FileTooLargeException>()),
        );
        expect(oversized.streamReadStarted, isFalse);
      },
    );

    test(
      'openBytes aborts streaming read when chunks exceed maxBytes',
      () async {
        const nativePicker = NativeAppFilePicker(isMobileOverride: false);
        final deceptive = _BoundedStreamXFile(
          reportedLength: 500,
          chunks: [Uint8List(600), Uint8List(600)],
        );
        fakePlatform.nextOpenFile = deceptive;

        await expectLater(
          nativePicker.openBytes(maxBytes: 1024),
          throwsA(isA<FileTooLargeException>()),
        );
        expect(deceptive.streamReadStarted, isTrue);
      },
    );

    test('desktop saveBytes cancels without calling buildBytes', () async {
      const nativePicker = NativeAppFilePicker(isMobileOverride: false);
      fakePlatform.nextSaveLocation = null;
      var built = false;

      final result = await nativePicker.saveBytes(
        suggestedName: 'mesh_chat.meshbak',
        extensions: const ['meshbak'],
        buildBytes: () {
          built = true;
          return Uint8List.fromList([1, 2, 3]);
        },
      );

      expect(result, isNull);
      expect(built, isFalse);
    });

    test(
      'mobile saveBytes shares instead of calling getSaveLocation',
      () async {
        fakePlatform.throwOnGetSaveLocation = true;
        Uint8List? sharedBytes;
        String? sharedName;

        final nativePicker = NativeAppFilePicker(
          isMobileOverride: true,
          mobileShareOverride:
              ({required bytes, required suggestedName, dialogTitle}) async {
                sharedBytes = bytes;
                sharedName = suggestedName;
                return 'Shared $suggestedName';
              },
        );

        final result = await nativePicker.saveBytes(
          suggestedName: 'mesh_chat.meshbak',
          extensions: const ['meshbak'],
          buildBytes: () => Uint8List.fromList([4, 5, 6]),
        );

        expect(result, 'Shared mesh_chat.meshbak');
        expect(sharedName, 'mesh_chat.meshbak');
        expect(sharedBytes, Uint8List.fromList([4, 5, 6]));
      },
    );

    test('desktop saveBytes writes atomically via sibling temp file and leaves no tmp residue', () async {
      final targetFile = File('${tempDir.path}/atomic_backup.meshbak');
      await targetFile.writeAsBytes([1, 2, 3], flush: true);
      fakePlatform.nextSaveLocation = FileSaveLocation(targetFile.path);

      final nativePicker = NativeAppFilePicker(isMobileOverride: false);
      final savedPath = await nativePicker.saveBytes(
        suggestedName: 'atomic_backup.meshbak',
        extensions: const ['meshbak'],
        buildBytes: () => Uint8List.fromList([9, 8, 7, 6]),
      );

      expect(savedPath, targetFile.path);
      expect(await targetFile.readAsBytes(), Uint8List.fromList([9, 8, 7, 6]));
      final leftovers = tempDir
          .listSync()
          .where((e) => e.path.contains('.tmp.'))
          .toList();
      expect(leftovers, isEmpty);
    });
  });
}
