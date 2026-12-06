import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';

/// File data returned from an open-file dialog.
typedef PickedFileData = ({String name, Uint8List bytes});

/// Thrown when a selected file exceeds the caller's configured byte ceiling.
class FileTooLargeException implements Exception {
  const FileTooLargeException({required this.maxBytes, this.actualBytes});

  final int maxBytes;
  final int? actualBytes;

  @override
  String toString() {
    if (actualBytes != null) {
      return 'Selected file ($actualBytes bytes) exceeds maximum allowed size of $maxBytes bytes';
    }
    return 'Selected file exceeds maximum allowed size of $maxBytes bytes';
  }
}

/// Abstraction over native OS Save/Open file dialogs for testability.
abstract class AppFilePicker {
  const AppFilePicker();

  /// Prompts the user to choose a save destination (or share target on mobile)
  /// and writes the bytes returned by [buildBytes].
  ///
  /// On desktop, [buildBytes] is only invoked after the user confirms a
  /// destination so cancelling does not perform wasted export work.
  /// Returns the selected path (or share summary), or `null` if cancelled.
  Future<String?> saveBytes({
    required FutureOr<Uint8List> Function() buildBytes,
    required String suggestedName,
    String? dialogTitle,
    List<String> extensions = const [],
    List<String> uniformTypeIdentifiers = const [],
    List<String> mimeTypes = const [],
    String? typeLabel,
  });

  /// Prompts the user to select a file and returns its name and bytes,
  /// enforcing [maxBytes] before and during reading.
  ///
  /// Returns `null` if the user cancelled.
  Future<PickedFileData?> openBytes({
    required int maxBytes,
    String? dialogTitle,
    List<String> extensions = const [],
    List<String> uniformTypeIdentifiers = const [],
    List<String> mimeTypes = const [],
    String? typeLabel,
  });
}

/// Native implementation backed by `package:file_selector` and `package:share_plus`.
class NativeAppFilePicker extends AppFilePicker {
  const NativeAppFilePicker({this.isMobileOverride, this.mobileShareOverride});

  /// Optional override for mobile platform detection in tests.
  final bool? isMobileOverride;

  /// Optional override for the mobile share step in tests.
  final Future<String?> Function({
    required Uint8List bytes,
    required String suggestedName,
    String? dialogTitle,
  })?
  mobileShareOverride;

  bool get _isMobile =>
      isMobileOverride ?? (!kIsWeb && (Platform.isAndroid || Platform.isIOS));

  static List<XTypeGroup> _buildTypeGroups({
    required List<String> extensions,
    required List<String> uniformTypeIdentifiers,
    required List<String> mimeTypes,
    String? typeLabel,
  }) {
    if (extensions.isEmpty &&
        uniformTypeIdentifiers.isEmpty &&
        mimeTypes.isEmpty) {
      return const <XTypeGroup>[];
    }
    return <XTypeGroup>[
      XTypeGroup(
        label: typeLabel ?? 'Files',
        extensions: extensions.isEmpty ? null : extensions,
        mimeTypes: mimeTypes.isEmpty ? null : mimeTypes,
        uniformTypeIdentifiers: uniformTypeIdentifiers.isNotEmpty
            ? uniformTypeIdentifiers
            : const <String>['public.data', 'public.item'],
      ),
    ];
  }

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
    if (_isMobile) {
      final bytes = await buildBytes();
      final shareOverride = mobileShareOverride;
      if (shareOverride != null) {
        return shareOverride(
          bytes: bytes,
          suggestedName: suggestedName,
          dialogTitle: dialogTitle,
        );
      }
      final tempDir = await getTemporaryDirectory();
      final cutoff = DateTime.now().subtract(const Duration(minutes: 10));
      try {
        await for (final entity in tempDir.list()) {
          if (entity is File &&
              p.basename(entity.path).startsWith('mesh_export_')) {
            final stat = await entity.stat();
            if (stat.modified.isBefore(cutoff)) {
              await entity.delete();
            }
          }
        }
      } catch (_) {}

      final safeName = p.basename(suggestedName);
      final tempFile = File(
        p.join(
          tempDir.path,
          'mesh_export_${DateTime.now().microsecondsSinceEpoch}_$safeName',
        ),
      );
      var shouldDeleteNow = true;
      try {
        await tempFile.writeAsBytes(bytes, flush: true);
        final result = await SharePlus.instance.share(
          ShareParams(
            files: [XFile(tempFile.path, name: safeName)],
            title: dialogTitle,
          ),
        );
        if (result.status == ShareResultStatus.dismissed) {
          return null;
        }
        // Keep the temp file briefly so slow Android share targets can finish
        // reading it after the share sheet returns, then clean up best-effort.
        shouldDeleteNow = false;
        Timer(const Duration(minutes: 5), () {
          unawaited(tempFile.delete().catchError((_) => tempFile));
        });
        return 'Shared $safeName';
      } finally {
        if (shouldDeleteNow) {
          try {
            if (await tempFile.exists()) {
              await tempFile.delete();
            }
          } catch (_) {}
        }
      }
    }

    final location = await getSaveLocation(
      suggestedName: suggestedName,
      confirmButtonText: dialogTitle,
      acceptedTypeGroups: _buildTypeGroups(
        extensions: extensions,
        uniformTypeIdentifiers: uniformTypeIdentifiers,
        mimeTypes: mimeTypes,
        typeLabel: typeLabel,
      ),
    );
    if (location == null) {
      return null;
    }
    final bytes = await buildBytes();
    final targetPath = location.path;
    final tmpFile = File(
      '$targetPath.tmp.${DateTime.now().microsecondsSinceEpoch}',
    );
    try {
      await tmpFile.writeAsBytes(bytes, flush: true);
      await tmpFile.rename(targetPath);
    } catch (_) {
      try {
        if (await tmpFile.exists()) {
          await tmpFile.delete();
        }
      } catch (_) {}
      rethrow;
    }
    return targetPath;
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
    RangeError.checkValueInInterval(maxBytes, 1, 1 << 62, 'maxBytes');
    final file = await openFile(
      confirmButtonText: dialogTitle,
      acceptedTypeGroups: _buildTypeGroups(
        extensions: extensions,
        uniformTypeIdentifiers: uniformTypeIdentifiers,
        mimeTypes: mimeTypes,
        typeLabel: typeLabel,
      ),
    );
    if (file == null) {
      return null;
    }
    final declaredLength = await file.length();
    if (declaredLength > maxBytes) {
      throw FileTooLargeException(
        maxBytes: maxBytes,
        actualBytes: declaredLength,
      );
    }
    final builder = BytesBuilder(copy: false);
    var total = 0;
    await for (final chunk in file.openRead()) {
      final nextTotal = total + chunk.length;
      if (nextTotal > maxBytes) {
        throw FileTooLargeException(maxBytes: maxBytes, actualBytes: nextTotal);
      }
      builder.add(chunk);
      total = nextTotal;
    }
    return (name: file.name, bytes: builder.takeBytes());
  }
}
