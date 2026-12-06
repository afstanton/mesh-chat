import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:mesh_chat_dart/mesh_chat_dart.dart';

/// Connection settings for a WebDAV encrypted `.meshbak` backup target.
final class WebDavConfig {
  const WebDavConfig({
    required this.baseUrl,
    required this.username,
    required this.password,
    this.remoteFileName = 'mesh_chat.meshbak',
  });

  final String baseUrl;
  final String username;
  final String password;
  final String remoteFileName;

  Uri resolveBackupUri() {
    final trimmedBase = baseUrl.trim();
    final base = Uri.tryParse(trimmedBase);
    if (base == null || !base.hasScheme || !base.hasAuthority) {
      throw const FormatException('Invalid WebDAV base URL');
    }
    if (base.userInfo.isNotEmpty) {
      throw const FormatException(
        'WebDAV URL must not embed credentials; use username and password fields',
      );
    }
    final isLocalhost =
        base.host == 'localhost' ||
        base.host == '127.0.0.1' ||
        base.host == '::1';
    if (base.scheme != 'https' && !(base.scheme == 'http' && isLocalhost)) {
      throw const FormatException(
        'WebDAV URL must use https:// (http:// is allowed only for localhost)',
      );
    }
    final name = remoteFileName.trim();
    if (name.isEmpty ||
        name.contains('/') ||
        name.contains('\\') ||
        name.contains('%') ||
        RegExp(r'[\x00-\x1F\x7F]').hasMatch(name) ||
        name == '.' ||
        name == '..') {
      throw const FormatException(
        'WebDAV remote file name must be a single file name',
      );
    }
    final normalizedPath = base.path.endsWith('/')
        ? '${base.path}$name'
        : '${base.path}/$name';
    return base.replace(path: normalizedPath);
  }

  Map<String, Object?> toJson() => {
    'base_url': baseUrl,
    'username': username,
    'password': password,
    'remote_file_name': remoteFileName,
  };

  factory WebDavConfig.fromJson(Map<String, Object?> json) {
    return WebDavConfig(
      baseUrl: json['base_url'] as String,
      username: json['username'] as String? ?? '',
      password: json['password'] as String? ?? '',
      remoteFileName:
          json['remote_file_name'] as String? ?? 'mesh_chat.meshbak',
    );
  }
}

/// Pure-Dart WebDAV client for uploading, downloading, and deleting
/// client-side encrypted `.meshbak` blobs.
class WebDavBackupClient {
  WebDavBackupClient({HttpClient Function()? httpClientFactory})
    : _httpClientFactory = httpClientFactory ?? HttpClient.new;

  static const Duration _timeout = Duration(seconds: 30);

  final HttpClient Function() _httpClientFactory;

  String _basicAuthHeader(WebDavConfig config) {
    final token = base64Encode(
      utf8.encode('${config.username}:${config.password}'),
    );
    return 'Basic $token';
  }

  Future<void> _putBytes(
    HttpClient client,
    Uri uri,
    WebDavConfig config,
    Uint8List bytes,
  ) async {
    final req = await client.putUrl(uri).timeout(_timeout);
    req.followRedirects = false;
    req.headers.set(HttpHeaders.authorizationHeader, _basicAuthHeader(config));
    req.headers.set(HttpHeaders.contentTypeHeader, 'application/octet-stream');
    req.contentLength = bytes.length;
    req.add(bytes);
    final resp = await req.close().timeout(_timeout);
    await resp.drain<void>();
    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      throw HttpException(
        'WebDAV upload failed with HTTP ${resp.statusCode}',
        uri: uri,
      );
    }
  }

  Future<int> _moveTempToTarget(
    HttpClient client,
    Uri tempUri,
    Uri targetUri,
    WebDavConfig config,
  ) async {
    final req = await client.openUrl('MOVE', tempUri).timeout(_timeout);
    req.followRedirects = false;
    req.headers.set(HttpHeaders.authorizationHeader, _basicAuthHeader(config));
    req.headers.set('Destination', targetUri.toString());
    req.headers.set('Overwrite', 'T');
    final resp = await req.close().timeout(_timeout);
    await resp.drain<void>();
    return resp.statusCode;
  }

  Future<void> _bestEffortDelete(
    HttpClient client,
    Uri uri,
    WebDavConfig config,
  ) async {
    try {
      final req = await client.deleteUrl(uri).timeout(_timeout);
      req.followRedirects = false;
      req.headers.set(
        HttpHeaders.authorizationHeader,
        _basicAuthHeader(config),
      );
      final resp = await req.close().timeout(_timeout);
      await resp.drain<void>();
    } catch (_) {
      // Best-effort cleanup of temp upload artifact.
    }
  }

  Future<void> uploadBackup(WebDavConfig config, Uint8List meshbakBytes) async {
    if (meshbakBytes.isEmpty) {
      throw const InvalidArgumentsException('Backup payload cannot be empty');
    }
    if (meshbakBytes.length > RecoveryKey.maxBackupBytes) {
      throw const TooLargeException('Backup payload exceeds 32 MiB');
    }
    final uri = config.resolveBackupUri();
    final segments = List<String>.from(uri.pathSegments);
    final last = segments.isEmpty || segments.last.isEmpty
        ? 'mesh_chat.meshbak'
        : segments.last;
    final tempName = '$last.tmp.${DateTime.now().microsecondsSinceEpoch}';
    if (segments.isEmpty) {
      segments.add(tempName);
    } else {
      segments[segments.length - 1] = tempName;
    }
    final tempUri = uri.replace(pathSegments: segments);

    final client = _httpClientFactory();
    try {
      client.connectionTimeout = _timeout;
      try {
        await _putBytes(client, tempUri, config, meshbakBytes);
        final moveStatus = await _moveTempToTarget(
          client,
          tempUri,
          uri,
          config,
        );
        if (moveStatus >= 200 && moveStatus < 300) {
          return;
        }
        if (moveStatus == HttpStatus.methodNotAllowed ||
            moveStatus == HttpStatus.notImplemented) {
          await _putBytes(client, uri, config, meshbakBytes);
          await _bestEffortDelete(client, tempUri, config);
          return;
        }
        throw HttpException(
          'WebDAV MOVE failed with HTTP $moveStatus',
          uri: uri,
        );
      } catch (e) {
        await _bestEffortDelete(client, tempUri, config);
        rethrow;
      }
    } finally {
      client.close(force: true);
    }
  }

  Future<Uint8List> downloadBackup(WebDavConfig config) async {
    final uri = config.resolveBackupUri();
    final client = _httpClientFactory();
    try {
      client.connectionTimeout = _timeout;
      final req = await client.getUrl(uri).timeout(_timeout);
      req.followRedirects = false;
      req.headers.set(
        HttpHeaders.authorizationHeader,
        _basicAuthHeader(config),
      );
      final resp = await req.close().timeout(_timeout);
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        await resp.drain<void>();
        throw HttpException(
          'WebDAV download failed with HTTP ${resp.statusCode}',
          uri: uri,
        );
      }
      final builder = BytesBuilder(copy: false);
      await for (final chunk in resp.timeout(_timeout)) {
        if (builder.length + chunk.length > RecoveryKey.maxBackupBytes) {
          throw const TooLargeException(
            'Downloaded WebDAV backup exceeds 32 MiB limit',
          );
        }
        builder.add(chunk);
      }
      return builder.takeBytes();
    } finally {
      client.close(force: true);
    }
  }

  Future<void> deleteBackup(WebDavConfig config) async {
    final uri = config.resolveBackupUri();
    final client = _httpClientFactory();
    try {
      client.connectionTimeout = _timeout;
      final req = await client.deleteUrl(uri).timeout(_timeout);
      req.followRedirects = false;
      req.headers.set(
        HttpHeaders.authorizationHeader,
        _basicAuthHeader(config),
      );
      final resp = await req.close().timeout(_timeout);
      await resp.drain<void>();
      if (resp.statusCode != 404 &&
          (resp.statusCode < 200 || resp.statusCode >= 300)) {
        throw HttpException(
          'WebDAV delete failed with HTTP ${resp.statusCode}',
          uri: uri,
        );
      }
    } finally {
      client.close(force: true);
    }
  }
}
