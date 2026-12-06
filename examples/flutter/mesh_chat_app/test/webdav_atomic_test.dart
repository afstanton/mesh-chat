import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:mesh_chat_app/services/webdav_client.dart';

void main() {
  test('WebDavBackupClient uploadBackup uses temp PUT + MOVE', () async {
    final ops = <({String method, String path, String? dest, String? ow})>[];
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));

    server.listen((req) async {
      await req.drain<void>();
      ops.add((
        method: req.method,
        path: req.uri.path,
        dest: req.headers.value('destination'),
        ow: req.headers.value('overwrite'),
      ));
      req.response.statusCode = HttpStatus.created;
      await req.response.close();
    });

    final client = WebDavBackupClient();
    await client.uploadBackup(
      WebDavConfig(
        baseUrl: 'http://127.0.0.1:${server.port}/dav',
        username: 'u',
        password: 'p',
        remoteFileName: 'mesh_chat.meshbak',
      ),
      Uint8List.fromList([1, 2, 3, 4]),
    );

    expect(ops.length, 2);
    expect(ops[0].method, 'PUT');
    expect(ops[0].path, startsWith('/dav/mesh_chat.meshbak.tmp.'));
    expect(ops[1].method, 'MOVE');
    expect(ops[1].path, ops[0].path);
    expect(ops[1].dest, endsWith('/dav/mesh_chat.meshbak'));
    expect(ops[1].ow, 'T');
  });

  test('WebDavBackupClient uploadBackup falls back to direct PUT when MOVE returns 405', () async {
    final ops = <({String method, String path})>[];
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));

    server.listen((req) async {
      await req.drain<void>();
      ops.add((method: req.method, path: req.uri.path));
      if (req.method == 'MOVE') {
        req.response.statusCode = HttpStatus.methodNotAllowed;
      } else {
        req.response.statusCode = HttpStatus.created;
      }
      await req.response.close();
    });

    final client = WebDavBackupClient();
    await client.uploadBackup(
      WebDavConfig(
        baseUrl: 'http://127.0.0.1:${server.port}/dav',
        username: 'u',
        password: 'p',
        remoteFileName: 'mesh_chat.meshbak',
      ),
      Uint8List.fromList([1, 2, 3, 4]),
    );

    expect(ops.length, 4);
    expect(ops[0].method, 'PUT');
    expect(ops[0].path, startsWith('/dav/mesh_chat.meshbak.tmp.'));
    expect(ops[1].method, 'MOVE');
    expect(ops[2].method, 'PUT');
    expect(ops[2].path, '/dav/mesh_chat.meshbak');
    expect(ops[3].method, 'DELETE');
    expect(ops[3].path, ops[0].path);
  });

  test('WebDavBackupClient uploadBackup deletes temp file when initial PUT returns 500', () async {
    final ops = <({String method, String path})>[];
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));

    server.listen((req) async {
      await req.drain<void>();
      ops.add((method: req.method, path: req.uri.path));
      req.response.statusCode = req.method == 'PUT'
          ? HttpStatus.internalServerError
          : HttpStatus.noContent;
      await req.response.close();
    });

    final client = WebDavBackupClient();
    await expectLater(
      client.uploadBackup(
        WebDavConfig(
          baseUrl: 'http://127.0.0.1:${server.port}/dav',
          username: 'u',
          password: 'p',
          remoteFileName: 'mesh_chat.meshbak',
        ),
        Uint8List.fromList([1, 2, 3, 4]),
      ),
      throwsA(isA<HttpException>()),
    );

    expect(ops.length, 2);
    expect(ops[0].method, 'PUT');
    expect(ops[0].path, startsWith('/dav/mesh_chat.meshbak.tmp.'));
    expect(ops[1].method, 'DELETE');
    expect(ops[1].path, ops[0].path);
  });

  test('WebDavBackupClient uploadBackup deletes temp file without direct PUT when MOVE returns 412', () async {
    final ops = <({String method, String path})>[];
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));

    server.listen((req) async {
      await req.drain<void>();
      ops.add((method: req.method, path: req.uri.path));
      if (req.method == 'MOVE') {
        req.response.statusCode = HttpStatus.preconditionFailed;
      } else {
        req.response.statusCode = HttpStatus.created;
      }
      await req.response.close();
    });

    final client = WebDavBackupClient();
    await expectLater(
      client.uploadBackup(
        WebDavConfig(
          baseUrl: 'http://127.0.0.1:${server.port}/dav',
          username: 'u',
          password: 'p',
          remoteFileName: 'mesh_chat.meshbak',
        ),
        Uint8List.fromList([1, 2, 3, 4]),
      ),
      throwsA(isA<HttpException>()),
    );

    expect(ops.length, 3);
    expect(ops[0].method, 'PUT');
    expect(ops[0].path, startsWith('/dav/mesh_chat.meshbak.tmp.'));
    expect(ops[1].method, 'MOVE');
    expect(ops[2].method, 'DELETE');
    expect(ops[2].path, ops[0].path);
  });

  test('WebDavBackupClient uploadBackup deletes temp file without direct PUT when MOVE returns 500', () async {
    final ops = <({String method, String path})>[];
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));

    server.listen((req) async {
      await req.drain<void>();
      ops.add((method: req.method, path: req.uri.path));
      if (req.method == 'MOVE') {
        req.response.statusCode = HttpStatus.internalServerError;
      } else {
        req.response.statusCode = HttpStatus.created;
      }
      await req.response.close();
    });

    final client = WebDavBackupClient();
    await expectLater(
      client.uploadBackup(
        WebDavConfig(
          baseUrl: 'http://127.0.0.1:${server.port}/dav',
          username: 'u',
          password: 'p',
          remoteFileName: 'mesh_chat.meshbak',
        ),
        Uint8List.fromList([1, 2, 3, 4]),
      ),
      throwsA(isA<HttpException>()),
    );

    expect(ops.length, 3);
    expect(ops[0].method, 'PUT');
    expect(ops[0].path, startsWith('/dav/mesh_chat.meshbak.tmp.'));
    expect(ops[1].method, 'MOVE');
    expect(ops[2].method, 'DELETE');
    expect(ops[2].path, ops[0].path);
  });

  test('WebDavConfig.resolveBackupUri rejects percent-encoded traversal and control chars', () {
    for (final badName in [
      'foo%2Fbar.meshbak',
      '%2e%2e/secret.meshbak',
      'foo%5Cbar.meshbak',
      'bad\nname.meshbak',
    ]) {
      final cfg = WebDavConfig(
        baseUrl: 'https://dav.example.com/backups',
        username: 'u',
        password: 'p',
        remoteFileName: badName,
      );
      expect(
        cfg.resolveBackupUri,
        throwsA(isA<FormatException>()),
        reason: 'expected $badName to be rejected',
      );
    }
  });
}
