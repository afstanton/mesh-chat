import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'device.dart';
import 'exceptions.dart';
import 'models.dart';

Uint8List _parseByteList(
  Object? raw, {
  int? expectedLength,
  int? maxLength,
  required String label,
}) {
  if (raw is! List<Object?>) {
    throw RelayException('Invalid $label: expected byte list');
  }
  if (expectedLength != null && raw.length != expectedLength) {
    throw RelayException(
      'Invalid $label length: expected $expectedLength, got ${raw.length}',
    );
  }
  if (maxLength != null && raw.length > maxLength) {
    throw RelayException('Invalid $label length: ${raw.length} > $maxLength');
  }
  final out = Uint8List(raw.length);
  for (var i = 0; i < raw.length; i++) {
    final item = raw[i];
    if (item is! int || item < 0 || item > 255) {
      throw RelayException('Invalid byte in $label at index $i: $item');
    }
    out[i] = item;
  }
  return out;
}

/// Relay HTTP challenge response (`POST /auth/challenge`).
final class ChallengeResponse {
  const ChallengeResponse({required this.nonce, required this.expiresAt});

  final Uint8List nonce;
  final int expiresAt;

  factory ChallengeResponse.fromJson(Map<String, Object?> json) {
    final expiresAt = json['expires_at'];
    if (expiresAt is! int || expiresAt < 0) {
      throw const RelayException('Invalid challenge expires_at');
    }
    return ChallengeResponse(
      nonce: _parseByteList(
        json['nonce'],
        expectedLength: 32,
        label: 'challenge nonce',
      ),
      expiresAt: expiresAt,
    );
  }
}

/// Response from `POST /keypackages/claim`.
final class ClaimKeyPackageResponse {
  const ClaimKeyPackageResponse({
    required this.keyPackage,
    required this.welcomeTicket,
    required this.expiresAt,
  });

  final Uint8List keyPackage;
  final Uint8List welcomeTicket;
  final int expiresAt;

  factory ClaimKeyPackageResponse.fromJson(Map<String, Object?> json) {
    final expiresAt = json['expires_at'];
    if (expiresAt is! int || expiresAt < 0) {
      throw const RelayException('Invalid claim expires_at');
    }
    return ClaimKeyPackageResponse(
      keyPackage: _parseByteList(
        json['key_package'],
        maxLength: 4096,
        label: 'key_package',
      ),
      welcomeTicket: _parseByteList(
        json['welcome_ticket'],
        expectedLength: 32,
        label: 'welcome_ticket',
      ),
      expiresAt: expiresAt,
    );
  }
}

/// Response returned when a frame is accepted into a relay mailbox.
final class EnqueuedResponse {
  const EnqueuedResponse({
    required this.seq,
    required this.bootId,
    required this.deduped,
  });

  final int seq;
  final Uint8List bootId;
  final bool deduped;

  factory EnqueuedResponse.fromJson(Map<String, Object?> json) {
    final seq = json['seq'];
    final deduped = json['deduped'];
    if (seq is! int || seq < 0 || deduped is! bool) {
      throw const RelayException('Invalid EnqueuedResponse fields');
    }
    return EnqueuedResponse(
      seq: seq,
      bootId: _parseByteList(
        json['boot_id'],
        expectedLength: 16,
        label: 'boot_id',
      ),
      deduped: deduped,
    );
  }
}

/// Authenticated pure-Dart WebSocket mailbox session with pre-assembly size limits.
final class WsMailboxSession {
  WsMailboxSession._({
    required _BoundedWebSocket socket,
    required this.mailboxId,
    required this.bootId,
    required int expectedNextSeq,
    required Duration sendTimeout,
  }) : _socket = socket,
       _expectedNextSeq = expectedNextSeq,
       _sendTimeout = sendTimeout;

  final _BoundedWebSocket _socket;
  final Duration _sendTimeout;

  /// Authenticated mailbox identifier for this session.
  final Uint8List mailboxId;

  /// Relay boot identifier reported for this session.
  final Uint8List bootId;

  int _expectedNextSeq;

  /// Next contiguous mailbox sequence number expected on this session.
  int get expectedNextSeq => _expectedNextSeq;

  /// Update [expectedNextSeq] monotonically after processing [seq].
  void advanceExpectedSeqPast(int seq) {
    final next = seq + 1;
    if (next > _expectedNextSeq) {
      _expectedNextSeq = next;
    }
  }

  /// Read the next binary [WsServerMessage] from the relay, returning `null` on close.
  Future<WsServerMessage?> nextMessage() async {
    final bytes = await _socket.readMessage();
    if (bytes == null) return null;
    return TransportProtocol.decodeWsServerMsg(bytes);
  }

  /// Send a contiguous delivery acknowledgement up to [upToSeq].
  Future<void> ack(int upToSeq) async {
    if (upToSeq < 0) {
      throw const InvalidArgumentsException('upToSeq cannot be negative');
    }
    if (_socket.isClosed) {
      throw const DisposedException('WsMailboxSession is closed');
    }
    final bytes = TransportProtocol.encodeWsClientMsg(WsAckMessage(upToSeq));
    await _socket.sendBinary(bytes, timeout: _sendTimeout);
    advanceExpectedSeqPast(upToSeq);
  }

  /// Close the underlying WebSocket connection.
  Future<void> close() async {
    await _socket.close();
  }
}

/// Pure-Dart async HTTP + WebSocket client for an untrusted mesh relay.
final class RelayClient {
  /// Maximum byte length of a relay HTTP JSON control response (4 KiB).
  static const int maxHttpJsonBytes = 4 * 1024;

  /// Maximum byte length of a `POST /keypackages/claim` response (20 KiB).
  static const int maxClaimResponseBytes = 4 * 4096 + maxHttpJsonBytes;

  /// Maximum byte length of a single Bao range response.
  static const int maxRangeResponseBytes = BlobEncoder.maxRangeResponseBytes;

  /// Maximum number of KeyPackages uploaded in a single request.
  static const int maxKeyPackagesPerUpload = 16;

  /// Maximum byte length of a single serialized MLS KeyPackage.
  static const int maxKeyPackageBytes = 4096;

  /// Default maximum WebSocket message assembly size (`MAX_WELCOME_FRAME_BYTES + 4096`).
  static const int defaultMaxWsMessageBytes =
      TransportProtocol.maxWelcomeFrameBytes + 4096;

  /// Construct a [RelayClient] targeting `https://` [origin] and `wss://` [wsUrl].
  factory RelayClient({
    required String origin,
    required String wsUrl,
    Duration httpTimeout = const Duration(seconds: 30),
    Duration connectTimeout = const Duration(seconds: 10),
    Duration wsHandshakeTimeout = const Duration(seconds: 5),
    Duration wsSendTimeout = const Duration(seconds: 5),
    int maxWsMessageBytes = defaultMaxWsMessageBytes,
    HttpClient? httpClient,
  }) {
    final originUri = Uri.tryParse(origin);
    final wsUri = Uri.tryParse(wsUrl);
    if (originUri == null ||
        originUri.scheme != 'https' ||
        originUri.host.isEmpty) {
      throw InvalidArgumentsException(
        'RelayClient requires https:// origin: $origin',
      );
    }
    if (wsUri == null || wsUri.scheme != 'wss' || wsUri.host.isEmpty) {
      throw InvalidArgumentsException(
        'RelayClient requires wss:// wsUrl: $wsUrl',
      );
    }
    if (originUri.host != wsUri.host) {
      throw InvalidArgumentsException(
        'origin host (${originUri.host}) must match wsUrl host (${wsUri.host})',
      );
    }
    if (maxWsMessageBytes <= 0) {
      throw const InvalidArgumentsException('maxWsMessageBytes must be > 0');
    }
    return RelayClient._(
      origin: _stripTrailingSlash(origin),
      wsUrl: wsUrl,
      httpTimeout: httpTimeout,
      connectTimeout: connectTimeout,
      wsHandshakeTimeout: wsHandshakeTimeout,
      wsSendTimeout: wsSendTimeout,
      maxWsMessageBytes: maxWsMessageBytes,
      httpClient:
          httpClient ?? (HttpClient()..connectionTimeout = connectTimeout),
    );
  }

  /// Construct a [RelayClient] allowing plaintext `http://` / `ws://` strictly
  /// for loopback hosts (`localhost`, `127.0.0.1`, `::1`).
  factory RelayClient.insecureLoopback({
    required String origin,
    required String wsUrl,
    Duration httpTimeout = const Duration(seconds: 30),
    Duration connectTimeout = const Duration(seconds: 10),
    Duration wsHandshakeTimeout = const Duration(seconds: 5),
    Duration wsSendTimeout = const Duration(seconds: 5),
    int maxWsMessageBytes = defaultMaxWsMessageBytes,
    HttpClient? httpClient,
  }) {
    final originUri = Uri.tryParse(origin);
    final wsUri = Uri.tryParse(wsUrl);
    if (originUri == null ||
        !(originUri.scheme == 'http' || originUri.scheme == 'https') ||
        !_isLoopbackHost(originUri.host)) {
      throw InvalidArgumentsException(
        'RelayClient.insecureLoopback requires loopback origin: $origin',
      );
    }
    if (wsUri == null ||
        !(wsUri.scheme == 'ws' || wsUri.scheme == 'wss') ||
        !_isLoopbackHost(wsUri.host)) {
      throw InvalidArgumentsException(
        'RelayClient.insecureLoopback requires loopback wsUrl: $wsUrl',
      );
    }
    if (originUri.host != wsUri.host) {
      throw InvalidArgumentsException(
        'origin host (${originUri.host}) must match wsUrl host (${wsUri.host})',
      );
    }
    if (maxWsMessageBytes <= 0) {
      throw const InvalidArgumentsException('maxWsMessageBytes must be > 0');
    }
    return RelayClient._(
      origin: _stripTrailingSlash(origin),
      wsUrl: wsUrl,
      httpTimeout: httpTimeout,
      connectTimeout: connectTimeout,
      wsHandshakeTimeout: wsHandshakeTimeout,
      wsSendTimeout: wsSendTimeout,
      maxWsMessageBytes: maxWsMessageBytes,
      httpClient:
          httpClient ?? (HttpClient()..connectionTimeout = connectTimeout),
    );
  }

  RelayClient._({
    required this.origin,
    required this.wsUrl,
    required Duration httpTimeout,
    required Duration connectTimeout,
    required Duration wsHandshakeTimeout,
    required Duration wsSendTimeout,
    required int maxWsMessageBytes,
    required HttpClient httpClient,
  }) : _httpTimeout = httpTimeout,
       _connectTimeout = connectTimeout,
       _wsHandshakeTimeout = wsHandshakeTimeout,
       _wsSendTimeout = wsSendTimeout,
       _maxWsMessageBytes = maxWsMessageBytes,
       _http = httpClient;

  /// Relay HTTP origin.
  final String origin;

  /// Relay WebSocket URL.
  final String wsUrl;

  final Duration _httpTimeout;
  final Duration _connectTimeout;
  final Duration _wsHandshakeTimeout;
  final Duration _wsSendTimeout;
  final int _maxWsMessageBytes;
  final HttpClient _http;

  static bool _isLoopbackHost(String host) =>
      host == '127.0.0.1' || host == 'localhost' || host == '::1';

  static String _stripTrailingSlash(String s) =>
      s.endsWith('/') ? s.substring(0, s.length - 1) : s;

  static bool _isRetryableStatus(int status) =>
      status == 429 || (status >= 500 && status < 600);

  static Future<Uint8List> _readBoundedBody(
    HttpClientResponse resp,
    int maxBytes,
  ) async {
    if (resp.contentLength > maxBytes) {
      final socket = await resp.detachSocket();
      socket.destroy();
      throw RelayException('Relay response exceeded $maxBytes bytes');
    }
    final builder = BytesBuilder(copy: false);
    await for (final chunk in resp) {
      if (builder.length + chunk.length > maxBytes) {
        final socket = await resp.detachSocket();
        socket.destroy();
        throw RelayException('Relay response exceeded $maxBytes bytes');
      }
      builder.add(chunk);
    }
    return builder.takeBytes();
  }

  static Future<void> _drainBounded(
    HttpClientResponse resp,
    int maxBytes,
  ) async {
    var total = 0;
    if (resp.contentLength > maxBytes) {
      final socket = await resp.detachSocket();
      socket.destroy();
      return;
    }
    await for (final chunk in resp) {
      total += chunk.length;
      if (total > maxBytes) {
        final socket = await resp.detachSocket();
        socket.destroy();
        return;
      }
    }
  }

  Future<T> _withHttpRequest<T>({
    required String method,
    required String path,
    Map<String, String> headers = const <String, String>{},
    List<int>? body,
    required Future<T> Function(HttpClientResponse resp) onResponse,
  }) async {
    HttpClientRequest? req;
    try {
      return await () async {
        final uri = Uri.parse('$origin$path');
        req = await _http.openUrl(method, uri);
        req!.followRedirects = false;
        headers.forEach(req!.headers.set);
        if (body != null) {
          req!.contentLength = body.length;
          req!.add(body);
        }
        final resp = await req!.close();
        return await onResponse(resp);
      }().timeout(_httpTimeout);
    } on TimeoutException {
      req?.abort();
      throw RelayException(
        '$method $path timed out after ${_httpTimeout.inMilliseconds}ms',
        retryable: true,
      );
    } on SocketException catch (e) {
      throw RelayException('$method $path socket error: $e', retryable: true);
    } on HttpException catch (e) {
      throw RelayException('$method $path HTTP error: $e', retryable: true);
    } on HandshakeException catch (e) {
      throw RelayException(
        '$method $path TLS handshake error: $e',
        retryable: true,
      );
    }
  }

  /// Fetch a fresh authentication challenge from `POST /auth/challenge`.
  Future<ChallengeResponse> getChallenge() async {
    return _withHttpRequest(
      method: 'POST',
      path: '/auth/challenge',
      onResponse: (resp) async {
        if (resp.statusCode < 200 || resp.statusCode >= 300) {
          await _drainBounded(resp, maxHttpJsonBytes);
          throw RelayException(
            'POST /auth/challenge failed with status ${resp.statusCode}',
            statusCode: resp.statusCode,
            retryable: _isRetryableStatus(resp.statusCode),
          );
        }
        final bytes = await _readBoundedBody(resp, maxHttpJsonBytes);
        final json = jsonDecode(utf8.decode(bytes)) as Map<String, Object?>;
        return ChallengeResponse.fromJson(json);
      },
    );
  }

  Uint8List _signAuthProof({
    Uint8List? deviceSeed,
    ChatDevice? authDevice,
    required Uint8List nonce,
    required int expiresAt,
  }) {
    if ((deviceSeed == null) == (authDevice == null)) {
      throw const InvalidArgumentsException(
        'Provide exactly one of deviceSeed or authDevice',
      );
    }
    if (authDevice != null) {
      return authDevice.signAuthProof(
        nonce: nonce,
        relayOrigin: origin,
        expiresAt: expiresAt,
      );
    }
    return TransportProtocol.signAuthProof(
      deviceSeed: deviceSeed!,
      nonce: nonce,
      relayOrigin: origin,
      expiresAt: expiresAt,
    );
  }

  Future<String> _authHeader({
    Uint8List? deviceSeed,
    ChatDevice? authDevice,
  }) async {
    final chal = await getChallenge();
    final proofCbor = _signAuthProof(
      deviceSeed: deviceSeed,
      authDevice: authDevice,
      nonce: chal.nonce,
      expiresAt: chal.expiresAt,
    );
    return base64UrlEncode(proofCbor).replaceAll('=', '');
  }

  /// Register a capability token on the authenticated device's mailbox.
  Future<void> registerToken({
    Uint8List? deviceSeed,
    ChatDevice? authDevice,
    required Uint8List tokenHash,
    required TokenKind kind,
  }) async {
    if (tokenHash.length != 32) {
      throw const InvalidArgumentsException('tokenHash must be 32 bytes');
    }
    final auth = await _authHeader(
      deviceSeed: deviceSeed,
      authDevice: authDevice,
    );
    final body = utf8.encode(
      jsonEncode(<String, Object?>{
        'token_hash': tokenHash.toList(),
        'kind': kind.toJson(),
      }),
    );
    await _withHttpRequest(
      method: 'POST',
      path: '/tokens/register',
      headers: <String, String>{
        'x-mesh-auth': auth,
        'content-type': 'application/json',
      },
      body: body,
      onResponse: (resp) async {
        await _drainBounded(resp, maxHttpJsonBytes);
        if (resp.statusCode < 200 || resp.statusCode >= 300) {
          throw RelayException(
            'POST /tokens/register failed with status ${resp.statusCode}',
            statusCode: resp.statusCode,
            retryable: _isRetryableStatus(resp.statusCode),
          );
        }
      },
    );
  }

  /// Revoke a previously registered capability token.
  Future<void> revokeToken({
    Uint8List? deviceSeed,
    ChatDevice? authDevice,
    required Uint8List tokenHash,
  }) async {
    if (tokenHash.length != 32) {
      throw const InvalidArgumentsException('tokenHash must be 32 bytes');
    }
    final auth = await _authHeader(
      deviceSeed: deviceSeed,
      authDevice: authDevice,
    );
    final body = utf8.encode(
      jsonEncode(<String, Object?>{'token_hash': tokenHash.toList()}),
    );
    await _withHttpRequest(
      method: 'POST',
      path: '/tokens/revoke',
      headers: <String, String>{
        'x-mesh-auth': auth,
        'content-type': 'application/json',
      },
      body: body,
      onResponse: (resp) async {
        await _drainBounded(resp, maxHttpJsonBytes);
        if (resp.statusCode < 200 || resp.statusCode >= 300) {
          throw RelayException(
            'POST /tokens/revoke failed with status ${resp.statusCode}',
            statusCode: resp.statusCode,
            retryable: _isRetryableStatus(resp.statusCode),
          );
        }
      },
    );
  }

  /// Upload serialized MLS `KeyPackage`s to the authenticated device's mailbox.
  Future<void> uploadKeyPackages({
    Uint8List? deviceSeed,
    ChatDevice? authDevice,
    required List<Uint8List> packages,
  }) async {
    if (packages.isEmpty || packages.length > maxKeyPackagesPerUpload) {
      throw const InvalidArgumentsException('packages count must be 1..=16');
    }
    for (final p in packages) {
      if (p.isEmpty || p.length > maxKeyPackageBytes) {
        throw const TooLargeException('each KeyPackage must be 1..=4096 bytes');
      }
    }
    final auth = await _authHeader(
      deviceSeed: deviceSeed,
      authDevice: authDevice,
    );
    final body = utf8.encode(
      jsonEncode(<String, Object?>{
        'packages': packages.map((p) => p.toList()).toList(),
      }),
    );
    await _withHttpRequest(
      method: 'PUT',
      path: '/keypackages',
      headers: <String, String>{
        'x-mesh-auth': auth,
        'content-type': 'application/json',
      },
      body: body,
      onResponse: (resp) async {
        await _drainBounded(resp, maxHttpJsonBytes);
        if (resp.statusCode < 200 || resp.statusCode >= 300) {
          throw RelayException(
            'PUT /keypackages failed with status ${resp.statusCode}',
            statusCode: resp.statusCode,
            retryable: _isRetryableStatus(resp.statusCode),
          );
        }
      },
    );
  }

  /// Claim one `KeyPackage` and single-use `welcomeTicket` using a `ContactCard` knock token.
  Future<ClaimKeyPackageResponse> claimKeyPackage({
    required Uint8List mailboxId,
    required Uint8List knockToken,
  }) async {
    if (mailboxId.length != 32) {
      throw const InvalidArgumentsException('mailboxId must be 32 bytes');
    }
    if (knockToken.isEmpty || knockToken.length > 64) {
      throw const InvalidArgumentsException('knockToken must be 1..=64 bytes');
    }
    final body = utf8.encode(
      jsonEncode(<String, Object?>{
        'mailbox_id': mailboxId.toList(),
        'knock_token': knockToken.toList(),
      }),
    );
    return _withHttpRequest(
      method: 'POST',
      path: '/keypackages/claim',
      headers: const <String, String>{'content-type': 'application/json'},
      body: body,
      onResponse: (resp) async {
        if (resp.statusCode < 200 || resp.statusCode >= 300) {
          await _drainBounded(resp, maxHttpJsonBytes);
          throw RelayException(
            'POST /keypackages/claim failed with status ${resp.statusCode}',
            statusCode: resp.statusCode,
            retryable: _isRetryableStatus(resp.statusCode),
          );
        }
        final bytes = await _readBoundedBody(resp, maxClaimResponseBytes);
        final json = jsonDecode(utf8.decode(bytes)) as Map<String, Object?>;
        return ClaimKeyPackageResponse.fromJson(json);
      },
    );
  }

  /// Post a canonical binary CBOR frame to [mailboxId].
  Future<EnqueuedResponse> postFrame({
    required Uint8List mailboxId,
    required Uint8List frameId,
    required FrameKind kind,
    required Uint8List capability,
    required Uint8List frameBytes,
  }) async {
    if (mailboxId.length != 32) {
      throw const InvalidArgumentsException('mailboxId must be 32 bytes');
    }
    final body = TransportProtocol.encodePostFrameReq(
      frameId: frameId,
      kind: kind,
      capability: capability,
      frameBytes: frameBytes,
    );
    return _withHttpRequest(
      method: 'POST',
      path: '/mailboxes/${bytesToHex(mailboxId)}/frames',
      headers: const <String, String>{'content-type': 'application/cbor'},
      body: body,
      onResponse: (resp) async {
        if (resp.statusCode < 200 || resp.statusCode >= 300) {
          await _drainBounded(resp, maxHttpJsonBytes);
          throw RelayException(
            'POST /mailboxes/.../frames failed with status ${resp.statusCode}',
            statusCode: resp.statusCode,
            retryable: _isRetryableStatus(resp.statusCode),
          );
        }
        final respBytes = await _readBoundedBody(resp, maxHttpJsonBytes);
        final json = jsonDecode(utf8.decode(respBytes)) as Map<String, Object?>;
        return EnqueuedResponse.fromJson(json);
      },
    );
  }

  /// Upload encrypted blob ciphertext verified by BLAKE3 root hash on the relay.
  Future<void> putBlob({
    Uint8List? deviceSeed,
    ChatDevice? authDevice,
    required Uint8List blobHash,
    required Uint8List ciphertext,
  }) async {
    if (blobHash.length != 32) {
      throw const InvalidArgumentsException('blobHash must be 32 bytes');
    }
    if (ciphertext.isEmpty) {
      throw const InvalidArgumentsException('ciphertext cannot be empty');
    }
    if (ciphertext.length > BlobEncoder.maxBlobBytes) {
      throw const TooLargeException('ciphertext exceeds maxBlobBytes (64 MiB)');
    }
    final auth = await _authHeader(
      deviceSeed: deviceSeed,
      authDevice: authDevice,
    );
    await _withHttpRequest(
      method: 'PUT',
      path: '/blobs/${bytesToHex(blobHash)}',
      headers: <String, String>{
        'x-mesh-auth': auth,
        'content-type': 'application/octet-stream',
      },
      body: ciphertext,
      onResponse: (resp) async {
        await _drainBounded(resp, maxHttpJsonBytes);
        if (resp.statusCode < 200 || resp.statusCode >= 300) {
          throw RelayException(
            'PUT /blobs failed with status ${resp.statusCode}',
            statusCode: resp.statusCode,
            retryable: _isRetryableStatus(resp.statusCode),
          );
        }
      },
    );
  }

  /// Fetch a Bao-encoded ciphertext chunk range from `GET /blobs/{hash}/range`.
  Future<Uint8List> getBlobRange({
    required Uint8List blobHash,
    required int chunkStart,
    required int chunkCount,
  }) async {
    if (blobHash.length != 32) {
      throw const InvalidArgumentsException('blobHash must be 32 bytes');
    }
    if (chunkStart < 0 || chunkCount <= 0) {
      throw const InvalidArgumentsException(
        'chunkStart >= 0 and chunkCount > 0 required',
      );
    }
    if (chunkCount > BlobEncoder.maxRangeChunks) {
      throw const TooLargeException('chunkCount exceeds maxRangeChunks (64)');
    }
    return _withHttpRequest(
      method: 'GET',
      path:
          '/blobs/${bytesToHex(blobHash)}/range?chunk_start=$chunkStart&chunk_count=$chunkCount',
      onResponse: (resp) async {
        if (resp.statusCode < 200 || resp.statusCode >= 300) {
          await _drainBounded(resp, maxHttpJsonBytes);
          throw RelayException(
            'GET /blobs/.../range failed with status ${resp.statusCode}',
            statusCode: resp.statusCode,
            retryable: _isRetryableStatus(resp.statusCode),
          );
        }
        return _readBoundedBody(resp, maxRangeResponseBytes);
      },
    );
  }

  /// Connect and authenticate a WebSocket mailbox session, subscribing from [sinceSeq].
  Future<(WsMailboxSession, WsServerMessage)> connectWs({
    Uint8List? deviceSeed,
    ChatDevice? authDevice,
    Uint8List? devicePk,
    required int sinceSeq,
    Uint8List? clientBootId,
  }) async {
    if ((deviceSeed == null) == (authDevice == null)) {
      throw const InvalidArgumentsException(
        'Provide exactly one of deviceSeed or authDevice',
      );
    }
    if (deviceSeed != null && deviceSeed.length != 32) {
      throw const InvalidArgumentsException('deviceSeed must be 32 bytes');
    }
    final resolvedPk = devicePk ?? authDevice?.deviceMlsPk;
    if (resolvedPk == null || resolvedPk.length != 32) {
      throw const InvalidArgumentsException(
        'devicePk (32 bytes) or authDevice is required',
      );
    }
    if (sinceSeq < 0) {
      throw const InvalidArgumentsException('sinceSeq cannot be negative');
    }
    var timedOut = false;
    Socket? rawSocket;
    _BoundedWebSocket? activeSocket;

    Future<(WsMailboxSession, WsServerMessage)> handshake() async {
      final ws = await _BoundedWebSocket.connect(
        Uri.parse(wsUrl),
        maxMessageBytes: _maxWsMessageBytes,
        connectTimeout: _connectTimeout,
        isCancelled: () => timedOut,
        onSocketCreated: (s) => rawSocket = s,
      );
      if (timedOut) {
        ws.destroy();
        throw const RelayException(
          'WebSocket handshake timed out',
          retryable: true,
        );
      }
      activeSocket = ws;
      final session = WsMailboxSession._(
        socket: ws,
        mailboxId: Uint8List(32),
        bootId: Uint8List(16),
        expectedNextSeq: 1,
        sendTimeout: _wsSendTimeout,
      );
      try {
        final chal = await session.nextMessage();
        if (chal is! WsChallengeMessage) {
          throw RelayException('Expected WsServerMsg::Challenge, got $chal');
        }
        final proofCbor = _signAuthProof(
          deviceSeed: deviceSeed,
          authDevice: authDevice,
          nonce: chal.nonce,
          expiresAt: chal.expiresAt,
        );
        await ws.sendBinary(
          TransportProtocol.encodeWsClientMsg(WsAuthMessage(proofCbor)),
          timeout: _wsSendTimeout,
        );

        final authResp = await session.nextMessage();
        if (authResp is! WsAuthenticatedMessage) {
          throw RelayException(
            'Expected WsServerMsg::Authenticated, got $authResp',
          );
        }
        final expectedMbox = TransportProtocol.mailboxId(resolvedPk);
        if (!_bytesEqual(authResp.mailboxId, expectedMbox)) {
          throw const RelayException('Authenticated mailboxId mismatch');
        }

        await ws.sendBinary(
          TransportProtocol.encodeWsClientMsg(
            WsSubscribeMessage(sinceSeq: sinceSeq, clientBootId: clientBootId),
          ),
          timeout: _wsSendTimeout,
        );
        final subResp = await session.nextMessage();
        if (subResp == null) {
          throw const RelayException('WebSocket closed before Subscribed');
        }
        final (bootId, expectedNextSeq) = switch (subResp) {
          WsSubscribedMessage(:final bootId) => (bootId, sinceSeq + 1),
          WsCursorExpiredMessage(:final bootId, :final oldestSeq) => (
            bootId,
            oldestSeq < 1 ? 1 : oldestSeq,
          ),
          _ => throw RelayException('Unexpected subscribe response: $subResp'),
        };
        final authedSession = WsMailboxSession._(
          socket: ws,
          mailboxId: authResp.mailboxId,
          bootId: bootId,
          expectedNextSeq: expectedNextSeq,
          sendTimeout: _wsSendTimeout,
        );
        return (authedSession, subResp);
      } catch (e) {
        ws.destroy();
        rethrow;
      }
    }

    try {
      return await handshake().timeout(
        _wsHandshakeTimeout,
        onTimeout: () {
          timedOut = true;
          activeSocket?.destroy();
          rawSocket?.destroy();
          throw const RelayException(
            'WebSocket handshake timed out',
            retryable: true,
          );
        },
      );
    } on TimeoutException {
      timedOut = true;
      activeSocket?.destroy();
      rawSocket?.destroy();
      throw const RelayException(
        'WebSocket handshake timed out',
        retryable: true,
      );
    }
  }

  /// Close the underlying HTTP client.
  void close({bool force = false}) {
    _http.close(force: force);
  }
}

bool _bytesEqual(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// Minimal RFC 6455 WebSocket client enforcing pre-assembly message size limits.
final class _BoundedWebSocket {
  _BoundedWebSocket._withIterator(
    this._socket,
    this._iterator,
    this._maxMessageBytes,
    Uint8List initial,
  ) {
    if (initial.isNotEmpty) {
      _buf = Uint8List.fromList(initial);
    }
  }

  static const String _wsGuid = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
  static final Random _rng = Random.secure();

  final Socket _socket;
  final int _maxMessageBytes;
  final StreamIterator<Uint8List> _iterator;
  Uint8List _buf = Uint8List(0);
  int _bufOffset = 0;
  bool _closed = false;

  bool get isClosed => _closed;

  static Future<_BoundedWebSocket> connect(
    Uri uri, {
    required int maxMessageBytes,
    required Duration connectTimeout,
    required bool Function() isCancelled,
    void Function(Socket socket)? onSocketCreated,
  }) async {
    final isSecure = uri.scheme == 'wss';
    final port = uri.hasPort ? uri.port : (isSecure ? 443 : 80);
    final Socket socket;
    try {
      socket = isSecure
          ? await SecureSocket.connect(uri.host, port, timeout: connectTimeout)
          : await Socket.connect(uri.host, port, timeout: connectTimeout);
    } on SocketException catch (e) {
      throw RelayException('WebSocket connect failed: $e', retryable: true);
    } on HandshakeException catch (e) {
      throw RelayException(
        'WebSocket TLS handshake failed: $e',
        retryable: true,
      );
    }
    onSocketCreated?.call(socket);
    if (isCancelled()) {
      socket.destroy();
      throw const RelayException(
        'WebSocket handshake timed out',
        retryable: true,
      );
    }

    final keyBytes = Uint8List(16);
    for (var i = 0; i < 16; i++) {
      keyBytes[i] = _rng.nextInt(256);
    }
    final wsKey = base64Encode(keyBytes);
    final path = uri.path.isEmpty ? '/' : uri.path;
    final pathAndQuery = uri.hasQuery ? '$path?${uri.query}' : path;
    final formattedHost = uri.host.contains(':') ? '[${uri.host}]' : uri.host;
    final hostHeader = uri.hasPort ? '$formattedHost:$port' : formattedHost;

    socket.add(
      ascii.encode(
        'GET $pathAndQuery HTTP/1.1\r\n'
        'Host: $hostHeader\r\n'
        'Upgrade: websocket\r\n'
        'Connection: Upgrade\r\n'
        'Sec-WebSocket-Key: $wsKey\r\n'
        'Sec-WebSocket-Version: 13\r\n\r\n',
      ),
    );

    final iterator = StreamIterator<Uint8List>(socket);
    final headerBuf = BytesBuilder(copy: false);
    var headerEnd = -1;
    try {
      while (headerEnd < 0) {
        if (isCancelled() || !await iterator.moveNext()) {
          await iterator.cancel();
          socket.destroy();
          throw const RelayException(
            'WebSocket closed during upgrade',
            retryable: true,
          );
        }
        headerBuf.add(iterator.current);
        if (headerBuf.length > 8192) {
          throw const RelayException(
            'WebSocket upgrade headers exceeded 8 KiB',
          );
        }
        final current = headerBuf.toBytes();
        headerEnd = _findHeaderEnd(current);
        if (headerEnd >= 0) {
          final headerStr = ascii.decode(
            current.sublist(0, headerEnd),
            allowInvalid: true,
          );
          _verifyUpgradeResponse(headerStr, wsKey);
          final leftover = Uint8List.fromList(current.sublist(headerEnd + 4));
          return _BoundedWebSocket._withIterator(
            socket,
            iterator,
            maxMessageBytes,
            leftover,
          );
        }
      }
      throw const RelayException('WebSocket upgrade failed');
    } catch (_) {
      await iterator.cancel();
      socket.destroy();
      rethrow;
    }
  }

  static int _findHeaderEnd(Uint8List bytes) {
    for (var i = 0; i <= bytes.length - 4; i++) {
      if (bytes[i] == 13 &&
          bytes[i + 1] == 10 &&
          bytes[i + 2] == 13 &&
          bytes[i + 3] == 10) {
        return i;
      }
    }
    return -1;
  }

  static void _verifyUpgradeResponse(String headerStr, String wsKey) {
    final lines = headerStr.split('\r\n');
    if (lines.isEmpty || !lines.first.contains(' 101 ')) {
      throw RelayException(
        'WebSocket upgrade rejected: ${lines.isEmpty ? "" : lines.first}',
      );
    }
    String? accept;
    var hasUpgrade = false;
    var hasConnection = false;
    for (final line in lines.skip(1)) {
      final idx = line.indexOf(':');
      if (idx <= 0) continue;
      final name = line.substring(0, idx).trim().toLowerCase();
      final val = line.substring(idx + 1).trim();
      if (name == 'upgrade' && val.toLowerCase() == 'websocket') {
        hasUpgrade = true;
      } else if (name == 'connection' &&
          val.toLowerCase().contains('upgrade')) {
        hasConnection = true;
      } else if (name == 'sec-websocket-accept') {
        accept = val;
      }
    }
    final expectedAccept = base64Encode(_sha1(ascii.encode('$wsKey$_wsGuid')));
    if (!hasUpgrade || !hasConnection || accept != expectedAccept) {
      throw const RelayException('Invalid WebSocket upgrade response headers');
    }
  }

  void _appendChunk(Uint8List chunk) {
    if (chunk.isEmpty) return;
    final remaining = _buf.length - _bufOffset;
    if (remaining == 0) {
      _buf = chunk;
      _bufOffset = 0;
      return;
    }
    final next = Uint8List(remaining + chunk.length);
    next.setRange(0, remaining, _buf, _bufOffset);
    next.setRange(remaining, next.length, chunk);
    _buf = next;
    _bufOffset = 0;
  }

  Future<Uint8List?> _readExact(int count) async {
    while (_buf.length - _bufOffset < count) {
      if (!await _iterator.moveNext()) {
        return null;
      }
      _appendChunk(_iterator.current);
    }
    final out = Uint8List.fromList(
      Uint8List.sublistView(_buf, _bufOffset, _bufOffset + count),
    );
    _bufOffset += count;
    if (_bufOffset == _buf.length) {
      _buf = Uint8List(0);
      _bufOffset = 0;
    } else if (_bufOffset >= 4096 && _bufOffset >= _buf.length ~/ 2) {
      _buf = Uint8List.fromList(Uint8List.sublistView(_buf, _bufOffset));
      _bufOffset = 0;
    }
    return out;
  }

  Future<Uint8List?> readMessage() async {
    BytesBuilder? assembled;
    while (true) {
      final hdr = await _readExact(2);
      if (hdr == null) return null;
      final b0 = hdr[0];
      final b1 = hdr[1];
      final fin = (b0 & 0x80) != 0;
      final rsv = b0 & 0x70;
      final opcode = b0 & 0x0F;
      final masked = (b1 & 0x80) != 0;
      var len = b1 & 0x7F;

      if (rsv != 0) {
        destroy();
        throw const RelayException('WebSocket RSV bits must be 0');
      }
      if (masked) {
        destroy();
        throw const RelayException('Server WebSocket frame must not be masked');
      }

      if (len == 126) {
        final ext = await _readExact(2);
        if (ext == null) return null;
        len = (ext[0] << 8) | ext[1];
      } else if (len == 127) {
        final ext = await _readExact(8);
        if (ext == null) return null;
        var v = 0;
        for (var i = 0; i < 8; i++) {
          v = (v << 8) | ext[i];
        }
        len = v;
      }

      final isControl = (opcode & 0x08) != 0;
      if (isControl) {
        if (!fin || len < 0 || len > 125) {
          destroy();
          throw const RelayException('Invalid WebSocket control frame');
        }
      } else {
        final existing = assembled?.length ?? 0;
        if (len < 0 ||
            len > _maxMessageBytes ||
            existing + len > _maxMessageBytes) {
          destroy();
          throw RelayException(
            'WebSocket message exceeded $_maxMessageBytes bytes',
          );
        }
      }

      final payload = len == 0 ? Uint8List(0) : await _readExact(len);
      if (payload == null) return null;

      if (opcode == 0x8) {
        // Close
        await close();
        return null;
      }
      if (opcode == 0x9) {
        // Ping -> reply with masked Pong
        _sendFrame(0xA, payload);
        continue;
      }
      if (opcode == 0xA) {
        // Pong
        continue;
      }
      if (opcode == 0x2 || opcode == 0x1) {
        if (assembled != null) {
          destroy();
          throw const RelayException(
            'Unexpected data frame before continuation finished',
          );
        }
        if (fin) {
          return payload;
        }
        assembled = BytesBuilder(copy: false)..add(payload);
        continue;
      }
      if (opcode == 0x0) {
        if (assembled == null) {
          destroy();
          throw const RelayException('Unexpected WebSocket continuation frame');
        }
        assembled.add(payload);
        if (fin) {
          return assembled.takeBytes();
        }
        continue;
      }
      destroy();
      throw RelayException(
        'Unsupported WebSocket opcode: 0x${opcode.toRadixString(16)}',
      );
    }
  }

  void _sendFrame(int opcode, Uint8List payload) {
    if (_closed) {
      throw const DisposedException('WebSocket is closed');
    }
    final mask = Uint8List(4);
    for (var i = 0; i < 4; i++) {
      mask[i] = _rng.nextInt(256);
    }
    final header = BytesBuilder(copy: false);
    header.addByte(0x80 | (opcode & 0x0F));
    final len = payload.length;
    if (len < 126) {
      header.addByte(0x80 | len);
    } else if (len <= 0xFFFF) {
      header.addByte(0x80 | 126);
      header.addByte((len >> 8) & 0xFF);
      header.addByte(len & 0xFF);
    } else {
      header.addByte(0x80 | 127);
      for (var shift = 56; shift >= 0; shift -= 8) {
        header.addByte((len >> shift) & 0xFF);
      }
    }
    header.add(mask);
    final maskedPayload = Uint8List(len);
    for (var i = 0; i < len; i++) {
      maskedPayload[i] = payload[i] ^ mask[i & 3];
    }
    header.add(maskedPayload);
    _socket.add(header.takeBytes());
  }

  Future<void> sendBinary(
    Uint8List payload, {
    required Duration timeout,
  }) async {
    try {
      _sendFrame(0x2, payload);
      await _socket.flush().timeout(timeout);
    } on TimeoutException {
      destroy();
      throw const RelayException('WebSocket send timed out', retryable: true);
    } on SocketException catch (e) {
      destroy();
      throw RelayException('WebSocket send error: $e', retryable: true);
    }
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    try {
      _sendFrameNoCheck(0x8, Uint8List(0));
      await _socket.close().timeout(const Duration(seconds: 1));
    } catch (_) {
      _socket.destroy();
    } finally {
      await _iterator.cancel();
    }
  }

  void _sendFrameNoCheck(int opcode, Uint8List payload) {
    final mask = Uint8List(4);
    for (var i = 0; i < 4; i++) {
      mask[i] = _rng.nextInt(256);
    }
    _socket.add(<int>[0x80 | opcode, 0x80 | payload.length, ...mask]);
  }

  void destroy() {
    if (_closed) return;
    _closed = true;
    _socket.destroy();
    unawaited(_iterator.cancel());
  }
}

Uint8List _sha1(List<int> input) {
  var h0 = 0x67452301;
  var h1 = 0xEFCDAB89;
  var h2 = 0x98BADCFE;
  var h3 = 0x10325476;
  var h4 = 0xC3D2E1F0;

  final bitLen = input.length * 8;
  final padded = <int>[...input, 0x80];
  while ((padded.length % 64) != 56) {
    padded.add(0);
  }
  for (var shift = 56; shift >= 0; shift -= 8) {
    padded.add((bitLen >> shift) & 0xFF);
  }

  int rotl(int v, int n) =>
      ((v << n) | ((v & 0xFFFFFFFF) >> (32 - n))) & 0xFFFFFFFF;

  final w = List<int>.filled(80, 0);
  for (var offset = 0; offset < padded.length; offset += 64) {
    for (var i = 0; i < 16; i++) {
      final j = offset + i * 4;
      w[i] =
          (padded[j] << 24) |
          (padded[j + 1] << 16) |
          (padded[j + 2] << 8) |
          padded[j + 3];
    }
    for (var i = 16; i < 80; i++) {
      w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    var a = h0;
    var b = h1;
    var c = h2;
    var d = h3;
    var e = h4;
    for (var i = 0; i < 80; i++) {
      late int f;
      late int k;
      if (i < 20) {
        f = (b & c) | ((~b) & d);
        k = 0x5A827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ED9EBA1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8F1BBCDC;
      } else {
        f = b ^ c ^ d;
        k = 0xCA62C1D6;
      }
      final temp = (rotl(a, 5) + f + e + k + w[i]) & 0xFFFFFFFF;
      e = d;
      d = c;
      c = rotl(b, 30);
      b = a;
      a = temp;
    }
    h0 = (h0 + a) & 0xFFFFFFFF;
    h1 = (h1 + b) & 0xFFFFFFFF;
    h2 = (h2 + c) & 0xFFFFFFFF;
    h3 = (h3 + d) & 0xFFFFFFFF;
    h4 = (h4 + e) & 0xFFFFFFFF;
  }

  final out = Uint8List(20);
  for (final (idx, h) in [h0, h1, h2, h3, h4].indexed) {
    out[idx * 4] = (h >> 24) & 0xFF;
    out[idx * 4 + 1] = (h >> 16) & 0xFF;
    out[idx * 4 + 2] = (h >> 8) & 0xFF;
    out[idx * 4 + 3] = h & 0xFF;
  }
  return out;
}
