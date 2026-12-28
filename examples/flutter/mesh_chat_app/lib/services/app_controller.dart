import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:mesh_chat_dart/mesh_chat_dart.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../core/formatters.dart';
import 'clipboard_guard.dart';
import 'contacts_codec.dart';
import 'file_picker_service.dart';
import 'keystore_service.dart';
import 'p2p_transport.dart';
import 'vault_engine.dart';
import 'vault_protocol.dart';
import 'webdav_client.dart';

enum AppLifecyclePhase { loading, onboarding, ready, error }

/// Reactive application controller bridging [KeystoreService] and [VaultEngine]
/// to the adaptive Flutter UI.
class AppController extends ChangeNotifier {
  AppController({
    required this.keystore,
    Future<VaultEngine> Function()? engineFactory,
    Future<Directory> Function()? supportDirProvider,
    AppFilePicker? filePicker,
    SensitiveClipboard? sensitiveClipboard,
    Set<AppTransportMode>? availableTransportModes,
  }) : _engineFactory = engineFactory ?? VaultEngine.spawn,
       _supportDirProvider =
           supportDirProvider ?? getApplicationSupportDirectory,
       filePicker = filePicker ?? const NativeAppFilePicker(),
       sensitiveClipboard = sensitiveClipboard ?? SensitiveClipboard(),
       availableTransportModes =
           availableTransportModes ??
           AppTransportRegistry.defaults().availableModes;

  final KeystoreService keystore;
  final AppFilePicker filePicker;
  final SensitiveClipboard sensitiveClipboard;
  final Future<VaultEngine> Function() _engineFactory;
  final Future<Directory> Function() _supportDirProvider;
  final Set<AppTransportMode> availableTransportModes;

  VaultEngine? _engine;
  StreamSubscription<VaultEvent>? _eventSub;

  AppLifecyclePhase _phase = AppLifecyclePhase.loading;
  String? _errorMessage;
  bool _needsDeviceRestart = false;
  int _lastKeystoreCommitSeq = 0;
  bool _hasPassphraseRecovery = false;
  DelegatedEnrollmentRequest? _pendingEnrollment;
  WebDavStatus _webDavStatus = WebDavStatus.disconnected;
  VaultIdentityInfo? _identity;
  List<GroupSummary> _groups = const [];
  List<ContactView> _contacts = const [];
  List<DiscoveredPeerInfo> _peers = const [];
  final Map<String, List<ChatMessageItem>> _messagesByGroup = {};
  final Map<String, Set<String>> _typingPeersByGroup = {};
  final Map<String, Timer> _typingTimers = {};
  final Map<String, String> _lastReadByGroup = {};
  String? _selectedGroupIdHex;
  String? _selectedContactPersonaHex;

  AppLifecyclePhase get phase => _phase;
  String? get errorMessage => _errorMessage;
  bool get needsDeviceRestart => _needsDeviceRestart;
  bool get hasPassphraseRecovery => _hasPassphraseRecovery;
  DelegatedEnrollmentRequest? get pendingEnrollment => _pendingEnrollment;
  WebDavStatus get webDavStatus => _webDavStatus;
  AppTransportMode get transportMode =>
      _identity?.transportMode ?? AppTransportMode.lan;
  VaultIdentityInfo? get identity => _identity;
  List<GroupSummary> get groups => _groups;
  List<ContactView> get contacts => _contacts;
  List<DiscoveredPeerInfo> get peers => _peers;
  String? get selectedGroupIdHex => _selectedGroupIdHex;
  String? get selectedContactPersonaHex => _selectedContactPersonaHex;
  bool get isUsingDevKeystoreFallback => keystore.isUsingDevFallback;
  String? get keystoreDiagnostics => keystore.fallbackDiagnostics;

  List<ChatMessageItem> messagesFor(String groupIdHex) =>
      _messagesByGroup[groupIdHex] ?? const [];

  Set<String> typingPeersFor(String groupIdHex) =>
      Set<String>.unmodifiable(_typingPeersByGroup[groupIdHex] ?? const {});

  String? lastReadMsgIdFor(String groupIdHex) => _lastReadByGroup[groupIdHex];

  GroupSummary? groupById(String groupIdHex) {
    for (final g in _groups) {
      if (g.groupIdHex == groupIdHex) return g;
    }
    return null;
  }

  ContactView? contactByPersonaHex(String personaPkHex) {
    for (final c in _contacts) {
      if (c.personaPkHex == personaPkHex) return c;
    }
    return null;
  }

  Future<String> _vaultDbPath() async {
    final dir = await _supportDirProvider();
    if (!await dir.exists()) {
      await dir.create(recursive: true);
    }
    return p.join(dir.path, 'mesh_chat.redb');
  }

  Future<void> _syncCommitSeqAnchor() async {
    final engine = _engine;
    if (engine == null) return;
    final seq = await engine.commitSeq();
    if (seq > _lastKeystoreCommitSeq) {
      await keystore.writeCommitSeqAnchor(seq);
      _lastKeystoreCommitSeq = seq;
    }
  }

  Future<void> initialize() async {
    _phase = AppLifecyclePhase.loading;
    _errorMessage = null;
    _needsDeviceRestart = false;
    notifyListeners();

    try {
      final dbPath = await _vaultDbPath();
      final masterKey = await keystore.readMasterKey();
      _hasPassphraseRecovery = await keystore.readWrappedMasterKey() != null;
      final dbExists = await File(dbPath).exists();
      final markerFile = _enrollmentMarkerFile(dbPath);

      if (await markerFile.exists()) {
        try {
          final rawToken = await markerFile.readAsString();
          final pendingReq = DelegatedEnrollmentRequest.decodeToken(rawToken);
          final p2pSeed = await keystore.readP2pSeed();
          if (dbExists && masterKey != null && p2pSeed != null) {
            zeroizeBytes(masterKey);
            zeroizeBytes(p2pSeed);
            _pendingEnrollment = pendingReq;
            _phase = AppLifecyclePhase.onboarding;
            notifyListeners();
            return;
          }
          if (p2pSeed != null) zeroizeBytes(p2pSeed);
        } catch (e) {
          debugPrint('Pending enrollment marker invalid, cleaning up: $e');
        }
        if (dbExists && masterKey != null) {
          // Never wipe an existing vault with a valid master key if only the
          // enrollment marker was corrupted; remove the corrupt marker instead.
          try {
            await markerFile.delete();
          } catch (_) {}
        } else {
          if (masterKey != null) zeroizeBytes(masterKey);
          await _cleanupPartialVault(dbPath);
          _phase = AppLifecyclePhase.onboarding;
          notifyListeners();
          return;
        }
      }

      if (!dbExists) {
        _phase = AppLifecyclePhase.onboarding;
        notifyListeners();
        return;
      }

      if (masterKey == null) {
        _errorMessage =
            'An existing encrypted vault was found, but its unlock key is '
            'missing from secure storage. Recovery is required to avoid '
            'overwriting existing data.';
        _phase = AppLifecyclePhase.error;
        notifyListeners();
        return;
      }

      var p2pSeed = await keystore.readP2pSeed();
      if (p2pSeed == null) {
        p2pSeed = generateRandomBytes(32);
        await keystore.writeP2pSeed(p2pSeed);
      }

      final anchorSeq = await keystore.readCommitSeqAnchor();
      await _startEngine();
      try {
        _identity = await _engine!.openExisting(
          dbPath: dbPath,
          anchorPath: '$dbPath.anchor',
          masterKey: masterKey,
          p2pSeed: p2pSeed,
          minCommitSeq: anchorSeq,
        );
      } finally {
        zeroizeBytes(masterKey);
        zeroizeBytes(p2pSeed);
      }
      _lastKeystoreCommitSeq = anchorSeq ?? 0;
      await _syncCommitSeqAnchor();
      await _refreshAll();
      _phase = AppLifecyclePhase.ready;
      notifyListeners();
    } catch (e) {
      await _engine?.dispose();
      _engine = null;
      _errorMessage = e.toString();
      _phase = AppLifecyclePhase.error;
      notifyListeners();
    }
  }

  Future<void> createIdentity({required String displayName}) async {
    _phase = AppLifecyclePhase.loading;
    _errorMessage = null;
    notifyListeners();

    final dbPath = await _vaultDbPath();
    if (await File(dbPath).exists()) {
      const msg =
          'Cannot create a new identity: an encrypted vault already exists.';
      _errorMessage = msg;
      _phase = AppLifecyclePhase.error;
      notifyListeners();
      throw StateError(msg);
    }

    final masterKey = generateRandomBytes(32);
    final personaSeed = generateRandomBytes(32);
    final p2pSeed = generateRandomBytes(32);
    try {
      await keystore.writeMasterKey(masterKey);
      await keystore.writePersonaSeed(personaSeed);
      await keystore.writeP2pSeed(p2pSeed);

      await _startEngine();
      _identity = await _engine!.openOrCreate(
        dbPath: dbPath,
        anchorPath: '$dbPath.anchor',
        masterKey: masterKey,
        personaSeed: personaSeed,
        p2pSeed: p2pSeed,
        displayName: displayName,
      );
      await _syncCommitSeqAnchor();
      await _refreshAll();
      _phase = AppLifecyclePhase.ready;
      notifyListeners();
    } catch (e) {
      try {
        await keystore.clearAll();
      } catch (_) {}
      try {
        final dbFile = File(dbPath);
        if (await dbFile.exists()) await dbFile.delete();
        final anchorFile = File('$dbPath.anchor');
        if (await anchorFile.exists()) await anchorFile.delete();
      } catch (_) {}
      _errorMessage = e.toString();
      _phase = AppLifecyclePhase.error;
      notifyListeners();
    } finally {
      zeroizeBytes(masterKey);
      zeroizeBytes(personaSeed);
      zeroizeBytes(p2pSeed);
    }
  }

  Future<void> _startEngine() async {
    await _eventSub?.cancel();
    await _engine?.dispose();
    final engine = await _engineFactory();
    _engine = engine;
    _eventSub = engine.events.listen(_handleVaultEvent);
  }

  void _handleVaultEvent(VaultEvent event) {
    switch (event) {
      case VaultReadyEvent():
        _identity = event.identity;
        notifyListeners();
      case GroupsUpdatedEvent():
        unawaited(_refreshGroups().catchError((_) {}));
      case MessagesUpdatedEvent():
        unawaited(_refreshMessages(event.groupIdHex).catchError((_) {}));
      case ContactsUpdatedEvent():
        unawaited(_refreshContacts().catchError((_) {}));
      case PeersUpdatedEvent():
        unawaited(_refreshPeers().catchError((_) {}));
      case BootstrapCompletedEvent():
        _selectedGroupIdHex = event.groupIdHex;
        unawaited(_refreshAll().catchError((_) {}));
      case BootstrapFailedEvent():
        _errorMessage = event.message;
        notifyListeners();
      case GroupHandleReloadRequiredEvent():
        unawaited(_refreshGroups().catchError((_) {}));
      case DeviceRestartRequiredEvent():
        _needsDeviceRestart = true;
        _errorMessage = event.message;
        notifyListeners();
      case TypingUpdatedEvent():
        final set = _typingPeersByGroup.putIfAbsent(
          event.groupIdHex,
          () => <String>{},
        );
        final timerKey = '${event.groupIdHex}:${event.peerIdHex}';
        _typingTimers.remove(timerKey)?.cancel();
        if (event.isTyping) {
          set.add(event.peerIdHex);
          _typingTimers[timerKey] = Timer(const Duration(seconds: 6), () {
            _typingTimers.remove(timerKey);
            _typingPeersByGroup[event.groupIdHex]?.remove(event.peerIdHex);
            notifyListeners();
          });
        } else {
          set.remove(event.peerIdHex);
        }
        notifyListeners();
      case ReadReceiptUpdatedEvent():
        _lastReadByGroup[event.groupIdHex] = event.upToMsgIdHex;
        notifyListeners();
    }
  }

  Future<void> _refreshAll() async {
    await Future.wait([
      _refreshIdentity(),
      _refreshGroups(),
      _refreshContacts(),
      _refreshPeers(),
      _refreshWebDavStatus(),
    ]);
    if (_selectedGroupIdHex != null) {
      await _refreshMessages(_selectedGroupIdHex!);
    }
    try {
      await _syncCommitSeqAnchor();
    } catch (_) {}
  }

  Future<void> _refreshIdentity() async {
    final engine = _engine;
    if (engine == null) return;
    _identity = await engine.identityInfo();
    notifyListeners();
  }

  Future<void> _refreshGroups() async {
    final engine = _engine;
    if (engine == null) return;
    _groups = await engine.listGroups();
    try {
      await _syncCommitSeqAnchor();
    } catch (_) {}
    notifyListeners();
  }

  Future<void> _refreshContacts() async {
    final engine = _engine;
    if (engine == null) return;
    _contacts = await engine.loadContacts();
    notifyListeners();
  }

  Future<void> _refreshPeers() async {
    final engine = _engine;
    if (engine == null) return;
    _peers = await engine.discoveredPeers();
    notifyListeners();
  }

  Future<void> _refreshWebDavStatus() async {
    final engine = _engine;
    if (engine == null) return;
    _webDavStatus = await engine.loadWebDavStatus();
    notifyListeners();
  }

  Future<void> _refreshMessages(String groupIdHex) async {
    final engine = _engine;
    if (engine == null) return;
    _messagesByGroup[groupIdHex] = await engine.loadMessages(groupIdHex);
    notifyListeners();
  }

  void selectGroup(String? groupIdHex) {
    _selectedGroupIdHex = groupIdHex;
    if (groupIdHex != null) {
      unawaited(_refreshMessages(groupIdHex));
    }
    notifyListeners();
  }

  void selectContact(String? personaPkHex) {
    _selectedContactPersonaHex = personaPkHex;
    notifyListeners();
  }

  Future<String> generateInviteUri() async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    final seed = await keystore.readPersonaSeed();
    if (seed == null) {
      throw StateError('Persona seed is not stored on this device');
    }
    try {
      return await engine.generateInviteUri(personaSeed: seed);
    } finally {
      zeroizeBytes(seed);
    }
  }

  Future<ContactView> importInviteUri(String uri) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    final contact = await engine.importInviteUri(uri);
    await _refreshContacts();
    _selectedContactPersonaHex = contact.personaPkHex;
    notifyListeners();
    return contact;
  }

  Future<void> setContactTrustLevel(
    Uint8List personaPk,
    TrustLevel trustLevel,
  ) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.setContactTrustLevel(personaPk, trustLevel);
    await _refreshContacts();
  }

  Future<String> connectAndBootstrapContact({
    required String addr,
    required ContactView contact,
  }) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    final groupIdHex = await engine.connectAndBootstrapContact(
      addr: addr,
      contactPersonaPk: contact.profile.personaPk,
      groupTitle: contact.profile.displayName,
      isOneToOne: true,
    );
    _selectedGroupIdHex = groupIdHex;
    await _refreshAll();
    return groupIdHex;
  }

  Future<Uint8List> reconnectPeerAddress({
    required String addr,
    Uint8List? contactPersonaPk,
  }) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    final peerId = await engine.reconnectPeerAddress(
      addr: addr,
      contactPersonaPk: contactPersonaPk,
    );
    await _refreshAll();
    return peerId;
  }

  Future<GroupSummary> createLocalGroup(String title) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    final summary = await engine.createLocalGroup(title: title);
    _selectedGroupIdHex = summary.groupIdHex;
    await _refreshGroups();
    return summary;
  }

  Future<void> sendMessage({
    required String groupIdHex,
    required String text,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.sendMessage(groupIdHex: groupIdHex, text: text);
    await _refreshMessages(groupIdHex);
    await _refreshGroups();
  }

  Future<void> retryMessage({
    required String groupIdHex,
    required String msgIdHex,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.retryMessage(groupIdHex: groupIdHex, msgIdHex: msgIdHex);
    await _refreshMessages(groupIdHex);
  }

  Future<void> sendReply({
    required String groupIdHex,
    required String targetMsgIdHex,
    required String text,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.sendReply(
      groupIdHex: groupIdHex,
      targetMsgIdHex: targetMsgIdHex,
      text: text,
    );
    await _refreshMessages(groupIdHex);
    await _refreshGroups();
  }

  Future<void> sendReaction({
    required String groupIdHex,
    required String targetMsgIdHex,
    required String emoji,
    bool add = true,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.sendReaction(
      groupIdHex: groupIdHex,
      targetMsgIdHex: targetMsgIdHex,
      emoji: emoji,
      add: add,
    );
    await _refreshMessages(groupIdHex);
  }

  Future<void> editMessage({
    required String groupIdHex,
    required String targetMsgIdHex,
    required String newText,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.editMessage(
      groupIdHex: groupIdHex,
      targetMsgIdHex: targetMsgIdHex,
      newText: newText,
    );
    await _refreshMessages(groupIdHex);
  }

  Future<void> deleteMessage({
    required String groupIdHex,
    required String targetMsgIdHex,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.deleteMessage(
      groupIdHex: groupIdHex,
      targetMsgIdHex: targetMsgIdHex,
    );
    await _refreshMessages(groupIdHex);
  }

  Future<void> sendAttachment({
    required String groupIdHex,
    required Uint8List plaintext,
    required String mimeType,
    String? caption,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.sendAttachment(
      groupIdHex: groupIdHex,
      plaintext: plaintext,
      mimeType: mimeType,
      caption: caption,
    );
    await _refreshMessages(groupIdHex);
    await _refreshGroups();
  }

  Future<Uint8List> downloadAttachment({
    required String groupIdHex,
    required Uint8List pointerCbor,
  }) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    final bytes = await engine.downloadAttachment(
      groupIdHex: groupIdHex,
      pointerCbor: pointerCbor,
    );
    await _refreshMessages(groupIdHex);
    return bytes;
  }

  Future<void> sendTyping({
    required String groupIdHex,
    required bool active,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.sendTyping(groupIdHex: groupIdHex, active: active);
  }

  Future<void> sendReadReceipt({
    required String groupIdHex,
    required String upToMsgIdHex,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.sendReadReceipt(
      groupIdHex: groupIdHex,
      upToMsgIdHex: upToMsgIdHex,
    );
  }

  Future<void> removePersonaFromGroup({
    required String groupIdHex,
    required Uint8List targetPersonaPk,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.removePersonaFromGroup(
      groupIdHex: groupIdHex,
      targetPersonaPk: targetPersonaPk,
    );
    await _refreshGroups();
  }

  Future<void> leaveGroup({required String groupIdHex}) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.leaveGroup(groupIdHex: groupIdHex);
    await _refreshGroups();
  }

  Future<int> syncGroupCommits({
    required String groupIdHex,
    required Uint8List peerId,
  }) async {
    final engine = _engine;
    if (engine == null) return 0;
    final count = await engine.syncGroupCommits(
      groupIdHex: groupIdHex,
      peerId: peerId,
    );
    if (count > 0) {
      await _refreshAll();
    }
    return count;
  }

  Future<void> saveDraft({
    required String groupIdHex,
    required String text,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    await engine.saveDraft(groupIdHex: groupIdHex, text: text);
    await _refreshGroups();
  }

  Future<String?> loadDraft(String groupIdHex) async {
    final engine = _engine;
    if (engine == null) return null;
    return engine.loadDraft(groupIdHex);
  }

  Future<List<SearchHitView>> searchMessages(String query) async {
    final engine = _engine;
    if (engine == null) return const [];
    return engine.searchMessages(query);
  }

  Future<List<ActiveLeafView>> activeLeaves(String groupIdHex) async {
    final engine = _engine;
    if (engine == null) return const [];
    return engine.activeLeaves(groupIdHex);
  }

  Future<void> switchTransportMode(AppTransportMode mode) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    _identity = await engine.switchTransportMode(mode);
    await _refreshPeers();
    notifyListeners();
  }

  Future<void> provisionPassphraseRecovery(
    String passphrase, {
    Argon2Params? params,
  }) async {
    final masterKey = await keystore.readMasterKey();
    if (masterKey == null) {
      throw StateError('Master key is not present in secure storage');
    }
    try {
      final wrapped = await MasterKeyWrapper.wrapAsync(
        masterKey: masterKey,
        passphrase: passphrase,
        params: params,
      );
      await keystore.writeWrappedMasterKey(wrapped);
      _hasPassphraseRecovery = true;
      notifyListeners();
    } finally {
      zeroizeBytes(masterKey);
    }
  }

  Future<void> unlockWithPassphrase(String passphrase) async {
    final wrapped = await keystore.readWrappedMasterKey();
    if (wrapped == null) {
      throw StateError('No passphrase recovery backup is configured');
    }
    final recovered = await MasterKeyWrapper.unwrapAsync(
      wrapped: wrapped,
      passphrase: passphrase,
    );
    try {
      await keystore.writeMasterKey(recovered);
    } finally {
      zeroizeBytes(recovered);
    }
    await initialize();
  }

  File _enrollmentMarkerFile(String dbPath) => File('$dbPath.enrolling');

  Future<DelegatedEnrollmentRequest> prepareSecondaryDeviceLink() async {
    if (_pendingEnrollment != null) {
      return _pendingEnrollment!;
    }
    final dbPath = await _vaultDbPath();
    final markerFile = _enrollmentMarkerFile(dbPath);
    if (await markerFile.exists()) {
      try {
        final req = DelegatedEnrollmentRequest.decodeToken(
          await markerFile.readAsString(),
        );
        _pendingEnrollment = req;
        notifyListeners();
        return req;
      } catch (e) {
        debugPrint('Corrupt enrollment marker, resetting: $e');
        await _cleanupPartialVault(dbPath);
      }
    }
    if (await File(dbPath).exists()) {
      throw StateError(
        'Cannot link secondary device: an encrypted vault already exists.',
      );
    }
    final masterKey = generateRandomBytes(32);
    final p2pSeed = generateRandomBytes(32);
    try {
      await keystore.writeMasterKey(masterKey);
      await keystore.writeP2pSeed(p2pSeed);
      await _startEngine();
      final req = await _engine!.prepareDelegatedEnrollment(
        dbPath: dbPath,
        anchorPath: '$dbPath.anchor',
        masterKey: masterKey,
      );
      final markerTmp = File('${markerFile.path}.tmp');
      await markerTmp.writeAsString(req.encodeToken(), flush: true);
      await markerTmp.rename(markerFile.path);
      _pendingEnrollment = req;
      notifyListeners();
      return req;
    } catch (_) {
      await _cleanupPartialVault(dbPath);
      rethrow;
    } finally {
      zeroizeBytes(masterKey);
      zeroizeBytes(p2pSeed);
    }
  }

  Future<void> cancelSecondaryDeviceLink() async {
    final dbPath = await _vaultDbPath();
    await _cleanupPartialVault(dbPath);
    _phase = AppLifecyclePhase.onboarding;
    notifyListeners();
  }

  Future<void> _cleanupPartialVault(String dbPath) async {
    _pendingEnrollment = null;
    try {
      await _eventSub?.cancel();
      await _engine?.dispose();
      _engine = null;
    } catch (e) {
      debugPrint('Cleanup warning (engine dispose): $e');
    }
    try {
      await keystore.clearAll();
    } catch (e) {
      debugPrint('Cleanup warning (keystore clear): $e');
    }
    try {
      final dbFile = File(dbPath);
      if (await dbFile.exists()) await dbFile.delete();
      final anchorFile = File('$dbPath.anchor');
      if (await anchorFile.exists()) await anchorFile.delete();
      final markerFile = _enrollmentMarkerFile(dbPath);
      if (await markerFile.exists()) await markerFile.delete();
    } catch (e) {
      debugPrint('Cleanup warning (vault files): $e');
    }
  }

  Future<void> completeSecondaryDeviceLink({
    required String authorizationToken,
    required String displayName,
  }) async {
    // Validate and decode token before changing lifecycle phase or touching
    // the pending vault so typos/invalid tokens never destroy enrollment.
    final bundle = DeviceAuthorizationBundle.decodeToken(authorizationToken);

    final dbPath = await _vaultDbPath();
    final masterKey = await keystore.readMasterKey();
    final p2pSeed = await keystore.readP2pSeed();
    if (masterKey == null || p2pSeed == null) {
      throw StateError(
        'Secondary device enrollment keys are missing; cancel and restart device linking.',
      );
    }

    _phase = AppLifecyclePhase.loading;
    _errorMessage = null;
    notifyListeners();

    try {
      if (_engine == null) {
        await _startEngine();
      }
      _identity = await _engine!.openWithAuthorization(
        dbPath: dbPath,
        anchorPath: '$dbPath.anchor',
        masterKey: masterKey,
        p2pSeed: p2pSeed,
        authorizationCbor: bundle.authorizationCbor,
        displayName: displayName,
      );
      final markerFile = _enrollmentMarkerFile(dbPath);
      if (await markerFile.exists()) {
        await markerFile.delete();
      }
      _pendingEnrollment = null;
      await _refreshAll();
      _phase = AppLifecyclePhase.ready;
      notifyListeners();
    } catch (e) {
      // Preserve pending enrollment so the user can retry with the right token
      // or explicitly cancel via cancelSecondaryDeviceLink().
      _errorMessage = null;
      _phase = AppLifecyclePhase.onboarding;
      notifyListeners();
      rethrow;
    } finally {
      zeroizeBytes(masterKey);
      zeroizeBytes(p2pSeed);
    }
  }

  Future<DeviceAuthorizationBundle> authorizeSecondaryDevice({
    required String enrollmentToken,
  }) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    final req = DelegatedEnrollmentRequest.decodeToken(enrollmentToken);
    final personaSeed = await keystore.readPersonaSeed();
    if (personaSeed == null) {
      throw StateError(
        'Persona seed is not present on this device (only primary devices can authorize new devices).',
      );
    }
    try {
      return await engine.authorizeSecondaryDevice(
        personaSeed: personaSeed,
        deviceMlsPk: req.deviceMlsPk,
        deviceNonce: req.deviceNonce,
      );
    } finally {
      zeroizeBytes(personaSeed);
    }
  }

  Future<void> setBackfillGroupOptIn({
    required String groupIdHex,
    required bool enabled,
    int historyFromEpoch = 0,
  }) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    await engine.setBackfillGroupOptIn(
      groupIdHex: groupIdHex,
      enabled: enabled,
      historyFromEpoch: historyFromEpoch,
    );
    await _refreshGroups();
  }

  Future<BackfillImportResult> requestGroupBackfill({
    required String groupIdHex,
    required Uint8List d1PeerId,
    int personaJoinEpoch = 0,
  }) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    final result = await engine.requestGroupBackfill(
      groupIdHex: groupIdHex,
      d1PeerId: d1PeerId,
      personaJoinEpoch: personaJoinEpoch,
    );
    await _refreshMessages(groupIdHex);
    await _refreshGroups();
    return result;
  }

  Future<BackupExportResult> exportMeshBackup({
    String? recoveryKeyBase32,
    bool includePersonaSeed = true,
    int? maxMessagesPerGroup,
  }) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    Uint8List? seed;
    if (includePersonaSeed) {
      seed = await keystore.readPersonaSeed();
    }
    try {
      return await engine.exportMeshBackup(
        recoveryKeyBase32: recoveryKeyBase32,
        personaSeed: seed,
        maxMessagesPerGroup: maxMessagesPerGroup,
      );
    } finally {
      if (seed != null) zeroizeBytes(seed);
    }
  }

  Future<BackupRestoreResult> restoreFromMeshBackup({
    required Uint8List meshbakBytes,
    required String recoveryKeyBase32,
    required String displayName,
  }) async {
    final dbPath = await _vaultDbPath();
    if (await File(dbPath).exists()) {
      throw StateError(
        'Cannot restore backup: an encrypted vault already exists.',
      );
    }
    _phase = AppLifecyclePhase.loading;
    _errorMessage = null;
    notifyListeners();

    final masterKey = generateRandomBytes(32);
    final p2pSeed = generateRandomBytes(32);
    final fallbackSeed = generateRandomBytes(32);
    Uint8List? restoredSeed;
    try {
      await keystore.writeMasterKey(masterKey);
      await keystore.writeP2pSeed(p2pSeed);
      await _startEngine();
      final res = await _engine!.restoreFromMeshBackup(
        dbPath: dbPath,
        anchorPath: '$dbPath.anchor',
        masterKey: masterKey,
        p2pSeed: p2pSeed,
        meshbakBytes: meshbakBytes,
        recoveryKeyBase32: recoveryKeyBase32,
        displayName: displayName,
        fallbackPersonaSeed: fallbackSeed,
      );
      restoredSeed = res.restoredPersonaSeed;
      await keystore.writePersonaSeed(restoredSeed ?? fallbackSeed);
      _identity = res.identity;
      await _refreshAll();
      _phase = AppLifecyclePhase.ready;
      notifyListeners();
      return res.summary;
    } catch (e) {
      await _cleanupPartialVault(dbPath);
      _errorMessage = e.toString();
      _phase = AppLifecyclePhase.error;
      notifyListeners();
      rethrow;
    } finally {
      zeroizeBytes(masterKey);
      zeroizeBytes(p2pSeed);
      zeroizeBytes(fallbackSeed);
      if (restoredSeed != null) zeroizeBytes(restoredSeed);
    }
  }

  Future<void> configureWebDav(WebDavConfig config) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    await engine.saveWebDavConfig(config);
    await _refreshWebDavStatus();
  }

  Future<void> disconnectWebDav() async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    await engine.clearWebDavConfig();
    _webDavStatus = WebDavStatus.disconnected;
    notifyListeners();
  }

  Future<BackupExportResult> uploadBackupToWebDav({
    String? recoveryKeyBase32,
    bool includePersonaSeed = false,
    int? maxMessagesPerGroup,
  }) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    Uint8List? seed;
    if (includePersonaSeed) {
      seed = await keystore.readPersonaSeed();
    }
    try {
      return await engine.uploadBackupToWebDav(
        recoveryKeyBase32: recoveryKeyBase32,
        personaSeed: seed,
        maxMessagesPerGroup: maxMessagesPerGroup,
      );
    } finally {
      if (seed != null) zeroizeBytes(seed);
    }
  }

  Future<BackupRestoreResult> restoreFromWebDav({
    required WebDavConfig config,
    required String recoveryKeyBase32,
    required String displayName,
  }) async {
    final dbPath = await _vaultDbPath();
    if (await File(dbPath).exists()) {
      throw StateError(
        'Cannot restore backup: an encrypted vault already exists.',
      );
    }
    final bytes = await WebDavBackupClient().downloadBackup(config);
    return restoreFromMeshBackup(
      meshbakBytes: bytes,
      recoveryKeyBase32: recoveryKeyBase32,
      displayName: displayName,
    );
  }

  Future<int> importContactsVcf(String vcfContent) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    final parsed = ContactsCodec.parseVcf(vcfContent);
    if (parsed.isEmpty) return 0;
    final count = await engine.importContacts(parsed);
    await _refreshContacts();
    return count;
  }

  Future<int> importContactsCsv(String csvContent) async {
    final engine = _engine;
    if (engine == null) throw StateError('Vault is not ready');
    final parsed = ContactsCodec.parseCsv(csvContent);
    if (parsed.isEmpty) return 0;
    final count = await engine.importContacts(parsed);
    await _refreshContacts();
    return count;
  }

  String exportContactsVcf() =>
      ContactsCodec.exportVcf(_contacts.map((c) => c.profile).toList());

  String exportContactsCsv() =>
      ContactsCodec.exportCsv(_contacts.map((c) => c.profile).toList());

  Future<void> restartVault() async {
    await _eventSub?.cancel();
    await _engine?.dispose();
    _engine = null;
    await initialize();
  }

  /// Note: [ChangeNotifier.dispose] is synchronous and initiates engine
  /// teardown asynchronously; callers that immediately reopen the same vault
  /// must `await engine.dispose()` (safe even after `dispose()` has started
  /// teardown).
  @override
  void dispose() {
    for (final t in _typingTimers.values) {
      t.cancel();
    }
    _typingTimers.clear();
    sensitiveClipboard.dispose();
    unawaited(_eventSub?.cancel());
    unawaited(_engine?.dispose().catchError((_) {}));
    super.dispose();
  }
}
