import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:mesh_chat_dart/mesh_chat_dart.dart';

import '../core/formatters.dart';
import 'p2p_transport.dart';

/// Outgoing message delivery state for Milestone A/B direct P2P.
enum DeliveryState {
  queuedLocally('Queued locally'),
  waitingForPeer('Waiting for peer'),
  recipientAcknowledged('Recipient acknowledged'),
  sentUnacknowledged('Sent (unacknowledged)'),
  sentToPeer('Sent to peer'),
  failed('Failed');

  const DeliveryState(this.label);
  final String label;
}

/// Thrown when an invite link or `ContactCard` has expired.
class InviteExpiredException implements Exception {
  const InviteExpiredException([
    this.message = 'Invite link expired — ask your contact for a fresh invite',
  ]);
  final String message;

  @override
  String toString() => message;
}

/// Thrown when mutual LAN endpoint authentication fails or is rejected.
class AuthProofRejectedException implements Exception {
  const AuthProofRejectedException(this.message);
  final String message;

  @override
  String toString() => 'AuthProofRejectedException: $message';
}

/// Runtime status of the active P2P transport.
enum AppTransportStatus { starting, ready, failed }

/// Local identity summary exposed by `VaultEngine`.
final class VaultIdentityInfo {
  const VaultIdentityInfo({
    required this.personaPk,
    required this.deviceMlsPk,
    required this.displayName,
    required this.p2pPeerId,
    required this.p2pLocalAddr,
    this.transportMode = AppTransportMode.lan,
    this.endpointIdLabel = '',
    this.transportStatus = AppTransportStatus.ready,
    this.transportError,
  });

  final Uint8List personaPk;
  final Uint8List deviceMlsPk;
  final String displayName;
  final Uint8List p2pPeerId;
  final String p2pLocalAddr;
  final AppTransportMode transportMode;
  final String endpointIdLabel;
  final AppTransportStatus transportStatus;
  final String? transportError;
}

/// Group summary for the Chats list.
final class GroupSummary {
  const GroupSummary({
    required this.groupId,
    required this.groupIdHex,
    required this.title,
    required this.isOneToOne,
    required this.epoch,
    required this.memberPersonaPks,
    required this.peerDevicePks,
    this.lastMessagePreview,
    this.lastActivityMs,
    this.draftText,
    this.isArchived = false,
    this.isRestoredArchive = false,
    this.backfillOptIn = false,
    this.backfillHistoryFromEpoch = 0,
    this.joinEpoch = 0,
  });

  final Uint8List groupId;
  final String groupIdHex;
  final String title;
  final bool isOneToOne;
  final int epoch;
  final List<Uint8List> memberPersonaPks;
  final List<Uint8List> peerDevicePks;
  final String? lastMessagePreview;
  final int? lastActivityMs;
  final String? draftText;
  final bool isArchived;
  final bool isRestoredArchive;
  final bool backfillOptIn;
  final int backfillHistoryFromEpoch;
  final int joinEpoch;
}

/// Attachment metadata attached to a [ChatMessageItem].
final class AttachmentInfo {
  const AttachmentInfo({
    required this.blobHashHex,
    required this.mimeType,
    required this.sizeBytes,
    required this.pointerCbor,
    this.caption,
    this.isDownloaded = false,
    this.localPath,
  });

  final String blobHashHex;
  final String mimeType;
  final int sizeBytes;
  final Uint8List pointerCbor;
  final String? caption;
  final bool isDownloaded;
  final String? localPath;
}

/// Timeline message item rendered in `ConversationScreen`.
final class ChatMessageItem {
  const ChatMessageItem({
    required this.msgIdHex,
    required this.groupIdHex,
    required this.authorPersonaHex,
    required this.text,
    required this.timestampMs,
    required this.isOutgoing,
    required this.deliveryState,
    this.errorDetail,
    this.replyToMsgIdHex,
    this.isEdited = false,
    this.isDeleted = false,
    this.reactions = const {},
    this.attachment,
  });

  final String msgIdHex;
  final String groupIdHex;
  final String authorPersonaHex;
  final String text;
  final int timestampMs;
  final bool isOutgoing;
  final DeliveryState deliveryState;
  final String? errorDetail;
  final String? replyToMsgIdHex;
  final bool isEdited;
  final bool isDeleted;
  final Map<String, List<String>> reactions;
  final AttachmentInfo? attachment;
}

/// Signed `ChatPersonaBinding` + `ContactCard` payload exchanged in Encounter.
final class EncounterBindingPayload {
  const EncounterBindingPayload({
    required this.bindingCbor,
    required this.contactCardCbor,
    required this.encounterPk,
  });

  final Uint8List bindingCbor;
  final Uint8List contactCardCbor;
  final Uint8List encounterPk;
}

/// Discovered LAN peer entry.
final class DiscoveredPeerInfo {
  const DiscoveredPeerInfo({
    required this.peerId,
    required this.peerIdHex,
    required this.addrs,
    required this.isConnected,
  });

  final Uint8List peerId;
  final String peerIdHex;
  final List<String> addrs;
  final bool isConnected;
}

/// Contact entry enriched with formatted safety number and optional `ContactCard`.
final class ContactView {
  const ContactView({
    required this.profile,
    required this.personaPkHex,
    required this.safetyNumberFormatted,
    this.devicePkHex,
    this.peerIdsHex = const [],
    this.cardCbor,
  });

  final ContactProfile profile;
  final String personaPkHex;
  final String safetyNumberFormatted;
  final String? devicePkHex;
  final List<String> peerIdsHex;
  final Uint8List? cardCbor;
}

/// Active MLS leaf summary for Group Info.
final class ActiveLeafView {
  const ActiveLeafView({
    required this.leafIndex,
    required this.personaPk,
    required this.deviceMlsPk,
    required this.issuedSeq,
  });

  final int leafIndex;
  final Uint8List personaPk;
  final Uint8List deviceMlsPk;
  final int issuedSeq;
}

/// Search hit enriched with group context.
final class SearchHitView {
  const SearchHitView({
    required this.groupIdHex,
    required this.groupTitle,
    required this.msgIdHex,
    required this.authorPersonaHex,
    required this.effectiveText,
  });

  final String groupIdHex;
  final String groupTitle;
  final String msgIdHex;
  final String authorPersonaHex;
  final String effectiveText;
}

/// Events pushed from `VaultEngine` to the UI controller.
sealed class VaultEvent {
  const VaultEvent();
}

final class VaultReadyEvent extends VaultEvent {
  const VaultReadyEvent(this.identity);
  final VaultIdentityInfo identity;
}

final class GroupsUpdatedEvent extends VaultEvent {
  const GroupsUpdatedEvent();
}

final class MessagesUpdatedEvent extends VaultEvent {
  const MessagesUpdatedEvent(this.groupIdHex);
  final String groupIdHex;
}

final class ContactsUpdatedEvent extends VaultEvent {
  const ContactsUpdatedEvent();
}

final class PeersUpdatedEvent extends VaultEvent {
  const PeersUpdatedEvent();
}

final class BootstrapCompletedEvent extends VaultEvent {
  const BootstrapCompletedEvent(this.groupIdHex);
  final String groupIdHex;
}

final class BootstrapFailedEvent extends VaultEvent {
  const BootstrapFailedEvent(this.message);
  final String message;
}

final class GroupHandleReloadRequiredEvent extends VaultEvent {
  const GroupHandleReloadRequiredEvent(this.groupIdHex);
  final String groupIdHex;
}

final class DeviceRestartRequiredEvent extends VaultEvent {
  const DeviceRestartRequiredEvent(this.message);
  final String message;
}

final class TypingUpdatedEvent extends VaultEvent {
  const TypingUpdatedEvent({
    required this.groupIdHex,
    required this.peerIdHex,
    required this.isTyping,
  });
  final String groupIdHex;
  final String peerIdHex;
  final bool isTyping;
}

final class ReadReceiptUpdatedEvent extends VaultEvent {
  const ReadReceiptUpdatedEvent({
    required this.groupIdHex,
    required this.peerIdHex,
    required this.upToMsgIdHex,
  });
  final String groupIdHex;
  final String peerIdHex;
  final String upToMsgIdHex;
}

/// Secondary device (D2) enrollment request sent to D1 for authorization.
final class DelegatedEnrollmentRequest {
  const DelegatedEnrollmentRequest({
    required this.deviceMlsPk,
    required this.deviceNonce,
  });

  final Uint8List deviceMlsPk;
  final Uint8List deviceNonce;

  /// Short out-of-band verification fingerprint computed from a domain-separated
  /// SHA-256 digest over the complete [deviceMlsPk] and [deviceNonce] bytes.
  String verificationFingerprint() {
    final digest = sha256.convert(<int>[
      ...utf8.encode('meshchat:device-enroll-fp:v1:'),
      ...deviceMlsPk,
      ...deviceNonce,
    ]);
    final digestBytes = Uint8List.fromList(digest.bytes);

    String group4(int startByte, int byteCount) {
      final hex = encodeHex(
        digestBytes.sublist(startByte, startByte + byteCount),
      ).toUpperCase();
      final parts = <String>[];
      for (var i = 0; i < hex.length; i += 4) {
        parts.add(hex.substring(i, i + 4));
      }
      return parts.join('-');
    }

    return '${group4(0, 8)} • ${group4(8, 4)}';
  }

  String encodeToken() => Uri(
    scheme: 'meshchat',
    host: 'device-enroll',
    queryParameters: {
      'v': '1',
      'pk': encodeHex(deviceMlsPk),
      'nonce': encodeHex(deviceNonce),
    },
  ).toString();

  static DelegatedEnrollmentRequest decodeToken(String raw) {
    final uri = Uri.tryParse(raw.trim());
    if (uri == null ||
        uri.scheme != 'meshchat' ||
        uri.host != 'device-enroll' ||
        uri.queryParameters['v'] != '1') {
      throw const FormatException('Invalid delegated enrollment token');
    }
    final pkHex = uri.queryParameters['pk'] ?? '';
    final nonceHex = uri.queryParameters['nonce'] ?? '';
    final pk = decodeHex(pkHex);
    final nonce = decodeHex(nonceHex);
    if (pk.length != 32 || nonce.length != 16) {
      throw const FormatException(
        'Delegated enrollment token has invalid key or nonce length',
      );
    }
    return DelegatedEnrollmentRequest(deviceMlsPk: pk, deviceNonce: nonce);
  }
}

/// Primary device (D1) signed authorization bundle returned to D2.
final class DeviceAuthorizationBundle {
  const DeviceAuthorizationBundle({
    required this.authorizationCbor,
    required this.issuedSeq,
    required this.d1PeerId,
    required this.d1Addr,
  });

  static const int maxAuthorizationBytes = 64 * 1024;

  final Uint8List authorizationCbor;
  final int issuedSeq;
  final Uint8List d1PeerId;
  final String d1Addr;

  String encodeToken() => Uri(
    scheme: 'meshchat',
    host: 'device-auth',
    queryParameters: {
      'v': '1',
      'seq': issuedSeq.toString(),
      'peer': encodeHex(d1PeerId),
      'addr': d1Addr,
      'auth': base64UrlEncode(authorizationCbor),
    },
  ).toString();

  static DeviceAuthorizationBundle decodeToken(String raw) {
    final uri = Uri.tryParse(raw.trim());
    if (uri == null ||
        uri.scheme != 'meshchat' ||
        uri.host != 'device-auth' ||
        uri.queryParameters['v'] != '1') {
      throw const FormatException('Invalid device authorization token');
    }
    final seq = int.tryParse(uri.queryParameters['seq'] ?? '');
    if (seq == null || seq < 0) {
      throw const FormatException('Invalid issuedSeq in device authorization');
    }
    final peer = decodeHex(uri.queryParameters['peer'] ?? '');
    if (peer.length != 32) {
      throw const FormatException('Invalid D1 peer ID in device authorization');
    }
    final addr = uri.queryParameters['addr'] ?? '';
    final authRaw = uri.queryParameters['auth'] ?? '';
    if (authRaw.isEmpty) {
      throw const FormatException('Missing authorization payload');
    }
    final authBytes = Uint8List.fromList(base64Url.decode(authRaw));
    if (authBytes.isEmpty || authBytes.length > maxAuthorizationBytes) {
      throw const FormatException('Invalid authorization payload size');
    }
    return DeviceAuthorizationBundle(
      authorizationCbor: authBytes,
      issuedSeq: seq,
      d1PeerId: peer,
      d1Addr: addr,
    );
  }
}

/// Summary of an imported HPKE history backfill bundle on D2.
final class BackfillImportResult {
  const BackfillImportResult({
    required this.importedCount,
    required this.deduplicatedCount,
    this.nextCursor,
  });

  final int importedCount;
  final int deduplicatedCount;
  final Uint8List? nextCursor;
}

/// Output of exporting an encrypted `.meshbak` archive.
final class BackupExportResult {
  const BackupExportResult({
    required this.meshbakBytes,
    required this.recoveryKeyBase32,
    required this.includedPersonaSeed,
    required this.contactsCount,
    required this.groupsCount,
    required this.messagesCount,
  });

  final Uint8List meshbakBytes;
  final String recoveryKeyBase32;
  final bool includedPersonaSeed;
  final int contactsCount;
  final int groupsCount;
  final int messagesCount;
}

/// Summary of restoring from a `.meshbak` archive.
final class BackupRestoreResult {
  const BackupRestoreResult({
    required this.restoredPersonaSeed,
    required this.contactsRestored,
    required this.groupsRestored,
    required this.messagesRestored,
  });

  final bool restoredPersonaSeed;
  final int contactsRestored;
  final int groupsRestored;
  final int messagesRestored;
}

/// Non-secret WebDAV configuration summary exposed to the UI.
final class WebDavStatus {
  const WebDavStatus({
    required this.isConnected,
    this.baseUrl,
    this.username,
    this.remoteFileName,
  });

  static const WebDavStatus disconnected = WebDavStatus(isConnected: false);

  final bool isConnected;
  final String? baseUrl;
  final String? username;
  final String? remoteFileName;
}
