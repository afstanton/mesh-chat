import 'dart:typed_data';

import 'package:mesh_chat_dart/mesh_chat_dart.dart';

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
  });

  final Uint8List personaPk;
  final Uint8List deviceMlsPk;
  final String displayName;
  final Uint8List p2pPeerId;
  final String p2pLocalAddr;
  final AppTransportMode transportMode;
  final String endpointIdLabel;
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
    this.cardCbor,
  });

  final ContactProfile profile;
  final String personaPkHex;
  final String safetyNumberFormatted;
  final String? devicePkHex;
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
