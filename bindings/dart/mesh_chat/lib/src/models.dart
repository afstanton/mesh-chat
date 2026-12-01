import 'dart:typed_data';

import 'exceptions.dart';

String bytesToHex(Uint8List bytes) {
  final sb = StringBuffer();
  for (final b in bytes) {
    sb.write(b.toRadixString(16).padLeft(2, '0'));
  }
  return sb.toString();
}

int _hexNibble(int codeUnit) {
  if (codeUnit >= 0x30 && codeUnit <= 0x39) return codeUnit - 0x30;
  if (codeUnit >= 0x61 && codeUnit <= 0x66) return codeUnit - 0x61 + 10;
  if (codeUnit >= 0x41 && codeUnit <= 0x46) return codeUnit - 0x41 + 10;
  throw InvalidArgumentsException(
    'Invalid hex character: 0x${codeUnit.toRadixString(16)}',
  );
}

Uint8List hexToBytes(String hex, {int? expectedLength}) {
  if (hex.length.isOdd) {
    throw const InvalidArgumentsException('Hex string must have even length');
  }
  final len = hex.length ~/ 2;
  if (expectedLength != null && len != expectedLength) {
    throw InvalidArgumentsException('Expected $expectedLength bytes, got $len');
  }
  final out = Uint8List(len);
  for (var i = 0; i < len; i++) {
    final hi = _hexNibble(hex.codeUnitAt(i * 2));
    final lo = _hexNibble(hex.codeUnitAt(i * 2 + 1));
    out[i] = (hi << 4) | lo;
  }
  return out;
}

T _guardJson<T>(T Function() parse) {
  try {
    return parse();
  } on MeshChatException {
    rethrow;
  } catch (e) {
    throw InvalidArgumentsException('Malformed JSON payload: $e');
  }
}

/// Result of [ChatGroupHandle.addLeaves], containing the MLS commit and welcome frames.
final class AddLeavesResult {
  const AddLeavesResult({
    required this.commitFrame,
    required this.welcomeFrame,
  });

  /// Broadcast commit wire frame for existing group members.
  final Uint8List commitFrame;

  /// Welcome wire frame for the newly added member(s).
  final Uint8List welcomeFrame;
}

/// Rich structured payload carried inside `Channel::Chat` envelopes.
sealed class ChatContent {
  const ChatContent();

  Map<String, Object?> toJson();

  factory ChatContent.fromJson(Map<String, Object?> json) => _guardJson(() {
    final type = json['type'] as String?;
    return switch (type) {
      'text' => TextContent(body: json['body'] as String),
      'blob' => BlobContent(
        pointerCbor: hexToBytes(json['pointer_cbor_hex'] as String),
        caption: json['caption'] as String?,
      ),
      'reply' => ReplyContent(
        targetMsgId: hexToBytes(
          json['target_msg_id'] as String,
          expectedLength: 32,
        ),
        body: json['body'] as String,
      ),
      'reaction' => ReactionContent(
        targetMsgId: hexToBytes(
          json['target_msg_id'] as String,
          expectedLength: 32,
        ),
        emoji: json['emoji'] as String,
        add: json['add'] as bool,
      ),
      'edit' => EditContent(
        targetMsgId: hexToBytes(
          json['target_msg_id'] as String,
          expectedLength: 32,
        ),
        newBody: json['new_body'] as String,
      ),
      'delete' => DeleteContent(
        targetMsgId: hexToBytes(
          json['target_msg_id'] as String,
          expectedLength: 32,
        ),
      ),
      _ => throw InvalidArgumentsException('Unknown ChatContent type: $type'),
    };
  });
}

/// Standard UTF-8 chat message text.
final class TextContent extends ChatContent {
  const TextContent({required this.body});

  final String body;

  @override
  Map<String, Object?> toJson() => {'type': 'text', 'body': body};
}

/// Lazy-pulled encrypted blob pointer with optional caption.
final class BlobContent extends ChatContent {
  const BlobContent({required this.pointerCbor, this.caption});

  final Uint8List pointerCbor;
  final String? caption;

  @override
  Map<String, Object?> toJson() => {
    'type': 'blob',
    'pointer_cbor_hex': bytesToHex(pointerCbor),
    'caption': caption,
  };
}

/// Threaded reply referencing [targetMsgId].
final class ReplyContent extends ChatContent {
  const ReplyContent({required this.targetMsgId, required this.body});

  final Uint8List targetMsgId;
  final String body;

  @override
  Map<String, Object?> toJson() => {
    'type': 'reply',
    'target_msg_id': bytesToHex(targetMsgId),
    'body': body,
  };
}

/// Emoji reaction toggle referencing [targetMsgId].
final class ReactionContent extends ChatContent {
  const ReactionContent({
    required this.targetMsgId,
    required this.emoji,
    this.add = true,
  });

  final Uint8List targetMsgId;
  final String emoji;
  final bool add;

  @override
  Map<String, Object?> toJson() => {
    'type': 'reaction',
    'target_msg_id': bytesToHex(targetMsgId),
    'emoji': emoji,
    'add': add,
  };
}

/// Message edit referencing [targetMsgId].
final class EditContent extends ChatContent {
  const EditContent({required this.targetMsgId, required this.newBody});

  final Uint8List targetMsgId;
  final String newBody;

  @override
  Map<String, Object?> toJson() => {
    'type': 'edit',
    'target_msg_id': bytesToHex(targetMsgId),
    'new_body': newBody,
  };
}

/// Author-issued deletion tombstone referencing [targetMsgId].
final class DeleteContent extends ChatContent {
  const DeleteContent({required this.targetMsgId});

  final Uint8List targetMsgId;

  @override
  Map<String, Object?> toJson() => {
    'type': 'delete',
    'target_msg_id': bytesToHex(targetMsgId),
  };
}

/// Canonical causal message envelope.
final class ChatEnvelope {
  const ChatEnvelope({
    required this.version,
    required this.groupId,
    required this.channel,
    this.appNamespace,
    required this.epoch,
    required this.authorPersona,
    required this.authorDeviceLeafPk,
    required this.parents,
    required this.body,
    this.text,
    this.content,
    required this.msgId,
  });

  final int version;
  final Uint8List groupId;
  final String channel;
  final String? appNamespace;
  final int epoch;
  final Uint8List authorPersona;
  final Uint8List authorDeviceLeafPk;
  final List<Uint8List> parents;
  final Uint8List body;
  final String? text;
  final ChatContent? content;
  final Uint8List msgId;

  factory ChatEnvelope.fromJson(Map<String, Object?> json) {
    final parentsRaw = (json['parents_hex'] as List<Object?>).cast<String>();
    final contentJson = json['content'] as Map<String, Object?>?;
    return ChatEnvelope(
      version: (json['version'] as num).toInt(),
      groupId: hexToBytes(json['group_id_hex'] as String),
      channel: json['channel'] as String,
      appNamespace: json['app_namespace'] as String?,
      epoch: (json['epoch'] as num).toInt(),
      authorPersona: hexToBytes(
        json['author_persona_hex'] as String,
        expectedLength: 32,
      ),
      authorDeviceLeafPk: hexToBytes(
        json['author_device_leaf_pk_hex'] as String,
        expectedLength: 32,
      ),
      parents: parentsRaw
          .map((p) => hexToBytes(p, expectedLength: 32))
          .toList(growable: false),
      body: hexToBytes(json['body_hex'] as String),
      text: json['text'] as String?,
      content: contentJson == null ? null : ChatContent.fromJson(contentJson),
      msgId: hexToBytes(json['msg_id_hex'] as String, expectedLength: 32),
    );
  }

  Map<String, Object?> toJson() => {
    'version': version,
    'group_id_hex': bytesToHex(groupId),
    'channel': channel,
    'app_namespace': appNamespace,
    'epoch': epoch,
    'author_persona_hex': bytesToHex(authorPersona),
    'author_device_leaf_pk_hex': bytesToHex(authorDeviceLeafPk),
    'parents_hex': parents.map(bytesToHex).toList(growable: false),
    'body_hex': bytesToHex(body),
    'text': text,
    'content': content?.toJson(),
    'msg_id_hex': bytesToHex(msgId),
  };
}

/// Result of [ChatGroupHandle.sendChat] or [ChatGroupHandle.sendContent].
final class SendMessageResult {
  const SendMessageResult({required this.envelope, required this.wireFrame});

  final ChatEnvelope envelope;
  final Uint8List wireFrame;
}

/// Events emitted by [ChatGroupHandle.receiveFrame].
sealed class ChatEvent {
  const ChatEvent();

  factory ChatEvent.fromJson(Map<String, Object?> json) {
    final kind = json['kind'] as String?;
    return switch (kind) {
      'chat_message_received' => ChatMessageReceivedEvent(
        envelope: ChatEnvelope.fromJson(
          json['envelope'] as Map<String, Object?>,
        ),
      ),
      'app_state_received' => AppStateReceivedEvent(
        envelope: ChatEnvelope.fromJson(
          json['envelope'] as Map<String, Object?>,
        ),
        namespace: json['namespace'] as String,
        payload: hexToBytes(json['payload_hex'] as String),
      ),
      'control_received' => ControlReceivedEvent(
        envelope: ChatEnvelope.fromJson(
          json['envelope'] as Map<String, Object?>,
        ),
      ),
      'message_buffered' => MessageBufferedEvent(
        msgId: hexToBytes(json['msg_id_hex'] as String, expectedLength: 32),
        missingParents: (json['missing_parents_hex'] as List<Object?>)
            .cast<String>()
            .map((p) => hexToBytes(p, expectedLength: 32))
            .toList(growable: false),
      ),
      'duplicate_ignored' => DuplicateIgnoredEvent(
        msgId: hexToBytes(json['msg_id_hex'] as String, expectedLength: 32),
      ),
      'member_joined' => MemberJoinedEvent(
        epoch: (json['epoch'] as num).toInt(),
        addedPersonas: (json['added_personas_hex'] as List<Object?>)
            .cast<String>()
            .map((p) => hexToBytes(p, expectedLength: 32))
            .toList(growable: false),
      ),
      'commit_merged' => CommitMergedEvent(
        epoch: (json['epoch'] as num).toInt(),
        removedPersonas: (json['removed_personas_hex'] as List<Object?>)
            .cast<String>()
            .map((p) => hexToBytes(p, expectedLength: 32))
            .toList(growable: false),
        selfRemoved: json['self_removed'] as bool,
      ),
      'group_archived' => const GroupArchivedEvent(),
      'proposal_queued' => const ProposalQueuedEvent(),
      _ => throw GenericMeshChatException('Unknown ChatEvent kind: $kind'),
    };
  }
}

final class ChatMessageReceivedEvent extends ChatEvent {
  const ChatMessageReceivedEvent({required this.envelope});
  final ChatEnvelope envelope;
}

final class AppStateReceivedEvent extends ChatEvent {
  const AppStateReceivedEvent({
    required this.envelope,
    required this.namespace,
    required this.payload,
  });
  final ChatEnvelope envelope;
  final String namespace;
  final Uint8List payload;
}

final class ControlReceivedEvent extends ChatEvent {
  const ControlReceivedEvent({required this.envelope});
  final ChatEnvelope envelope;
}

final class MessageBufferedEvent extends ChatEvent {
  const MessageBufferedEvent({
    required this.msgId,
    required this.missingParents,
  });
  final Uint8List msgId;
  final List<Uint8List> missingParents;
}

final class DuplicateIgnoredEvent extends ChatEvent {
  const DuplicateIgnoredEvent({required this.msgId});
  final Uint8List msgId;
}

final class MemberJoinedEvent extends ChatEvent {
  const MemberJoinedEvent({required this.epoch, required this.addedPersonas});
  final int epoch;
  final List<Uint8List> addedPersonas;
}

final class CommitMergedEvent extends ChatEvent {
  const CommitMergedEvent({
    required this.epoch,
    required this.removedPersonas,
    required this.selfRemoved,
  });
  final int epoch;
  final List<Uint8List> removedPersonas;
  final bool selfRemoved;
}

final class GroupArchivedEvent extends ChatEvent {
  const GroupArchivedEvent();
}

final class ProposalQueuedEvent extends ChatEvent {
  const ProposalQueuedEvent();
}

/// Verification trust level recorded for a [ContactProfile].
enum TrustLevel {
  unverifiedTofu('unverified_tofu'),
  verifiedSafetyNumber('verified_safety_number'),
  verifiedInPersonQr('verified_in_person_qr');

  const TrustLevel(this.wireName);
  final String wireName;

  static TrustLevel fromWire(String value) {
    return TrustLevel.values.firstWhere(
      (e) => e.wireName == value,
      orElse: () =>
          throw InvalidArgumentsException('Unknown TrustLevel: $value'),
    );
  }
}

/// Encrypted address-book profile for a Mesh persona.
final class ContactProfile {
  const ContactProfile({
    required this.personaPk,
    required this.displayName,
    this.nickname,
    this.notes = '',
    this.tags = const [],
    this.customFields = const {},
    this.trustLevel = TrustLevel.unverifiedTofu,
    this.relayHints = const [],
    this.knockToken,
  });

  final Uint8List personaPk;
  final String displayName;
  final String? nickname;
  final String notes;
  final List<String> tags;
  final Map<String, String> customFields;
  final TrustLevel trustLevel;
  final List<String> relayHints;
  final Uint8List? knockToken;

  factory ContactProfile.fromJson(Map<String, Object?> json) {
    final knockHex = json['knock_token_hex'] as String?;
    return ContactProfile(
      personaPk: hexToBytes(
        json['persona_pk_hex'] as String,
        expectedLength: 32,
      ),
      displayName: json['display_name'] as String,
      nickname: json['nickname'] as String?,
      notes: json['notes'] as String? ?? '',
      tags: (json['tags'] as List<Object?>? ?? const []).cast<String>(),
      customFields: (json['custom_fields'] as Map<String, Object?>? ?? const {})
          .map((k, v) => MapEntry(k, v as String)),
      trustLevel: TrustLevel.fromWire(json['trust_level'] as String),
      relayHints: (json['relay_hints'] as List<Object?>? ?? const [])
          .cast<String>(),
      knockToken: knockHex == null
          ? null
          : hexToBytes(knockHex, expectedLength: 16),
    );
  }

  Map<String, Object?> toJson() => {
    'persona_pk_hex': bytesToHex(personaPk),
    'display_name': displayName,
    'nickname': nickname,
    'notes': notes,
    'tags': tags,
    'custom_fields': customFields,
    'trust_level': trustLevel.wireName,
    'relay_hints': relayHints,
    'knock_token_hex': knockToken == null ? null : bytesToHex(knockToken!),
  };
}

/// Per-group notification mute setting.
enum MuteSetting {
  all('all'),
  mentionsOnly('mentions_only'),
  muted('muted');

  const MuteSetting(this.wireName);
  final String wireName;

  static MuteSetting fromWire(String value) {
    return MuteSetting.values.firstWhere(
      (e) => e.wireName == value,
      orElse: () =>
          throw InvalidArgumentsException('Unknown MuteSetting: $value'),
    );
  }
}

/// Per-group metadata exported inside a `.meshbak` [BackupArchive].
final class BackupGroupMetadata {
  const BackupGroupMetadata({
    required this.groupId,
    this.title,
    this.relayHints = const [],
    this.mute = MuteSetting.all,
    this.retentionSecs,
  });

  final Uint8List groupId;
  final String? title;
  final List<String> relayHints;
  final MuteSetting mute;
  final int? retentionSecs;

  factory BackupGroupMetadata.fromJson(Map<String, Object?> json) {
    return BackupGroupMetadata(
      groupId: hexToBytes(json['group_id_hex'] as String),
      title: json['title'] as String?,
      relayHints: (json['relay_hints'] as List<Object?>? ?? const [])
          .cast<String>(),
      mute: MuteSetting.fromWire(json['mute'] as String),
      retentionSecs: (json['retention_secs'] as num?)?.toInt(),
    );
  }

  Map<String, Object?> toJson() => {
    'group_id_hex': bytesToHex(groupId),
    'title': title,
    'relay_hints': relayHints,
    'mute': mute.wireName,
    'retention_secs': retentionSecs,
  };
}

/// Persisted notification and ephemeral-presence privacy preferences.
final class NotificationPrefs {
  const NotificationPrefs({
    this.globalMute = false,
    this.groupMutes = const {},
    this.sendReadReceipts = false,
    this.sendTypingIndicators = false,
  });

  final bool globalMute;
  final Map<String, MuteSetting> groupMutes;
  final bool sendReadReceipts;
  final bool sendTypingIndicators;

  /// Effective mute setting for [groupId] (global mute overrides per-group).
  MuteSetting muteSetting(Uint8List groupId) {
    if (globalMute) {
      return MuteSetting.muted;
    }
    return groupMutes[bytesToHex(groupId)] ?? MuteSetting.all;
  }

  /// Returns `true` if notifications for [groupId] are muted.
  bool isGroupMuted(Uint8List groupId) {
    return muteSetting(groupId) == MuteSetting.muted;
  }

  factory NotificationPrefs.fromJson(Map<String, Object?> json) => _guardJson(
    () {
      final rawMutes = json['group_mutes'] as Map<String, Object?>? ?? const {};
      return NotificationPrefs(
        globalMute: json['global_mute'] as bool? ?? false,
        groupMutes: rawMutes.map(
          (k, v) => MapEntry(k, MuteSetting.fromWire(v as String)),
        ),
        sendReadReceipts: json['send_read_receipts'] as bool? ?? false,
        sendTypingIndicators: json['send_typing_indicators'] as bool? ?? false,
      );
    },
  );

  Map<String, Object?> toJson() => {
    'global_mute': globalMute,
    'group_mutes': groupMutes.map((k, v) => MapEntry(k, v.wireName)),
    'send_read_receipts': sendReadReceipts,
    'send_typing_indicators': sendTypingIndicators,
  };
}

/// Signed application-state artifact exported inside a `.meshbak` [BackupArchive].
final class AppArtifactRecord {
  const AppArtifactRecord({
    required this.groupId,
    required this.namespace,
    required this.authorPersona,
    required this.payload,
    required this.signature,
  });

  final Uint8List groupId;
  final String namespace;
  final Uint8List authorPersona;
  final Uint8List payload;
  final Uint8List signature;

  factory AppArtifactRecord.fromJson(Map<String, Object?> json) {
    return AppArtifactRecord(
      groupId: hexToBytes(json['group_id_hex'] as String),
      namespace: json['namespace'] as String,
      authorPersona: hexToBytes(
        json['author_persona_hex'] as String,
        expectedLength: 32,
      ),
      payload: hexToBytes(json['payload_hex'] as String),
      signature: hexToBytes(
        json['signature_hex'] as String,
        expectedLength: 64,
      ),
    );
  }

  Map<String, Object?> toJson() => {
    'group_id_hex': bytesToHex(groupId),
    'namespace': namespace,
    'author_persona_hex': bytesToHex(authorPersona),
    'payload_hex': bytesToHex(payload),
    'signature_hex': bytesToHex(signature),
  };
}

/// Portable, encrypted `.meshbak` archive payload.
final class BackupArchive {
  const BackupArchive({
    this.schemaVersion = 1,
    required this.exportedAt,
    this.personaSeed,
    this.contacts = const [],
    this.groups = const [],
    this.messages = const [],
    this.artifacts = const [],
    this.notificationPrefs = const NotificationPrefs(),
  });

  final int schemaVersion;
  final int exportedAt;
  final Uint8List? personaSeed;
  final List<ContactProfile> contacts;
  final List<BackupGroupMetadata> groups;
  final List<ChatEnvelope> messages;
  final List<AppArtifactRecord> artifacts;
  final NotificationPrefs notificationPrefs;

  factory BackupArchive.fromJson(
    Map<String, Object?> json, {
    Uint8List? personaSeed,
  }) => _guardJson(() {
    return BackupArchive(
      schemaVersion: (json['schema_version'] as num).toInt(),
      exportedAt: (json['exported_at'] as num).toInt(),
      personaSeed: personaSeed,
      contacts: (json['contacts'] as List<Object?>? ?? const [])
          .cast<Map<String, Object?>>()
          .map(ContactProfile.fromJson)
          .toList(growable: false),
      groups: (json['groups'] as List<Object?>? ?? const [])
          .cast<Map<String, Object?>>()
          .map(BackupGroupMetadata.fromJson)
          .toList(growable: false),
      messages: (json['messages'] as List<Object?>? ?? const [])
          .cast<Map<String, Object?>>()
          .map(ChatEnvelope.fromJson)
          .toList(growable: false),
      artifacts: (json['artifacts'] as List<Object?>? ?? const [])
          .cast<Map<String, Object?>>()
          .map(AppArtifactRecord.fromJson)
          .toList(growable: false),
      notificationPrefs: json['notification_prefs'] == null
          ? const NotificationPrefs()
          : NotificationPrefs.fromJson(
              json['notification_prefs'] as Map<String, Object?>,
            ),
    );
  });

  Map<String, Object?> toJson() => {
    'schema_version': schemaVersion,
    'exported_at': exportedAt,
    'contacts': contacts.map((c) => c.toJson()).toList(growable: false),
    'groups': groups.map((g) => g.toJson()).toList(growable: false),
    'messages': messages.map((m) => m.toJson()).toList(growable: false),
    'artifacts': artifacts.map((a) => a.toJson()).toList(growable: false),
    'notification_prefs': notificationPrefs.toJson(),
  };
}

/// Active MLS leaf node with its verified `DeviceAuthorization` metadata.
final class ActiveLeaf {
  const ActiveLeaf({
    required this.leafIndex,
    required this.personaPk,
    required this.deviceMlsPk,
    required this.deviceNonce,
    required this.issuedSeq,
    required this.signature,
  });

  final int leafIndex;
  final Uint8List personaPk;
  final Uint8List deviceMlsPk;
  final Uint8List deviceNonce;
  final int issuedSeq;
  final Uint8List signature;

  factory ActiveLeaf.fromJson(Map<String, Object?> json) => _guardJson(() {
    return ActiveLeaf(
      leafIndex: (json['leaf_index'] as num).toInt(),
      personaPk: hexToBytes(
        json['persona_pk_hex'] as String,
        expectedLength: 32,
      ),
      deviceMlsPk: hexToBytes(
        json['device_mls_pk_hex'] as String,
        expectedLength: 32,
      ),
      deviceNonce: hexToBytes(
        json['device_nonce_hex'] as String,
        expectedLength: 16,
      ),
      issuedSeq: (json['issued_seq'] as num).toInt(),
      signature: hexToBytes(
        json['signature_hex'] as String,
        expectedLength: 64,
      ),
    );
  });
}

/// Persona-signed device revocation statement.
final class DeviceRevocation {
  const DeviceRevocation({
    required this.personaPk,
    required this.revokedDeviceMlsPk,
    required this.revokedSeq,
    required this.signature,
  });

  final Uint8List personaPk;
  final Uint8List revokedDeviceMlsPk;
  final int revokedSeq;
  final Uint8List signature;

  factory DeviceRevocation.fromJson(Map<String, Object?> json) =>
      _guardJson(() {
        return DeviceRevocation(
          personaPk: hexToBytes(
            json['persona_pk_hex'] as String,
            expectedLength: 32,
          ),
          revokedDeviceMlsPk: hexToBytes(
            json['revoked_device_mls_pk_hex'] as String,
            expectedLength: 32,
          ),
          revokedSeq: (json['revoked_seq'] as num).toInt(),
          signature: hexToBytes(
            json['signature_hex'] as String,
            expectedLength: 64,
          ),
        );
      });

  Map<String, Object?> toJson() => {
    'persona_pk_hex': bytesToHex(personaPk),
    'revoked_device_mls_pk_hex': bytesToHex(revokedDeviceMlsPk),
    'revoked_seq': revokedSeq,
    'signature_hex': bytesToHex(signature),
  };
}

/// Ephemeral presence control frame (never persisted to causal history).
sealed class PresenceControl {
  const PresenceControl();

  /// Returns `true` if sending this presence control is permitted by [prefs].
  bool shouldSend(NotificationPrefs prefs);

  Map<String, Object?> toJson();

  factory PresenceControl.fromJson(Map<String, Object?> json) => _guardJson(() {
    final type = json['type'] as String?;
    return switch (type) {
      'typing' => TypingPresence(active: json['active'] as bool),
      'read_receipt' => ReadReceiptPresence(
        upToMsgId: hexToBytes(
          json['up_to_msg_id_hex'] as String,
          expectedLength: 32,
        ),
      ),
      _ => throw InvalidArgumentsException(
        'Unknown PresenceControl type: $type',
      ),
    };
  });
}

/// Typing indicator state.
final class TypingPresence extends PresenceControl {
  const TypingPresence({required this.active});

  final bool active;

  @override
  bool shouldSend(NotificationPrefs prefs) => prefs.sendTypingIndicators;

  @override
  Map<String, Object?> toJson() => {'type': 'typing', 'active': active};
}

/// Read receipt watermark up to [upToMsgId].
final class ReadReceiptPresence extends PresenceControl {
  const ReadReceiptPresence({required this.upToMsgId});

  final Uint8List upToMsgId;

  @override
  bool shouldSend(NotificationPrefs prefs) => prefs.sendReadReceipts;

  @override
  Map<String, Object?> toJson() => {
    'type': 'read_receipt',
    'up_to_msg_id_hex': bytesToHex(upToMsgId),
  };
}

/// Matched envelope from [ChatGroupHandle.searchMessages], paired with its
/// effective display text after applying any same-author edits.
final class SearchHit {
  const SearchHit({required this.envelope, required this.effectiveText});

  final ChatEnvelope envelope;
  final String effectiveText;

  factory SearchHit.fromJson(Map<String, Object?> json) => _guardJson(() {
    return SearchHit(
      envelope: ChatEnvelope.fromJson(json['envelope'] as Map<String, Object?>),
      effectiveText: json['effective_text'] as String,
    );
  });
}

/// Summary of an imported `HistoryBundle` applied to a [ChatGroupHandle].
final class HistoryBackfillApplied {
  const HistoryBackfillApplied({
    required this.importedCount,
    required this.deduplicatedCount,
    this.nextCursor,
  });

  final int importedCount;
  final int deduplicatedCount;
  final Uint8List? nextCursor;

  factory HistoryBackfillApplied.fromJson(Map<String, Object?> json) =>
      _guardJson(() {
        final cursorHex = json['next_cursor_hex'] as String?;
        return HistoryBackfillApplied(
          importedCount: (json['imported_count'] as num).toInt(),
          deduplicatedCount: (json['deduplicated_count'] as num).toInt(),
          nextCursor: cursorHex == null
              ? null
              : hexToBytes(cursorHex, expectedLength: 32),
        );
      });
}

/// Outcome returned by `ChatGroupHandle.receiveP2pFrame`.
sealed class P2pReceiveOutcome {
  const P2pReceiveOutcome({
    required this.deliveryId,
    required this.receiptNeeded,
  });

  /// Frame-scoped 32-byte P2P delivery identifier.
  final Uint8List deliveryId;

  /// Whether a `DeliveryReceipt` should be sent (`sendReceipts && !isControl`).
  final bool receiptNeeded;

  factory P2pReceiveOutcome.fromJson(Map<String, Object?> json) =>
      _guardJson(() {
        final deliveryId = hexToBytes(
          json['delivery_id_hex'] as String,
          expectedLength: 32,
        );
        final receiptNeeded = json['receipt_needed'] as bool;
        return switch (json['status'] as String) {
          'processed' => () {
            final events = (json['events'] as List<Object?>)
                .map((e) => ChatEvent.fromJson(e as Map<String, Object?>))
                .toList(growable: false);
            if (events.isEmpty) {
              throw const ProtocolException(
                'P2pProcessedOutcome.events cannot be empty',
              );
            }
            return P2pProcessedOutcome(
              events: events,
              deliveryId: deliveryId,
              receiptNeeded: receiptNeeded,
            );
          }(),
          'already_processed' => P2pAlreadyProcessedOutcome(
            deliveryId: deliveryId,
            receiptNeeded: receiptNeeded,
          ),
          final other => throw ProtocolException(
            'Unknown P2pReceiveOutcome status: $other',
          ),
        };
      });
}

/// Frame was newly processed and committed in `receiveP2pFrame`.
final class P2pProcessedOutcome extends P2pReceiveOutcome {
  const P2pProcessedOutcome({
    required this.events,
    required super.deliveryId,
    required super.receiptNeeded,
  });

  /// All causal events released by processing this frame (non-empty).
  final List<ChatEvent> events;

  /// Primary event returned for this frame (`events.first`).
  ChatEvent get event => events.first;
}

/// Verified `ControlMessage::DeliveryReceipt` carrying both the 32-byte
/// `deliveryId` and the MLS-authenticated `authorDeviceLeafPk`.
final class VerifiedDeliveryReceipt {
  const VerifiedDeliveryReceipt({
    required this.deliveryId,
    required this.authorDeviceLeafPk,
  });

  final Uint8List deliveryId;
  final Uint8List authorDeviceLeafPk;

  factory VerifiedDeliveryReceipt.fromJson(Map<String, Object?> json) =>
      _guardJson(() {
        return VerifiedDeliveryReceipt(
          deliveryId: hexToBytes(
            json['delivery_id_hex'] as String,
            expectedLength: 32,
          ),
          authorDeviceLeafPk: hexToBytes(
            json['author_device_leaf_pk_hex'] as String,
            expectedLength: 32,
          ),
        );
      });
}

/// Frame was already committed earlier (multi-path duplicate).
final class P2pAlreadyProcessedOutcome extends P2pReceiveOutcome {
  const P2pAlreadyProcessedOutcome({
    required super.deliveryId,
    required super.receiptNeeded,
  });
}

/// Crash-safe pending P2P delivery receipt obligation persisted on a `ChatDevice`.
final class PendingReceiptObligation {
  const PendingReceiptObligation({
    required this.groupId,
    required this.deliveryId,
    required this.recipientDevicePk,
  });

  final Uint8List groupId;
  final Uint8List deliveryId;
  final Uint8List recipientDevicePk;

  factory PendingReceiptObligation.fromJson(Map<String, Object?> json) =>
      _guardJson(() {
        return PendingReceiptObligation(
          groupId: hexToBytes(json['group_id_hex'] as String),
          deliveryId: hexToBytes(
            json['delivery_id_hex'] as String,
            expectedLength: 32,
          ),
          recipientDevicePk: hexToBytes(
            json['recipient_device_pk_hex'] as String,
            expectedLength: 32,
          ),
        );
      });
}

/// Verified `ChatPersonaBinding` linking an Encounter identity key, chat persona key,
/// and ContactCard CBOR hash.
final class VerifiedPersonaBinding {
  const VerifiedPersonaBinding({
    required this.chatPersonaPk,
    required this.encounterIdentityPk,
    required this.contactCardHash,
    required this.expiresAt,
  });

  final Uint8List chatPersonaPk;
  final Uint8List encounterIdentityPk;
  final Uint8List contactCardHash;
  final int expiresAt;

  factory VerifiedPersonaBinding.fromJson(Map<String, Object?> json) =>
      _guardJson(() {
        return VerifiedPersonaBinding(
          chatPersonaPk: hexToBytes(
            json['chat_persona_pk_hex'] as String,
            expectedLength: 32,
          ),
          encounterIdentityPk: hexToBytes(
            json['encounter_identity_pk_hex'] as String,
            expectedLength: 32,
          ),
          contactCardHash: hexToBytes(
            json['contact_card_hash_hex'] as String,
            expectedLength: 32,
          ),
          expiresAt: (json['expires_at'] as num).toInt(),
        );
      });
}

/// Staged delegated device enrollment awaiting a D1-signed `DeviceAuthorization`.
final class PendingDeviceEnrollment {
  const PendingDeviceEnrollment({
    required this.deviceMlsPk,
    required this.deviceNonce,
  });

  final Uint8List deviceMlsPk;
  final Uint8List deviceNonce;

  factory PendingDeviceEnrollment.fromJson(Map<String, Object?> json) =>
      _guardJson(() {
        return PendingDeviceEnrollment(
          deviceMlsPk: hexToBytes(
            json['device_mls_pk_hex'] as String,
            expectedLength: 32,
          ),
          deviceNonce: hexToBytes(
            json['device_nonce_hex'] as String,
            expectedLength: 16,
          ),
        );
      });
}

/// Argon2id parameters for `MasterKeyWrapper.wrap`.
final class Argon2Params {
  const Argon2Params({
    required this.mCostKib,
    required this.tCost,
    required this.pCost,
  });

  /// Production defaults matching `mesh_chat::Argon2Params::default()`
  /// (64 MiB memory, 3 iterations, 1 lane).
  const Argon2Params.defaultParams() : mCostKib = 65536, tCost = 3, pCost = 1;

  /// Fast low-memory parameters intended for unit tests only.
  const Argon2Params.fastForTests() : mCostKib = 8192, tCost = 1, pCost = 1;

  final int mCostKib;
  final int tCost;
  final int pCost;
}

/// An outbox destination currently in the P2P `Forwarded` state.
final class ForwardedDestination {
  const ForwardedDestination({
    required this.outboxSeq,
    required this.mailboxId,
    required this.deliveryId,
    required this.forwardedAt,
  });

  final int outboxSeq;
  final Uint8List mailboxId;
  final Uint8List deliveryId;
  final int forwardedAt;

  factory ForwardedDestination.fromJson(Map<String, Object?> json) =>
      _guardJson(() {
        return ForwardedDestination(
          outboxSeq: (json['outboxSeq'] as num).toInt(),
          mailboxId: hexToBytes(
            json['mailboxIdHex'] as String,
            expectedLength: 32,
          ),
          deliveryId: hexToBytes(
            json['deliveryIdHex'] as String,
            expectedLength: 32,
          ),
          forwardedAt: (json['forwardedAt'] as num).toInt(),
        );
      });
}
