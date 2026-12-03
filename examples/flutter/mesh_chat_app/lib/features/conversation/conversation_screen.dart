import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:mesh_chat_dart/mesh_chat_dart.dart';

import '../../core/formatters.dart';
import '../../services/app_controller.dart';
import '../../services/vault_protocol.dart';

/// Full-screen conversation route for compact viewports.
class ConversationScreen extends StatelessWidget {
  const ConversationScreen({
    super.key,
    required this.controller,
    required this.groupIdHex,
  });

  final AppController controller;
  final String groupIdHex;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: controller,
      builder: (context, _) =>
          ConversationPane(controller: controller, groupIdHex: groupIdHex),
    );
  }
}

/// Conversation timeline, draft-persisting composer, and Group Info sheet.
class ConversationPane extends StatefulWidget {
  const ConversationPane({
    super.key,
    required this.controller,
    required this.groupIdHex,
  });

  final AppController controller;
  final String groupIdHex;

  @override
  State<ConversationPane> createState() => _ConversationPaneState();
}

class _ConversationPaneState extends State<ConversationPane> {
  final TextEditingController _composer = TextEditingController();
  Timer? _draftTimer;
  Timer? _typingTimer;
  bool _sending = false;
  ChatMessageItem? _replyingTo;

  @override
  void initState() {
    super.initState();
    unawaited(_loadDraft());
  }

  @override
  void didUpdateWidget(covariant ConversationPane oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.groupIdHex != widget.groupIdHex) {
      _draftTimer?.cancel();
      unawaited(_loadDraft());
    }
  }

  @override
  void dispose() {
    _draftTimer?.cancel();
    _typingTimer?.cancel();
    _composer.dispose();
    super.dispose();
  }

  Future<void> _loadDraft() async {
    final draft = await widget.controller.loadDraft(widget.groupIdHex);
    if (mounted) {
      _composer.text = draft ?? '';
    }
  }

  void _onDraftChanged(String text) {
    _draftTimer?.cancel();
    _draftTimer = Timer(const Duration(milliseconds: 250), () {
      unawaited(
        widget.controller.saveDraft(groupIdHex: widget.groupIdHex, text: text),
      );
    });
    _typingTimer?.cancel();
    unawaited(
      widget.controller.sendTyping(
        groupIdHex: widget.groupIdHex,
        active: text.trim().isNotEmpty,
      ),
    );
    if (text.trim().isNotEmpty) {
      _typingTimer = Timer(const Duration(seconds: 3), () {
        unawaited(
          widget.controller.sendTyping(
            groupIdHex: widget.groupIdHex,
            active: false,
          ),
        );
      });
    }
  }

  Future<void> _send() async {
    final text = _composer.text.trim();
    if (text.isEmpty || _sending) return;
    _draftTimer?.cancel();
    _typingTimer?.cancel();
    setState(() => _sending = true);
    try {
      final replyTarget = _replyingTo;
      if (replyTarget != null) {
        await widget.controller.sendReply(
          groupIdHex: widget.groupIdHex,
          targetMsgIdHex: replyTarget.msgIdHex,
          text: text,
        );
      } else {
        await widget.controller.sendMessage(
          groupIdHex: widget.groupIdHex,
          text: text,
        );
      }
      if (mounted) {
        _composer.clear();
        setState(() => _replyingTo = null);
      }
      unawaited(
        widget.controller.sendTyping(
          groupIdHex: widget.groupIdHex,
          active: false,
        ),
      );
    } finally {
      if (mounted) {
        setState(() => _sending = false);
      }
    }
  }

  Future<void> _showMessageActions(ChatMessageItem message) async {
    if (message.isDeleted) return;
    await showModalBottomSheet<void>(
      context: context,
      builder: (ctx) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 8),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.spaceEvenly,
                children: [
                  for (final emoji in const ['👍', '❤️', '😂', '🎉'])
                    IconButton(
                      onPressed: () {
                        Navigator.of(ctx).pop();
                        unawaited(
                          widget.controller.sendReaction(
                            groupIdHex: widget.groupIdHex,
                            targetMsgIdHex: message.msgIdHex,
                            emoji: emoji,
                          ),
                        );
                      },
                      icon: Text(emoji, style: const TextStyle(fontSize: 22)),
                    ),
                ],
              ),
            ),
            ListTile(
              leading: const Icon(Icons.reply),
              title: const Text('Reply'),
              onTap: () {
                Navigator.of(ctx).pop();
                setState(() => _replyingTo = message);
              },
            ),
            if (message.isOutgoing) ...[
              ListTile(
                leading: const Icon(Icons.edit_outlined),
                title: const Text('Edit'),
                onTap: () {
                  Navigator.of(ctx).pop();
                  unawaited(_promptEditMessage(message));
                },
              ),
              ListTile(
                leading: const Icon(Icons.delete_outline),
                title: const Text('Delete'),
                onTap: () {
                  Navigator.of(ctx).pop();
                  unawaited(
                    widget.controller.deleteMessage(
                      groupIdHex: widget.groupIdHex,
                      targetMsgIdHex: message.msgIdHex,
                    ),
                  );
                },
              ),
            ],
          ],
        ),
      ),
    );
  }

  Future<void> _downloadAndNotify(AttachmentInfo attachment) async {
    try {
      await widget.controller.downloadAttachment(
        groupIdHex: widget.groupIdHex,
        pointerCbor: attachment.pointerCbor,
      );
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              'Saved ${attachment.mimeType} (${formatByteSize(attachment.sizeBytes)})',
            ),
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('Download failed: $e')));
      }
    }
  }

  Future<void> _promptEditMessage(ChatMessageItem message) async {
    final editCtrl = TextEditingController(text: message.text);
    final updated = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Edit message'),
        content: TextField(controller: editCtrl, autofocus: true),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(editCtrl.text.trim()),
            child: const Text('Save'),
          ),
        ],
      ),
    );
    editCtrl.dispose();
    if (updated != null && updated.isNotEmpty) {
      await widget.controller.editMessage(
        groupIdHex: widget.groupIdHex,
        targetMsgIdHex: message.msgIdHex,
        newText: updated,
      );
    }
  }

  Future<void> _showGroupInfo(GroupSummary? group) async {
    final leaves = await widget.controller.activeLeaves(widget.groupIdHex);
    if (!mounted) return;
    await showModalBottomSheet<void>(
      context: context,
      builder: (ctx) => SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                group?.title ?? 'Conversation Info',
                style: Theme.of(ctx).textTheme.titleLarge,
              ),
              const SizedBox(height: 4),
              Text(
                'Epoch ${group?.epoch ?? 0} • ${leaves.length} active device(s)',
              ),
              const SizedBox(height: 12),
              Flexible(
                child: ListView.builder(
                  shrinkWrap: true,
                  itemCount: leaves.length,
                  itemBuilder: (context, idx) {
                    final leaf = leaves[idx];
                    final personaHex = encodeHex(leaf.personaPk);
                    final contact = widget.controller.contactByPersonaHex(
                      personaHex,
                    );
                    final isSelf =
                        widget.controller.identity != null &&
                        encodeHex(widget.controller.identity!.personaPk) ==
                            personaHex;
                    final label = isSelf
                        ? 'You (${widget.controller.identity!.displayName})'
                        : (contact?.profile.displayName ??
                              'Peer ${shortHex(leaf.personaPk)}');
                    final trustText = isSelf
                        ? 'Local device'
                        : switch (contact?.profile.trustLevel) {
                            TrustLevel.verifiedInPersonQr =>
                              'Verified (In-Person)',
                            TrustLevel.verifiedSafetyNumber =>
                              'Verified (Safety Number)',
                            _ => 'Unverified',
                          };
                    return ListTile(
                      dense: true,
                      leading: const Icon(Icons.devices_outlined),
                      title: Text(label),
                      subtitle: Text(
                        '$trustText • Device ${shortHex(leaf.deviceMlsPk)}',
                      ),
                      trailing: isSelf
                          ? null
                          : IconButton(
                              tooltip: 'Remove member',
                              icon: const Icon(Icons.person_remove_outlined),
                              onPressed: () {
                                Navigator.of(ctx).pop();
                                unawaited(
                                  widget.controller.removePersonaFromGroup(
                                    groupIdHex: widget.groupIdHex,
                                    targetPersonaPk: leaf.personaPk,
                                  ),
                                );
                              },
                            ),
                    );
                  },
                ),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                children: [
                  if (group != null && group.peerDevicePks.isNotEmpty)
                    OutlinedButton.icon(
                      onPressed: () {
                        Navigator.of(ctx).pop();
                        unawaited(
                          widget.controller.syncGroupCommits(
                            groupIdHex: widget.groupIdHex,
                            peerId: group.peerDevicePks.first,
                          ),
                        );
                      },
                      icon: const Icon(Icons.sync),
                      label: const Text('Sync commits'),
                    ),
                  OutlinedButton.icon(
                    onPressed: () {
                      Navigator.of(ctx).pop();
                      unawaited(
                        widget.controller.leaveGroup(
                          groupIdHex: widget.groupIdHex,
                        ),
                      );
                    },
                    icon: const Icon(Icons.exit_to_app),
                    label: const Text('Leave group'),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  String _senderName(String authorPersonaHex) {
    final self = widget.controller.identity;
    if (self != null && encodeHex(self.personaPk) == authorPersonaHex) {
      return 'You';
    }
    final contact = widget.controller.contactByPersonaHex(authorPersonaHex);
    if (contact != null) return contact.profile.displayName;
    return 'Peer ${authorPersonaHex.substring(0, 8)}';
  }

  @override
  Widget build(BuildContext context) {
    final group = widget.controller.groupById(widget.groupIdHex);
    final messages = widget.controller.messagesFor(widget.groupIdHex);
    final typingPeers = widget.controller.typingPeersFor(widget.groupIdHex);
    final isRestoredArchive = group?.isRestoredArchive ?? false;
    final isReadOnly = isRestoredArchive || (group?.isArchived ?? false);

    return Scaffold(
      appBar: AppBar(
        title: Text(group?.title ?? 'Chat'),
        actions: [
          IconButton(
            tooltip: 'Group info',
            icon: const Icon(Icons.info_outline),
            onPressed: () => _showGroupInfo(group),
          ),
        ],
      ),
      body: Column(
        children: [
          if (isReadOnly)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
              color: Theme.of(context).colorScheme.surfaceContainerHighest,
              child: Row(
                children: [
                  const Icon(Icons.inventory_2_outlined, size: 18),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      isRestoredArchive
                          ? 'Restored archive (read-only) — message order is preserved; original timestamps are unavailable.'
                          : 'Archived conversation (read-only).',
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ),
                ],
              ),
            ),
          Expanded(
            child: messages.isEmpty
                ? const Center(child: Text('No messages yet. Say hello!'))
                : ListView.builder(
                    padding: const EdgeInsets.all(16),
                    itemCount: messages.length,
                    itemBuilder: (context, index) {
                      final m = messages[index];
                      return _MessageBubble(
                        message: m,
                        senderName: _senderName(m.authorPersonaHex),
                        hideTimestamp: isRestoredArchive,
                        onLongPress: isReadOnly
                            ? null
                            : () => unawaited(_showMessageActions(m)),
                        onDownloadAttachment: m.attachment == null
                            ? null
                            : () =>
                                  unawaited(_downloadAndNotify(m.attachment!)),
                        onRetry:
                            isReadOnly ||
                                m.deliveryState != DeliveryState.failed
                            ? null
                            : () => widget.controller.retryMessage(
                                groupIdHex: widget.groupIdHex,
                                msgIdHex: m.msgIdHex,
                              ),
                      );
                    },
                  ),
          ),
          if (typingPeers.isNotEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
              child: Align(
                alignment: Alignment.centerLeft,
                child: Text(
                  'Peer is typing...',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
              ),
            ),
          if (_replyingTo != null)
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
              color: Theme.of(context).colorScheme.surfaceContainerHighest,
              child: Row(
                children: [
                  const Icon(Icons.reply, size: 16),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Replying to: ${_replyingTo!.text}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.close, size: 16),
                    onPressed: () => setState(() => _replyingTo = null),
                  ),
                ],
              ),
            ),
          const Divider(height: 1),
          if (isReadOnly)
            SafeArea(
              top: false,
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 12,
                ),
                child: Text(
                  'Read-only archive — start a new chat from Contacts to send messages.',
                  style: Theme.of(context).textTheme.bodySmall,
                  textAlign: TextAlign.center,
                ),
              ),
            )
          else
            SafeArea(
              top: false,
              child: Padding(
                padding: const EdgeInsets.fromLTRB(12, 8, 12, 8),
                child: Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _composer,
                        minLines: 1,
                        maxLines: 4,
                        onChanged: _onDraftChanged,
                        onSubmitted: (_) => unawaited(_send()),
                        decoration: const InputDecoration(
                          hintText: 'Message',
                          isDense: true,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    IconButton.filled(
                      tooltip: 'Send',
                      onPressed: _sending ? null : () => unawaited(_send()),
                      icon: const Icon(Icons.send),
                    ),
                  ],
                ),
              ),
            ),
        ],
      ),
    );
  }
}

class _MessageBubble extends StatelessWidget {
  const _MessageBubble({
    required this.message,
    required this.senderName,
    this.hideTimestamp = false,
    this.onLongPress,
    this.onDownloadAttachment,
    this.onRetry,
  });

  final ChatMessageItem message;
  final String senderName;
  final bool hideTimestamp;
  final VoidCallback? onLongPress;
  final VoidCallback? onDownloadAttachment;
  final VoidCallback? onRetry;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final align = message.isOutgoing
        ? CrossAxisAlignment.end
        : CrossAxisAlignment.start;
    final bg = message.isOutgoing
        ? theme.colorScheme.primaryContainer
        : theme.colorScheme.surfaceContainerHighest;
    final fg = message.isOutgoing
        ? theme.colorScheme.onPrimaryContainer
        : theme.colorScheme.onSurface;
    final timeStr = formatLocalTimestamp(
      DateTime.fromMillisecondsSinceEpoch(message.timestampMs),
    );
    final attachment = message.attachment;

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Column(
        crossAxisAlignment: align,
        children: [
          GestureDetector(
            onLongPress: onLongPress,
            child: Container(
              constraints: const BoxConstraints(maxWidth: 420),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              decoration: BoxDecoration(
                color: bg,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  if (!message.isOutgoing)
                    Text(
                      senderName,
                      style: theme.textTheme.labelSmall?.copyWith(
                        color: theme.colorScheme.primary,
                      ),
                    ),
                  if (message.replyToMsgIdHex != null)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 4),
                      child: Text(
                        'Reply to ${message.replyToMsgIdHex!.substring(0, 8)}',
                        style: theme.textTheme.labelSmall?.copyWith(
                          color: fg.withValues(alpha: 0.7),
                          fontStyle: FontStyle.italic,
                        ),
                      ),
                    ),
                  if (attachment != null)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(Icons.attach_file, size: 16),
                          const SizedBox(width: 4),
                          Flexible(
                            child: Text(
                              '${attachment.mimeType} (${formatByteSize(attachment.sizeBytes)})',
                              style: TextStyle(color: fg),
                            ),
                          ),
                          if (attachment.isDownloaded) ...[
                            const SizedBox(width: 8),
                            Text(
                              'Saved',
                              style: theme.textTheme.labelSmall?.copyWith(
                                color: fg.withValues(alpha: 0.7),
                              ),
                            ),
                          ] else if (onDownloadAttachment != null) ...[
                            const SizedBox(width: 8),
                            TextButton(
                              onPressed: onDownloadAttachment,
                              child: const Text('Download'),
                            ),
                          ],
                        ],
                      ),
                    ),
                  if (message.text.isNotEmpty)
                    Text(
                      message.text,
                      style: TextStyle(
                        color: fg,
                        fontStyle: message.isDeleted
                            ? FontStyle.italic
                            : FontStyle.normal,
                      ),
                    ),
                  if (message.reactions.isNotEmpty)
                    Padding(
                      padding: const EdgeInsets.only(top: 4),
                      child: Wrap(
                        spacing: 4,
                        children: [
                          for (final entry in message.reactions.entries)
                            Chip(
                              label: Text(
                                '${entry.key} ${entry.value.length}',
                                style: theme.textTheme.labelSmall,
                              ),
                              visualDensity: VisualDensity.compact,
                              padding: EdgeInsets.zero,
                            ),
                        ],
                      ),
                    ),
                  const SizedBox(height: 4),
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      if (!hideTimestamp)
                        Text(
                          timeStr,
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: fg.withValues(alpha: 0.7),
                          ),
                        ),
                      if (message.isEdited && !message.isDeleted) ...[
                        if (!hideTimestamp) const SizedBox(width: 4),
                        Text(
                          '(edited)',
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: fg.withValues(alpha: 0.7),
                          ),
                        ),
                      ],
                      if (message.isOutgoing) ...[
                        const SizedBox(width: 6),
                        Text(
                          message.deliveryState.label,
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: message.deliveryState == DeliveryState.failed
                                ? theme.colorScheme.error
                                : fg.withValues(alpha: 0.7),
                          ),
                        ),
                      ],
                    ],
                  ),
                  if (onRetry != null) ...[
                    const SizedBox(height: 4),
                    TextButton(
                      onPressed: onRetry,
                      style: TextButton.styleFrom(
                        padding: EdgeInsets.zero,
                        minimumSize: const Size(0, 28),
                      ),
                      child: const Text('Retry send'),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}
