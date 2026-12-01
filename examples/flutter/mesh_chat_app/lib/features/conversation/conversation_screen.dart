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
  bool _sending = false;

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
  }

  Future<void> _send() async {
    final text = _composer.text.trim();
    if (text.isEmpty || _sending) return;
    _draftTimer?.cancel();
    setState(() => _sending = true);
    try {
      await widget.controller.sendMessage(
        groupIdHex: widget.groupIdHex,
        text: text,
      );
      if (mounted) {
        _composer.clear();
      }
    } finally {
      if (mounted) {
        setState(() => _sending = false);
      }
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
                    );
                  },
                ),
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
                        onRetry: m.deliveryState == DeliveryState.failed
                            ? () => widget.controller.retryMessage(
                                groupIdHex: widget.groupIdHex,
                                msgIdHex: m.msgIdHex,
                              )
                            : null,
                      );
                    },
                  ),
          ),
          const Divider(height: 1),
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
    this.onRetry,
  });

  final ChatMessageItem message;
  final String senderName;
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

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Column(
        crossAxisAlignment: align,
        children: [
          Container(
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
                Text(message.text, style: TextStyle(color: fg)),
                const SizedBox(height: 4),
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(
                      timeStr,
                      style: theme.textTheme.labelSmall?.copyWith(
                        color: fg.withValues(alpha: 0.7),
                      ),
                    ),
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
        ],
      ),
    );
  }
}
