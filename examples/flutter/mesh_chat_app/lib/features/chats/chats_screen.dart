import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../../core/formatters.dart';
import '../../services/app_controller.dart';
import '../../services/vault_protocol.dart';

/// Chats list with LAN status chip, message search, and draft badges.
class ChatsListView extends StatefulWidget {
  const ChatsListView({
    super.key,
    required this.controller,
    required this.onOpenGroup,
  });

  final AppController controller;
  final ValueChanged<String> onOpenGroup;

  @override
  State<ChatsListView> createState() => _ChatsListViewState();
}

class _ChatsListViewState extends State<ChatsListView> {
  final TextEditingController _searchController = TextEditingController();
  List<SearchHitView> _searchHits = const [];
  String _query = '';

  @override
  void dispose() {
    _searchController.dispose();
    super.dispose();
  }

  Future<void> _onSearchChanged(String value) async {
    setState(() => _query = value);
    if (value.trim().isEmpty) {
      setState(() => _searchHits = const []);
      return;
    }
    final hits = await widget.controller.searchMessages(value);
    if (mounted && _query == value) {
      setState(() => _searchHits = hits);
    }
  }

  Future<void> _showNewGroupDialog() async {
    final titleCtrl = TextEditingController();
    final created = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('New Local Group'),
        content: TextField(
          controller: titleCtrl,
          autofocus: true,
          decoration: const InputDecoration(labelText: 'Group name'),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(titleCtrl.text),
            child: const Text('Create'),
          ),
        ],
      ),
    );
    titleCtrl.dispose();
    if (created == null) return;
    final group = await widget.controller.createLocalGroup(created);
    if (mounted) {
      widget.onOpenGroup(group.groupIdHex);
    }
  }

  @override
  Widget build(BuildContext context) {
    final groups = widget.controller.groups;
    final peers = widget.controller.peers;
    final identity = widget.controller.identity;
    final isLanReady = identity != null && identity.p2pLocalAddr.isNotEmpty;

    return Scaffold(
      appBar: AppBar(
        title: const Text('Chats'),
        actions: [
          IconButton(
            tooltip: 'New local group',
            icon: const Icon(Icons.group_add_outlined),
            onPressed: _showNewGroupDialog,
          ),
        ],
      ),
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 8, 16, 4),
            child: Wrap(
              spacing: 8,
              runSpacing: 4,
              children: [
                Chip(
                  avatar: Icon(
                    isLanReady ? Icons.wifi_tethering : Icons.wifi_off,
                    size: 16,
                  ),
                  label: Text(
                    isLanReady
                        ? 'LAN Active (${peers.length} peers)'
                        : 'Local Only',
                  ),
                ),
                if (identity != null && identity.p2pLocalAddr.isNotEmpty)
                  Chip(label: Text(identity.p2pLocalAddr)),
              ],
            ),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
            child: TextField(
              controller: _searchController,
              onChanged: (v) => unawaited(_onSearchChanged(v)),
              decoration: InputDecoration(
                hintText: 'Search messages',
                prefixIcon: const Icon(Icons.search),
                suffixIcon: _query.isEmpty
                    ? null
                    : IconButton(
                        icon: const Icon(Icons.clear),
                        onPressed: () {
                          _searchController.clear();
                          unawaited(_onSearchChanged(''));
                        },
                      ),
              ),
            ),
          ),
          Expanded(
            child: _query.trim().isNotEmpty
                ? _buildSearchResults()
                : _buildGroupList(groups),
          ),
        ],
      ),
    );
  }

  Widget _buildSearchResults() {
    if (_searchHits.isEmpty) {
      return const Center(child: Text('No matching messages'));
    }
    return ListView.builder(
      itemCount: _searchHits.length,
      itemBuilder: (context, index) {
        final hit = _searchHits[index];
        return ListTile(
          title: Text(hit.groupTitle),
          subtitle: Text(
            hit.effectiveText,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
          ),
          onTap: () => widget.onOpenGroup(hit.groupIdHex),
        );
      },
    );
  }

  Widget _buildGroupList(List<GroupSummary> groups) {
    if (groups.isEmpty) {
      return const Center(
        child: Padding(
          padding: EdgeInsets.all(24),
          child: Text(
            'No conversations yet. Add a contact on LAN or create a local group.',
            textAlign: TextAlign.center,
          ),
        ),
      );
    }

    return ListView.separated(
      itemCount: groups.length,
      separatorBuilder: (_, _) => const Divider(height: 1),
      itemBuilder: (context, index) {
        final g = groups[index];
        final hasDraft = g.draftText != null && g.draftText!.isNotEmpty;
        final subtitle = hasDraft
            ? 'Draft: ${g.draftText}'
            : (g.lastMessagePreview ?? 'No messages yet');
        final timeStr = g.lastActivityMs == null
            ? ''
            : formatLocalTimestamp(
                DateTime.fromMillisecondsSinceEpoch(g.lastActivityMs!),
              );

        return ListTile(
          selected: widget.controller.selectedGroupIdHex == g.groupIdHex,
          leading: CircleAvatar(
            child: Icon(g.isOneToOne ? Icons.person : Icons.group),
          ),
          title: Text(g.title, maxLines: 1, overflow: TextOverflow.ellipsis),
          subtitle: Text(
            subtitle,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: hasDraft
                ? TextStyle(color: Theme.of(context).colorScheme.primary)
                : null,
          ),
          trailing: Text(timeStr, style: Theme.of(context).textTheme.bodySmall),
          onTap: () => widget.onOpenGroup(g.groupIdHex),
        );
      },
    );
  }
}
