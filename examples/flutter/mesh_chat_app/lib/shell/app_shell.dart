import 'package:material_ui/material_ui.dart';

import '../core/theme.dart';
import '../features/chats/chats_screen.dart';
import '../features/contacts/contacts_screen.dart';
import '../features/conversation/conversation_screen.dart';
import '../features/settings/settings_screen.dart';
import '../services/app_controller.dart';

/// Adaptive root shell:
/// - `< 720dp`: 3-tab [NavigationBar] pushing full-screen routes.
/// - `>= 720dp`: Persistent [NavigationRail] + two-pane split view.
class AppShell extends StatefulWidget {
  const AppShell({super.key, required this.controller});

  final AppController controller;

  @override
  State<AppShell> createState() => _AppShellState();
}

class _AppShellState extends State<AppShell> {
  int _tabIndex = 0;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.controller,
      builder: (context, _) {
        if (widget.controller.needsDeviceRestart) {
          return Scaffold(
            body: Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(Icons.warning_amber_rounded, size: 48),
                    const SizedBox(height: 12),
                    Text(
                      'Vault needs restart',
                      style: Theme.of(context).textTheme.headlineSmall,
                    ),
                    const SizedBox(height: 8),
                    Text(
                      widget.controller.errorMessage ??
                          'The encrypted vault encountered an internal error.',
                      textAlign: TextAlign.center,
                    ),
                    const SizedBox(height: 16),
                    FilledButton(
                      onPressed: widget.controller.restartVault,
                      child: const Text('Restart Vault'),
                    ),
                  ],
                ),
              ),
            ),
          );
        }

        return LayoutBuilder(
          builder: (context, constraints) {
            final isExpanded = constraints.maxWidth >= kExpandedBreakpoint;
            if (isExpanded) {
              return _buildExpanded(context);
            }
            return _buildCompact(context);
          },
        );
      },
    );
  }

  Widget _buildCompact(BuildContext context) {
    final body = switch (_tabIndex) {
      0 => ChatsListView(
        controller: widget.controller,
        onOpenGroup: (groupIdHex) {
          widget.controller.selectGroup(groupIdHex);
          Navigator.of(context).push(
            MaterialPageRoute<void>(
              builder: (_) => ConversationScreen(
                controller: widget.controller,
                groupIdHex: groupIdHex,
              ),
            ),
          );
        },
      ),
      1 => ContactsListView(
        controller: widget.controller,
        onOpenContact: (personaHex) {
          widget.controller.selectContact(personaHex);
          Navigator.of(context).push(
            MaterialPageRoute<void>(
              builder: (_) => ContactDetailScreen(
                controller: widget.controller,
                personaPkHex: personaHex,
                onStartedChat: (groupIdHex) {
                  Navigator.of(context).pushReplacement(
                    MaterialPageRoute<void>(
                      builder: (_) => ConversationScreen(
                        controller: widget.controller,
                        groupIdHex: groupIdHex,
                      ),
                    ),
                  );
                },
              ),
            ),
          );
        },
      ),
      _ => SettingsScreen(controller: widget.controller),
    };

    return Scaffold(
      body: body,
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tabIndex,
        onDestinationSelected: (idx) => setState(() => _tabIndex = idx),
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.chat_bubble_outline),
            selectedIcon: Icon(Icons.chat_bubble),
            label: 'Chats',
          ),
          NavigationDestination(
            icon: Icon(Icons.people_outline),
            selectedIcon: Icon(Icons.people),
            label: 'Contacts',
          ),
          NavigationDestination(
            icon: Icon(Icons.settings_outlined),
            selectedIcon: Icon(Icons.settings),
            label: 'Settings',
          ),
        ],
      ),
    );
  }

  Widget _buildExpanded(BuildContext context) {
    final Widget content;
    if (_tabIndex == 2) {
      content = SettingsScreen(controller: widget.controller);
    } else if (_tabIndex == 1) {
      final selectedPersona = widget.controller.selectedContactPersonaHex;
      content = Row(
        children: [
          SizedBox(
            width: 340,
            child: ContactsListView(
              controller: widget.controller,
              onOpenContact: widget.controller.selectContact,
            ),
          ),
          const VerticalDivider(width: 1),
          Expanded(
            child: selectedPersona == null
                ? const Center(child: Text('Select a contact to inspect'))
                : ContactDetailPane(
                    controller: widget.controller,
                    personaPkHex: selectedPersona,
                    onStartedChat: (groupIdHex) {
                      widget.controller.selectGroup(groupIdHex);
                      setState(() => _tabIndex = 0);
                    },
                  ),
          ),
        ],
      );
    } else {
      final selectedGroup = widget.controller.selectedGroupIdHex;
      content = Row(
        children: [
          SizedBox(
            width: 340,
            child: ChatsListView(
              controller: widget.controller,
              onOpenGroup: widget.controller.selectGroup,
            ),
          ),
          const VerticalDivider(width: 1),
          Expanded(
            child: selectedGroup == null
                ? const Center(
                    child: Text('Select a conversation or start a new chat'),
                  )
                : ConversationPane(
                    controller: widget.controller,
                    groupIdHex: selectedGroup,
                  ),
          ),
        ],
      );
    }

    return Scaffold(
      body: Row(
        children: [
          NavigationRail(
            selectedIndex: _tabIndex,
            onDestinationSelected: (idx) => setState(() => _tabIndex = idx),
            labelType: NavigationRailLabelType.all,
            destinations: const [
              NavigationRailDestination(
                icon: Icon(Icons.chat_bubble_outline),
                selectedIcon: Icon(Icons.chat_bubble),
                label: Text('Chats'),
              ),
              NavigationRailDestination(
                icon: Icon(Icons.people_outline),
                selectedIcon: Icon(Icons.people),
                label: Text('Contacts'),
              ),
              NavigationRailDestination(
                icon: Icon(Icons.settings_outlined),
                selectedIcon: Icon(Icons.settings),
                label: Text('Settings'),
              ),
            ],
          ),
          const VerticalDivider(width: 1),
          Expanded(child: content),
        ],
      ),
    );
  }
}
