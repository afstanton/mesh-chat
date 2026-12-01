import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../../core/formatters.dart';
import '../../services/app_controller.dart';
import '../../services/p2p_transport.dart';

/// Settings and local node diagnostics screen.
class SettingsScreen extends StatelessWidget {
  const SettingsScreen({super.key, required this.controller});

  final AppController controller;

  String _modeLabel(AppTransportMode mode) => switch (mode) {
    AppTransportMode.lan => 'LAN (mDNS)',
    AppTransportMode.iroh => 'Iroh (Internet P2P)',
    AppTransportMode.tor => 'Tor (Coming in Stage 3)',
  };

  Future<void> _showPassphraseDialog(BuildContext context) async {
    final textController = TextEditingController();
    String? validationError;
    var saving = false;

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setState) => AlertDialog(
          title: const Text('Passphrase Recovery'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Protect a wrapped copy of your vault master key with a strong '
                'passphrase (minimum 12 characters).',
              ),
              const SizedBox(height: 12),
              TextField(
                controller: textController,
                obscureText: true,
                decoration: InputDecoration(
                  labelText: 'Recovery passphrase',
                  errorText: validationError,
                ),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: saving ? null : () => Navigator.of(ctx).pop(),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: saving
                  ? null
                  : () async {
                      final passphrase = textController.text;
                      if (passphrase.length < 12) {
                        setState(() {
                          validationError =
                              'Passphrase must be at least 12 characters';
                        });
                        return;
                      }
                      setState(() {
                        saving = true;
                        validationError = null;
                      });
                      try {
                        await controller.provisionPassphraseRecovery(
                          passphrase,
                        );
                        if (ctx.mounted) Navigator.of(ctx).pop();
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            const SnackBar(
                              content: Text('Passphrase recovery configured'),
                            ),
                          );
                        }
                      } catch (e) {
                        setState(() {
                          saving = false;
                          validationError = e.toString();
                        });
                      }
                    },
              child: saving
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Text('Save'),
            ),
          ],
        ),
      ),
    );
    textController.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final identity = controller.identity;
    final peers = controller.peers;

    return Scaffold(
      appBar: AppBar(title: const Text('Settings')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (identity != null)
            Card(
              child: Column(
                children: [
                  ListTile(
                    leading: const Icon(Icons.person_outline),
                    title: Text(identity.displayName),
                    subtitle: Text(
                      'Persona ${shortHex(identity.personaPk)} • Device ${shortHex(identity.deviceMlsPk)}',
                    ),
                  ),
                  ListTile(
                    leading: const Icon(Icons.lan_outlined),
                    title: Text(
                      controller.transportMode == AppTransportMode.iroh
                          ? 'Iroh Endpoint Address'
                          : 'LAN Address',
                    ),
                    subtitle: Text(
                      identity.p2pLocalAddr.isEmpty
                          ? 'Not bound'
                          : identity.p2pLocalAddr,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                    ),
                    trailing: identity.p2pLocalAddr.isEmpty
                        ? null
                        : IconButton(
                            tooltip: 'Copy endpoint address',
                            icon: const Icon(Icons.copy_outlined),
                            onPressed: () {
                              Clipboard.setData(
                                ClipboardData(text: identity.p2pLocalAddr),
                              );
                              ScaffoldMessenger.of(context).showSnackBar(
                                const SnackBar(
                                  content: Text('Endpoint address copied'),
                                ),
                              );
                            },
                          ),
                  ),
                ],
              ),
            ),
          const SizedBox(height: 12),
          Card(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                ListTile(
                  leading: const Icon(Icons.swap_horiz),
                  title: const Text('P2P Transport'),
                  subtitle: Text(
                    'Active: ${_modeLabel(controller.transportMode)}',
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
                  child: Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      for (final mode in AppTransportMode.values)
                        ChoiceChip(
                          label: Text(_modeLabel(mode)),
                          selected: controller.transportMode == mode,
                          onSelected:
                              controller.availableTransportModes.contains(mode)
                              ? (selected) {
                                  if (selected &&
                                      controller.transportMode != mode) {
                                    controller.switchTransportMode(mode);
                                  }
                                }
                              : null,
                        ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          Card(
            child: ListTile(
              leading: const Icon(Icons.password_outlined),
              title: const Text('Passphrase Recovery'),
              subtitle: Text(
                controller.hasPassphraseRecovery
                    ? 'Argon2id recovery configured'
                    : 'Not configured',
              ),
              trailing: TextButton(
                onPressed: () => _showPassphraseDialog(context),
                child: Text(
                  controller.hasPassphraseRecovery ? 'Update' : 'Configure',
                ),
              ),
            ),
          ),
          const SizedBox(height: 12),
          Card(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                ListTile(
                  leading: const Icon(Icons.radar),
                  title: Text('Discovered LAN Peers (${peers.length})'),
                ),
                for (final peer in peers)
                  ListTile(
                    dense: true,
                    title: Text('Peer ${shortHex(peer.peerId)}'),
                    subtitle: Text(peer.addrs.join(', ')),
                    trailing: Text(
                      peer.isConnected ? 'Connected' : 'Discovered',
                    ),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          Card(
            child: Column(
              children: [
                ListTile(
                  leading: const Icon(Icons.vpn_key_outlined),
                  title: const Text('Keystore'),
                  subtitle: Text(
                    controller.isUsingDevKeystoreFallback
                        ? 'Dev-only local file fallback active'
                        : 'Platform secure storage active',
                  ),
                  trailing: controller.keystoreDiagnostics == null
                      ? null
                      : TextButton(
                          onPressed: () {
                            Clipboard.setData(
                              ClipboardData(
                                text: controller.keystoreDiagnostics!,
                              ),
                            );
                            ScaffoldMessenger.of(context).showSnackBar(
                              const SnackBar(
                                content: Text('Diagnostics copied'),
                              ),
                            );
                          },
                          child: const Text('Copy diagnostics'),
                        ),
                ),
                ListTile(
                  leading: const Icon(Icons.refresh),
                  title: const Text('Restart Vault Engine'),
                  onTap: controller.restartVault,
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
