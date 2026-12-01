import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../../core/formatters.dart';
import '../../services/app_controller.dart';

/// Settings and local node diagnostics screen.
class SettingsScreen extends StatelessWidget {
  const SettingsScreen({super.key, required this.controller});

  final AppController controller;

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
                    title: const Text('LAN Address'),
                    subtitle: Text(
                      identity.p2pLocalAddr.isEmpty
                          ? 'Not bound'
                          : identity.p2pLocalAddr,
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
