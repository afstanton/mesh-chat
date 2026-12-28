import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../../core/formatters.dart';
import '../../services/app_controller.dart';
import '../../services/p2p_transport.dart';
import '../../services/vault_engine.dart';
import '../../services/vault_protocol.dart';
import '../../services/webdav_client.dart';

/// Settings and local node diagnostics screen.
class SettingsScreen extends StatelessWidget {
  const SettingsScreen({super.key, required this.controller});

  final AppController controller;

  String _modeLabel(AppTransportMode mode) => switch (mode) {
    AppTransportMode.lan => 'LAN (mDNS)',
    AppTransportMode.iroh => 'Iroh (Internet P2P)',
    AppTransportMode.tor => 'Tor (Arti .onion)',
  };

  Future<void> _switchTransport(
    BuildContext context,
    AppTransportMode mode,
  ) async {
    final messenger = ScaffoldMessenger.of(context);
    try {
      await controller.switchTransportMode(mode);
      if (!context.mounted) return;
      if (controller.groups.any((g) => !g.isRestoredArchive)) {
        messenger.showSnackBar(
          SnackBar(
            content: Text(
              'Switched to ${_modeLabel(mode)}. Reconnect existing contacts with their updated address.',
            ),
          ),
        );
      }
    } catch (e) {
      if (!context.mounted) return;
      messenger.showSnackBar(
        SnackBar(content: Text(VaultEngine.sanitizeErrorMessage(e))),
      );
    }
  }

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

  Future<void> _showAuthorizeDeviceDialog(BuildContext context) async {
    final enrollController = TextEditingController();
    String? authToken;
    String? errorText;
    String? parsedFingerprint;
    var confirmedFingerprint = false;
    var signing = false;

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setState) => AlertDialog(
          title: const Text('Authorize Secondary Device (D2)'),
          content: SizedBox(
            width: 420,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const Text(
                    'Paste the enrollment token shown on your secondary device:',
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: enrollController,
                    maxLines: 3,
                    onChanged: (value) {
                      String? fp;
                      try {
                        final req = DelegatedEnrollmentRequest.decodeToken(
                          value,
                        );
                        fp = req.verificationFingerprint();
                      } catch (_) {
                        fp = null;
                      }
                      setState(() {
                        parsedFingerprint = fp;
                        confirmedFingerprint = false;
                        errorText = null;
                      });
                    },
                    decoration: InputDecoration(
                      labelText: 'Enrollment token',
                      hintText: 'meshchat://device-enroll?...',
                      errorText: errorText,
                    ),
                  ),
                  if (parsedFingerprint != null) ...[
                    const SizedBox(height: 10),
                    Text(
                      'Target device fingerprint: $parsedFingerprint',
                      style: Theme.of(ctx).textTheme.titleSmall,
                    ),
                    CheckboxListTile(
                      contentPadding: EdgeInsets.zero,
                      controlAffinity: ListTileControlAffinity.leading,
                      value: confirmedFingerprint,
                      onChanged: signing
                          ? null
                          : (val) => setState(
                              () => confirmedFingerprint = val ?? false,
                            ),
                      title: const Text(
                        'I verified this fingerprint matches my second device',
                      ),
                    ),
                  ],
                  if (authToken != null) ...[
                    const SizedBox(height: 12),
                    const Text(
                      'Signed authorization token (paste into secondary device):',
                    ),
                    const SizedBox(height: 6),
                    SelectableText(
                      authToken!,
                      style: Theme.of(ctx).textTheme.bodySmall,
                    ),
                    Align(
                      alignment: Alignment.centerLeft,
                      child: TextButton.icon(
                        onPressed: () {
                          unawaited(
                            controller.sensitiveClipboard.copySensitive(
                              authToken!,
                            ),
                          );
                          ScaffoldMessenger.of(ctx).showSnackBar(
                            const SnackBar(
                              content: Text(
                                'Authorization token copied (clears in 60s)',
                              ),
                            ),
                          );
                        },
                        icon: const Icon(Icons.copy, size: 16),
                        label: const Text('Copy authorization token'),
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('Close'),
            ),
            FilledButton(
              onPressed:
                  signing || parsedFingerprint == null || !confirmedFingerprint
                  ? null
                  : () async {
                      setState(() {
                        signing = true;
                        errorText = null;
                      });
                      try {
                        final bundle = await controller
                            .authorizeSecondaryDevice(
                              enrollmentToken: enrollController.text,
                            );
                        setState(() {
                          signing = false;
                          authToken = bundle.encodeToken();
                        });
                      } catch (e) {
                        setState(() {
                          signing = false;
                          errorText = e.toString();
                        });
                      }
                    },
              child: signing
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Text('Sign Authorization'),
            ),
          ],
        ),
      ),
    );
    enrollController.dispose();
  }

  Future<void> _showExportBackupDialog(BuildContext context) async {
    await showDialog<void>(
      context: context,
      builder: (_) => _ExportBackupDialog(controller: controller),
    );
  }

  Future<void> _showWebDavConfigDialog(BuildContext context) async {
    final current = controller.webDavStatus;
    final urlController = TextEditingController(text: current.baseUrl ?? '');
    final userController = TextEditingController(text: current.username ?? '');
    final passController = TextEditingController();
    final fileController = TextEditingController(
      text: current.remoteFileName ?? 'mesh_chat.meshbak',
    );
    String? errorText;
    var saving = false;

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setState) => AlertDialog(
          title: const Text('Configure WebDAV Backup'),
          content: SizedBox(
            width: 420,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  TextField(
                    controller: urlController,
                    decoration: const InputDecoration(
                      labelText: 'WebDAV folder URL (https://)',
                    ),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: userController,
                    decoration: const InputDecoration(labelText: 'Username'),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: passController,
                    obscureText: true,
                    decoration: const InputDecoration(labelText: 'Password'),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: fileController,
                    decoration: InputDecoration(
                      labelText: 'Remote file name',
                      errorText: errorText,
                    ),
                  ),
                ],
              ),
            ),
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
                      setState(() {
                        saving = true;
                        errorText = null;
                      });
                      try {
                        await controller.configureWebDav(
                          WebDavConfig(
                            baseUrl: urlController.text,
                            username: userController.text,
                            password: passController.text,
                            remoteFileName: fileController.text,
                          ),
                        );
                        if (ctx.mounted) Navigator.of(ctx).pop();
                      } catch (e) {
                        setState(() {
                          saving = false;
                          errorText = e.toString();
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
    urlController.dispose();
    userController.dispose();
    passController.dispose();
    fileController.dispose();
  }

  Future<void> _uploadWebDavBackup(BuildContext context) async {
    final keyController = TextEditingController();
    var includePersonaSeed = false;
    var uploading = false;
    BackupExportResult? uploaded;
    String? errorText;

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setState) => AlertDialog(
          title: Text(
            uploaded == null
                ? 'Upload Backup to WebDAV'
                : 'WebDAV Backup Uploaded',
          ),
          content: SizedBox(
            width: 420,
            child: SingleChildScrollView(
              child: uploaded == null
                  ? Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        TextField(
                          controller: keyController,
                          decoration: InputDecoration(
                            labelText:
                                'Recovery Key (Base32, optional to reuse)',
                            hintText: 'Leave blank to generate a new key',
                            errorText: errorText,
                          ),
                        ),
                        CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          controlAffinity: ListTileControlAffinity.leading,
                          value: includePersonaSeed,
                          onChanged: uploading
                              ? null
                              : (v) => setState(
                                  () => includePersonaSeed = v ?? false,
                                ),
                          title: const Text('Include persona identity key'),
                          subtitle: const Text(
                            'Disabled by default for cloud uploads.',
                          ),
                        ),
                      ],
                    )
                  : Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          'Save this Recovery Key safely (required to restore):',
                        ),
                        const SizedBox(height: 8),
                        SelectableText(
                          uploaded!.recoveryKeyBase32,
                          style: Theme.of(ctx).textTheme.bodySmall,
                        ),
                      ],
                    ),
            ),
          ),
          actions: uploaded == null
              ? [
                  TextButton(
                    onPressed: uploading ? null : () => Navigator.of(ctx).pop(),
                    child: const Text('Cancel'),
                  ),
                  FilledButton(
                    onPressed: uploading
                        ? null
                        : () async {
                            setState(() {
                              uploading = true;
                              errorText = null;
                            });
                            try {
                              final res = await controller.uploadBackupToWebDav(
                                recoveryKeyBase32:
                                    keyController.text.trim().isEmpty
                                    ? null
                                    : keyController.text.trim(),
                                includePersonaSeed: includePersonaSeed,
                              );
                              setState(() {
                                uploading = false;
                                uploaded = res;
                              });
                            } catch (e) {
                              setState(() {
                                uploading = false;
                                errorText = e.toString();
                              });
                            }
                          },
                    child: uploading
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Text('Upload'),
                  ),
                ]
              : [
                  TextButton.icon(
                    onPressed: () {
                      unawaited(
                        controller.sensitiveClipboard.copySensitive(
                          uploaded!.recoveryKeyBase32,
                        ),
                      );
                      ScaffoldMessenger.of(ctx).showSnackBar(
                        const SnackBar(
                          content: Text('Recovery key copied (clears in 60s)'),
                        ),
                      );
                    },
                    icon: const Icon(Icons.copy, size: 16),
                    label: const Text('Copy key'),
                  ),
                  FilledButton(
                    onPressed: () => Navigator.of(ctx).pop(),
                    child: const Text('Done'),
                  ),
                ],
        ),
      ),
    );
    keyController.dispose();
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
                    title: Text(switch (controller.transportMode) {
                      AppTransportMode.lan => 'LAN Address',
                      AppTransportMode.iroh => 'Iroh Endpoint Address',
                      AppTransportMode.tor => 'Tor Onion Address',
                    }),
                    subtitle: Text(
                      identity.p2pLocalAddr.isEmpty
                          ? (controller.transportMode == AppTransportMode.tor
                                ? (identity.transportStatus ==
                                          AppTransportStatus.failed
                                      ? (controller.availableTransportModes
                                                .contains(AppTransportMode.tor)
                                            ? 'Tor failed to start — tap Retry Tor or switch transport'
                                            : (identity.transportError ??
                                                  'Tor transport is not supported on this platform. Switch transport below.'))
                                      : 'Tor connecting…')
                                : 'Not bound')
                          : identity.p2pLocalAddr,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                    ),
                    trailing: identity.p2pLocalAddr.isEmpty
                        ? (controller.transportMode == AppTransportMode.tor &&
                                  identity.transportStatus ==
                                      AppTransportStatus.failed &&
                                  controller.availableTransportModes.contains(
                                    AppTransportMode.tor,
                                  )
                              ? _RetryTorButton(controller: controller)
                              : null)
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
                                    unawaited(_switchTransport(context, mode));
                                  }
                                }
                              : null,
                        ),
                    ],
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
                  child: Text(
                    switch (controller.transportMode) {
                      AppTransportMode.lan => 'LAN mode listens on all local network interfaces (0.0.0.0) for mDNS peer discovery. On public or untrusted Wi-Fi, switch to Iroh or Tor.',
                      AppTransportMode.iroh => 'Iroh uses public relay servers by default so peers can connect across NATs. Relay operators can see IP addresses, endpoint IDs, and traffic timing (message contents remain end-to-end encrypted).',
                      AppTransportMode.tor => 'Tor hides your IP address and uses a separate Tor-only PeerId. After switching transports, reconnect existing contacts with their new address. Your .onion address is stored locally and changes after restore.',
                    },
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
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
                  leading: const Icon(Icons.devices_outlined),
                  title: const Text('Linked Devices & History Backfill'),
                  subtitle: const Text(
                    'Authorize secondary devices and control group backfill',
                  ),
                  trailing: TextButton(
                    onPressed: () => _showAuthorizeDeviceDialog(context),
                    child: const Text('Authorize D2'),
                  ),
                ),
                for (final g in controller.groups)
                  SwitchListTile(
                    dense: true,
                    title: Text('Backfill: ${g.title}'),
                    subtitle: Text(
                      g.backfillOptIn
                          ? 'Opted in (from epoch ${g.backfillHistoryFromEpoch})'
                          : 'Opted out',
                    ),
                    value: g.backfillOptIn,
                    onChanged: (val) => controller.setBackfillGroupOptIn(
                      groupIdHex: g.groupIdHex,
                      enabled: val,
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
                  leading: const Icon(Icons.backup_outlined),
                  title: const Text('Encrypted Backups & WebDAV'),
                  subtitle: Text(
                    controller.webDavStatus.isConnected
                        ? 'WebDAV: ${controller.webDavStatus.baseUrl}'
                        : 'Local .meshbak export or WebDAV cloud backup',
                  ),
                  trailing: TextButton(
                    onPressed: () => _showExportBackupDialog(context),
                    child: const Text('Export .meshbak'),
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
                  child: Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      OutlinedButton(
                        onPressed: () => _showWebDavConfigDialog(context),
                        child: Text(
                          controller.webDavStatus.isConnected
                              ? 'Update WebDAV'
                              : 'Configure WebDAV',
                        ),
                      ),
                      if (controller.webDavStatus.isConnected) ...[
                        FilledButton.tonal(
                          onPressed: () => _uploadWebDavBackup(context),
                          child: const Text('Upload Now'),
                        ),
                        TextButton(
                          onPressed: controller.disconnectWebDav,
                          child: const Text('Disconnect'),
                        ),
                      ],
                    ],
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

class _ExportBackupDialog extends StatefulWidget {
  const _ExportBackupDialog({required this.controller});

  final AppController controller;

  @override
  State<_ExportBackupDialog> createState() => _ExportBackupDialogState();
}

class _ExportBackupDialogState extends State<_ExportBackupDialog> {
  final _keyController = TextEditingController();
  BackupExportResult? _exported;
  String? _savedPath;
  String? _errorText;
  var _includePersonaSeed = true;
  var _exporting = false;

  @override
  void dispose() {
    _keyController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Export Encrypted Backup (.meshbak)'),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _keyController,
                decoration: const InputDecoration(
                  labelText: 'Recovery Key (Base32, optional to reuse)',
                  hintText: 'Leave blank to generate a new key',
                ),
              ),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                controlAffinity: ListTileControlAffinity.leading,
                value: _includePersonaSeed,
                onChanged: _exporting
                    ? null
                    : (v) => setState(() => _includePersonaSeed = v ?? true),
                title: const Text('Include persona identity key'),
                subtitle: const Text(
                  'Required to restore your exact persona; keep backup & key strictly private.',
                ),
              ),
              if (_errorText != null) ...[
                const SizedBox(height: 8),
                Text(
                  _errorText!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ],
              if (_exported != null) ...[
                const SizedBox(height: 12),
                Text(
                  'Exported ${_exported!.contactsCount} contacts, '
                  '${_exported!.groupsCount} groups, '
                  '${_exported!.messagesCount} messages.',
                ),
                if (_savedPath != null) ...[
                  const SizedBox(height: 4),
                  Text(
                    'Saved to $_savedPath',
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ],
                const SizedBox(height: 8),
                const Text(
                  'Save this Recovery Key safely (required to restore):',
                  style: TextStyle(fontWeight: FontWeight.w600),
                ),
                const SizedBox(height: 6),
                SelectableText(
                  _exported!.recoveryKeyBase32,
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton.icon(
                    onPressed: () {
                      unawaited(
                        widget.controller.sensitiveClipboard.copySensitive(
                          _exported!.recoveryKeyBase32,
                        ),
                      );
                      ScaffoldMessenger.of(context).showSnackBar(
                        const SnackBar(
                          content: Text('Recovery key copied (clears in 60s)'),
                        ),
                      );
                    },
                    icon: const Icon(Icons.copy, size: 16),
                    label: const Text('Copy recovery key'),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Close'),
        ),
        FilledButton(
          onPressed: _exporting
              ? null
              : () async {
                  setState(() {
                    _exporting = true;
                    _errorText = null;
                  });
                  try {
                    BackupExportResult? pendingResult;
                    final dest = await widget.controller.filePicker.saveBytes(
                      suggestedName: 'mesh_chat.meshbak',
                      dialogTitle: 'Save Encrypted Backup',
                      extensions: const ['meshbak'],
                      uniformTypeIdentifiers: const [
                        'public.data',
                        'public.item',
                      ],
                      typeLabel: 'Mesh Chat Backup',
                      buildBytes: () async {
                        final res = await widget.controller.exportMeshBackup(
                          recoveryKeyBase32: _keyController.text.trim().isEmpty
                              ? null
                              : _keyController.text.trim(),
                          includePersonaSeed: _includePersonaSeed,
                        );
                        pendingResult = res;
                        return res.meshbakBytes;
                      },
                    );
                    if (!mounted) return;
                    if (dest == null) {
                      setState(() => _exporting = false);
                      return;
                    }
                    setState(() {
                      _exporting = false;
                      _exported = pendingResult;
                      _savedPath = dest;
                    });
                  } catch (e) {
                    if (mounted) {
                      setState(() {
                        _exporting = false;
                        _errorText = e.toString();
                      });
                    }
                  }
                },
          child: _exporting
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Export'),
        ),
      ],
    );
  }
}

class _RetryTorButton extends StatefulWidget {
  const _RetryTorButton({required this.controller});

  final AppController controller;

  @override
  State<_RetryTorButton> createState() => _RetryTorButtonState();
}

class _RetryTorButtonState extends State<_RetryTorButton> {
  bool _retrying = false;

  Future<void> _retry() async {
    if (_retrying) return;
    setState(() => _retrying = true);
    try {
      await widget.controller.switchTransportMode(AppTransportMode.tor);
    } catch (_) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text(
              'Tor retry failed — check network connection or switch transport',
            ),
          ),
        );
      }
    } finally {
      if (mounted) {
        setState(() => _retrying = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return TextButton(
      onPressed: _retrying ? null : _retry,
      child: _retrying
          ? const SizedBox(
              width: 16,
              height: 16,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : const Text('Retry Tor'),
    );
  }
}
