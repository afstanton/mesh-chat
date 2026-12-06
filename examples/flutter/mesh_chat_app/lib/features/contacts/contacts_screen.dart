import 'dart:async';
import 'dart:convert';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:mesh_chat_dart/mesh_chat_dart.dart';
import 'package:qr/qr.dart';

import '../../core/formatters.dart';
import '../../services/app_controller.dart';
import '../../services/contacts_codec.dart';
import '../../services/p2p_transport.dart';
import '../../services/vault_protocol.dart';

/// Contacts list with My Invite QR/URI generation and Add Contact import.
class ContactsListView extends StatelessWidget {
  const ContactsListView({
    super.key,
    required this.controller,
    required this.onOpenContact,
  });

  final AppController controller;
  final ValueChanged<String> onOpenContact;

  Future<void> _showMyInvite(BuildContext context) async {
    try {
      final uri = await controller.generateInviteUri();
      if (!context.mounted) return;
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('My Invite'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                SizedBox(
                  width: 200,
                  height: 200,
                  child: CustomPaint(painter: _QrCodePainter(uri)),
                ),
                const SizedBox(height: 12),
                SelectableText(uri, style: Theme.of(ctx).textTheme.bodySmall),
              ],
            ),
          ),
          actions: [
            TextButton.icon(
              onPressed: () {
                Clipboard.setData(ClipboardData(text: uri));
                ScaffoldMessenger.of(ctx).showSnackBar(
                  const SnackBar(content: Text('Invite link copied')),
                );
              },
              icon: const Icon(Icons.copy, size: 16),
              label: const Text('Copy Invite Link'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('Done'),
            ),
          ],
        ),
      );
    } catch (e) {
      if (!context.mounted) return;
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text('Could not create invite: $e')));
    }
  }

  Future<void> _showAddContact(BuildContext context) async {
    final uriCtrl = TextEditingController();
    String? errorText;
    final imported = await showDialog<ContactView>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: const Text('Add Contact'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: uriCtrl,
                minLines: 2,
                maxLines: 4,
                decoration: InputDecoration(
                  labelText: 'Invite link (mesh://invite/v1/...)',
                  errorText: errorText,
                ),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () async {
                try {
                  final contact = await controller.importInviteUri(
                    uriCtrl.text,
                  );
                  if (ctx.mounted) {
                    Navigator.of(ctx).pop(contact);
                  }
                } on InviteExpiredException catch (e) {
                  setDialogState(() => errorText = e.message);
                } catch (e) {
                  setDialogState(() => errorText = e.toString());
                }
              },
              child: const Text('Add'),
            ),
          ],
        ),
      ),
    );
    uriCtrl.dispose();
    if (imported != null) {
      onOpenContact(imported.personaPkHex);
    }
  }

  Future<void> _showImportExportContacts(BuildContext context) async {
    await showDialog<void>(
      context: context,
      builder: (_) => _ImportExportContactsDialog(
        controller: controller,
        hostContext: context,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final contacts = controller.contacts;
    return Scaffold(
      appBar: AppBar(
        title: const Text('Contacts'),
        actions: [
          IconButton(
            tooltip: 'Import / Export contacts',
            icon: const Icon(Icons.import_export),
            onPressed: () => unawaited(_showImportExportContacts(context)),
          ),
          IconButton(
            tooltip: 'My invite',
            icon: const Icon(Icons.qr_code_2),
            onPressed: () => unawaited(_showMyInvite(context)),
          ),
          IconButton(
            tooltip: 'Add contact',
            icon: const Icon(Icons.person_add_alt_1),
            onPressed: () => unawaited(_showAddContact(context)),
          ),
        ],
      ),
      body: contacts.isEmpty
          ? const Center(
              child: Padding(
                padding: EdgeInsets.all(24),
                child: Text(
                  'No contacts yet. Share your invite or paste a contact invite link.',
                  textAlign: TextAlign.center,
                ),
              ),
            )
          : ListView.separated(
              itemCount: contacts.length,
              separatorBuilder: (_, _) => const Divider(height: 1),
              itemBuilder: (context, index) {
                final c = contacts[index];
                final isVerified =
                    c.profile.trustLevel != TrustLevel.unverifiedTofu;
                return ListTile(
                  selected:
                      controller.selectedContactPersonaHex == c.personaPkHex,
                  leading: CircleAvatar(
                    child: Text(
                      c.profile.displayName.isEmpty
                          ? '?'
                          : c.profile.displayName[0].toUpperCase(),
                    ),
                  ),
                  title: Text(c.profile.displayName),
                  subtitle: Text(shortHex(c.profile.personaPk)),
                  trailing: Icon(
                    isVerified ? Icons.verified_user : Icons.shield_outlined,
                    color: isVerified
                        ? Theme.of(context).colorScheme.primary
                        : null,
                  ),
                  onTap: () => onOpenContact(c.personaPkHex),
                );
              },
            ),
    );
  }
}

/// Full-screen contact detail route for compact viewports.
class ContactDetailScreen extends StatelessWidget {
  const ContactDetailScreen({
    super.key,
    required this.controller,
    required this.personaPkHex,
    required this.onStartedChat,
  });

  final AppController controller;
  final String personaPkHex;
  final ValueChanged<String> onStartedChat;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: controller,
      builder: (context, _) => ContactDetailPane(
        controller: controller,
        personaPkHex: personaPkHex,
        onStartedChat: onStartedChat,
      ),
    );
  }
}

/// Contact detail pane with 60-digit Safety Number verification and LAN connect.
class ContactDetailPane extends StatefulWidget {
  const ContactDetailPane({
    super.key,
    required this.controller,
    required this.personaPkHex,
    required this.onStartedChat,
  });

  final AppController controller;
  final String personaPkHex;
  final ValueChanged<String> onStartedChat;

  @override
  State<ContactDetailPane> createState() => _ContactDetailPaneState();
}

class _ContactDetailPaneState extends State<ContactDetailPane> {
  final TextEditingController _addrController = TextEditingController();
  bool _connecting = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_onControllerChanged);
    _prefillDiscoveredAddr();
  }

  @override
  void didUpdateWidget(covariant ContactDetailPane oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller) {
      oldWidget.controller.removeListener(_onControllerChanged);
      widget.controller.addListener(_onControllerChanged);
    }
    if (oldWidget.personaPkHex != widget.personaPkHex) {
      _error = null;
      _addrController.clear();
      _prefillDiscoveredAddr();
    }
  }

  void _onControllerChanged() {
    if (_addrController.text.isEmpty) {
      _prefillDiscoveredAddr();
    }
  }

  void _prefillDiscoveredAddr() {
    final contact = widget.controller.contactByPersonaHex(widget.personaPkHex);
    if (contact == null) return;
    for (final peer in widget.controller.peers) {
      if (peer.addrs.isEmpty) continue;
      final matchesTransportPeer = contact.peerIdsHex.contains(peer.peerIdHex);
      final matchesLegacyDevice =
          contact.devicePkHex != null && peer.peerIdHex == contact.devicePkHex;
      if (matchesTransportPeer || matchesLegacyDevice) {
        _addrController.text = peer.addrs.first;
        return;
      }
    }
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onControllerChanged);
    _addrController.dispose();
    super.dispose();
  }

  Future<void> _connectAndChat(ContactView contact) async {
    final addr = _addrController.text.trim();
    if (addr.isEmpty || _connecting) return;
    setState(() {
      _connecting = true;
      _error = null;
    });
    try {
      final groupIdHex = await widget.controller.connectAndBootstrapContact(
        addr: addr,
        contact: contact,
      );
      if (mounted) {
        widget.onStartedChat(groupIdHex);
      }
    } catch (e) {
      if (mounted) {
        setState(() => _error = e.toString());
      }
    } finally {
      if (mounted) {
        setState(() => _connecting = false);
      }
    }
  }

  Future<void> _reconnect(ContactView contact) async {
    final addr = _addrController.text.trim();
    if (addr.isEmpty || _connecting) return;
    setState(() {
      _connecting = true;
      _error = null;
    });
    try {
      await widget.controller.reconnectPeerAddress(
        addr: addr,
        contactPersonaPk: contact.profile.personaPk,
      );
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Reconnected to ${contact.profile.displayName}'),
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        setState(() => _error = e.toString());
      }
    } finally {
      if (mounted) {
        setState(() => _connecting = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final contact = widget.controller.contactByPersonaHex(widget.personaPkHex);
    if (contact == null) {
      return const Scaffold(body: Center(child: Text('Contact not found')));
    }

    final theme = Theme.of(context);
    final isVerified = contact.profile.trustLevel != TrustLevel.unverifiedTofu;
    final hasActiveGroup = widget.controller.groups.any(
      (g) =>
          !g.isRestoredArchive &&
          g.memberPersonaPks.any((pk) => encodeHex(pk) == widget.personaPkHex),
    );

    return Scaffold(
      appBar: AppBar(title: Text(contact.profile.displayName)),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('Safety Number', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 8),
                  SelectableText(
                    contact.safetyNumberFormatted,
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontFamily: 'monospace',
                      letterSpacing: 1.2,
                    ),
                  ),
                  const SizedBox(height: 12),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Verified Safety Number'),
                    subtitle: Text(
                      isVerified
                          ? 'You confirmed this 60-digit code matches.'
                          : 'Compare this code out of band with your contact.',
                    ),
                    value: isVerified,
                    onChanged: (val) => unawaited(
                      widget.controller.setContactTrustLevel(
                        contact.profile.personaPk,
                        val
                            ? TrustLevel.verifiedSafetyNumber
                            : TrustLevel.unverifiedTofu,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(switch (widget.controller.transportMode) {
                    AppTransportMode.lan => 'Connect on LAN & Start Chat',
                    AppTransportMode.iroh => 'Connect via Iroh & Start Chat',
                    AppTransportMode.tor => 'Connect via Tor & Start Chat',
                  }, style: theme.textTheme.titleMedium),
                  const SizedBox(height: 8),
                  TextField(
                    controller: _addrController,
                    decoration: InputDecoration(
                      labelText: switch (widget.controller.transportMode) {
                        AppTransportMode.lan => 'Peer LAN address (ip:port)',
                        AppTransportMode.iroh => 'Peer Iroh EndpointAddr JSON',
                        AppTransportMode.tor =>
                          'Peer Tor address (.onion:port)',
                      },
                      hintText: switch (widget.controller.transportMode) {
                        AppTransportMode.lan => '192.168.1.42:54321',
                        AppTransportMode.iroh => '{"id":"...","addrs":[...]}',
                        AppTransportMode.tor => 'a...a.onion:9471',
                      },
                      errorText: _error,
                    ),
                  ),
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      FilledButton.icon(
                        onPressed: _connecting
                            ? null
                            : () => unawaited(_connectAndChat(contact)),
                        icon: const Icon(Icons.lan_outlined),
                        label: Text(
                          _connecting
                              ? 'Connecting...'
                              : 'Connect & Start Chat',
                        ),
                      ),
                      if (hasActiveGroup)
                        OutlinedButton.icon(
                          onPressed: _connecting
                              ? null
                              : () => unawaited(_reconnect(contact)),
                          icon: const Icon(Icons.sync_outlined),
                          label: const Text('Reconnect'),
                        ),
                    ],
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

class _QrCodePainter extends CustomPainter {
  _QrCodePainter(this.data);

  final String data;

  @override
  void paint(Canvas canvas, Size size) {
    final qrCode = QrCode(
      payload: QrPayload.fromString(data),
      errorCorrectLevel: QrErrorCorrectLevel.medium,
    );
    final qrImage = QrImage(qrCode);
    final count = qrImage.moduleCount;
    final cell = size.width / count;

    final bgPaint = Paint()..color = Colors.white;
    canvas.drawRect(Offset.zero & size, bgPaint);

    final fgPaint = Paint()..color = Colors.black;
    for (var row = 0; row < count; row++) {
      for (var col = 0; col < count; col++) {
        if (qrImage.isDark(row, col)) {
          canvas.drawRect(
            Rect.fromLTWH(col * cell, row * cell, cell, cell),
            fgPaint,
          );
        }
      }
    }
  }

  @override
  bool shouldRepaint(covariant _QrCodePainter oldDelegate) =>
      oldDelegate.data != data;
}

class _ImportExportContactsDialog extends StatefulWidget {
  const _ImportExportContactsDialog({
    required this.controller,
    required this.hostContext,
  });

  final AppController controller;
  final BuildContext hostContext;

  @override
  State<_ImportExportContactsDialog> createState() =>
      _ImportExportContactsDialogState();
}

class _ImportExportContactsDialogState
    extends State<_ImportExportContactsDialog> {
  final _textCtrl = TextEditingController();
  var _isCsv = false;
  String? _errorText;

  @override
  void dispose() {
    _textCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Import / Export Contacts'),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SegmentedButton<bool>(
                segments: const [
                  ButtonSegment(value: false, label: Text('vCard (.vcf)')),
                  ButtonSegment(value: true, label: Text('CSV')),
                ],
                selected: {_isCsv},
                onSelectionChanged: (val) => setState(() {
                  _isCsv = val.first;
                  _errorText = null;
                }),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _textCtrl,
                minLines: 4,
                maxLines: 8,
                decoration: InputDecoration(
                  labelText: _isCsv
                      ? 'CSV (display_name,persona_pk_hex,nickname,notes)'
                      : 'vCard content (BEGIN:VCARD...)',
                  errorText: _errorText,
                ),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                runSpacing: 4,
                children: [
                  TextButton.icon(
                    onPressed: () {
                      final exported = _isCsv
                          ? widget.controller.exportContactsCsv()
                          : widget.controller.exportContactsVcf();
                      Clipboard.setData(ClipboardData(text: exported));
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(
                          content: Text(
                            _isCsv
                                ? 'Contacts CSV copied'
                                : 'Contacts VCF copied',
                          ),
                        ),
                      );
                    },
                    icon: const Icon(Icons.copy, size: 16),
                    label: Text(_isCsv ? 'Copy CSV Export' : 'Copy VCF Export'),
                  ),
                  TextButton.icon(
                    onPressed: () async {
                      try {
                        final savedPath = await widget.controller.filePicker
                            .saveBytes(
                              buildBytes: () {
                                final exported = _isCsv
                                    ? widget.controller.exportContactsCsv()
                                    : widget.controller.exportContactsVcf();
                                return Uint8List.fromList(
                                  utf8.encode(exported),
                                );
                              },
                              suggestedName: _isCsv
                                  ? 'contacts.csv'
                                  : 'contacts.vcf',
                              dialogTitle: _isCsv
                                  ? 'Save Contacts CSV'
                                  : 'Save Contacts VCF',
                              extensions: [_isCsv ? 'csv' : 'vcf'],
                              uniformTypeIdentifiers: _isCsv
                                  ? const [
                                      'public.comma-separated-values-text',
                                      'public.plain-text',
                                    ]
                                  : const ['public.vcard', 'public.text'],
                              mimeTypes: _isCsv
                                  ? const ['text/csv', 'text/plain']
                                  : const ['text/vcard', 'text/x-vcard'],
                              typeLabel: _isCsv
                                  ? 'CSV Contacts'
                                  : 'vCard Contacts',
                            );
                        if (savedPath != null && context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(
                              content: Text('Saved contacts to $savedPath'),
                            ),
                          );
                        }
                      } catch (e) {
                        if (mounted) setState(() => _errorText = e.toString());
                      }
                    },
                    icon: const Icon(Icons.save_alt, size: 16),
                    label: const Text('Save File'),
                  ),
                  TextButton.icon(
                    onPressed: () async {
                      try {
                        final picked = await widget.controller.filePicker
                            .openBytes(
                              maxBytes: ContactsCodec.maxImportBytes,
                              dialogTitle: _isCsv
                                  ? 'Import Contacts CSV'
                                  : 'Import Contacts VCF',
                              extensions: [_isCsv ? 'csv' : 'vcf'],
                              uniformTypeIdentifiers: _isCsv
                                  ? const [
                                      'public.comma-separated-values-text',
                                      'public.plain-text',
                                    ]
                                  : const ['public.vcard', 'public.text'],
                              mimeTypes: _isCsv
                                  ? const ['text/csv', 'text/plain']
                                  : const ['text/vcard', 'text/x-vcard'],
                              typeLabel: _isCsv
                                  ? 'CSV Contacts'
                                  : 'vCard Contacts',
                            );
                        if (picked == null) return;
                        final raw = utf8.decode(picked.bytes);
                        final count = _isCsv
                            ? await widget.controller.importContactsCsv(raw)
                            : await widget.controller.importContactsVcf(raw);
                        if (context.mounted) Navigator.of(context).pop();
                        if (widget.hostContext.mounted) {
                          ScaffoldMessenger.of(widget.hostContext).showSnackBar(
                            SnackBar(content: Text('Imported $count contacts')),
                          );
                        }
                      } on FormatException catch (e) {
                        if (mounted) setState(() => _errorText = e.message);
                      } catch (e) {
                        if (mounted) setState(() => _errorText = e.toString());
                      }
                    },
                    icon: const Icon(Icons.folder_open, size: 16),
                    label: const Text('Import from File'),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () async {
            try {
              final count = _isCsv
                  ? await widget.controller.importContactsCsv(_textCtrl.text)
                  : await widget.controller.importContactsVcf(_textCtrl.text);
              if (context.mounted) Navigator.of(context).pop();
              if (widget.hostContext.mounted) {
                ScaffoldMessenger.of(widget.hostContext).showSnackBar(
                  SnackBar(content: Text('Imported $count contacts')),
                );
              }
            } catch (e) {
              if (mounted) setState(() => _errorText = e.toString());
            }
          },
          child: const Text('Import'),
        ),
      ],
    );
  }
}
