import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:mesh_chat_dart/mesh_chat_dart.dart';

import '../../core/app_config.dart';
import '../../services/app_controller.dart';
import '../../services/file_picker_service.dart';
import '../../services/webdav_client.dart';

/// First-run onboarding screen creating a local encrypted vault and identity.
class OnboardingScreen extends StatefulWidget {
  const OnboardingScreen({super.key, required this.controller});

  final AppController controller;

  @override
  State<OnboardingScreen> createState() => _OnboardingScreenState();
}

class _OnboardingScreenState extends State<OnboardingScreen> {
  final TextEditingController _nameController = TextEditingController();
  bool _submitting = false;

  @override
  void dispose() {
    _nameController.dispose();
    super.dispose();
  }

  Future<void> _create() async {
    if (_submitting) return;
    setState(() => _submitting = true);
    try {
      await widget.controller.createIdentity(displayName: _nameController.text);
    } finally {
      if (mounted) {
        setState(() => _submitting = false);
      }
    }
  }

  Future<void> _linkSecondaryDevice() async {
    if (_submitting) return;
    setState(() => _submitting = true);
    String enrollToken;
    String fingerprint;
    try {
      final req = await widget.controller.prepareSecondaryDeviceLink();
      enrollToken = req.encodeToken();
      fingerprint = req.verificationFingerprint();
    } catch (e) {
      if (mounted) {
        setState(() => _submitting = false);
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text('Failed to prepare link: $e')));
      }
      return;
    }
    if (!mounted) return;
    setState(() => _submitting = false);

    final authController = TextEditingController();
    String? errorText;
    var completing = false;

    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: const Text('Link Existing Device (D2)'),
          content: SizedBox(
            width: 420,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Text(
                    'Device fingerprint: $fingerprint',
                    style: Theme.of(ctx).textTheme.titleSmall,
                  ),
                  const SizedBox(height: 8),
                  const Text(
                    '1. Copy this enrollment request and paste it into '
                    'Settings -> Authorize Secondary Device on your primary device:',
                  ),
                  const SizedBox(height: 8),
                  SelectableText(
                    enrollToken,
                    style: Theme.of(ctx).textTheme.bodySmall,
                  ),
                  Align(
                    alignment: Alignment.centerLeft,
                    child: TextButton.icon(
                      onPressed: () {
                        unawaited(
                          widget.controller.sensitiveClipboard.copySensitive(
                            enrollToken,
                          ),
                        );
                        ScaffoldMessenger.of(ctx).showSnackBar(
                          const SnackBar(
                            content: Text(
                              'Enrollment token copied (clears in 60s)',
                            ),
                          ),
                        );
                      },
                      icon: const Icon(Icons.copy, size: 16),
                      label: const Text('Copy enrollment token'),
                    ),
                  ),
                  const SizedBox(height: 12),
                  const Text(
                    '2. Paste the authorization token signed by your primary device:',
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: authController,
                    maxLines: 3,
                    decoration: InputDecoration(
                      labelText: 'Authorization token',
                      hintText: 'meshchat://device-auth?...',
                      errorText: errorText,
                    ),
                  ),
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: completing
                  ? null
                  : () async {
                      await widget.controller.cancelSecondaryDeviceLink();
                      if (ctx.mounted) Navigator.of(ctx).pop();
                    },
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: completing
                  ? null
                  : () async {
                      setDialogState(() {
                        completing = true;
                        errorText = null;
                      });
                      try {
                        await widget.controller.completeSecondaryDeviceLink(
                          authorizationToken: authController.text,
                          displayName: _nameController.text,
                        );
                        if (ctx.mounted) Navigator.of(ctx).pop();
                      } catch (e) {
                        setDialogState(() {
                          completing = false;
                          errorText = e.toString();
                        });
                      }
                    },
              child: completing
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Text('Complete Link'),
            ),
          ],
        ),
      ),
    );
    authController.dispose();
  }

  Future<void> _restoreFromBackup() async {
    if (_submitting) return;
    await showDialog<void>(
      context: context,
      builder: (_) => _RestoreBackupDialog(
        controller: widget.controller,
        displayName: _nameController.text,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 440),
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(24),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Icon(
                    Icons.lock_outline,
                    size: 56,
                    color: theme.colorScheme.primary,
                  ),
                  const SizedBox(height: 16),
                  Text(
                    AppConfig.appName,
                    style: theme.textTheme.headlineMedium,
                    textAlign: TextAlign.center,
                  ),
                  const SizedBox(height: 8),
                  Text(
                    'Serverless, end-to-end encrypted local peer-to-peer chat.',
                    style: theme.textTheme.bodyMedium?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                    textAlign: TextAlign.center,
                  ),
                  const SizedBox(height: 28),
                  TextField(
                    controller: _nameController,
                    textInputAction: TextInputAction.done,
                    onSubmitted: (_) => _create(),
                    decoration: const InputDecoration(
                      labelText: 'Display name',
                      hintText: 'How contacts see you',
                    ),
                  ),
                  const SizedBox(height: 16),
                  FilledButton(
                    onPressed: _submitting ? null : _create,
                    child: _submitting
                        ? const SizedBox(
                            height: 18,
                            width: 18,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Text('Create Identity'),
                  ),
                  const SizedBox(height: 10),
                  OutlinedButton.icon(
                    onPressed: _submitting ? null : _linkSecondaryDevice,
                    icon: const Icon(Icons.devices_outlined),
                    label: Text(
                      widget.controller.pendingEnrollment != null
                          ? 'Resume Device Link (D2)'
                          : 'Link Existing Device (D2)',
                    ),
                  ),
                  if (widget.controller.pendingEnrollment != null) ...[
                    const SizedBox(height: 6),
                    TextButton(
                      onPressed: _submitting
                          ? null
                          : () => widget.controller.cancelSecondaryDeviceLink(),
                      child: const Text('Cancel Pending Device Link'),
                    ),
                  ],
                  if (widget.controller.pendingEnrollment == null) ...[
                    const SizedBox(height: 10),
                    TextButton.icon(
                      onPressed: _submitting ? null : _restoreFromBackup,
                      icon: const Icon(Icons.restore_outlined),
                      label: const Text('Restore from Backup (.meshbak)'),
                    ),
                  ],
                  if (widget.controller.isUsingDevKeystoreFallback) ...[
                    const SizedBox(height: 20),
                    _DevFallbackCard(
                      diagnostics: widget.controller.keystoreDiagnostics ?? '',
                    ),
                  ],
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _RestoreBackupDialog extends StatefulWidget {
  const _RestoreBackupDialog({
    required this.controller,
    required this.displayName,
  });

  final AppController controller;
  final String displayName;

  @override
  State<_RestoreBackupDialog> createState() => _RestoreBackupDialogState();
}

class _RestoreBackupDialogState extends State<_RestoreBackupDialog> {
  final _keyController = TextEditingController();
  final _urlController = TextEditingController();
  final _userController = TextEditingController();
  final _passController = TextEditingController();
  final _fileController = TextEditingController(text: 'mesh_chat.meshbak');
  PickedFileData? _selectedBackup;
  var _useWebDav = false;
  var _restoring = false;
  String? _errorText;

  @override
  void dispose() {
    _keyController.dispose();
    _urlController.dispose();
    _userController.dispose();
    _passController.dispose();
    _fileController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Restore from Encrypted Backup'),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SegmentedButton<bool>(
                segments: const [
                  ButtonSegment(value: false, label: Text('Local File')),
                  ButtonSegment(value: true, label: Text('WebDAV')),
                ],
                selected: {_useWebDav},
                onSelectionChanged: _restoring
                    ? null
                    : (v) => setState(() {
                        _useWebDav = v.first;
                        _errorText = null;
                      }),
              ),
              const SizedBox(height: 12),
              if (!_useWebDav)
                OutlinedButton.icon(
                  onPressed: _restoring
                      ? null
                      : () async {
                          try {
                            final picked = await widget.controller.filePicker
                                .openBytes(
                                  maxBytes: RecoveryKey.maxBackupBytes,
                                  dialogTitle: 'Select Encrypted Backup',
                                  extensions: const ['meshbak'],
                                  uniformTypeIdentifiers: const [
                                    'public.data',
                                    'public.item',
                                  ],
                                  typeLabel: 'Mesh Chat Backup',
                                );
                            if (picked != null && mounted) {
                              setState(() {
                                _selectedBackup = picked;
                                _errorText = null;
                              });
                            }
                          } catch (e) {
                            if (mounted) {
                              setState(() => _errorText = e.toString());
                            }
                          }
                        },
                  icon: const Icon(Icons.folder_open, size: 18),
                  label: Text(
                    _selectedBackup == null
                        ? 'Choose .meshbak file'
                        : 'Selected: ${_selectedBackup!.name}',
                  ),
                )
              else ...[
                TextField(
                  controller: _urlController,
                  decoration: const InputDecoration(
                    labelText: 'WebDAV URL',
                    hintText:
                        'https://cloud.example.com/remote.php/dav/files/user',
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _userController,
                  decoration: const InputDecoration(labelText: 'Username'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _passController,
                  obscureText: true,
                  decoration: const InputDecoration(labelText: 'Password'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _fileController,
                  decoration: const InputDecoration(
                    labelText: 'Remote file name',
                    hintText: 'mesh_chat.meshbak',
                  ),
                ),
              ],
              const SizedBox(height: 8),
              TextField(
                controller: _keyController,
                maxLines: 2,
                decoration: InputDecoration(
                  labelText: 'Recovery Key (Base32)',
                  errorText: _errorText,
                ),
              ),
              const SizedBox(height: 8),
              Text(
                'Note: restores contacts, preferences, and read-only archived '
                'copies of chat history (message order is preserved; original '
                'timestamps are not stored in backups).',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _restoring ? null : () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: _restoring
              ? null
              : () async {
                  if (!_useWebDav && _selectedBackup == null) {
                    setState(
                      () => _errorText = 'Select a .meshbak backup file',
                    );
                    return;
                  }
                  setState(() {
                    _restoring = true;
                    _errorText = null;
                  });
                  try {
                    if (_useWebDav) {
                      await widget.controller.restoreFromWebDav(
                        config: WebDavConfig(
                          baseUrl: _urlController.text,
                          username: _userController.text,
                          password: _passController.text,
                          remoteFileName: _fileController.text,
                        ),
                        recoveryKeyBase32: _keyController.text,
                        displayName: widget.displayName,
                      );
                    } else {
                      await widget.controller.restoreFromMeshBackup(
                        meshbakBytes: _selectedBackup!.bytes,
                        recoveryKeyBase32: _keyController.text,
                        displayName: widget.displayName,
                      );
                    }
                    if (context.mounted) Navigator.of(context).pop();
                  } catch (e) {
                    if (mounted) {
                      setState(() {
                        _restoring = false;
                        _errorText = e.toString();
                      });
                    }
                  }
                },
          child: _restoring
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Restore'),
        ),
      ],
    );
  }
}

class _DevFallbackCard extends StatelessWidget {
  const _DevFallbackCard({required this.diagnostics});

  final String diagnostics;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Using local dev-mode key storage (unsigned desktop build).',
            ),
            const SizedBox(height: 8),
            TextButton.icon(
              onPressed: () {
                Clipboard.setData(ClipboardData(text: diagnostics));
                ScaffoldMessenger.of(context).showSnackBar(
                  const SnackBar(content: Text('Diagnostics copied')),
                );
              },
              icon: const Icon(Icons.copy, size: 16),
              label: const Text('Copy diagnostics'),
            ),
          ],
        ),
      ),
    );
  }
}
