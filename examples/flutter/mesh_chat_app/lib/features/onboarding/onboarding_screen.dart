import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../../core/app_config.dart';
import '../../core/formatters.dart';
import '../../services/app_controller.dart';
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
      fingerprint = shortHex(req.deviceMlsPk);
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
                        Clipboard.setData(ClipboardData(text: enrollToken));
                        ScaffoldMessenger.of(ctx).showSnackBar(
                          const SnackBar(
                            content: Text('Enrollment token copied'),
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
    final pathController = TextEditingController();
    final keyController = TextEditingController();
    final urlController = TextEditingController();
    final userController = TextEditingController();
    final passController = TextEditingController();
    final fileController = TextEditingController(text: 'mesh_chat.meshbak');
    var useWebDav = false;
    var restoring = false;
    String? errorText;

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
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
                      ButtonSegment(
                        value: false,
                        label: Text('Local .meshbak'),
                      ),
                      ButtonSegment(value: true, label: Text('WebDAV')),
                    ],
                    selected: {useWebDav},
                    onSelectionChanged: restoring
                        ? null
                        : (val) => setDialogState(() {
                            useWebDav = val.first;
                            errorText = null;
                          }),
                  ),
                  const SizedBox(height: 12),
                  if (!useWebDav)
                    TextField(
                      controller: pathController,
                      decoration: const InputDecoration(
                        labelText: 'Path to .meshbak file',
                        hintText: '/path/to/mesh_chat.meshbak',
                      ),
                    )
                  else ...[
                    TextField(
                      controller: urlController,
                      decoration: const InputDecoration(
                        labelText: 'WebDAV URL',
                        hintText: 'https://cloud.example.com/remote.php/dav/files/user',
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
                      decoration: const InputDecoration(
                        labelText: 'Remote file name',
                        hintText: 'mesh_chat.meshbak',
                      ),
                    ),
                  ],
                  const SizedBox(height: 8),
                  TextField(
                    controller: keyController,
                    maxLines: 2,
                    decoration: InputDecoration(
                      labelText: 'Recovery Key (Base32)',
                      errorText: errorText,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    'Note: restores contacts, preferences, and an archived copy of chat history.',
                    style: Theme.of(ctx).textTheme.bodySmall,
                  ),
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: restoring ? null : () => Navigator.of(ctx).pop(),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: restoring
                  ? null
                  : () async {
                      setDialogState(() {
                        restoring = true;
                        errorText = null;
                      });
                      try {
                        if (useWebDav) {
                          await widget.controller.restoreFromWebDav(
                            config: WebDavConfig(
                              baseUrl: urlController.text,
                              username: userController.text,
                              password: passController.text,
                              remoteFileName: fileController.text,
                            ),
                            recoveryKeyBase32: keyController.text,
                            displayName: _nameController.text,
                          );
                        } else {
                          final file = File(pathController.text.trim());
                          if (!await file.exists()) {
                            throw const FileSystemException(
                              'Backup file does not exist',
                            );
                          }
                          final bytes = await file.readAsBytes();
                          await widget.controller.restoreFromMeshBackup(
                            meshbakBytes: bytes,
                            recoveryKeyBase32: keyController.text,
                            displayName: _nameController.text,
                          );
                        }
                        if (ctx.mounted) Navigator.of(ctx).pop();
                      } catch (e) {
                        setDialogState(() {
                          restoring = false;
                          errorText = e.toString();
                        });
                      }
                    },
              child: restoring
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Text('Restore'),
            ),
          ],
        ),
      ),
    );
    pathController.dispose();
    keyController.dispose();
    urlController.dispose();
    userController.dispose();
    passController.dispose();
    fileController.dispose();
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
