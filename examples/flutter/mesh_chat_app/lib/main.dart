import 'dart:async';

import 'package:material_ui/material_ui.dart';

import 'core/app_config.dart';
import 'core/theme.dart';
import 'features/onboarding/onboarding_screen.dart';
import 'services/app_controller.dart';
import 'services/keystore_service.dart';
import 'shell/app_shell.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final controller = AppController(keystore: PlatformKeystoreService());
  unawaited(controller.initialize());
  runApp(MeshChatApp(controller: controller));
}

class MeshChatApp extends StatelessWidget {
  const MeshChatApp({super.key, required this.controller});

  final AppController controller;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: AppConfig.appName,
      theme: AppTheme.light(),
      darkTheme: AppTheme.dark(),
      home: ListenableBuilder(
        listenable: controller,
        builder: (context, _) {
          return switch (controller.phase) {
            AppLifecyclePhase.loading => const Scaffold(
              body: Center(child: CircularProgressIndicator()),
            ),
            AppLifecyclePhase.onboarding => OnboardingScreen(
              controller: controller,
            ),
            AppLifecyclePhase.ready => AppShell(controller: controller),
            AppLifecyclePhase.error => _ErrorRecoveryView(
              controller: controller,
            ),
          };
        },
      ),
    );
  }
}

class _ErrorRecoveryView extends StatefulWidget {
  const _ErrorRecoveryView({required this.controller});

  final AppController controller;

  @override
  State<_ErrorRecoveryView> createState() => _ErrorRecoveryViewState();
}

class _ErrorRecoveryViewState extends State<_ErrorRecoveryView> {
  final TextEditingController _passphrase = TextEditingController();
  bool _unlocking = false;
  String? _unlockError;

  @override
  void dispose() {
    _passphrase.dispose();
    super.dispose();
  }

  Future<void> _unlock() async {
    if (_unlocking) return;
    setState(() {
      _unlocking = true;
      _unlockError = null;
    });
    try {
      await widget.controller.unlockWithPassphrase(_passphrase.text);
    } catch (e) {
      if (mounted) {
        setState(() {
          _unlocking = false;
          _unlockError = e.toString();
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.error_outline, size: 48),
                const SizedBox(height: 12),
                Text(
                  widget.controller.errorMessage ?? 'Failed to open vault',
                  textAlign: TextAlign.center,
                ),
                if (widget.controller.hasPassphraseRecovery) ...[
                  const SizedBox(height: 20),
                  TextField(
                    controller: _passphrase,
                    obscureText: true,
                    decoration: InputDecoration(
                      labelText: 'Recovery passphrase',
                      errorText: _unlockError,
                    ),
                    onSubmitted: (_) => unawaited(_unlock()),
                  ),
                  const SizedBox(height: 12),
                  FilledButton(
                    onPressed: _unlocking ? null : () => unawaited(_unlock()),
                    child: const Text('Unlock with Passphrase'),
                  ),
                ],
                const SizedBox(height: 12),
                OutlinedButton(
                  onPressed: widget.controller.initialize,
                  child: const Text('Retry'),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
