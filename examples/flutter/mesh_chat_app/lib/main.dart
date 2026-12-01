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
            AppLifecyclePhase.error => Scaffold(
              body: Center(
                child: Padding(
                  padding: const EdgeInsets.all(24),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(Icons.error_outline, size: 48),
                      const SizedBox(height: 12),
                      Text(
                        controller.errorMessage ?? 'Failed to open vault',
                        textAlign: TextAlign.center,
                      ),
                      const SizedBox(height: 16),
                      FilledButton(
                        onPressed: controller.initialize,
                        child: const Text('Retry'),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          };
        },
      ),
    );
  }
}
