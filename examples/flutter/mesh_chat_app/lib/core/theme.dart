import 'package:material_ui/material_ui.dart';

/// Viewport width threshold separating compact navigation from split-pane layout.
const double kExpandedBreakpoint = 720.0;

/// Material 3 light and dark themes for Mesh Chat.
abstract final class AppTheme {
  static const Color _seedColor = Color(0xFF1F6F78);

  static ThemeData light() {
    final scheme = ColorScheme.fromSeed(
      seedColor: _seedColor,
      brightness: Brightness.light,
    );
    return ThemeData(
      useMaterial3: true,
      colorScheme: scheme,
      inputDecorationTheme: const InputDecorationTheme(
        border: OutlineInputBorder(),
      ),
    );
  }

  static ThemeData dark() {
    final scheme = ColorScheme.fromSeed(
      seedColor: _seedColor,
      brightness: Brightness.dark,
    );
    return ThemeData(
      useMaterial3: true,
      colorScheme: scheme,
      inputDecorationTheme: const InputDecorationTheme(
        border: OutlineInputBorder(),
      ),
    );
  }
}
