/// Build-time configuration values injected via `--dart-define` or
/// `--dart-define-from-file=config/app.local.json`.
abstract final class AppConfig {
  static const String appName = String.fromEnvironment(
    'APP_NAME',
    defaultValue: 'Mesh Chat',
  );

  static const String irohRelayUrls = String.fromEnvironment(
    'IROH_RELAY_URLS',
    defaultValue: '',
  );
}
