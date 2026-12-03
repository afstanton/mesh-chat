import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('macOS entitlements and Info.plist include sandbox, network, Bonjour, and user-selected files', () {
    final debugEnt = File('macos/Runner/DebugProfile.entitlements')
        .readAsStringSync();
    final releaseEnt = File('macos/Runner/Release.entitlements')
        .readAsStringSync();
    final macPlist = File('macos/Runner/Info.plist').readAsStringSync();

    for (final content in [debugEnt, releaseEnt]) {
      expect(content, contains('com.apple.security.app-sandbox'));
      expect(content, contains('com.apple.security.network.client'));
      expect(content, contains('com.apple.security.network.server'));
      expect(
        content,
        contains('com.apple.security.files.user-selected.read-write'),
      );
    }
    expect(macPlist, contains('NSLocalNetworkUsageDescription'));
    expect(macPlist, contains('NSBonjourServices'));
    expect(macPlist, contains('_meshchat._tcp'));
  });

  test(
    'iOS Info.plist includes Bonjour local network usage and security flags',
    () {
      final iosPlist = File('ios/Runner/Info.plist').readAsStringSync();
      expect(iosPlist, contains('NSLocalNetworkUsageDescription'));
      expect(iosPlist, contains('NSBonjourServices'));
      expect(iosPlist, contains('_meshchat._tcp'));
      expect(iosPlist, contains('UIFileSharingEnabled'));
      expect(iosPlist, contains('LSSupportsOpeningDocumentsInPlace'));
      expect(iosPlist, contains('ITSAppUsesNonExemptEncryption'));
    },
  );

  test('AndroidManifest includes network/multicast permissions and disables backup/cleartext', () {
    final manifest = File('android/app/src/main/AndroidManifest.xml')
        .readAsStringSync();
    expect(manifest, contains('android.permission.INTERNET'));
    expect(manifest, contains('android.permission.ACCESS_NETWORK_STATE'));
    expect(manifest, contains('android.permission.ACCESS_WIFI_STATE'));
    expect(
      manifest,
      contains('android.permission.CHANGE_WIFI_MULTICAST_STATE'),
    );
    expect(manifest, contains('android:allowBackup="false"'));
    expect(manifest, contains('android:usesCleartextTraffic="false"'));
  });
}
