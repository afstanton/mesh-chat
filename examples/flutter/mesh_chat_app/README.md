# Mesh Chat App

Serverless, offline-first, end-to-end encrypted cross-platform chat application built on `mesh_chat_dart` (MLS + encrypted `redb` vault) and `mesh_chat_p2p_dart` (LAN mDNS + `iroh` QUIC).

## Capabilities

- **End-to-End Encrypted Messaging:** OpenMLS group messaging, replies, reactions, edits, deletes, typing/read receipts, and Bao-verified encrypted attachments (`BlobEncoder` / `BlobPuller`).
- **Transports:** Local LAN (mDNS), Internet P2P (`iroh`), and anonymous Tor (`arti` `.onion`), with transport-level group commit caching and mutual endpoint authentication.
- **Delegated Multi-Device Linking (D1→D2) & HPKE Backfill:** Secondary devices enroll via D1-signed `DeviceAuthorization` without ever holding `personaSeed`, and pull pre-join history via HPKE-sealed `HistoryOffer`s.
- **Encrypted Backups & Contacts:** Portable `.meshbak` export/restore (`RecoveryKey`), WebDAV cloud backup with one-tap disconnect, and one-way VCF/CSV contact import/export.
- **Platform Note (Windows):** `FsChunkStore` directory `sync_all()` is bypassed on Windows in `BlobPuller.start` (in-memory chunk assembly is used on Windows).

## Platform Permissions & Entitlements

- **macOS (`macos/Runner/`):** App Sandbox with `network.client`, `network.server`, `files.user-selected.read-write`, `NSLocalNetworkUsageDescription`, and `NSBonjourServices` (`_meshchat._tcp`).
- **iOS (`ios/Runner/Info.plist`):** `NSLocalNetworkUsageDescription`, `NSBonjourServices` (`_meshchat._tcp`), `UIFileSharingEnabled = false`, `LSSupportsOpeningDocumentsInPlace = false`, and `ITSAppUsesNonExemptEncryption = true`.
- **Android (`android/app/src/main/AndroidManifest.xml`):** `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `CHANGE_WIFI_MULTICAST_STATE`, `android:allowBackup="false"`, and `android:usesCleartextTraffic="false"`.
- **Linux:** Requires a Secret Service keyring (`libsecret` / `gnome-keyring` or `kwallet`) for `flutter_secure_storage` and UDP port `5353` for mDNS LAN discovery.
- **Windows:** Uses Windows Credential Manager for `flutter_secure_storage` and requires Windows Firewall allowance for LAN TCP / UDP `5353` mDNS discovery.

## Development

```bash
flutter pub get
dart format --output=none --set-exit-if-changed lib test
flutter analyze --fatal-infos
flutter test
```
