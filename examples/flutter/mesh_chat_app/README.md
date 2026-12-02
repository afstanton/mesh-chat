# Mesh Chat App

Serverless, offline-first, end-to-end encrypted cross-platform chat application built on `mesh_chat_dart` (MLS + encrypted `redb` vault) and `mesh_chat_p2p_dart` (LAN mDNS + `iroh` QUIC).

## Capabilities

- **End-to-End Encrypted Messaging:** OpenMLS group messaging, replies, reactions, edits, deletes, typing/read receipts, and Bao-verified encrypted attachments (`BlobEncoder` / `BlobPuller`).
- **Transports:** Local LAN (mDNS) and Internet P2P (`iroh`), with transport-level group commit caching and mutual endpoint authentication.
- **Delegated Multi-Device Linking (D1→D2) & HPKE Backfill:** Secondary devices enroll via D1-signed `DeviceAuthorization` without ever holding `personaSeed`, and pull pre-join history via HPKE-sealed `HistoryOffer`s.
- **Encrypted Backups & Contacts:** Portable `.meshbak` export/restore (`RecoveryKey`), WebDAV cloud backup with one-tap disconnect, and one-way VCF/CSV contact import/export.
- **Platform Note (Windows):** `FsChunkStore` directory `sync_all()` is bypassed on Windows in `BlobPuller.start` (in-memory chunk assembly is used on Windows).

## Development

```bash
flutter pub get
dart format --output=none --set-exit-if-changed lib test
flutter analyze --fatal-infos
flutter test
```
