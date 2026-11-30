## 0.1.1

- Published on pub.dev as `mesh_chat_dart`.
- Upgraded native dependency to `mesh-chat 0.1.1`.
- Added `ChatDevice.openExisting`, vault-resident `ChatDevice.signAuthProof`, and `RelayClient(authDevice: ...)`.
- Switched `ChatGroupHandle.processMailboxFrame` to single-transaction `receive_frame_with_relay_cursor`.
- Added `BackfillExporter` and `PendingBackfillRequest` for device-backed HPKE history backfill, with idempotent archive staging and bounded active offers.

## 0.1.0

- Initial Slice 1 pure-Dart Native Assets bindings for `mesh-chat`:
  - `ChatDevice`, `ChatGroupHandle`, `ChatContent`, `SafetyNumber`, `RecoveryKey` + `.meshbak` backup export/restore, encrypted `ContactProfile` storage + vCard/CSV codecs, and encrypted drafts.
