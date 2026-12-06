## 0.1.3

- Upgraded native dependency to `mesh-chat 0.1.3`.
- Added `ChatGroupHandle.exportSecret` (with zeroized secret FFI buffer and UTF-8 byte label validation), `BlobEncoder.serveRangeFromFile` (with optional `outboardPath` cache), `ChatDevice.commitSeq`, and `MailboxFrameParked`.
- Hardened `FileAnchor` (stale `.tmp.*` cleanup and Unix parent directory `fsync` after rename) and `RelayClient` WebSocket handshake/reader (socket & iterator cleanup on timeout/reject, linear `_readExact`, negative control-frame length check, and IPv6 `Host` brackets).

## 0.1.2

- Upgraded native dependency to `mesh-chat 0.1.2`.
- Added P2P outbox `Forwarded` lifecycle (`outboxMarkForwarded`, `outboxConfirmDeliveredByDeliveryId`, `outboxExpireForwarded`, `outboxForwardedDestinations`).
- Added P2P delivery receipts & durable deduplication (`ChatGroupHandle.computeP2pDeliveryId`, `sendDeliveryReceipt`, `receiveP2pFrame`, `verifyDeliveryReceipt`, `verifyDeliveryReceiptEnvelope`, `ChatDevice.pendingReceiptObligations`, `acknowledgeReceiptSent`).
- Added `ChatPersonaBinding` (`sign`, `verifyWithContactCard`, `verifyForPersona`) for in-person Encounter-to-chat persona cross-binding.
- Added `MasterKeyWrapper` (`wrap`, `unwrap`, `wrapAsync`, `unwrapAsync`, `Argon2Params`) for Argon2id + ChaCha20Poly1305 vault master key wrapping (`wrapAsync`/`unwrapAsync` run off-isolate).
- Added delegated secondary device enrollment (`ChatDevice.prepareDelegatedEnrollment`, `ChatDevice.signDeviceAuthorization`, `ChatDevice.openWithAuthorization`).
- Persisted `BackfillExporter` group opt-ins and `seen_requests` replay table across device restarts (`setGroupOptIn`, `serveRequest`, and `pruneExpired` now persist to vault storage, can throw `StorageException`, and reject superseded exporter handles).

## 0.1.1

- Published on pub.dev as `mesh_chat_dart`.
- Upgraded native dependency to `mesh-chat 0.1.1`.
- Added `ChatDevice.openExisting`, vault-resident `ChatDevice.signAuthProof`, and `RelayClient(authDevice: ...)`.
- Switched `ChatGroupHandle.processMailboxFrame` to single-transaction `receive_frame_with_relay_cursor`.
- Added `BackfillExporter` and `PendingBackfillRequest` for device-backed HPKE history backfill, with idempotent archive staging and bounded active offers.

## 0.1.0

- Initial Slice 1 pure-Dart Native Assets bindings for `mesh-chat`:
  - `ChatDevice`, `ChatGroupHandle`, `ChatContent`, `SafetyNumber`, `RecoveryKey` + `.meshbak` backup export/restore, encrypted `ContactProfile` storage + vCard/CSV codecs, and encrypted drafts.
