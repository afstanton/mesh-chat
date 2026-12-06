# Changelog

All notable changes to `mesh-chat` will be documented in this file.

## [0.1.3] - 2026-12-06

### Added
- `ChatGroupHandle::export_secret` for epoch-bound RFC 9420 §8.5 MLS exporter secrets.
- `serve_range_from_file` (under `blobs`) with optional cached post-order Bao outboard file (`outboard_path`) to stream blob ranges from disk without loading the full ciphertext into memory.
- O(1) indexed P2P deduplication ring in `ChatGroupHandle::receive_p2p_frame` with backward-compatible legacy lookup and atomic FIFO eviction.
- Future-epoch park-and-ack (`park_future_epoch_frame_with_meta`, `replay_parked_future_frames`, `process_mailbox_frame`, `MailboxFrameResult`, `WsFrameOutcome::Parked`, `ChatTransportDriver::recover_parked_frames`) with crash-recovery replay and retryable-error retention.
- Causal DAG pending eviction helpers (`CausalHistory::evict_older_than_epoch`, `evict_oldest_for_sender`, `evict_oldest_from_heaviest_sender`).

### Security & Hardening
- Added per-persona revocation cap (`MAX_REVOCATIONS_PER_PERSONA = 64`) in `RevocationRegistry`.
- Added pre-transaction `group_id` validation in `receive_frame_tx_core`, strict `WsServerMsg` subscribe validation in `connect_ws`, Base32 intermediate zeroization in `RecoveryKey`, pagination cap in `list_messages_paginated`, and saturating arithmetic in `FsChunkStore::sweep_tmp_and_reconcile`.

## [0.1.2] - 2026-12-01

### Added
- `OutboxDeliveryState::Forwarded`, `OutboxTracker::mark_forwarded`, `confirm_delivered_by_delivery_id`, `expire_forwarded`, and `forwarded_destinations` (under `transport-protocol`) to retain durable outbox frames until P2P delivery confirmation or TTL expiry.
- `ControlMessage::DeliveryReceipt`, `ChatGroupHandle::send_delivery_receipt`, `ChatGroupHandle::receive_p2p_frame`, `compute_p2p_delivery_id`, `ChatDevice::pending_receipt_obligations`, and `ChatDevice::acknowledge_receipt_sent` for frame-scoped P2P deduplication, crash-safe receipt obligations, and No-Loop enforcement.
- `ChatPersonaBinding` (`sign`, `verify`, `to_cbor_bytes`, `from_cbor_bytes`) for dual-signed `mesh_identity` Encounter ↔ `mesh-chat` persona binding.
- Rust Argon2id master-key wrapping (`Argon2Params`, `wrap_master_key`, `unwrap_master_key`).
- Delegated secondary-device enrollment without `persona_key` on D2 (`ChatDevice::prepare_delegated_enrollment`, `ChatDevice::open_with_device_authorization`, `PendingDeviceEnrollment`).
- Persisted `BackfillExporter` opt-ins, `seen_requests` replay table, and `active_offers` in encrypted vault storage (`BackfillExporter::from_device`, `persist_to_device`, `set_group_opt_in_persisted`, `serve_request_persisted`, `prune_expired_offers_persisted`).

## [0.1.1] - 2026-11-30

### Added
- `EncryptedRedbStorage::open_existing`, `ChatDevice::open_existing`, and `ChatDevice::load_from_storage` to reopen an initialized device vault without creating a file on missing paths or requiring `persona_key`.
- `AuthProof::sign_with_signer` and `ChatDevice::sign_auth_proof` (under `transport-protocol`) to sign relay challenge proofs without extracting raw `SigningKey` bytes.
- Promoted `ChatGroupHandle::receive_frame_with_meta` to `pub` (rejecting empty keys, `mesh/chat/` internal namespace keys, and oversized keys/values) and added typed `ChatGroupHandle::receive_frame_with_relay_cursor` (under `transport-protocol`) for single-transaction atomic MLS + metadata/cursor commits.
- `BackfillExporter::from_device` and `PendingBackfillRequest::create_for_device` (under `blobs`) to construct HPKE history backfill exporters and requests directly from a `ChatDevice`.

## [0.1.0] - 2026-11-27

### Added
- Initial release of `mesh-chat`: offline-first causal messaging, MLS group authorization, encrypted `redb` storage, QoL primitives, lazy Bao/ChaCha20Poly1305 blobs, HPKE history backfill, and relay transport protocol/client.
