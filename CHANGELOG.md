# Changelog

All notable changes to `mesh-chat` will be documented in this file.

## [0.1.1] - Unreleased

### Added
- `EncryptedRedbStorage::open_existing`, `ChatDevice::open_existing`, and `ChatDevice::load_from_storage` to reopen an initialized device vault without creating a file on missing paths or requiring `persona_key`.
- `AuthProof::sign_with_signer` and `ChatDevice::sign_auth_proof` (under `transport-protocol`) to sign relay challenge proofs without extracting raw `SigningKey` bytes.
- Promoted `ChatGroupHandle::receive_frame_with_meta` to `pub` (rejecting empty keys, `mesh/chat/` internal namespace keys, and oversized keys/values) and added typed `ChatGroupHandle::receive_frame_with_relay_cursor` (under `transport-protocol`) for single-transaction atomic MLS + metadata/cursor commits.
- `BackfillExporter::from_device` and `PendingBackfillRequest::create_for_device` (under `blobs`) to construct HPKE history backfill exporters and requests directly from a `ChatDevice`.

## [0.1.0] - 2026-11-27

### Added
- Initial release of `mesh-chat`: offline-first causal messaging, MLS group authorization, encrypted `redb` storage, QoL primitives, lazy Bao/ChaCha20Poly1305 blobs, HPKE history backfill, and relay transport protocol/client.
