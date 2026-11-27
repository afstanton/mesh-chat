# mesh-chat

Offline-first causal messaging, group authorization, and sync primitives built on `mesh-identity`.

## Modules

- `limits`: Resource ceilings and protocol bounds.
- `cbor`: Deterministic CBOR encoding and bounded canonical decoding.
- `auth`: Device authorization, monotonic revocation, and `CertifiedRoster` traits.
- `envelope`: Group-bound `AppArtifact`, canonical `Envelope`, and `SyncControl`.
- `dag`: Unified `CausalHistory` with live-verified and backfilled provenance.
- `fork`: Frontier head comparison, deterministic commit selection, and bounded `ForkSnapshotRing`.
- `storage`: Encrypted `redb` vault, `OpenMlsProvider`, and crash-safe `FsChunkStore`.
- `handle`: Transactional `ChatDevice` and `ChatGroupHandle` binding OpenMLS to `EncryptedRedbStorage`.
- `blobs` *(feature `blobs`, enabled by default)*: Chunked `bao-tree` + ChaCha20Poly1305 lazy blobs (`BlobEncoder`, `BlobPuller`, `PullManager`, `VaultChunkStore`) and HPKE multi-device history backfill (`BackfillExporter`, `PendingBackfillRequest`, `import_history_bundle`).
- `transport` *(features `transport-protocol` / `transport-client`)*: Relay wire protocol (`ContactCard`, `AuthProof`, `TokenKind`, `PostFrameReq`, `OutboxTracker`, `verify_claimed_key_package`) and async `RelayClient` / `WsMailboxSession` / `ChatTransportDriver`.

## Features

- `default = ["blobs"]`: Core protocol, encrypted storage, transactional handle, and chunked blob/backfill support.
- `blobs`: Enables `bao-tree`, `blake3`, and `hpke` for chunked lazy blobs and HPKE history backfill.
- `transport-protocol`: Enables `ContactCard`, `AuthProof`, capability/mailbox wire types, and `OutboxTracker`.
- `transport-client`: Enables `transport-protocol` plus async `RelayClient`, `WsMailboxSession`, and `ChatTransportDriver`.
- `test-support`: Enables storage fault-injection and tamper hooks for integration tests.

## Security & Non-Claims

- `#![forbid(unsafe_code)]`
- Bounded CBOR decoding (`MAX_CBOR_DEPTH = 8`) with canonical round-trip verification.
- Explicit resource ceilings on envelopes, causal parents, pending DAG buffers, revocation entries, storage keys/values, transactions, and chunk files.
- `CausalHistory::insert_live` requires `VerifiedLiveEnvelope`; the caller's MLS layer is responsible for authenticating ciphertext and verifying `author_persona` and `author_device_leaf_pk` against the MLS leaf credential before constructing `VerifiedLiveEnvelope`.
- `RecordProvenance::BackfilledUnverified` records are not MLS-ciphertext-verified; consumers must surface provenance appropriately.
