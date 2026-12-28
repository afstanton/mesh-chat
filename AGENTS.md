# AGENTS.md: Developer & Agent Guidelines for `mesh-chat`

> **CRITICAL DIRECTIVE FOR AGENTS:**
> `mesh-chat` is a **public, standalone, offline-first Rust library crate** (`afstanton/mesh-chat`) with a **tightly focused scope**.
> Do **NOT** expand scope into UI, OAuth, or cloud SDKs, introduce speculative abstractions, or weaken cryptographic/storage invariants unless strictly directed.

---

## 1. Core Principles & Hard Boundaries

1. **Self-Contained Public Repository (Zero External Repo References):**
   - Never reference private parent repositories, sibling workspace crates, internal design notes, or local filesystem paths outside this repository in `src/`, `tests/`, `Cargo.toml`, `README.md`, `AGENTS.md`, or `.github/workflows/`.
   - All public documentation, comments, and commit messages must make sense standalone to an external crates.io consumer.

2. **Crates.io Dependencies Only (No `path` or `git` Dependencies):**
   - `Cargo.toml` **MUST NOT** contain any `path =` or `git =` dependencies in `[dependencies]`, `[dev-dependencies]`, or `[build-dependencies]`.
   - All dependencies must come from published crates on crates.io.
   - Loopback test-harness crates (`axum`, `rcgen`, `tokio-rustls`, `rustls`, `tempfile`) belong **strictly** in `[dev-dependencies]`.

3. **Zero Secrets, Credentials, or Private Keys in the Repository:**
   - Never commit real private keys, signing seeds, API tokens, OAuth client secrets, TLS certificates, `.redb` database files, `.meshbak` archives, or user credentials anywhere in the repository.
   - All test fixtures must generate deterministic synthetic keys in memory or inside ephemeral `TempDir` directories at runtime.

4. **Strict Code & Safety Standards:**
   - `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]` are enforced crate-wide; `RUSTDOCFLAGS="-D warnings"` must pass cleanly.
   - Edition `2024`, MSRV `1.91`, MIT license.
   - Zero cloud SDKs, zero OAuth flows, zero UI code.
   - Preserve canonical CBOR (`cbor2`) and OpenMLS (`=0.9.2`, `CHAT_CIPHERSUITE`) wire formats.

---

## 2. Feature Layout & Architectural Tiers

```
mesh-chat
├── Core (always built)           -> limits, cbor, auth, envelope, dag, fork, storage, handle, p2p_wire, qol
├── Feature "blobs" (default)     -> ChaCha20Poly1305 + bao-tree lazy blobs, VaultChunkStore, HPKE backfill
├── Feature "transport-protocol"  -> ContactCard, AuthProof, PostFrameReq, WsClientMsg/WsServerMsg, OutboxTracker, RelayCursor
├── Feature "transport-client"    -> Async RelayClient (rustls, redirects disabled), WsMailboxSession, ChatTransportDriver
└── Feature "test-support"        -> CommitFault crash/rollback simulation hooks
```

### Core Modules (Always Enabled)
* **`limits`:** Hard resource ceilings enforced before allocation.
* **`cbor`:** Canonical deterministic CBOR (`cbor2`) with `MAX_CBOR_DEPTH = 8`.
* **`auth`:** `DeviceAuthorization`, `DeviceRevocation`, `RevocationRegistry`, `CertifiedRoster` (`MeshIdentityRoster` via `mesh-identity`, `StaticRoster`).
* **`envelope` & `dag` & `fork`:** Content-addressed `Envelope`, `group_id`-bound `AppArtifact`, `CausalHistory` with pending caps and `RecordProvenance` (`LiveMlsVerified` vs. `BackfilledUnverified`), deterministic epoch-fork selection and `ForkSnapshotRing`.
* **`storage`:** `EncryptedRedbStorage` (ACID `redb` with per-record ChaCha20Poly1305 AEAD, HMAC-tagged keys, `AnchorProvider` rollback protection, persist-before-send `outbox`, `TxGuard`, `TrackedGroupHandle`), plus `FsChunkStore` atomic chunk cache.
* **`handle`:** Transactional `ChatDevice` and `ChatGroupHandle` binding OpenMLS `0.9.2` to `EncryptedRedbStorage`. Group state metadata is namespaced under `mesh/chat/group-state/v1/` so arbitrary `group_id`s can never collide with reserved vault metadata keys.
* **`p2p_wire`:** Canonical CBOR (and legacy `[tag][JSON]` parity under `transport-protocol`) application-level P2P wire message set (`0x01`–`0x0E`), bounded rate-limiting/knock-token helpers, and transport error sanitization (transport-agnostic; zero dependency on `mesh-chat-p2p`).
* **`p2p_session`:** Sans-I/O `P2pSessionEngine` coordinating proof-verified P2P auth handshakes (initiator & responder), disconnect auth reset, bounded per-peer outbox/MLS receipts, durable P2P `FutureEpoch` parking/replay, commit-fetch deadlines/catch-up status, active-leaf `DeviceRoute` verification, and structured `Welcome`/`BlobRange*`/`Backfill*` driver actions for the host/FFI storage layer (transport-agnostic; zero dependency on `mesh-chat-p2p`).
* **`qol`:** `RecoveryKey` (checksummed Base32) and `.meshbak` encrypted archives (`BACKUP_SCHEMA_VERSION = 1`), `ContactProfile` / `ContactBook` + pure-Rust `.vcf`/`.csv` import/export, `ChatContent`, `SafetyNumber`, `NotificationPrefs`, `PresenceControl`, drafts, retention pruning, and local search.

---

## 3. Defensive Limits & Cryptographic Invariants (Preserve These)

1. **Untrusted Input Ceilings (Check Before Allocating):**
   * `MAX_CBOR_DEPTH`: `8`
   * `MAX_ENVELOPE_BYTES`: `64 KiB` (`MAX_CAUSAL_PARENTS = 16`, `MAX_ARTIFACT_PAYLOAD_BYTES = 32 KiB`)
   * `MAX_WIRE_FRAME_BYTES` / `MAX_STD_FRAME_BYTES`: `256 KiB`
   * `MAX_WELCOME_FRAME_BYTES`: `2 MiB`
   * `MAX_GROUP_LEAVES`: `1,536` (`MAX_DEVICES_PER_PERSONA = 8`)
   * `MAX_STORAGE_VALUE_BYTES`: `2 MiB` (`MAX_MLS_VALUE_BYTES`: `16 MiB` for 1,536-leaf MLS trees; `MAX_TX_OPS = 4,096`, `MAX_TX_BYTES = 32 MiB`)
   * `MAX_BLOB_BYTES`: `64 MiB` (`MAX_BLOB_CHUNKS = 4,101`, `16 KiB` ciphertext chunks)
   * `MAX_BACKUP_BYTES`: `32 MiB`; `MAX_CONTACTS`: `4,096` (bounded by `MAX_STORAGE_VALUE_BYTES` on save); `MAX_IMPORT_FILE_BYTES`: `8 MiB`

2. **Critical Durability & Security Invariants:**
   * **Persist-before-send & per-destination outbox:** MLS frames are staged in `outbox` inside the committing transaction; `OutboxTracker` retires an outbox row only after all registered destination obligations are satisfied.
   * **Atomic relay cursor & contiguous delivery:** `process_ws_frame` commits `RelayCursor { boot_id, last_seq }` in the same `redb` transaction as MLS state (`receive_frame_with_meta`), rejects sequence gaps (`ClientError::SequenceGap`), keeps retryable `HandleError`s (`Storage`, `FutureEpoch`, pending-buffer-full) out of permanent rejection, and acks only after durable commit (or permanent rejection).
   * **TLS & redirect hygiene:** `RelayClient::new` requires `https://` and `wss://` and disables HTTP redirects (`Policy::none()`); `ContactCard` `relay_hints` require `https://` or `wss://`.
   * **Backup MLS safety:** `.meshbak` archives (`BackupArchive`) **never** export live MLS secret-tree ratchets or `KeyPackage` private keys, redact `persona_seed` in `Debug`, and zeroize plaintext/seed buffers on drop.

---

## 4. Verification & Release Audit Commands

Run all checks from the crate root:

```bash
cargo fmt --check
cargo clippy --no-default-features -- -D warnings
cargo clippy --no-default-features --features transport-protocol -- -D warnings
cargo clippy --no-default-features --features transport-client -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

cargo test --no-default-features
cargo test --no-default-features --features transport-protocol
cargo test --no-default-features --features transport-client
cargo test --all-targets --all-features
cargo test --release --test chat_handle scale_1536_leaf_group_benchmark -- --ignored --nocapture

cargo publish --dry-run
```
