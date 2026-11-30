# mesh_chat_dart

Pure-Dart bindings for [`mesh-chat`](https://crates.io/crates/mesh-chat) using Dart Native Assets (`dart:ffi`, `hooks`, and `native_toolchain_rust`).

## Features (Slice 1)

- **Encrypted Device Vault (`ChatDevice`)**: Open/create `redb` encrypted storage (`openOrCreate`, or `openExisting` without requiring `personaSeed` on restart, with optional `anchorPath` file-backed rollback protection), persona/device Ed25519 keys, MLS `KeyPackage` generation, and persistent `recordRevocation`.
- **MLS Group Messaging & Governance (`ChatGroupHandle`)**:
  - `create`, `joinFromWelcome` (with `expectedGroupId`), `rejoinFromWelcome`, `load`, `epoch`, `groupId`, `isArchived`, `activeLeaves`.
  - `addLeaves`, `selfUpdateCommit`, `commitPendingProposals`, `leaveGroup`, `removePersona`, `revokeDevice`.
  - `sendChat`, `sendContent` (`Text`, `Reply`, `Reaction`, `Edit`, `Delete`, `Blob`), `sendAppState` (`AppArtifactSigner`), `receiveFrame`, `chatArchive`, `appArtifacts`, and `searchMessages` (returning `SearchHit` with effective edited text).
- **Quality-of-Life Primitives**:
  - `SafetyNumber`: Symmetric 60-digit out-of-band fingerprint verification.
  - `RecoveryKey`: Checksummed Base32 keys and encrypted `.meshbak` archive export/restore.
  - `ContactBook` & `ContactCodec`: Encrypted incremental contact operations (`upsertContact`, `mergeImportedContact`, `setContactTrustLevel`, `removeContact`, `loadContacts`, `saveContacts`) plus vCard 4.0 and CSV import/export.
  - `NotificationPrefs` & `PresenceCodec`: Encrypted mute/privacy preferences, typing/read-receipt gating, and canonical CBOR presence framing.
  - Encrypted unsent message drafts (`saveDraft`, `loadDraft`, `clearDraft`).

## Features (Slice 2)

- **Lazy Encrypted Blobs (`BlobEncoder`, `BlobPuller`)**:
  - `BlobEncoder.encodeBytes`, `inspectPointer`, and `serveRange` (a stateless `O(blob size)` convenience/demo helper for chunked ChaCha20Poly1305 + Bao-verified range serving without needing the blob decryption key).
  - `BlobPuller` supporting both in-memory (`SparseMemoryStore`) and persistent `VaultChunkStore` (`FsChunkStore` + `EncryptedRedbStorage`) resumable pulls (`start`, `resume`, `nextRequests`, `ingestRange`, `saveProgress`, `finish`).
- **History Backfill (`BackfillExporter`, `PendingBackfillRequest`, `ChatGroupHandle.importHistoryBundle`)**:
  - End-to-end D1→D2 HPKE-sealed history backfill (`BackfillExporter.fromDevice`, `PendingBackfillRequest.createForDevice`, `serveRequest`, `unsealOffer`, `serveRange`) and transactional `importHistoryBundle` into a group's causal history.

## Features (Slice 3)

- **Relay Transport Protocol (`TransportProtocol`, `ChatDeviceTransport`, `ChatGroupMailboxTransport`)**:
  - `mailboxId`, `tokenHash`, `AuthProof` signing/verification (including vault-resident `ChatDevice.signAuthProof`), `ContactCard` signing/`mesh://invite/v1/...` URI encoding/decoding, `verifyClaimedKeyPackage`, canonical CBOR `PostFrameReq` and `WsClientMessage`/`WsServerMessage` codecs.
  - Vault-backed `OutboxTracker` (`registerOutboxObligation`, `outboxOnEnqueued`, `confirmOutboxDelivered`, `outboxOnCursorExpired`, `resumeOutbox`, `unroutedOutboxFrames`), `RelayCursor` (`relayCursor`, `advanceRelayCursorForExpiry`), and single-transaction atomic `ChatGroupHandle.processMailboxFrame`.
- **Pure-Dart Async Relay Client (`RelayClient`, `WsMailboxSession`)**:
  - `dart:io` `HttpClient` and bounded RFC 6455 `_BoundedWebSocket` implementation enforcing `https://`/`wss://` by default (with `RelayClient.insecureLoopback` for local harnesses), disabled redirects, bounded response reads/WebSocket assembly, vault-resident `authDevice` signing, and timeouts.

## Concurrency & Secret Handling

- Native handles wrap synchronous `redb` / OpenMLS state without internal locking. In GUI applications (such as Flutter), run all `ChatDevice` and `ChatGroupHandle` operations on a single dedicated background `Isolate`.
- In `mesh-chat` `0.1.0`, `ChatDevice::open_or_create` requires `personaSeed` on open. Callers should zeroize their `masterKey` and `personaSeed` `Uint8List` buffers once native calls return.

## Usage

See [example/mesh_chat_example.dart](example/mesh_chat_example.dart).
