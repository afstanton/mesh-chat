//! Resource ceilings and protocol bounds for `mesh-chat`.

/// Current encrypted storage vault schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// Maximum CBOR recursion depth accepted during untrusted decoding.
pub const MAX_CBOR_DEPTH: usize = 8;

/// Maximum serialized byte length of a single [`crate::envelope::Envelope`].
pub const MAX_ENVELOPE_BYTES: usize = 64 * 1024;

/// Maximum number of causal parent IDs referenced by one envelope.
pub const MAX_CAUSAL_PARENTS: usize = 16;

/// Maximum byte length of a namespace or MIME label.
pub const MAX_MIME_BYTES: usize = 128;

/// Maximum byte length of a group identifier.
pub const MAX_GROUP_ID_BYTES: usize = 64;

/// Maximum byte length of an [`crate::envelope::AppArtifact`] payload.
pub const MAX_ARTIFACT_PAYLOAD_BYTES: usize = 32 * 1024;

/// Maximum number of unattached pending envelopes held per sender in a group DAG.
pub const MAX_PENDING_PER_SENDER: usize = 32;

/// Maximum total number of unattached pending envelopes held per group DAG.
pub const MAX_PENDING_PER_GROUP: usize = 256;

/// Maximum total payload bytes of unattached pending envelopes held per group DAG.
pub const MAX_PENDING_BYTES_PER_GROUP: usize = 4 * 1024 * 1024;

/// Maximum number of revocation entries retained in [`crate::auth::RevocationRegistry`].
pub const MAX_REVOCATION_ENTRIES: usize = 4_096;

/// Maximum number of revocation entries a single persona may hold in [`crate::auth::RevocationRegistry`].
pub const MAX_REVOCATIONS_PER_PERSONA: usize = 64;

/// Maximum number of epoch fork snapshots retained in [`crate::fork::ForkSnapshotRing`].
pub const MAX_FORK_SNAPSHOTS: usize = 8;

/// Maximum number of records included in a single [`crate::envelope::SyncControl::ReplayBatch`].
pub const MAX_REPLAY_BATCH_RECORDS: usize = 256;

/// Maximum byte length of an unhashed storage key (except composite message keys).
pub const MAX_STORAGE_KEY_BYTES: usize = 1_024;

/// Maximum byte length of a single encrypted storage value.
pub const MAX_STORAGE_VALUE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum byte length of a single encrypted OpenMLS key-value entry (supports 1,536-leaf trees).
pub const MAX_MLS_VALUE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of staged operations in a single storage transaction.
pub const MAX_TX_OPS: usize = 4_096;

/// Maximum total staged value bytes in a single storage transaction.
pub const MAX_TX_BYTES: usize = 32 * 1024 * 1024;

/// Maximum byte length of a single ciphertext chunk file on disk.
pub const MAX_CHUNK_FILE_BYTES: usize = 16_384;

/// Maximum byte length of a single encrypted ciphertext chunk.
pub const CIPHERTEXT_CHUNK_BYTES: usize = MAX_CHUNK_FILE_BYTES;

/// AEAD authentication tag byte length per chunk (ChaCha20Poly1305).
pub const AEAD_TAG_BYTES: usize = 16;

/// Maximum plaintext byte length per chunk (`16,368` bytes).
pub const PLAINTEXT_CHUNK_BYTES: usize = CIPHERTEXT_CHUNK_BYTES - AEAD_TAG_BYTES;

/// Maximum plaintext byte length of a single lazy blob (`64 MiB`).
pub const MAX_BLOB_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum chunk count for a [`MAX_BLOB_BYTES`] blob (`4,101` chunks).
pub const MAX_BLOB_CHUNKS: u64 = 4_101;

/// Maximum Merkle proof overhead in bytes for a single-chunk Bao range.
pub const MAX_BAO_PROOF_BYTES: usize = 4 * 1024;

/// Maximum canonical CBOR byte length of a `BlobPointer`.
pub const MAX_BLOB_POINTER_BYTES: usize = 512;

/// Maximum canonical CBOR byte length of a `HistoryBundle` (`16 MiB`).
pub const MAX_HISTORY_BUNDLE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of records per `HistoryBundle` page.
pub const MAX_HISTORY_RECORDS: usize = 10_000;

/// Maximum concurrent active blob pulls per handle.
pub const MAX_CONCURRENT_PULLS: usize = 8;

/// Maximum canonical CBOR byte length of a serialized pull checkpoint (`64 KiB`).
pub const MAX_CHECKPOINT_BYTES: usize = 64 * 1024;

/// Maximum canonical CBOR byte length of a `BackfillRequest` (`2 KiB`).
pub const MAX_BACKFILL_REQUEST_BYTES: usize = 2 * 1024;

/// Maximum canonical CBOR byte length of a `HistoryOffer` (`4 KiB`).
pub const MAX_HISTORY_OFFER_BYTES: usize = 4 * 1024;

/// Maximum number of chunks requested in a single Bao range pull.
pub const MAX_RANGE_CHUNKS: u64 = 64;

/// Maximum number of seen backfill request IDs retained for replay protection.
pub const MAX_SEEN_REQUESTS: usize = 10_000;

/// Maximum TTL accepted on a `BackfillRequest` (`1` hour) to bound replay-cache retention.
pub const MAX_BACKFILL_REQUEST_TTL_SECS: u64 = 3_600;

/// Maximum serialized byte length of a standard relay mailbox frame (`256 KiB`).
pub const MAX_STD_FRAME_BYTES: usize = MAX_WIRE_FRAME_BYTES;

/// Maximum canonical CBOR byte length of a `ContactCard` (`768` bytes).
pub const MAX_CONTACT_CARD_BYTES: usize = 768;

/// Maximum number of relay hints carried in a `ContactCard`.
pub const MAX_RELAY_HINTS: usize = 4;

/// Maximum UTF-8 byte length of a `ContactCard` display hint.
pub const MAX_DISPLAY_HINT_BYTES: usize = 64;

/// Maximum number of parked `KeyPackage`s per device mailbox on a relay.
pub const MAX_KEY_PACKAGES_PER_DEVICE: usize = 16;

/// Maximum byte length of a single serialized MLS `KeyPackage`.
pub const MAX_KEY_PACKAGE_BYTES: usize = 4 * 1024;

/// Maximum number of active capability tokens registered per mailbox.
pub const MAX_TOKENS_PER_MAILBOX: usize = 64;

/// Maximum number of buffered frames per relay mailbox.
pub const MAX_MAILBOX_FRAMES: usize = 1_000;

/// Maximum total buffered frame bytes per relay mailbox (`16 MiB`).
pub const MAX_MAILBOX_BYTES: usize = 16 * 1024 * 1024;

/// Maximum total mailboxes hosted by a single relay instance.
pub const MAX_TOTAL_MAILBOXES: usize = 10_000;

/// Maximum total buffered bytes across all mailboxes on a relay (`256 MiB`).
pub const MAX_TOTAL_RELAY_BYTES: usize = 256 * 1024 * 1024;

/// Maximum concurrent active WebSocket connections on a relay.
pub const MAX_ACTIVE_WS_CONNECTIONS: usize = 1_024;

/// Maximum queued live frames per WebSocket subscriber before disconnecting slow consumers.
pub const MAX_WS_OUTBOUND_QUEUE: usize = 64;

/// Maximum queued outbound bytes per WebSocket subscriber (`4 MiB`).
pub const MAX_WS_OUTBOUND_BYTES: usize = 4 * 1024 * 1024;

/// Maximum byte length of a single Bao range HTTP response.
pub const MAX_RANGE_RESPONSE_BYTES: usize = (MAX_RANGE_CHUNKS as usize) * CIPHERTEXT_CHUNK_BYTES
    + ((MAX_RANGE_CHUNKS as usize) - 1) * 64
    + MAX_BAO_PROOF_BYTES;

/// Maximum total encrypted blob bytes cached on a relay (`256 MiB`).
pub const MAX_BLOBS_BYTES: usize = 256 * 1024 * 1024;

/// Maximum encrypted blob bytes cached per device on a relay (`32 MiB`).
pub const MAX_PER_DEVICE_BLOBS_BYTES: usize = 32 * 1024 * 1024;

/// Maximum byte length of a single blob upload to a relay (`64 MiB`).
pub const MAX_SINGLE_BLOB_BYTES: usize = 64 * 1024 * 1024;

/// Relay authentication challenge TTL in seconds.
pub const CHALLENGE_TTL_SECS: u64 = 30;

/// Maximum pending authentication challenges per source IP address.
pub const MAX_PENDING_CHALLENGES_PER_IP: usize = 32;

/// Maximum tolerated clock skew in seconds for relay challenge verification.
pub const MAX_CLOCK_SKEW_SECS: u64 = 60;

/// Default relay mailbox frame retention TTL (`7` days).
pub const DEFAULT_MAILBOX_TTL_SECS: u64 = 7 * 24 * 3600;

/// Default relay blob retention TTL (`7` days).
pub const DEFAULT_BLOB_TTL_SECS: u64 = 7 * 24 * 3600;

/// Maximum `frame_id` deduplication entries retained per mailbox.
pub const MAX_DEDUP_ENTRIES_PER_MAILBOX: usize = 2_000;

/// Default WebSocket handshake timeout in milliseconds.
pub const DEFAULT_WS_HANDSHAKE_TIMEOUT_MS: u64 = 5_000;

/// Default WebSocket send deadline in milliseconds.
pub const DEFAULT_WS_SEND_TIMEOUT_MS: u64 = 5_000;

/// Maximum canonical CBOR byte length of an `AuthProof`.
pub const MAX_AUTH_WIRE_BYTES: usize = 1_024;

/// Maximum canonical CBOR byte length of a WebSocket control message.
pub const MAX_WS_CONTROL_BYTES: usize = 8 * 1024;

/// Maximum byte length of a relay HTTP JSON control request.
pub const MAX_HTTP_JSON_BYTES: usize = 4 * 1024;

/// Default maximum disk cache size for [`crate::storage::FsChunkStore`].
pub const DEFAULT_MAX_BLOB_CACHE_BYTES: usize = 256 * 1024 * 1024;

/// Maximum serialized byte length of a standard [`crate::handle::WireFrame`].
pub const MAX_WIRE_FRAME_BYTES: usize = 256 * 1024;

/// Maximum serialized byte length of an MLS `Welcome` frame.
pub const MAX_WELCOME_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Maximum total MLS leaf nodes permitted in a single group.
pub const MAX_GROUP_LEAVES: usize = 1_536;

/// Maximum active device leaves permitted per persona in a single group.
pub const MAX_DEVICES_PER_PERSONA: usize = 8;

/// Maximum number of epochs retained for fast-path fork rollback.
pub const MAX_FORK_ROLLBACK_EPOCHS: usize = MAX_FORK_SNAPSHOTS;

/// Maximum number of message IDs requested or replayed in one sync batch.
pub const MAX_SYNC_BATCH_MESSAGES: usize = 64;

/// Maximum number of verbatim MLS ciphertext frames retained in [`crate::dag::CiphertextCache`].
pub const MAX_CIPHERTEXT_CACHE_ENTRIES: usize = 4_096;

/// OpenMLS `max_past_epochs` setting for out-of-order epoch decryption.
pub const OPENMLS_MAX_PAST_EPOCHS: usize = 8;

/// OpenMLS sender ratchet out-of-order tolerance.
pub const OPENMLS_OUT_OF_ORDER_TOLERANCE: u32 = 32;

/// OpenMLS sender ratchet maximum forward distance.
pub const OPENMLS_MAX_FORWARD_DISTANCE: u32 = 1_000;

/// Maximum encrypted `.meshbak` backup archive size (`32 MiB`).
pub const MAX_BACKUP_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of [`crate::qol::ContactProfile`] entries stored in a [`crate::qol::ContactBook`].
pub const MAX_CONTACTS: usize = 4_096;

/// Maximum UTF-8 byte length of a contact display name, nickname, tag, or custom field key/value.
pub const MAX_CONTACT_TEXT_BYTES: usize = 512;

/// Maximum UTF-8 byte length of contact notes.
pub const MAX_CONTACT_NOTES_BYTES: usize = 4_096;

/// Maximum number of tags per contact profile.
pub const MAX_CONTACT_TAGS: usize = 32;

/// Maximum number of custom key-value fields per contact profile.
pub const MAX_CONTACT_CUSTOM_FIELDS: usize = 32;

/// Maximum UTF-8 byte length of an unsent per-group message draft.
pub const MAX_DRAFT_BYTES: usize = 16 * 1024;

/// Maximum UTF-8 byte length of a reaction emoji token.
pub const MAX_CHAT_REACTION_BYTES: usize = 32;

/// Maximum byte length accepted when importing `.vcf` or `.csv` contact files (`8 MiB`).
pub const MAX_IMPORT_FILE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum number of parked future-epoch frames retained per group.
pub const MAX_PARKED_FUTURE_FRAMES: usize = 32;

/// Maximum total byte length of parked future-epoch frames retained per group (`1 MiB`).
pub const MAX_PARKED_FUTURE_BYTES: usize = 1024 * 1024;

/// Maximum epoch delta ahead of current group epoch accepted for parking future-epoch frames.
pub const MAX_PARKED_EPOCH_AHEAD: u64 = 16;

/// Errors returned by chunk math and blob size limit helpers.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum LimitsError {
    /// Blob plaintext size exceeds [`MAX_BLOB_BYTES`].
    #[error("blob plaintext size {0} exceeds MAX_BLOB_BYTES ({MAX_BLOB_BYTES})")]
    BlobTooLarge(u64),
    /// Computed chunk count exceeds [`MAX_BLOB_CHUNKS`].
    #[error("chunk count {0} exceeds MAX_BLOB_CHUNKS ({MAX_BLOB_CHUNKS})")]
    TooManyChunks(u64),
}

/// Number of chunks for a blob of `plaintext_bytes`.
///
/// A `0`-byte blob produces `1` empty authenticated chunk (`16` ciphertext bytes).
pub fn total_chunks(plaintext_bytes: u64) -> Result<u64, LimitsError> {
    if plaintext_bytes > MAX_BLOB_BYTES {
        return Err(LimitsError::BlobTooLarge(plaintext_bytes));
    }
    let chunks = if plaintext_bytes == 0 {
        1
    } else {
        plaintext_bytes.div_ceil(PLAINTEXT_CHUNK_BYTES as u64)
    };
    if chunks > MAX_BLOB_CHUNKS {
        return Err(LimitsError::TooManyChunks(chunks));
    }
    Ok(chunks)
}

/// Exact expected ciphertext byte length for a blob of `plaintext_bytes`.
pub fn expected_ciphertext_len(plaintext_bytes: u64) -> Result<u64, LimitsError> {
    let chunks = total_chunks(plaintext_bytes)?;
    Ok(plaintext_bytes + chunks * (AEAD_TAG_BYTES as u64))
}
