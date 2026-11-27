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

/// Maximum number of epoch fork snapshots retained in [`crate::fork::ForkSnapshotRing`].
pub const MAX_FORK_SNAPSHOTS: usize = 8;

/// Maximum number of records included in a single [`crate::envelope::SyncControl::ReplayBatch`].
pub const MAX_REPLAY_BATCH_RECORDS: usize = 256;

/// Maximum byte length of an unhashed storage key (except composite message keys).
pub const MAX_STORAGE_KEY_BYTES: usize = 1_024;

/// Maximum byte length of a single encrypted storage value.
pub const MAX_STORAGE_VALUE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of staged operations in a single storage transaction.
pub const MAX_TX_OPS: usize = 4_096;

/// Maximum total staged value bytes in a single storage transaction.
pub const MAX_TX_BYTES: usize = 8 * 1024 * 1024;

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
