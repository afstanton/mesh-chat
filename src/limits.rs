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

/// Default maximum disk cache size for [`crate::storage::FsChunkStore`].
pub const DEFAULT_MAX_BLOB_CACHE_BYTES: usize = 256 * 1024 * 1024;
