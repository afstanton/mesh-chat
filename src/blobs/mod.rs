//! Chunked encrypted lazy blobs (`bao-tree` + ChaCha20Poly1305) and HPKE history backfill.

pub mod backfill;
pub mod puller;

pub use backfill::{
    BACKFILL_EXPORTER_META_KEY, BackfillError, BackfillExporter, BackfillRequest,
    GroupAdmissionProvider, HandleAdmissionProvider, HistoryBackfillApplied, HistoryBundle,
    HistoryOffer, InMemoryAdmissionProvider, PendingBackfillRequest, import_history_bundle,
};
pub use puller::{
    BAO_BLOCK_SIZE, BlobEncoder, BlobError, BlobKey, BlobPointer, BlobPuller, ChunkSource,
    ChunkStore, EncodedBlob, InMemoryChunkSource, PullManager, SparseMemoryStore, VaultChunkStore,
    VerifiedBaoParents, chunk_aad, chunk_nonce, expected_chunk_ciphertext_len,
    serve_range_from_file, verify_bao_range, verify_bao_range_with_parents,
};
