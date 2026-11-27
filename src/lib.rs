//! `mesh-chat`: Offline-first causal messaging, group authorization, and encrypted storage.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
#[cfg(feature = "blobs")]
pub mod blobs;
pub mod cbor;
pub mod dag;
pub mod envelope;
pub mod fork;
pub mod handle;
pub mod limits;
pub mod qol;
pub mod storage;
#[cfg(feature = "transport-protocol")]
pub mod transport;

pub use auth::{
    AuthError, CertifiedRoster, DEVICE_AUTH_DOMAIN, DEVICE_REVOKE_DOMAIN, DeviceAuthorization,
    DeviceRevocation, MeshIdentityRoster, RevocationRegistry, StaticRoster,
};
#[cfg(feature = "blobs")]
pub use blobs::{
    BAO_BLOCK_SIZE, BackfillError, BackfillExporter, BackfillRequest, BlobEncoder, BlobError,
    BlobKey, BlobPointer, BlobPuller, ChunkSource, ChunkStore, EncodedBlob, GroupAdmissionProvider,
    HandleAdmissionProvider, HistoryBackfillApplied, HistoryBundle, HistoryOffer,
    InMemoryAdmissionProvider, InMemoryChunkSource, PendingBackfillRequest, PullManager,
    SparseMemoryStore, VaultChunkStore, VerifiedBaoParents, chunk_aad, chunk_nonce,
    expected_chunk_ciphertext_len, import_history_bundle, verify_bao_range,
    verify_bao_range_with_parents,
};
pub use cbor::{CborError, from_det_slice, to_det_vec};
pub use dag::{
    CausalHistory, CiphertextCache, DagError, HistoryBackfillSummary, RecordProvenance,
    StoredEnvelope, VerifiedLiveEnvelope,
};
pub use envelope::{
    APP_ARTIFACT_DOMAIN, AppArtifact, Channel, ENVELOPE_DOMAIN, ENVELOPE_VERSION, Envelope,
    EnvelopeError, MSG_ID_DOMAIN, SyncControl, compute_msg_id,
};
pub use fork::{
    CommitChoice, EpochRollbackSnapshot, ForkComparison, ForkSnapshotRing, commit_sort_key,
    compare_frontier_heads, select_winning_commit,
};
pub use handle::{
    CHAT_CIPHERSUITE, ChatDevice, ChatEvent, ChatGroupHandle, ControlMessage, HandleError,
    SyncReplyWire, WireFrame,
};
pub use limits::*;
pub use qol::{
    BACKUP_SCHEMA_VERSION, BackupArchive, BackupGroupMetadata, ChatContent, ContactBook,
    ContactProfile, MuteSetting, NotificationPrefs, PresenceControl, QolError, RecoveryKey,
    RetentionPolicy, SafetyNumber, TrustLevel, clear_draft, export_backup, export_csv,
    export_vcard, import_csv, import_vcard, load_draft, prune_expired_envelopes, restore_backup,
    save_draft, search_messages,
};
#[cfg(any(test, feature = "test-support"))]
pub use storage::CommitFault;
pub use storage::{
    AnchorProvider, BaoHashPair, CommitReceipt, EncryptedOpenMlsProvider, EncryptedRedbStorage,
    EvictedBlobs, FsChunkStore, MasterKey, MemoryAnchor, StorageError, TrackedGroupHandle, TxGuard,
    VaultKeys,
};
#[cfg(feature = "transport-protocol")]
pub use transport::{
    AuthProof, ChallengeResponse, ClaimKeyPackageReq, ClaimKeyPackageResp, ContactCard,
    EnqueuedResp, FrameKind, OUTBOX_ROUTES_META_KEY, OutboxDeliveryState, OutboxDestination,
    OutboxFrameClass, OutboxObligation, OutboxTracker, PendingOutboxDestination, PostFrameReq,
    ProtocolError, RELAY_CURSOR_META_PREFIX, RegisterTokenReq, RelayCursor, RevokeTokenReq,
    TokenKind, UploadKeyPackagesReq, WsClientMsg, WsServerMsg, from_hex_32, mailbox_id,
    relay_cursor_meta_key, to_hex, token_hash, verify_claimed_key_package,
};
#[cfg(feature = "transport-client")]
pub use transport::{
    ChatTransportDriver, ClientError, PendingDispatch, RelayClient, WsFrameOutcome,
    WsMailboxSession,
};
