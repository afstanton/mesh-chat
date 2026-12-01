//! Encrypted ACID storage vault, `OpenMlsProvider`, and crash-safe chunk cache.

pub mod chunks;
pub mod crypto;
pub mod mls;
pub mod vault;

pub use chunks::{EvictedBlobs, FsChunkStore};
pub use crypto::{
    Argon2Params, MAX_PASSPHRASE_LEN, MIN_PASSPHRASE_LEN, MasterKey, VaultKeys,
    WRAPPED_KEY_VERSION, WRAPPED_MASTER_KEY_BYTES, unwrap_master_key, wrap_master_key,
};
pub use mls::EncryptedOpenMlsProvider;
#[cfg(any(test, feature = "test-support"))]
pub use vault::CommitFault;
pub use vault::{
    AnchorProvider, BaoHashPair, CommitReceipt, EncryptedRedbStorage, MemoryAnchor, StorageError,
    TrackedGroupHandle, TxGuard,
};
