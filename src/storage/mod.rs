//! Encrypted ACID storage vault, `OpenMlsProvider`, and crash-safe chunk cache.

pub mod chunks;
pub mod crypto;
pub mod mls;
pub mod vault;

pub use chunks::{EvictedBlobs, FsChunkStore};
pub use crypto::{MasterKey, VaultKeys};
pub use mls::EncryptedOpenMlsProvider;
#[cfg(any(test, feature = "test-support"))]
pub use vault::CommitFault;
pub use vault::{
    AnchorProvider, BaoHashPair, CommitReceipt, EncryptedRedbStorage, MemoryAnchor, StorageError,
    TrackedGroupHandle, TxGuard,
};
