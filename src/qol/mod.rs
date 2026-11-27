//! Phase 2 Quality-of-Life (QoL) primitives: `RecoveryKey` & `.meshbak` encrypted backups,
//! `ContactProfile` & `ContactBook` (`.vcf` / `.csv`), rich `ChatContent`, `SafetyNumber`,
//! `NotificationPrefs`, `PresenceControl`, drafts, retention pruning, and local search.

use thiserror::Error;

use crate::cbor::CborError;
use crate::storage::StorageError;

pub mod backup;
pub mod contacts;
pub mod messaging;

pub use backup::{
    BACKUP_SCHEMA_VERSION, BackupArchive, BackupGroupMetadata, RecoveryKey, export_backup,
    restore_backup,
};
pub use contacts::{
    ContactBook, ContactProfile, TrustLevel, export_csv, export_vcard, import_csv, import_vcard,
};
pub use messaging::{
    ChatContent, MuteSetting, NotificationPrefs, PresenceControl, RetentionPolicy, SafetyNumber,
    clear_draft, load_draft, prune_expired_envelopes, save_draft, search_messages,
};

/// Errors returned by `mesh-chat` QoL operations.
#[derive(Debug, Error)]
pub enum QolError {
    /// Deterministic CBOR encoding or decoding failed.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),
    /// Encrypted storage operation failed.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    /// Recovery key formatting or checksum verification failed.
    #[error("invalid recovery key: {0}")]
    InvalidRecoveryKey(String),
    /// Backup archive header, version, or AEAD authentication failed.
    #[error("invalid backup archive: {0}")]
    InvalidBackup(String),
    /// Backup archive exceeded [`crate::limits::MAX_BACKUP_BYTES`].
    #[error("backup size {actual} exceeds MAX_BACKUP_BYTES ({max})")]
    BackupTooLarge {
        /// Actual archive byte length.
        actual: usize,
        /// Maximum permitted archive byte length.
        max: usize,
    },
    /// Contact profile or address-book capacity validation failed.
    #[error("invalid contact: {0}")]
    InvalidContact(String),
    /// `.vcf` or `.csv` import parsing or size validation failed.
    #[error("contact import error: {0}")]
    ImportError(String),
    /// Message draft, chat content, or presence control exceeded limits or was invalid.
    #[error("invalid messaging QoL payload: {0}")]
    InvalidContent(String),
}
