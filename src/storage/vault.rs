//! Encrypted ACID `redb` vault with thread-scoped staged transactions, persist-before-send
//! outbox, stale-handle invalidation, HMAC key tags, authenticated `commit_seq`, and
//! optional `AnchorProvider`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, RwLock, TryLockError};
use std::thread::ThreadId;

use rand::RngCore;
use rand::rngs::OsRng;
use redb::{
    CompactionMode, Database, DatabaseError, ReadableDatabase, ReadableTable, TableDefinition,
    TableError,
};
use thiserror::Error;
use zeroize::Zeroize;

use crate::limits::{
    MAX_CHUNK_FILE_BYTES, MAX_MLS_VALUE_BYTES, MAX_STORAGE_KEY_BYTES, MAX_STORAGE_VALUE_BYTES,
    MAX_TX_BYTES, MAX_TX_OPS, SCHEMA_VERSION,
};
use crate::storage::crypto::{
    MasterKey, VaultKeys, canary_aad, commit_seq_aad, decrypt_aead, encrypt_aead, hmac_key_tag,
    outbox_seq_aad, record_aad,
};

const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const MLS_KV_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("mls_kv");
const APP_GROUP_META_TABLE: TableDefinition<&[u8; 32], &[u8]> =
    TableDefinition::new("app_group_meta");
const APP_MESSAGES_TABLE: TableDefinition<&[u8; 48], &[u8]> = TableDefinition::new("app_messages");
const APP_CHECKPOINTS_TABLE: TableDefinition<&[u8; 32], &[u8]> =
    TableDefinition::new("app_checkpoints");
const OUTBOX_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("outbox");
const GROUP_SNAPSHOTS_TABLE: TableDefinition<&[u8; 32], &[u8]> =
    TableDefinition::new("group_snapshots");
const BAO_PARENTS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("bao_parents");

/// Table identifier for encrypted OpenMLS key-value entries.
pub const TABLE_MLS_KV: u8 = 1;
/// Table identifier for encrypted group metadata entries.
pub const TABLE_APP_GROUP_META: u8 = 2;
/// Table identifier for encrypted paginated application messages.
pub const TABLE_APP_MESSAGES: u8 = 3;
/// Table identifier for encrypted blob download checkpoints.
pub const TABLE_APP_CHECKPOINTS: u8 = 4;
/// Table identifier for encrypted persist-before-send outbox frames.
pub const TABLE_OUTBOX: u8 = 5;
/// Table identifier for encrypted group snapshot blobs.
pub const TABLE_GROUP_SNAPSHOTS: u8 = 6;
/// Table identifier for encrypted Bao parent hash pairs.
pub const TABLE_BAO_PARENTS: u8 = 7;

const META_SCHEMA_VERSION: &str = "schema_version";
const META_DB_SALT: &str = "db_salt";
const META_CANARY: &str = "canary";
const META_COMMIT_SEQ: &str = "commit_seq";
const META_OUTBOX_NEXT_SEQ: &str = "outbox_next_seq";
const CANARY_PLAINTEXT: &[u8] = b"mesh/chat/storage/canary-ok/v1";

/// Errors returned by [`EncryptedRedbStorage`] and [`crate::storage::FsChunkStore`].
#[derive(Debug, Error)]
pub enum StorageError {
    /// Underlying filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Underlying `redb` database failure.
    #[error("redb error: {0}")]
    Redb(String),
    /// Database file is already open in another process.
    #[error("database is already open in another process")]
    DatabaseLocked,
    /// Supplied [`MasterKey`] failed canary decryption.
    #[error("wrong master key")]
    WrongMasterKey,
    /// On-disk schema version is unsupported.
    #[error("unsupported schema version: {0}")]
    UnsupportedSchema(u32),
    /// Database `commit_seq` is behind the external [`AnchorProvider`].
    #[error("rollback detected: db commit_seq {db_seq} < anchor {anchor_seq}")]
    RollbackDetected {
        /// Sequence number stored in the database.
        db_seq: u64,
        /// Sequence number recorded by the external anchor.
        anchor_seq: u64,
    },
    /// AEAD authentication failed or database header is corrupted.
    #[error("AEAD authentication failed (tampered or swapped record)")]
    AuthFailed,
    /// Mutating storage call attempted without an active [`TxGuard`].
    #[error("no active transaction (call begin_tx first)")]
    NoActiveTransaction,
    /// Another transaction is already active on this storage instance.
    #[error("transaction already active")]
    TxAlreadyActive,
    /// Active transaction belongs to a different thread.
    #[error("active transaction belongs to another thread")]
    TxOwnedByOtherThread,
    /// Group handle was bound to an earlier transaction generation after rollback/failure.
    #[error("stale group handle after rollback or failed commit; reload from storage")]
    StaleGroupHandle,
    /// Storage handle was poisoned after an ambiguous commit; reopen to reconcile.
    #[error("storage handle poisoned after ambiguous commit; reopen and reconcile")]
    Poisoned,
    /// Commit outcome is ambiguous (database commit may have succeeded while anchor/post-commit failed).
    #[error("ambiguous commit at seq {commit_seq}: {reason}; reopen and reconcile outbox")]
    CommitAmbiguous {
        /// Target commit sequence number.
        commit_seq: u64,
        /// Underlying failure reason.
        reason: String,
    },
    /// Chunk write failed after evicting one or more blobs; caller must still reconcile evicted hashes.
    #[error("chunk write failed after evicting {} blob(s): {source}", evicted.len())]
    ChunkWriteFailed {
        /// Blob hashes already deleted from the disk cache before the write failed.
        evicted: Vec<[u8; 32]>,
        /// Underlying storage error.
        source: Box<StorageError>,
    },
    /// Storage key exceeded [`MAX_STORAGE_KEY_BYTES`].
    #[error("storage key exceeds {MAX_STORAGE_KEY_BYTES} bytes: {0}")]
    KeyTooLarge(usize),
    /// Passphrase key-wrapping or unwrapping failed validation.
    #[error("invalid wrapped key or passphrase: {0}")]
    InvalidKeyWrap(String),
    /// Storage value exceeded [`MAX_STORAGE_VALUE_BYTES`].
    #[error("storage value exceeds {MAX_STORAGE_VALUE_BYTES} bytes: {0}")]
    ValueTooLarge(usize),
    /// Staged transaction exceeded [`MAX_TX_OPS`].
    #[error("transaction exceeds MAX_TX_OPS ({MAX_TX_OPS})")]
    TxOpsLimitExceeded,
    /// Staged transaction exceeded [`MAX_TX_BYTES`].
    #[error("transaction exceeds MAX_TX_BYTES ({MAX_TX_BYTES})")]
    TxBytesLimitExceeded,
    /// JSON/CBOR serialization or deserialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),
    /// Ciphertext chunk exceeded [`MAX_CHUNK_FILE_BYTES`].
    #[error("chunk exceeds {MAX_CHUNK_FILE_BYTES} bytes: {0}")]
    ChunkTooLarge(usize),
    /// Disk chunk cache quota exceeded with all remaining blobs protected/pinned.
    #[error("blob cache quota exceeded")]
    CacheQuotaExceeded,
    /// Host-supplied [`AnchorProvider`] error.
    #[error("anchor error: {0}")]
    Anchor(String),
}

/// Optional host-supplied monotonic anchor (e.g. hardware/keychain counter) for rollback detection.
pub trait AnchorProvider {
    /// Read the last persisted monotonic commit sequence.
    fn read_commit_seq(&self) -> Result<u64, StorageError>;
    /// Advance the persisted monotonic commit sequence to at least `new_seq`.
    fn advance_commit_seq(&self, new_seq: u64) -> Result<(), StorageError>;
}

/// In-memory [`AnchorProvider`] suitable for tests and non-persistent hosts.
#[derive(Debug, Default)]
pub struct MemoryAnchor {
    seq: AtomicU64,
}

impl MemoryAnchor {
    /// Create a [`MemoryAnchor`] initialized to `initial`.
    pub fn new(initial: u64) -> Self {
        Self {
            seq: AtomicU64::new(initial),
        }
    }
}

impl AnchorProvider for MemoryAnchor {
    fn read_commit_seq(&self) -> Result<u64, StorageError> {
        Ok(self.seq.load(Ordering::SeqCst))
    }

    fn advance_commit_seq(&self, new_seq: u64) -> Result<(), StorageError> {
        let mut cur = self.seq.load(Ordering::SeqCst);
        while new_seq > cur {
            match self
                .seq
                .compare_exchange(cur, new_seq, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        Ok(())
    }
}

/// Pair of 32-byte Bao subtree hashes `(left, right)`.
pub type BaoHashPair = ([u8; 32], [u8; 32]);

/// Fault-injection modes for testing crash/commit failure handling.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitFault {
    /// Fail before `redb` commits the write transaction.
    BeforeCommit,
    /// Fail after `redb` commits, poisoning the handle as ambiguous.
    AmbiguousCommit,
}

/// Receipt returned after a successful [`TxGuard::commit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitReceipt {
    /// Authenticated monotonic commit sequence after this transaction.
    pub commit_seq: u64,
    /// Outbox `(seq, frame)` entries durably committed in this transaction.
    pub released_outbox: Vec<(u64, Vec<u8>)>,
}

/// Tracks the storage `tx_generation` at which an in-memory group handle was loaded or committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedGroupHandle {
    /// Group identifier bound to this handle.
    pub group_id: Vec<u8>,
    /// Storage transaction generation observed when this handle was bound.
    pub bound_generation: u64,
}

struct StagedOverlay {
    owner: ThreadId,
    ops: BTreeMap<(u8, Vec<u8>), Option<Vec<u8>>>,
    staged_bytes: usize,
}

impl Drop for StagedOverlay {
    fn drop(&mut self) {
        self.clear_zeroize();
    }
}

impl StagedOverlay {
    fn new(owner: ThreadId) -> Self {
        Self {
            owner,
            ops: BTreeMap::new(),
            staged_bytes: 0,
        }
    }

    fn clear_zeroize(&mut self) {
        for ((_, mut k), v) in std::mem::take(&mut self.ops) {
            k.zeroize();
            if let Some(mut bytes) = v {
                bytes.zeroize();
            }
        }
        self.staged_bytes = 0;
    }

    fn stage_put(
        &mut self,
        table_id: u8,
        raw_key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<(), StorageError> {
        if raw_key.len() > MAX_STORAGE_KEY_BYTES && table_id != TABLE_APP_MESSAGES {
            return Err(StorageError::KeyTooLarge(raw_key.len()));
        }
        let max_val = if table_id == TABLE_MLS_KV {
            MAX_MLS_VALUE_BYTES
        } else {
            MAX_STORAGE_VALUE_BYTES
        };
        if value.len() > max_val {
            return Err(StorageError::ValueTooLarge(value.len()));
        }
        let k = (table_id, raw_key);
        let prev_len = self
            .ops
            .get(&k)
            .and_then(|opt| opt.as_ref().map(Vec::len))
            .unwrap_or(0);
        let is_new_op = !self.ops.contains_key(&k);
        if is_new_op && self.ops.len() >= MAX_TX_OPS {
            return Err(StorageError::TxOpsLimitExceeded);
        }
        let next_bytes = self
            .staged_bytes
            .saturating_sub(prev_len)
            .checked_add(value.len())
            .ok_or(StorageError::TxBytesLimitExceeded)?;
        if next_bytes > MAX_TX_BYTES {
            return Err(StorageError::TxBytesLimitExceeded);
        }
        if let Some(Some(mut old)) = self.ops.insert(k, Some(value)) {
            old.zeroize();
        }
        self.staged_bytes = next_bytes;
        Ok(())
    }

    fn stage_delete(&mut self, table_id: u8, raw_key: Vec<u8>) -> Result<(), StorageError> {
        if raw_key.len() > MAX_STORAGE_KEY_BYTES && table_id != TABLE_APP_MESSAGES {
            return Err(StorageError::KeyTooLarge(raw_key.len()));
        }
        let k = (table_id, raw_key);
        let prev_len = self
            .ops
            .get(&k)
            .and_then(|opt| opt.as_ref().map(Vec::len))
            .unwrap_or(0);
        if !self.ops.contains_key(&k) && self.ops.len() >= MAX_TX_OPS {
            return Err(StorageError::TxOpsLimitExceeded);
        }
        if let Some(Some(mut old)) = self.ops.insert(k, None) {
            old.zeroize();
        }
        self.staged_bytes = self.staged_bytes.saturating_sub(prev_len);
        Ok(())
    }

    fn take_released_outbox(&mut self) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        for ((table_id, raw_key), val_opt) in &self.ops {
            if *table_id == TABLE_OUTBOX
                && let Some(frame) = val_opt
                && let Ok(seq_arr) = raw_key.as_slice().try_into()
            {
                out.push((u64::from_be_bytes(seq_arr), frame.clone()));
            }
        }
        out.sort_by_key(|(seq, _)| *seq);
        out
    }
}

/// Encrypted ACID `redb` vault backing OpenMLS state, application messages, checkpoints, and outbox.
pub struct EncryptedRedbStorage {
    db: Database,
    db_salt: [u8; 32],
    keys: VaultKeys,
    anchor: Option<Box<dyn AnchorProvider + Send + Sync>>,
    tx_lock: Mutex<()>,
    commit_gate: RwLock<()>,
    overlay: Mutex<Option<StagedOverlay>>,
    tx_generation: AtomicU64,
    next_outbox_seq: AtomicU64,
    poisoned: AtomicBool,
}

fn any_data_table_exists(read_tx: &redb::ReadTransaction) -> Result<bool, StorageError> {
    let checks = [
        read_tx.open_table(MLS_KV_TABLE).map(|_| ()),
        read_tx.open_table(APP_GROUP_META_TABLE).map(|_| ()),
        read_tx.open_table(APP_MESSAGES_TABLE).map(|_| ()),
        read_tx.open_table(APP_CHECKPOINTS_TABLE).map(|_| ()),
        read_tx.open_table(OUTBOX_TABLE).map(|_| ()),
        read_tx.open_table(GROUP_SNAPSHOTS_TABLE).map(|_| ()),
        read_tx.open_table(BAO_PARENTS_TABLE).map(|_| ()),
    ];
    for res in checks {
        match res {
            Ok(()) => return Ok(true),
            Err(TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(StorageError::Redb(e.to_string())),
        }
    }
    Ok(false)
}

impl EncryptedRedbStorage {
    /// Open or initialize an encrypted vault at `path` using `master_key` and optional `anchor`.
    ///
    /// Fails closed if `meta` is missing on a database that already contains data tables, if
    /// `master_key` fails canary verification, or if `commit_seq` regressed behind `anchor`.
    pub fn open(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
        anchor: Option<Box<dyn AnchorProvider + Send + Sync>>,
    ) -> Result<Self, StorageError> {
        let db = match Database::create(path.as_ref()) {
            Ok(db) => db,
            Err(DatabaseError::DatabaseAlreadyOpen) => return Err(StorageError::DatabaseLocked),
            Err(e) => return Err(StorageError::Redb(e.to_string())),
        };
        Self::open_db(db, master_key, anchor, true)
    }

    /// Open an already-initialized encrypted vault at `path` without creating a new file or header.
    ///
    /// Fails closed if `path` does not exist, if `meta` is missing, if `master_key` fails canary
    /// verification, or if `commit_seq` regressed behind `anchor`.
    pub fn open_existing(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
        anchor: Option<Box<dyn AnchorProvider + Send + Sync>>,
    ) -> Result<Self, StorageError> {
        let db = match Database::open(path.as_ref()) {
            Ok(db) => db,
            Err(DatabaseError::DatabaseAlreadyOpen) => return Err(StorageError::DatabaseLocked),
            Err(DatabaseError::Storage(redb::StorageError::Io(e))) => {
                return Err(StorageError::Io(e));
            }
            Err(e) => return Err(StorageError::Redb(e.to_string())),
        };
        Self::open_db(db, master_key, anchor, false)
    }

    fn open_db(
        db: Database,
        master_key: &MasterKey,
        anchor: Option<Box<dyn AnchorProvider + Send + Sync>>,
        allow_init: bool,
    ) -> Result<Self, StorageError> {
        let (db_salt, keys, next_outbox_seq) = {
            let read_tx = db
                .begin_read()
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let meta_opt = match read_tx.open_table(META_TABLE) {
                Ok(t) => Some(t),
                Err(TableError::TableDoesNotExist(_)) => None,
                Err(e) => return Err(StorageError::Redb(e.to_string())),
            };

            match meta_opt {
                None => {
                    if !allow_init || any_data_table_exists(&read_tx)? {
                        return Err(StorageError::AuthFailed);
                    }
                    drop(read_tx);
                    if let Some(a) = &anchor {
                        let anchor_seq = a.read_commit_seq()?;
                        if anchor_seq > 0 {
                            return Err(StorageError::RollbackDetected {
                                db_seq: 0,
                                anchor_seq,
                            });
                        }
                    }

                    let mut db_salt = [0u8; 32];
                    OsRng.fill_bytes(&mut db_salt);
                    let keys = VaultKeys::derive(master_key, &db_salt);
                    let canary_ct =
                        encrypt_aead(&keys.k_header, &canary_aad(&db_salt), CANARY_PLAINTEXT)
                            .map_err(|_| StorageError::AuthFailed)?;
                    let seq_ct = encrypt_aead(
                        &keys.k_header,
                        &commit_seq_aad(&db_salt),
                        &0u64.to_be_bytes(),
                    )
                    .map_err(|_| StorageError::AuthFailed)?;
                    let outbox_seq_ct = encrypt_aead(
                        &keys.k_header,
                        &outbox_seq_aad(&db_salt),
                        &1u64.to_be_bytes(),
                    )
                    .map_err(|_| StorageError::AuthFailed)?;

                    let write_tx = db
                        .begin_write()
                        .map_err(|e| StorageError::Redb(e.to_string()))?;
                    {
                        let mut meta = write_tx
                            .open_table(META_TABLE)
                            .map_err(|e| StorageError::Redb(e.to_string()))?;
                        meta.insert(META_SCHEMA_VERSION, &SCHEMA_VERSION.to_be_bytes()[..])
                            .map_err(|e| StorageError::Redb(e.to_string()))?;
                        meta.insert(META_DB_SALT, &db_salt[..])
                            .map_err(|e| StorageError::Redb(e.to_string()))?;
                        meta.insert(META_CANARY, canary_ct.as_slice())
                            .map_err(|e| StorageError::Redb(e.to_string()))?;
                        meta.insert(META_COMMIT_SEQ, seq_ct.as_slice())
                            .map_err(|e| StorageError::Redb(e.to_string()))?;
                        meta.insert(META_OUTBOX_NEXT_SEQ, outbox_seq_ct.as_slice())
                            .map_err(|e| StorageError::Redb(e.to_string()))?;
                        let _ = write_tx.open_table(MLS_KV_TABLE);
                        let _ = write_tx.open_table(APP_GROUP_META_TABLE);
                        let _ = write_tx.open_table(APP_MESSAGES_TABLE);
                        let _ = write_tx.open_table(APP_CHECKPOINTS_TABLE);
                        let _ = write_tx.open_table(OUTBOX_TABLE);
                        let _ = write_tx.open_table(GROUP_SNAPSHOTS_TABLE);
                        let _ = write_tx.open_table(BAO_PARENTS_TABLE);
                    }
                    write_tx
                        .commit()
                        .map_err(|e| StorageError::Redb(e.to_string()))?;
                    (db_salt, keys, 1u64)
                }
                Some(meta) => {
                    let ver_bytes = meta
                        .get(META_SCHEMA_VERSION)
                        .map_err(|e| StorageError::Redb(e.to_string()))?
                        .ok_or(StorageError::UnsupportedSchema(0))?;
                    let ver_arr: [u8; 4] = ver_bytes
                        .value()
                        .try_into()
                        .map_err(|_| StorageError::UnsupportedSchema(0))?;
                    let schema_ver = u32::from_be_bytes(ver_arr);
                    if schema_ver != SCHEMA_VERSION {
                        return Err(StorageError::UnsupportedSchema(schema_ver));
                    }

                    let salt_bytes = meta
                        .get(META_DB_SALT)
                        .map_err(|e| StorageError::Redb(e.to_string()))?
                        .ok_or(StorageError::AuthFailed)?;
                    let db_salt: [u8; 32] = salt_bytes
                        .value()
                        .try_into()
                        .map_err(|_| StorageError::AuthFailed)?;
                    let keys = VaultKeys::derive(master_key, &db_salt);

                    let canary_bytes = meta
                        .get(META_CANARY)
                        .map_err(|e| StorageError::Redb(e.to_string()))?
                        .ok_or(StorageError::WrongMasterKey)?;
                    let mut pt =
                        decrypt_aead(&keys.k_header, &canary_aad(&db_salt), canary_bytes.value())
                            .map_err(|_| StorageError::WrongMasterKey)?;
                    let ok = pt.as_slice() == CANARY_PLAINTEXT;
                    pt.zeroize();
                    if !ok {
                        return Err(StorageError::WrongMasterKey);
                    }

                    let seq_ct = meta
                        .get(META_COMMIT_SEQ)
                        .map_err(|e| StorageError::Redb(e.to_string()))?
                        .ok_or(StorageError::AuthFailed)?;
                    let seq_pt =
                        decrypt_aead(&keys.k_header, &commit_seq_aad(&db_salt), seq_ct.value())
                            .map_err(|_| StorageError::AuthFailed)?;
                    let seq_arr: [u8; 8] = seq_pt
                        .as_slice()
                        .try_into()
                        .map_err(|_| StorageError::AuthFailed)?;
                    let db_seq = u64::from_be_bytes(seq_arr);
                    if let Some(a) = &anchor {
                        let anchor_seq = a.read_commit_seq()?;
                        if db_seq < anchor_seq {
                            return Err(StorageError::RollbackDetected { db_seq, anchor_seq });
                        }
                        if db_seq > anchor_seq {
                            a.advance_commit_seq(db_seq)?;
                        }
                    }

                    let persisted_next_outbox = match meta
                        .get(META_OUTBOX_NEXT_SEQ)
                        .map_err(|e| StorageError::Redb(e.to_string()))?
                    {
                        Some(ct) => {
                            let pt =
                                decrypt_aead(&keys.k_header, &outbox_seq_aad(&db_salt), ct.value())
                                    .map_err(|_| StorageError::AuthFailed)?;
                            let arr: [u8; 8] = pt
                                .as_slice()
                                .try_into()
                                .map_err(|_| StorageError::AuthFailed)?;
                            u64::from_be_bytes(arr)
                        }
                        None => return Err(StorageError::AuthFailed),
                    };

                    let scan_next_outbox = match read_tx.open_table(OUTBOX_TABLE) {
                        Ok(t) => t
                            .iter()
                            .map_err(|e| StorageError::Redb(e.to_string()))?
                            .next_back()
                            .and_then(|res| res.ok().map(|(k, _)| k.value() + 1))
                            .unwrap_or(1),
                        Err(TableError::TableDoesNotExist(_)) => 1,
                        Err(e) => return Err(StorageError::Redb(e.to_string())),
                    };
                    (db_salt, keys, persisted_next_outbox.max(scan_next_outbox))
                }
            }
        };

        Ok(Self {
            db,
            db_salt,
            keys,
            anchor,
            tx_lock: Mutex::new(()),
            commit_gate: RwLock::new(()),
            overlay: Mutex::new(None),
            tx_generation: AtomicU64::new(1),
            next_outbox_seq: AtomicU64::new(next_outbox_seq),
            poisoned: AtomicBool::new(false),
        })
    }

    /// Return the current transaction generation counter.
    pub fn tx_generation(&self) -> u64 {
        self.tx_generation.load(Ordering::SeqCst)
    }

    /// Bind a [`TrackedGroupHandle`] to the current transaction generation.
    pub fn bind_group_handle(&self, group_id: Vec<u8>) -> TrackedGroupHandle {
        TrackedGroupHandle {
            group_id,
            bound_generation: self.tx_generation(),
        }
    }

    /// Verify that `handle` is still current and the vault is not poisoned.
    pub fn ensure_fresh_handle(&self, handle: &TrackedGroupHandle) -> Result<(), StorageError> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StorageError::Poisoned);
        }
        if self.tx_generation() != handle.bound_generation {
            return Err(StorageError::StaleGroupHandle);
        }
        Ok(())
    }

    /// Read and authenticate the persisted monotonic `commit_seq`.
    pub fn commit_seq(&self) -> Result<u64, StorageError> {
        let _gate = self
            .commit_gate
            .read()
            .map_err(|_| StorageError::Poisoned)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StorageError::Poisoned);
        }
        self.read_commit_seq_unguarded()
    }

    fn read_commit_seq_unguarded(&self) -> Result<u64, StorageError> {
        let read_tx = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let meta = read_tx
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let seq_ct = meta
            .get(META_COMMIT_SEQ)
            .map_err(|e| StorageError::Redb(e.to_string()))?
            .ok_or(StorageError::AuthFailed)?;
        let seq_pt = decrypt_aead(
            &self.keys.k_header,
            &commit_seq_aad(&self.db_salt),
            seq_ct.value(),
        )
        .map_err(|_| StorageError::AuthFailed)?;
        let seq_arr: [u8; 8] = seq_pt
            .as_slice()
            .try_into()
            .map_err(|_| StorageError::AuthFailed)?;
        Ok(u64::from_be_bytes(seq_arr))
    }

    /// Begin a thread-scoped staged write transaction.
    pub fn begin_tx(&self) -> Result<TxGuard<'_>, StorageError> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StorageError::Poisoned);
        }
        let lock = match self.tx_lock.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return Err(StorageError::TxAlreadyActive),
            Err(TryLockError::Poisoned(_)) => return Err(StorageError::Poisoned),
        };
        let mut ov = self.overlay.lock().expect("overlay mutex");
        if ov.is_some() {
            return Err(StorageError::TxAlreadyActive);
        }
        *ov = Some(StagedOverlay::new(std::thread::current().id()));
        Ok(TxGuard {
            storage: self,
            _lock: lock,
            committed: false,
        })
    }

    /// Run `redb` compaction on the underlying database file.
    pub fn compact(&mut self) -> Result<bool, StorageError> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StorageError::Poisoned);
        }
        self.db
            .compact(CompactionMode::Balanced)
            .map_err(|e| StorageError::Redb(e.to_string()))
    }

    fn key_for_table(&self, table_id: u8) -> &[u8; 32] {
        match table_id {
            TABLE_MLS_KV => &self.keys.k_mls,
            TABLE_BAO_PARENTS => &self.keys.k_bao,
            _ => &self.keys.k_app,
        }
    }

    pub(crate) fn read_record(
        &self,
        table_id: u8,
        raw_key: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StorageError::Poisoned);
        }
        let caller = std::thread::current().id();
        {
            let ov = self.overlay.lock().expect("overlay mutex");
            if let Some(staged) = ov.as_ref()
                && staged.owner == caller
                && let Some(entry) = staged.ops.get(&(table_id, raw_key.to_vec()))
            {
                return Ok(entry.clone());
            }
        }
        let read_tx = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let ct_opt: Option<Vec<u8>> = match table_id {
            TABLE_MLS_KV => {
                let t = read_tx
                    .open_table(MLS_KV_TABLE)
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
                t.get(&tag)
                    .map_err(|e| StorageError::Redb(e.to_string()))?
                    .map(|v| v.value().to_vec())
            }
            TABLE_APP_GROUP_META => {
                let t = read_tx
                    .open_table(APP_GROUP_META_TABLE)
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
                t.get(&tag)
                    .map_err(|e| StorageError::Redb(e.to_string()))?
                    .map(|v| v.value().to_vec())
            }
            TABLE_APP_CHECKPOINTS => {
                let t = read_tx
                    .open_table(APP_CHECKPOINTS_TABLE)
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
                t.get(&tag)
                    .map_err(|e| StorageError::Redb(e.to_string()))?
                    .map(|v| v.value().to_vec())
            }
            TABLE_GROUP_SNAPSHOTS => {
                let t = read_tx
                    .open_table(GROUP_SNAPSHOTS_TABLE)
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
                t.get(&tag)
                    .map_err(|e| StorageError::Redb(e.to_string()))?
                    .map(|v| v.value().to_vec())
            }
            TABLE_BAO_PARENTS => {
                let t = read_tx
                    .open_table(BAO_PARENTS_TABLE)
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
                t.get(&tag)
                    .map_err(|e| StorageError::Redb(e.to_string()))?
                    .map(|v| v.value().to_vec())
            }
            _ => return Ok(None),
        };
        match ct_opt {
            None => Ok(None),
            Some(ct) => {
                let aad = record_aad(&self.db_salt, table_id, raw_key);
                let pt = decrypt_aead(self.key_for_table(table_id), &aad, &ct)
                    .map_err(|_| StorageError::AuthFailed)?;
                Ok(Some(pt))
            }
        }
    }

    pub(crate) fn write_record(
        &self,
        table_id: u8,
        raw_key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<(), StorageError> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StorageError::Poisoned);
        }
        let caller = std::thread::current().id();
        let mut ov = self.overlay.lock().expect("overlay mutex");
        let staged = ov.as_mut().ok_or(StorageError::NoActiveTransaction)?;
        if staged.owner != caller {
            return Err(StorageError::TxOwnedByOtherThread);
        }
        staged.stage_put(table_id, raw_key, value)
    }

    pub(crate) fn delete_record(&self, table_id: u8, raw_key: Vec<u8>) -> Result<(), StorageError> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StorageError::Poisoned);
        }
        let caller = std::thread::current().id();
        let mut ov = self.overlay.lock().expect("overlay mutex");
        let staged = ov.as_mut().ok_or(StorageError::NoActiveTransaction)?;
        if staged.owner != caller {
            return Err(StorageError::TxOwnedByOtherThread);
        }
        staged.stage_delete(table_id, raw_key)
    }

    /// Stage an encrypted group metadata value inside the active transaction.
    pub fn put_group_meta(&self, group_id: &[u8], value: Vec<u8>) -> Result<(), StorageError> {
        self.write_record(TABLE_APP_GROUP_META, group_id.to_vec(), value)
    }

    /// Read and decrypt a group metadata value (including staged writes on the current thread).
    pub fn get_group_meta(&self, group_id: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.read_record(TABLE_APP_GROUP_META, group_id)
    }

    /// Stage deletion of a group metadata entry inside the active transaction.
    pub fn delete_group_meta(&self, group_id: &[u8]) -> Result<(), StorageError> {
        self.delete_record(TABLE_APP_GROUP_META, group_id.to_vec())
    }

    /// Stage an encrypted blob download checkpoint inside the active transaction.
    pub fn put_checkpoint(&self, blob_hash: &[u8; 32], value: Vec<u8>) -> Result<(), StorageError> {
        self.write_record(TABLE_APP_CHECKPOINTS, blob_hash.to_vec(), value)
    }

    /// Read and decrypt a blob download checkpoint.
    pub fn get_checkpoint(&self, blob_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, StorageError> {
        self.read_record(TABLE_APP_CHECKPOINTS, blob_hash)
    }

    /// Stage deletion of a blob download checkpoint inside the active transaction.
    pub fn delete_checkpoint(&self, blob_hash: &[u8; 32]) -> Result<(), StorageError> {
        self.delete_record(TABLE_APP_CHECKPOINTS, blob_hash.to_vec())
    }

    /// Stage an encrypted group snapshot inside the active transaction.
    pub fn put_group_snapshot(&self, group_id: &[u8], value: Vec<u8>) -> Result<(), StorageError> {
        self.write_record(TABLE_GROUP_SNAPSHOTS, group_id.to_vec(), value)
    }

    /// Read and decrypt a group snapshot.
    pub fn get_group_snapshot(&self, group_id: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.read_record(TABLE_GROUP_SNAPSHOTS, group_id)
    }

    fn encode_bao_node_index(nodes: &std::collections::BTreeSet<u64>) -> Vec<u8> {
        let mut out = Vec::with_capacity(nodes.len() * 8);
        for node in nodes {
            out.extend_from_slice(&node.to_be_bytes());
        }
        out
    }

    fn decode_bao_node_index(
        bytes: &[u8],
    ) -> Result<std::collections::BTreeSet<u64>, StorageError> {
        if !bytes.len().is_multiple_of(8) {
            return Err(StorageError::AuthFailed);
        }
        let mut out = std::collections::BTreeSet::new();
        for chunk in bytes.as_chunks::<8>().0 {
            out.insert(u64::from_be_bytes(*chunk));
        }
        Ok(out)
    }

    /// Return the sorted list of persisted Bao parent node IDs for `blob_hash`.
    pub fn list_bao_parent_nodes(&self, blob_hash: &[u8; 32]) -> Result<Vec<u64>, StorageError> {
        match self.read_record(TABLE_BAO_PARENTS, blob_hash)? {
            None => Ok(Vec::new()),
            Some(bytes) => Ok(Self::decode_bao_node_index(&bytes)?.into_iter().collect()),
        }
    }

    /// Stage an encrypted Bao parent hash pair inside the active transaction.
    pub fn put_bao_parent(
        &self,
        blob_hash: &[u8; 32],
        node: u64,
        pair: BaoHashPair,
    ) -> Result<(), StorageError> {
        self.put_bao_parents(blob_hash, &[(node, pair)])
    }

    /// Stage multiple encrypted Bao parent hash pairs for `blob_hash` and update its node index.
    pub fn put_bao_parents(
        &self,
        blob_hash: &[u8; 32],
        parents: &[(u64, BaoHashPair)],
    ) -> Result<(), StorageError> {
        if parents.is_empty() {
            return Ok(());
        }
        let mut nodes = match self.read_record(TABLE_BAO_PARENTS, blob_hash)? {
            None => std::collections::BTreeSet::new(),
            Some(bytes) => Self::decode_bao_node_index(&bytes)?,
        };
        for (node, pair) in parents {
            let mut key = Vec::with_capacity(40);
            key.extend_from_slice(blob_hash);
            key.extend_from_slice(&node.to_be_bytes());
            let mut val = Vec::with_capacity(64);
            val.extend_from_slice(&pair.0);
            val.extend_from_slice(&pair.1);
            self.write_record(TABLE_BAO_PARENTS, key, val)?;
            nodes.insert(*node);
        }
        self.write_record(
            TABLE_BAO_PARENTS,
            blob_hash.to_vec(),
            Self::encode_bao_node_index(&nodes),
        )
    }

    /// Read and decrypt a Bao parent hash pair.
    pub fn get_bao_parent(
        &self,
        blob_hash: &[u8; 32],
        node: u64,
    ) -> Result<Option<BaoHashPair>, StorageError> {
        let mut key = Vec::with_capacity(40);
        key.extend_from_slice(blob_hash);
        key.extend_from_slice(&node.to_be_bytes());
        match self.read_record(TABLE_BAO_PARENTS, &key)? {
            None => Ok(None),
            Some(v) => {
                if v.len() != 64 {
                    return Err(StorageError::AuthFailed);
                }
                let mut left = [0u8; 32];
                let mut right = [0u8; 32];
                left.copy_from_slice(&v[..32]);
                right.copy_from_slice(&v[32..64]);
                Ok(Some((left, right)))
            }
        }
    }

    /// Stage deletion of a Bao parent hash pair inside the active transaction.
    pub fn delete_bao_parent(&self, blob_hash: &[u8; 32], node: u64) -> Result<(), StorageError> {
        let mut key = Vec::with_capacity(40);
        key.extend_from_slice(blob_hash);
        key.extend_from_slice(&node.to_be_bytes());
        self.delete_record(TABLE_BAO_PARENTS, key)?;
        if let Some(bytes) = self.read_record(TABLE_BAO_PARENTS, blob_hash)? {
            let mut nodes = Self::decode_bao_node_index(&bytes)?;
            if nodes.remove(&node) {
                if nodes.is_empty() {
                    self.delete_record(TABLE_BAO_PARENTS, blob_hash.to_vec())?;
                } else {
                    self.write_record(
                        TABLE_BAO_PARENTS,
                        blob_hash.to_vec(),
                        Self::encode_bao_node_index(&nodes),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Commit deletion of `blob_hash`'s checkpoint and all Bao parent entries in bounded batches.
    ///
    /// Deletes the checkpoint in the first transaction so a crash mid-cleanup never leaves a live
    /// checkpoint pointing to partially deleted metadata, then deletes Bao parent entries in
    /// batches of at most `2_048` per transaction.
    pub fn delete_blob_metadata_committed(&self, blob_hash: &[u8; 32]) -> Result<(), StorageError> {
        let tx = self.begin_tx()?;
        self.delete_checkpoint(blob_hash)?;
        tx.commit()?;

        let mut remaining: std::collections::BTreeSet<u64> =
            self.list_bao_parent_nodes(blob_hash)?.into_iter().collect();
        while !remaining.is_empty() {
            let batch: Vec<u64> = remaining.iter().take(2_048).copied().collect();
            let tx = self.begin_tx()?;
            for node in &batch {
                let mut key = Vec::with_capacity(40);
                key.extend_from_slice(blob_hash);
                key.extend_from_slice(&node.to_be_bytes());
                self.delete_record(TABLE_BAO_PARENTS, key)?;
                remaining.remove(node);
            }
            if remaining.is_empty() {
                self.delete_record(TABLE_BAO_PARENTS, blob_hash.to_vec())?;
            } else {
                self.write_record(
                    TABLE_BAO_PARENTS,
                    blob_hash.to_vec(),
                    Self::encode_bao_node_index(&remaining),
                )?;
            }
            tx.commit()?;
        }
        Ok(())
    }

    fn msg_composite_key(&self, group_id: &[u8], epoch: u64, seq: u64) -> [u8; 48] {
        let group_tag = hmac_key_tag(&self.keys.k_key_hash, group_id);
        let mut key = [0u8; 48];
        key[..32].copy_from_slice(&group_tag);
        key[32..40].copy_from_slice(&epoch.to_be_bytes());
        key[40..48].copy_from_slice(&seq.to_be_bytes());
        key
    }

    /// Stage an encrypted application message keyed by `(group_tag, epoch, seq)`.
    pub fn append_message(
        &self,
        group_id: &[u8],
        epoch: u64,
        seq: u64,
        value: Vec<u8>,
    ) -> Result<(), StorageError> {
        let key = self.msg_composite_key(group_id, epoch, seq);
        self.write_record(TABLE_APP_MESSAGES, key.to_vec(), value)
    }

    /// Stage deletion of an encrypted application message keyed by `(group_tag, epoch, seq)`.
    pub fn delete_message(
        &self,
        group_id: &[u8],
        epoch: u64,
        seq: u64,
    ) -> Result<(), StorageError> {
        let key = self.msg_composite_key(group_id, epoch, seq);
        self.delete_record(TABLE_APP_MESSAGES, key.to_vec())
    }

    /// Read up to `limit` decrypted messages for `group_id` starting at `(start_epoch, start_seq)`.
    pub fn list_messages_paginated(
        &self,
        group_id: &[u8],
        start_epoch: u64,
        start_seq: u64,
        limit: usize,
    ) -> Result<Vec<(u64, u64, Vec<u8>)>, StorageError> {
        let _gate = self
            .commit_gate
            .read()
            .map_err(|_| StorageError::Poisoned)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StorageError::Poisoned);
        }
        let start_key = self.msg_composite_key(group_id, start_epoch, start_seq);
        let end_key = self.msg_composite_key(group_id, u64::MAX, u64::MAX);
        let group_tag = &start_key[..32];

        let read_tx = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let t = read_tx
            .open_table(APP_MESSAGES_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let effective_limit = limit.min(4_096);
        let mut out = Vec::new();
        for item in t
            .range(&start_key..=&end_key)
            .map_err(|e| StorageError::Redb(e.to_string()))?
        {
            if out.len() >= effective_limit {
                break;
            }
            let (k_guard, v_guard) = item.map_err(|e| StorageError::Redb(e.to_string()))?;
            let k = k_guard.value();
            if &k[..32] != group_tag {
                break;
            }
            let epoch = u64::from_be_bytes(k[32..40].try_into().unwrap());
            let seq = u64::from_be_bytes(k[40..48].try_into().unwrap());
            let aad = record_aad(&self.db_salt, TABLE_APP_MESSAGES, k);
            let pt = decrypt_aead(&self.keys.k_app, &aad, v_guard.value())
                .map_err(|_| StorageError::AuthFailed)?;
            out.push((epoch, seq, pt));
        }
        Ok(out)
    }

    /// Stage an outbound frame in the durable persist-before-send outbox.
    pub fn stage_outbox_frame(&self, frame: Vec<u8>) -> Result<u64, StorageError> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StorageError::Poisoned);
        }
        let caller = std::thread::current().id();
        let mut ov = self.overlay.lock().expect("overlay mutex");
        let staged = ov.as_mut().ok_or(StorageError::NoActiveTransaction)?;
        if staged.owner != caller {
            return Err(StorageError::TxOwnedByOtherThread);
        }
        let seq = self.next_outbox_seq.fetch_add(1, Ordering::SeqCst);
        staged.stage_put(TABLE_OUTBOX, seq.to_be_bytes().to_vec(), frame)?;
        Ok(seq)
    }

    /// Return all pending `(seq, frame)` entries currently persisted in the outbox.
    ///
    /// Waits for any in-flight commit/anchor reconciliation to complete and fails closed with
    /// [`StorageError::Poisoned`] if the vault is poisoned.
    pub fn pending_outbox_frames(&self) -> Result<Vec<(u64, Vec<u8>)>, StorageError> {
        let _gate = self
            .commit_gate
            .read()
            .map_err(|_| StorageError::Poisoned)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StorageError::Poisoned);
        }
        let read_tx = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let t = read_tx
            .open_table(OUTBOX_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut out = Vec::new();
        for item in t.iter().map_err(|e| StorageError::Redb(e.to_string()))? {
            let (k_guard, v_guard) = item.map_err(|e| StorageError::Redb(e.to_string()))?;
            let seq = k_guard.value();
            let aad = record_aad(&self.db_salt, TABLE_OUTBOX, &seq.to_be_bytes());
            let pt = decrypt_aead(&self.keys.k_app, &aad, v_guard.value())
                .map_err(|_| StorageError::AuthFailed)?;
            out.push((seq, pt));
        }
        Ok(out)
    }

    /// Stage deletion of an acknowledged outbox frame inside the active transaction.
    pub fn ack_outbox_frame(&self, seq: u64) -> Result<(), StorageError> {
        self.delete_record(TABLE_OUTBOX, seq.to_be_bytes().to_vec())
    }

    /// Flip a bit in a raw MLS record on disk (test-only tamper hook).
    #[cfg(any(test, feature = "test-support"))]
    pub fn raw_tamper_mls_record(&self, raw_key: &[u8]) -> Result<(), StorageError> {
        let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
        let write_tx = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        {
            let mut t = write_tx
                .open_table(MLS_KV_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let mut bytes = t
                .get(&tag)
                .map_err(|e| StorageError::Redb(e.to_string()))?
                .ok_or(StorageError::AuthFailed)?
                .value()
                .to_vec();
            let last = bytes.len() - 1;
            bytes[last] ^= 0x01;
            t.insert(&tag, bytes.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }
        write_tx
            .commit()
            .map_err(|e| StorageError::Redb(e.to_string()))
    }

    /// Truncate a raw MLS record on disk (test-only tamper hook).
    #[cfg(any(test, feature = "test-support"))]
    pub fn raw_truncate_mls_record(&self, raw_key: &[u8]) -> Result<(), StorageError> {
        let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
        let write_tx = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        {
            let mut t = write_tx
                .open_table(MLS_KV_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let mut bytes = t
                .get(&tag)
                .map_err(|e| StorageError::Redb(e.to_string()))?
                .ok_or(StorageError::AuthFailed)?
                .value()
                .to_vec();
            bytes.truncate(10);
            t.insert(&tag, bytes.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }
        write_tx
            .commit()
            .map_err(|e| StorageError::Redb(e.to_string()))
    }

    /// Copy ciphertext from `APP_GROUP_META_TABLE` into `MLS_KV_TABLE` (test-only swap hook).
    #[cfg(any(test, feature = "test-support"))]
    pub fn raw_swap_app_to_mls(
        &self,
        app_group_key: &[u8],
        mls_raw_key: &[u8],
    ) -> Result<(), StorageError> {
        let app_tag = hmac_key_tag(&self.keys.k_key_hash, app_group_key);
        let mls_tag = hmac_key_tag(&self.keys.k_key_hash, mls_raw_key);
        let write_tx = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        {
            let app_t = write_tx
                .open_table(APP_GROUP_META_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let ct = app_t
                .get(&app_tag)
                .map_err(|e| StorageError::Redb(e.to_string()))?
                .ok_or(StorageError::AuthFailed)?
                .value()
                .to_vec();
            let mut mls_t = write_tx
                .open_table(MLS_KV_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            mls_t
                .insert(&mls_tag, ct.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }
        write_tx
            .commit()
            .map_err(|e| StorageError::Redb(e.to_string()))
    }

    /// Overwrite `commit_seq` in `META_TABLE` with unauthenticated bytes (test-only tamper hook).
    #[cfg(any(test, feature = "test-support"))]
    pub fn raw_tamper_commit_seq(&self, forged_seq: u64) -> Result<(), StorageError> {
        let write_tx = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        {
            let mut meta = write_tx
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            meta.insert(META_COMMIT_SEQ, &forged_seq.to_be_bytes()[..])
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }
        write_tx
            .commit()
            .map_err(|e| StorageError::Redb(e.to_string()))
    }

    /// Drop `META_TABLE` while leaving data tables intact (test-only tamper hook).
    #[cfg(any(test, feature = "test-support"))]
    pub fn raw_delete_meta_table(&self) -> Result<(), StorageError> {
        let write_tx = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        write_tx
            .delete_table(META_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        write_tx
            .commit()
            .map_err(|e| StorageError::Redb(e.to_string()))
    }

    #[cfg(any(test, feature = "test-support"))]
    fn execute_commit_fault(
        &self,
        fault: Option<CommitFault>,
    ) -> Result<CommitReceipt, StorageError> {
        let mut staged = {
            let mut ov = self.overlay.lock().expect("overlay mutex");
            ov.take().ok_or(StorageError::NoActiveTransaction)?
        };
        let res = self.execute_commit_inner(&mut staged, fault);
        staged.clear_zeroize();
        if res.is_err() {
            self.tx_generation.fetch_add(1, Ordering::SeqCst);
        }
        res
    }

    fn execute_commit(&self) -> Result<CommitReceipt, StorageError> {
        let mut staged = {
            let mut ov = self.overlay.lock().expect("overlay mutex");
            ov.take().ok_or(StorageError::NoActiveTransaction)?
        };
        let res = self.execute_commit_inner(
            &mut staged,
            #[cfg(any(test, feature = "test-support"))]
            None,
        );
        staged.clear_zeroize();
        if res.is_err() {
            self.tx_generation.fetch_add(1, Ordering::SeqCst);
        }
        res
    }

    fn execute_commit_inner(
        &self,
        staged: &mut StagedOverlay,
        #[cfg(any(test, feature = "test-support"))] fault: Option<CommitFault>,
    ) -> Result<CommitReceipt, StorageError> {
        #[cfg(any(test, feature = "test-support"))]
        if matches!(fault, Some(CommitFault::BeforeCommit)) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected pre-commit fault",
            )));
        }

        let current_seq = self.read_commit_seq_unguarded()?;
        let new_seq = current_seq + 1;
        let seq_ct = encrypt_aead(
            &self.keys.k_header,
            &commit_seq_aad(&self.db_salt),
            &new_seq.to_be_bytes(),
        )
        .map_err(|_| StorageError::AuthFailed)?;
        let next_outbox = self.next_outbox_seq.load(Ordering::SeqCst);
        let outbox_seq_ct = encrypt_aead(
            &self.keys.k_header,
            &outbox_seq_aad(&self.db_salt),
            &next_outbox.to_be_bytes(),
        )
        .map_err(|_| StorageError::AuthFailed)?;

        let write_tx = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        self.apply_staged_to_write_tx(&write_tx, staged, &seq_ct, &outbox_seq_ct)?;

        let _gate = self
            .commit_gate
            .write()
            .map_err(|_| StorageError::Poisoned)?;

        if let Err(e) = write_tx.commit() {
            self.poisoned.store(true, Ordering::SeqCst);
            return Err(StorageError::CommitAmbiguous {
                commit_seq: new_seq,
                reason: e.to_string(),
            });
        }

        #[cfg(any(test, feature = "test-support"))]
        if matches!(fault, Some(CommitFault::AmbiguousCommit)) {
            self.poisoned.store(true, Ordering::SeqCst);
            return Err(StorageError::CommitAmbiguous {
                commit_seq: new_seq,
                reason: "injected ambiguous commit I/O error".to_string(),
            });
        }

        if let Some(a) = &self.anchor
            && let Err(e) = a.advance_commit_seq(new_seq)
        {
            self.poisoned.store(true, Ordering::SeqCst);
            return Err(StorageError::CommitAmbiguous {
                commit_seq: new_seq,
                reason: e.to_string(),
            });
        }

        let released_outbox = staged.take_released_outbox();
        Ok(CommitReceipt {
            commit_seq: new_seq,
            released_outbox,
        })
    }

    fn apply_staged_to_write_tx(
        &self,
        write_tx: &redb::WriteTransaction,
        staged: &StagedOverlay,
        seq_ct: &[u8],
        outbox_seq_ct: &[u8],
    ) -> Result<(), StorageError> {
        let mut meta = write_tx
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        meta.insert(META_COMMIT_SEQ, seq_ct)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        meta.insert(META_OUTBOX_NEXT_SEQ, outbox_seq_ct)
            .map_err(|e| StorageError::Redb(e.to_string()))?;

        let mut mls_t = write_tx
            .open_table(MLS_KV_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut app_meta_t = write_tx
            .open_table(APP_GROUP_META_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut app_msg_t = write_tx
            .open_table(APP_MESSAGES_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut app_cp_t = write_tx
            .open_table(APP_CHECKPOINTS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut outbox_t = write_tx
            .open_table(OUTBOX_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut snap_t = write_tx
            .open_table(GROUP_SNAPSHOTS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut bao_t = write_tx
            .open_table(BAO_PARENTS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;

        for ((table_id, raw_key), val_opt) in &staged.ops {
            let aad = record_aad(&self.db_salt, *table_id, raw_key);
            match *table_id {
                TABLE_MLS_KV => {
                    let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
                    match val_opt {
                        Some(pt) => {
                            let ct = encrypt_aead(&self.keys.k_mls, &aad, pt)
                                .map_err(|_| StorageError::AuthFailed)?;
                            mls_t
                                .insert(&tag, ct.as_slice())
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                        None => {
                            mls_t
                                .remove(&tag)
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                    }
                }
                TABLE_APP_GROUP_META => {
                    let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
                    match val_opt {
                        Some(pt) => {
                            let ct = encrypt_aead(&self.keys.k_app, &aad, pt)
                                .map_err(|_| StorageError::AuthFailed)?;
                            app_meta_t
                                .insert(&tag, ct.as_slice())
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                        None => {
                            app_meta_t
                                .remove(&tag)
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                    }
                }
                TABLE_APP_MESSAGES => {
                    let key_arr: [u8; 48] = raw_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| StorageError::KeyTooLarge(raw_key.len()))?;
                    match val_opt {
                        Some(pt) => {
                            let ct = encrypt_aead(&self.keys.k_app, &aad, pt)
                                .map_err(|_| StorageError::AuthFailed)?;
                            app_msg_t
                                .insert(&key_arr, ct.as_slice())
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                        None => {
                            app_msg_t
                                .remove(&key_arr)
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                    }
                }
                TABLE_APP_CHECKPOINTS => {
                    let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
                    match val_opt {
                        Some(pt) => {
                            let ct = encrypt_aead(&self.keys.k_app, &aad, pt)
                                .map_err(|_| StorageError::AuthFailed)?;
                            app_cp_t
                                .insert(&tag, ct.as_slice())
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                        None => {
                            app_cp_t
                                .remove(&tag)
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                    }
                }
                TABLE_OUTBOX => {
                    let seq_arr: [u8; 8] = raw_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| StorageError::KeyTooLarge(raw_key.len()))?;
                    let seq = u64::from_be_bytes(seq_arr);
                    match val_opt {
                        Some(pt) => {
                            let ct = encrypt_aead(&self.keys.k_app, &aad, pt)
                                .map_err(|_| StorageError::AuthFailed)?;
                            outbox_t
                                .insert(seq, ct.as_slice())
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                        None => {
                            outbox_t
                                .remove(seq)
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                    }
                }
                TABLE_GROUP_SNAPSHOTS => {
                    let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
                    match val_opt {
                        Some(pt) => {
                            let ct = encrypt_aead(&self.keys.k_app, &aad, pt)
                                .map_err(|_| StorageError::AuthFailed)?;
                            snap_t
                                .insert(&tag, ct.as_slice())
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                        None => {
                            snap_t
                                .remove(&tag)
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                    }
                }
                TABLE_BAO_PARENTS => {
                    let tag = hmac_key_tag(&self.keys.k_key_hash, raw_key);
                    match val_opt {
                        Some(pt) => {
                            let ct = encrypt_aead(&self.keys.k_bao, &aad, pt)
                                .map_err(|_| StorageError::AuthFailed)?;
                            bao_t
                                .insert(&tag, ct.as_slice())
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                        None => {
                            bao_t
                                .remove(&tag)
                                .map_err(|e| StorageError::Redb(e.to_string()))?;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Active transaction guard. Dropping without calling `commit()` rolls back and invalidates stale handles.
pub struct TxGuard<'a> {
    storage: &'a EncryptedRedbStorage,
    _lock: MutexGuard<'a, ()>,
    committed: bool,
}

impl<'a> TxGuard<'a> {
    /// Atomically encrypt and commit all staged mutations to `redb`.
    pub fn commit(mut self) -> Result<CommitReceipt, StorageError> {
        self.committed = true;
        self.storage.execute_commit()
    }

    /// Commit with an injected fault (test-only hook).
    #[cfg(any(test, feature = "test-support"))]
    pub fn commit_with_fault(mut self, fault: CommitFault) -> Result<CommitReceipt, StorageError> {
        self.committed = true;
        self.storage.execute_commit_fault(Some(fault))
    }

    /// Explicitly roll back all staged mutations and increment `tx_generation`.
    pub fn rollback(mut self) {
        self.committed = true;
        if let Ok(mut ov) = self.storage.overlay.lock()
            && let Some(mut staged) = ov.take()
        {
            staged.clear_zeroize();
        }
        self.storage.tx_generation.fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for TxGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            if let Ok(mut ov) = self.storage.overlay.lock()
                && let Some(mut staged) = ov.take()
            {
                staged.clear_zeroize();
            }
            self.storage.tx_generation.fetch_add(1, Ordering::SeqCst);
        }
    }
}
