//! Crash-safe on-disk chunk cache with atomic rename, startup `.tmp` sweep, and LRU eviction.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::limits::{DEFAULT_MAX_BLOB_CACHE_BYTES, MAX_CHUNK_FILE_BYTES};
use crate::storage::vault::StorageError;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn from_hex_32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Blob hashes evicted from [`FsChunkStore`] during a chunk write.
///
/// Callers must reconcile these hashes against vault checkpoints and Bao parent records.
#[must_use = "evicted blob hashes must be reconciled with vault checkpoints and Bao parents"]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvictedBlobs(pub Vec<[u8; 32]>);

impl EvictedBlobs {
    /// Return `true` if no blobs were evicted.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Return the number of evicted blobs.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Borrow the evicted blob hashes as a slice.
    pub fn as_slice(&self) -> &[[u8; 32]] {
        &self.0
    }

    /// Consume into the underlying `Vec<[u8; 32]>`.
    pub fn into_vec(self) -> Vec<[u8; 32]> {
        self.0
    }
}

#[derive(Clone, Debug)]
struct BlobMeta {
    bytes: usize,
    last_access: u64,
}

struct CacheState {
    current_bytes: usize,
    access_tick: u64,
    blobs: BTreeMap<[u8; 32], BlobMeta>,
    pinned: BTreeSet<[u8; 32]>,
}

/// On-disk chunk cache with `.tmp.<pid>.<seq>` -> `file.sync_all()` -> `rename` -> `dir.sync_all()`,
/// startup `.tmp.` sweep, target-protected LRU eviction, and `&self` interior mutability.
pub struct FsChunkStore {
    root: PathBuf,
    max_cache_bytes: usize,
    tmp_seq: AtomicU64,
    state: Mutex<CacheState>,
}

impl FsChunkStore {
    /// Open or initialize an [`FsChunkStore`] under `root` and sweep any leftover `.tmp.` files.
    pub fn open(
        root: impl AsRef<Path>,
        max_cache_bytes: Option<usize>,
    ) -> Result<Self, StorageError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;

        let store = Self {
            root,
            max_cache_bytes: max_cache_bytes.unwrap_or(DEFAULT_MAX_BLOB_CACHE_BYTES),
            tmp_seq: AtomicU64::new(1),
            state: Mutex::new(CacheState {
                current_bytes: 0,
                access_tick: 0,
                blobs: BTreeMap::new(),
                pinned: BTreeSet::new(),
            }),
        };
        store.sweep_tmp_and_reconcile()?;
        Ok(store)
    }

    /// Return the total number of cached chunk bytes currently tracked on disk.
    pub fn current_bytes(&self) -> usize {
        self.state.lock().expect("chunk store lock").current_bytes
    }

    /// Pin `blob_hash` so LRU eviction will not remove its chunks.
    pub fn pin_blob(&self, blob_hash: [u8; 32]) {
        self.state
            .lock()
            .expect("chunk store lock")
            .pinned
            .insert(blob_hash);
    }

    /// Unpin `blob_hash`, allowing LRU eviction when cache capacity is needed.
    pub fn unpin_blob(&self, blob_hash: &[u8; 32]) {
        self.state
            .lock()
            .expect("chunk store lock")
            .pinned
            .remove(blob_hash);
    }

    fn prefix_dir(&self, blob_hash: &[u8; 32]) -> PathBuf {
        let hex = to_hex(blob_hash);
        self.root.join(&hex[..4])
    }

    fn blob_dir(&self, blob_hash: &[u8; 32]) -> PathBuf {
        let hex = to_hex(blob_hash);
        self.root.join(&hex[..4]).join(&hex)
    }

    fn chunk_path(&self, blob_hash: &[u8; 32], chunk_index: u64) -> PathBuf {
        self.blob_dir(blob_hash)
            .join(format!("{chunk_index}.chunk"))
    }

    fn sweep_tmp_and_reconcile(&self) -> Result<(), StorageError> {
        let mut state = self.state.lock().expect("chunk store lock");
        let mut total = 0usize;
        let mut blobs = BTreeMap::new();

        for prefix_entry in fs::read_dir(&self.root)? {
            let prefix_entry = prefix_entry?;
            let prefix_path = prefix_entry.path();
            if !prefix_path.is_dir() {
                continue;
            }
            for blob_entry in fs::read_dir(&prefix_path)? {
                let blob_entry = blob_entry?;
                let blob_path = blob_entry.path();
                if !blob_path.is_dir() {
                    continue;
                }
                let Some(name) = blob_path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Some(hash) = from_hex_32(name) else {
                    continue;
                };
                let mut blob_bytes = 0usize;
                for file_entry in fs::read_dir(&blob_path)? {
                    let file_entry = file_entry?;
                    let fpath = file_entry.path();
                    let Some(fname) = fpath.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if fname.contains(".tmp.") {
                        let _ = fs::remove_file(&fpath);
                        continue;
                    }
                    if fname.ends_with(".chunk") {
                        let len =
                            usize::try_from(file_entry.metadata()?.len()).unwrap_or(usize::MAX);
                        blob_bytes = blob_bytes.saturating_add(len);
                    }
                }
                if blob_bytes > 0 {
                    state.access_tick += 1;
                    blobs.insert(
                        hash,
                        BlobMeta {
                            bytes: blob_bytes,
                            last_access: state.access_tick,
                        },
                    );
                    total = total.saturating_add(blob_bytes);
                }
            }
        }
        state.blobs = blobs;
        state.current_bytes = total;
        Ok(())
    }

    fn delete_blob_locked(
        &self,
        state: &mut CacheState,
        blob_hash: &[u8; 32],
    ) -> Result<(), StorageError> {
        let dir = self.blob_dir(blob_hash);
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        if let Some(meta) = state.blobs.remove(blob_hash) {
            state.current_bytes = state.current_bytes.saturating_sub(meta.bytes);
        }
        state.pinned.remove(blob_hash);
        Ok(())
    }

    fn select_eviction_victims(
        &self,
        state: &CacheState,
        needed: usize,
        exclude_blob: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, StorageError> {
        // Preflight reclaimable space before deleting any victim.
        let reclaimable: usize = state
            .blobs
            .iter()
            .filter(|(h, _)| *h != exclude_blob && !state.pinned.contains(*h))
            .map(|(_, meta)| meta.bytes)
            .sum();
        if state.current_bytes.saturating_sub(reclaimable) + needed > self.max_cache_bytes {
            return Err(StorageError::CacheQuotaExceeded);
        }

        let mut remaining_bytes = state.current_bytes;
        let mut selected = BTreeSet::new();
        let mut victims = Vec::new();
        while remaining_bytes + needed > self.max_cache_bytes {
            let candidate = state
                .blobs
                .iter()
                .filter(|(h, _)| {
                    *h != exclude_blob && !state.pinned.contains(*h) && !selected.contains(*h)
                })
                .min_by_key(|(_, meta)| meta.last_access)
                .map(|(h, meta)| (*h, meta.bytes));
            let Some((victim, victim_bytes)) = candidate else {
                return Err(StorageError::CacheQuotaExceeded);
            };
            selected.insert(victim);
            victims.push(victim);
            remaining_bytes = remaining_bytes.saturating_sub(victim_bytes);
        }
        Ok(victims)
    }

    /// Atomically write a verified ciphertext chunk to disk and return any evicted blob hashes.
    ///
    /// Fsyncs every newly created parent directory (`root` -> `prefix` -> `blob_dir`), protects
    /// `blob_hash` itself from eviction, and preserves any completed evictions inside
    /// [`StorageError::ChunkWriteFailed`] if writing fails afterward.
    pub fn write_verified_chunk(
        &self,
        blob_hash: &[u8; 32],
        chunk_index: u64,
        ct_chunk: &[u8],
    ) -> Result<EvictedBlobs, StorageError> {
        self.write_verified_chunk_with_eviction_hook(blob_hash, chunk_index, ct_chunk, |_| Ok(()))
    }

    /// Atomically write a verified ciphertext chunk, invoking `on_before_evict` before unlinking
    /// any victim blob directory so callers can delete vault metadata first.
    pub fn write_verified_chunk_with_eviction_hook<F>(
        &self,
        blob_hash: &[u8; 32],
        chunk_index: u64,
        ct_chunk: &[u8],
        mut on_before_evict: F,
    ) -> Result<EvictedBlobs, StorageError>
    where
        F: FnMut(&[[u8; 32]]) -> Result<(), StorageError>,
    {
        if ct_chunk.len() > MAX_CHUNK_FILE_BYTES {
            return Err(StorageError::ChunkTooLarge(ct_chunk.len()));
        }
        let mut state = self.state.lock().expect("chunk store lock");
        let prefix_dir = self.prefix_dir(blob_hash);
        let dir = self.blob_dir(blob_hash);
        let final_path = self.chunk_path(blob_hash, chunk_index);
        let old_len = if final_path.exists() {
            fs::metadata(&final_path)?.len() as usize
        } else {
            0
        };
        let delta = ct_chunk.len().saturating_sub(old_len);
        let victims = if delta > 0 {
            self.select_eviction_victims(&state, delta, blob_hash)?
        } else {
            Vec::new()
        };
        if !victims.is_empty() {
            on_before_evict(&victims)?;
        }
        let mut evicted = Vec::with_capacity(victims.len());
        for victim in victims {
            self.delete_blob_locked(&mut state, &victim)?;
            evicted.push(victim);
        }

        let write_result: Result<(), StorageError> = (|| {
            let prefix_created = !prefix_dir.exists();
            if prefix_created {
                fs::create_dir_all(&prefix_dir)?;
                File::open(&self.root)?.sync_all()?;
            }
            let dir_created = !dir.exists();
            if dir_created {
                fs::create_dir_all(&dir)?;
                File::open(&prefix_dir)?.sync_all()?;
            }

            let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
            let tmp_path = dir.join(format!(
                "{chunk_index}.chunk.tmp.{}.{seq}",
                std::process::id()
            ));
            {
                let mut f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&tmp_path)?;
                f.write_all(ct_chunk)?;
                f.sync_all()?;
            }
            fs::rename(&tmp_path, &final_path)?;
            File::open(&dir)?.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            if !evicted.is_empty() {
                return Err(StorageError::ChunkWriteFailed {
                    evicted,
                    source: Box::new(err),
                });
            }
            return Err(err);
        }

        state.current_bytes = state.current_bytes - old_len + ct_chunk.len();
        state.access_tick += 1;
        let tick = state.access_tick;
        let entry = state.blobs.entry(*blob_hash).or_insert(BlobMeta {
            bytes: 0,
            last_access: tick,
        });
        entry.bytes = entry.bytes - old_len + ct_chunk.len();
        entry.last_access = tick;

        Ok(EvictedBlobs(evicted))
    }

    /// Read a cached ciphertext chunk from disk with bounded allocation and update LRU timestamp.
    pub fn read_chunk(
        &self,
        blob_hash: &[u8; 32],
        chunk_index: u64,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let mut state = self.state.lock().expect("chunk store lock");
        let path = self.chunk_path(blob_hash, chunk_index);
        if !path.exists() {
            return Ok(None);
        }
        let file = File::open(&path)?;
        let mut bytes = Vec::new();
        file.take((MAX_CHUNK_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_CHUNK_FILE_BYTES {
            return Err(StorageError::ChunkTooLarge(bytes.len()));
        }
        state.access_tick += 1;
        let tick = state.access_tick;
        if let Some(meta) = state.blobs.get_mut(blob_hash) {
            meta.last_access = tick;
        }
        Ok(Some(bytes))
    }

    /// Delete all cached chunks belonging to `blob_hash`.
    pub fn delete_blob(&self, blob_hash: &[u8; 32]) -> Result<(), StorageError> {
        let mut state = self.state.lock().expect("chunk store lock");
        self.delete_blob_locked(&mut state, blob_hash)
    }
}
