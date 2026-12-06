use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use bao_tree::io::outboard::PostOrderMemOutboard;
use mesh_chat::StaticRoster;
use mesh_chat::blobs::{
    BAO_BLOCK_SIZE, BackfillError, BackfillExporter, BlobEncoder, BlobError, BlobKey, BlobPointer,
    BlobPuller, ChunkSource, EncodedBlob, HandleAdmissionProvider, InMemoryChunkSource,
    PendingBackfillRequest, SparseMemoryStore, VaultChunkStore,
};
use mesh_chat::limits::{
    MAX_BACKFILL_REQUEST_BYTES, MAX_BLOB_BYTES, MAX_BLOB_POINTER_BYTES, MAX_CHECKPOINT_BYTES,
    MAX_GROUP_ID_BYTES, MAX_HISTORY_BUNDLE_BYTES, MAX_HISTORY_OFFER_BYTES, MAX_MIME_BYTES,
    MAX_RANGE_CHUNKS, MAX_RANGE_RESPONSE_BYTES, expected_ciphertext_len, total_chunks,
};
use mesh_chat::storage::FsChunkStore;
use serde::Serialize;

use crate::{
    DeviceHandle, GroupHandle, MAX_PATH_BYTES, MAX_ROSTER_MEMBERS, MESH_CHAT_ERR_AUTH,
    MESH_CHAT_ERR_INTERNAL, MESH_CHAT_ERR_INVALID_ARG, MESH_CHAT_ERR_NOT_FOUND,
    MESH_CHAT_ERR_PANIC, MESH_CHAT_ERR_POISONED, MESH_CHAT_ERR_PROTOCOL, MESH_CHAT_ERR_STORAGE,
    MESH_CHAT_ERR_TOO_LARGE, MESH_CHAT_OK, check_exporter_active, clear_last_error, encode_hex,
    extract_panic_message, ffi_guard, ffi_guard_device, ffi_guard_group_device, map_handle_error,
    poison_device, poison_group, read_bytes, read_fixed_32, read_key_list_32, read_utf8,
    register_exporter_handle, set_last_error, with_device_ref, with_device_wrapper_mut,
    with_group_mut_checked, write_owned_bytes, write_two_owned_bytes,
};

const MAX_BLOB_PLAINTEXT_LEN: usize = MAX_BLOB_BYTES as usize;
const MAX_ACTIVE_BACKFILL_OFFERS: usize = 4;

static SHARED_CHUNK_STORES: OnceLock<Mutex<HashMap<PathBuf, Weak<FsChunkStore>>>> = OnceLock::new();

enum PullStore {
    Memory(SparseMemoryStore),
    Fs(Arc<FsChunkStore>),
}

pub struct BlobPullerHandle {
    owner_device_id: Option<u64>,
    inner: Option<(BlobPuller, PullStore)>,
    poisoned: bool,
}

fn map_blob_error(err: &BlobError) -> i32 {
    match err {
        BlobError::Storage(_) => MESH_CHAT_ERR_STORAGE,
        BlobError::BlobNotFound => MESH_CHAT_ERR_NOT_FOUND,
        BlobError::Limits(_)
        | BlobError::MimeTooLong(_)
        | BlobError::PointerTooLarge(_)
        | BlobError::RangeTooLarge(_)
        | BlobError::BaoRangeTooLarge { .. } => MESH_CHAT_ERR_TOO_LARGE,
        BlobError::InvalidChunkRange { .. } => MESH_CHAT_ERR_INVALID_ARG,
        _ => MESH_CHAT_ERR_PROTOCOL,
    }
}

fn ffi_guard_puller(op_name: &str, handle: *mut BlobPullerHandle, f: impl FnOnce() -> i32) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            if !handle.is_null() {
                // SAFETY: Only called from catch_unwind after a panic on `handle`.
                unsafe {
                    (*handle).poisoned = true;
                }
            }
            let detail = extract_panic_message(payload);
            set_last_error(format!("native panic in {op_name}: {detail}"));
            MESH_CHAT_ERR_PANIC
        }
    }
}

fn with_puller_mut<T>(
    handle: *mut BlobPullerHandle,
    f: impl FnOnce(Option<u64>, &mut BlobPuller, &mut PullStore) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null blob puller handle");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: Caller passes a unique mutable opaque handle on the owning isolate.
    let wrapper = unsafe { &mut *handle };
    if wrapper.poisoned {
        set_last_error("blob puller handle is poisoned after an earlier native panic");
        return Err(MESH_CHAT_ERR_POISONED);
    }
    let Some((ref mut puller, ref mut store)) = wrapper.inner else {
        set_last_error("blob puller handle has been freed");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    };
    f(wrapper.owner_device_id, puller, store)
}

#[derive(Serialize)]
struct BlobPointerMetadataDto {
    blob_hash_hex: String,
    total_plaintext_bytes: u64,
    total_ciphertext_bytes: u64,
    total_chunks: u64,
    mime_type: String,
}

#[derive(Serialize)]
struct ChunkRangeRequestDto {
    start_chunk: u64,
    chunk_count: u64,
}

#[derive(Serialize)]
struct HistoryBackfillAppliedDto {
    imported_count: usize,
    deduplicated_count: usize,
    next_cursor_hex: Option<String>,
}

fn open_or_get_shared_fs_store(dir: PathBuf) -> Result<Arc<FsChunkStore>, i32> {
    fs::create_dir_all(&dir).map_err(|e| {
        set_last_error(format!("create chunk_dir failed: {e}"));
        MESH_CHAT_ERR_STORAGE
    })?;
    let canon = fs::canonicalize(&dir).unwrap_or(dir);
    let registry = SHARED_CHUNK_STORES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = registry.lock().map_err(|_| {
        set_last_error("shared chunk store registry poisoned");
        MESH_CHAT_ERR_INTERNAL
    })?;
    guard.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = guard.get(&canon).and_then(Weak::upgrade) {
        return Ok(existing);
    }
    let fs_store = FsChunkStore::open(&canon, None).map_err(|e| {
        set_last_error(e.to_string());
        MESH_CHAT_ERR_STORAGE
    })?;
    let arc = Arc::new(fs_store);
    guard.insert(canon, Arc::downgrade(&arc));
    Ok(arc)
}

fn open_pull_store(
    device_handle: *mut DeviceHandle,
    chunk_dir_ptr: *const u8,
    chunk_dir_len: usize,
) -> Result<(Option<u64>, PullStore), i32> {
    if chunk_dir_len == 0 {
        if !chunk_dir_ptr.is_null() {
            set_last_error("chunk_dir cannot be empty when pointer is non-null");
            return Err(MESH_CHAT_ERR_INVALID_ARG);
        }
        if !device_handle.is_null() {
            set_last_error("device_handle must be null for in-memory BlobPuller");
            return Err(MESH_CHAT_ERR_INVALID_ARG);
        }
        return Ok((None, PullStore::Memory(SparseMemoryStore::default())));
    }
    if device_handle.is_null() {
        set_last_error("device_handle is required when chunk_dir is provided");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    let dir = read_utf8(chunk_dir_ptr, chunk_dir_len, MAX_PATH_BYTES)?;
    with_device_ref(device_handle, |device_id, _| {
        let store = open_or_get_shared_fs_store(PathBuf::from(dir))?;
        Ok((Some(device_id), PullStore::Fs(store)))
    })
}

// ---------------------------------------------------------------------------
// Lazy Blobs
// ---------------------------------------------------------------------------

/// Encrypt `plaintext` into chunked ChaCha20Poly1305 ciphertext and a canonical `BlobPointer`.
///
/// # Safety
///
/// - `plaintext_ptr`, `mime_ptr`, `out_ptr_cbor_buf`, `out_ptr_cbor_len`, `out_ct_buf`, `out_ct_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_encode(
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    mime_ptr: *const u8,
    mime_len: usize,
    out_ptr_cbor_buf: *mut *mut u8,
    out_ptr_cbor_len: *mut usize,
    out_ct_buf: *mut *mut u8,
    out_ct_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_blob_encode", || {
        let plaintext = match read_bytes(plaintext_ptr, plaintext_len, MAX_BLOB_PLAINTEXT_LEN) {
            Ok(b) => b,
            Err(code) => return code,
        };
        let mime = match read_utf8(mime_ptr, mime_len, MAX_MIME_BYTES) {
            Ok(s) if !s.is_empty() => s,
            Ok(_) => {
                set_last_error("mime cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let mut encoded = match BlobEncoder::encode_bytes(plaintext, &mime) {
            Ok(e) => e,
            Err(e) => {
                set_last_error(e.to_string());
                return map_blob_error(&e);
            }
        };
        let ptr_cbor = match encoded.pointer.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                encoded.pointer.zeroize_key();
                set_last_error(e.to_string());
                return map_blob_error(&e);
            }
        };
        encoded.pointer.zeroize_key();
        match write_two_owned_bytes(
            ptr_cbor,
            out_ptr_cbor_buf,
            out_ptr_cbor_len,
            encoded.ciphertext,
            out_ct_buf,
            out_ct_len,
        ) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Inspect a canonical CBOR `BlobPointer` without exposing the symmetric `BlobKey`.
///
/// # Safety
///
/// - `ptr_cbor_ptr`, `out_json_buf`, and `out_json_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_pointer_inspect(
    ptr_cbor_ptr: *const u8,
    ptr_cbor_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_blob_pointer_inspect", || {
        let ptr_bytes = match read_bytes(ptr_cbor_ptr, ptr_cbor_len, MAX_BLOB_POINTER_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("pointer_cbor cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let mut pointer = match BlobPointer::from_bytes(ptr_bytes) {
            Ok(p) => p,
            Err(e) => {
                set_last_error(e.to_string());
                return map_blob_error(&e);
            }
        };
        let chunks = match total_chunks(pointer.plaintext_bytes) {
            Ok(c) => c,
            Err(e) => {
                pointer.zeroize_key();
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_TOO_LARGE;
            }
        };
        let total_ct = match expected_ciphertext_len(pointer.plaintext_bytes) {
            Ok(c) => c,
            Err(e) => {
                pointer.zeroize_key();
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_TOO_LARGE;
            }
        };
        let dto = BlobPointerMetadataDto {
            blob_hash_hex: encode_hex(&pointer.blob_hash),
            total_plaintext_bytes: pointer.plaintext_bytes,
            total_ciphertext_bytes: total_ct,
            total_chunks: chunks,
            mime_type: pointer.mime.clone(),
        };
        pointer.zeroize_key();
        let json = match serde_json::to_vec(&dto) {
            Ok(j) => j,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_INTERNAL;
            }
        };
        match write_owned_bytes(json, out_json_buf, out_json_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Serve a Bao-verified range from ciphertext using only public `blob_hash` and `total_plaintext_bytes` (no `BlobKey`).
///
/// # Safety
///
/// - `ct_ptr`, `blob_hash_ptr` (32 bytes), `out_bao_buf`, `out_bao_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_serve_range(
    ct_ptr: *const u8,
    ct_len: usize,
    blob_hash_ptr: *const u8,
    blob_hash_len: usize,
    total_plaintext_bytes: u64,
    start_chunk: u64,
    chunk_count: u64,
    out_bao_buf: *mut *mut u8,
    out_bao_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_blob_serve_range", || {
        if total_plaintext_bytes > MAX_BLOB_BYTES {
            set_last_error(format!(
                "total_plaintext_bytes {total_plaintext_bytes} exceeds MAX_BLOB_BYTES ({MAX_BLOB_BYTES})"
            ));
            return MESH_CHAT_ERR_TOO_LARGE;
        }
        if chunk_count == 0 {
            set_last_error("chunk_count must be >= 1");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        if chunk_count > MAX_RANGE_CHUNKS {
            set_last_error(format!(
                "chunk_count {chunk_count} exceeds MAX_RANGE_CHUNKS ({MAX_RANGE_CHUNKS})"
            ));
            return MESH_CHAT_ERR_TOO_LARGE;
        }
        let blob_hash = match read_fixed_32(blob_hash_ptr, blob_hash_len, "blob_hash") {
            Ok(h) => h,
            Err(code) => return code,
        };
        let expected_ct = match expected_ciphertext_len(total_plaintext_bytes) {
            Ok(len) => len,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_TOO_LARGE;
            }
        };
        let max_ct_len = expected_ciphertext_len(MAX_BLOB_BYTES).unwrap_or(u64::MAX) as usize;
        let ct = match read_bytes(ct_ptr, ct_len, max_ct_len) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("ciphertext cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        if ct.len() as u64 != expected_ct {
            set_last_error(format!(
                "ciphertext length {} does not match expected {expected_ct}",
                ct.len()
            ));
            return MESH_CHAT_ERR_PROTOCOL;
        }
        if blake3::hash(ct).as_bytes() != &blob_hash {
            set_last_error("ciphertext hash does not match blob_hash");
            return MESH_CHAT_ERR_PROTOCOL;
        }
        let outboard = PostOrderMemOutboard::create(ct, BAO_BLOCK_SIZE);
        let pointer = BlobPointer {
            blob_hash,
            blob_key: BlobKey([0u8; 32]),
            plaintext_bytes: total_plaintext_bytes,
            ciphertext_bytes: expected_ct,
            mime: "application/octet-stream".to_owned(),
        };
        let encoded = EncodedBlob {
            pointer,
            ciphertext: ct.to_vec(),
            outboard,
        };
        let mut source = InMemoryChunkSource::default();
        source.insert(&encoded);
        let bao = match source.serve_range(&blob_hash, start_chunk, chunk_count) {
            Ok(b) => b,
            Err(e) => {
                set_last_error(e.to_string());
                return map_blob_error(&e);
            }
        };
        match write_owned_bytes(bao, out_bao_buf, out_bao_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Serve a Bao-encoded range directly from a ciphertext file on disk.
///
/// # Safety
///
/// - `path_ptr`, `blob_hash_ptr`, `out_bao_buf`, and `out_bao_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_serve_range_from_file(
    path_ptr: *const u8,
    path_len: usize,
    blob_hash_ptr: *const u8,
    blob_hash_len: usize,
    total_plaintext_bytes: u64,
    start_chunk: u64,
    chunk_count: u64,
    outboard_path_ptr: *const u8,
    outboard_path_len: usize,
    out_bao_buf: *mut *mut u8,
    out_bao_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_blob_serve_range_from_file", || {
        let path_str = match read_utf8(path_ptr, path_len, 4096) {
            Ok(s) if !s.is_empty() => s,
            Ok(_) => {
                set_last_error("file_path cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let outboard_str = if outboard_path_len == 0 {
            None
        } else {
            match read_utf8(outboard_path_ptr, outboard_path_len, 4096) {
                Ok(s) if !s.is_empty() => Some(s),
                Ok(_) => None,
                Err(code) => return code,
            }
        };
        let blob_hash = match read_fixed_32(blob_hash_ptr, blob_hash_len, "blob_hash") {
            Ok(h) => h,
            Err(code) => return code,
        };
        let bao = match mesh_chat::serve_range_from_file(
            std::path::Path::new(&path_str),
            &blob_hash,
            total_plaintext_bytes,
            start_chunk,
            chunk_count,
            outboard_str.as_deref().map(std::path::Path::new),
        ) {
            Ok(b) => b,
            Err(e) => {
                set_last_error(e.to_string());
                return map_blob_error(&e);
            }
        };
        match write_owned_bytes(bao, out_bao_buf, out_bao_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Start a new `BlobPuller` for `ptr_cbor` (in-memory if `chunk_dir_len == 0`, or `VaultChunkStore`-backed).
///
/// # Safety
///
/// - `ptr_cbor_ptr`, `device_handle`, `chunk_dir_ptr`, and `out_handle` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_puller_start(
    ptr_cbor_ptr: *const u8,
    ptr_cbor_len: usize,
    device_handle: *mut DeviceHandle,
    chunk_dir_ptr: *const u8,
    chunk_dir_len: usize,
    out_handle: *mut *mut BlobPullerHandle,
) -> i32 {
    ffi_guard("mesh_chat_blob_puller_start", || {
        if out_handle.is_null() {
            set_last_error("null out_handle");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let ptr_bytes = match read_bytes(ptr_cbor_ptr, ptr_cbor_len, MAX_BLOB_POINTER_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("pointer_cbor cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let pointer = match BlobPointer::from_bytes(ptr_bytes) {
            Ok(p) => p,
            Err(e) => {
                set_last_error(e.to_string());
                return map_blob_error(&e);
            }
        };
        let (owner_device_id, store) =
            match open_pull_store(device_handle, chunk_dir_ptr, chunk_dir_len) {
                Ok(v) => v,
                Err(code) => return code,
            };
        let puller = match BlobPuller::start(pointer) {
            Ok(p) => p,
            Err(e) => {
                set_last_error(e.to_string());
                return map_blob_error(&e);
            }
        };
        let boxed = Box::new(BlobPullerHandle {
            owner_device_id,
            inner: Some((puller, store)),
            poisoned: false,
        });
        // SAFETY: `out_handle` checked non-null above.
        unsafe {
            *out_handle = Box::into_raw(boxed);
        }
        MESH_CHAT_OK
    })
}

/// Resume a `BlobPuller` from a saved `checkpoint` against `ptr_cbor` and optional `(device_handle, chunk_dir)`.
///
/// # Safety
///
/// - `ptr_cbor_ptr`, `checkpoint_ptr`, `device_handle`, `chunk_dir_ptr`, and `out_handle` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_puller_resume(
    ptr_cbor_ptr: *const u8,
    ptr_cbor_len: usize,
    checkpoint_ptr: *const u8,
    checkpoint_len: usize,
    device_handle: *mut DeviceHandle,
    chunk_dir_ptr: *const u8,
    chunk_dir_len: usize,
    out_handle: *mut *mut BlobPullerHandle,
) -> i32 {
    ffi_guard("mesh_chat_blob_puller_resume", || {
        if out_handle.is_null() {
            set_last_error("null out_handle");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let ptr_bytes = match read_bytes(ptr_cbor_ptr, ptr_cbor_len, MAX_BLOB_POINTER_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("pointer_cbor cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let checkpoint = match read_bytes(checkpoint_ptr, checkpoint_len, MAX_CHECKPOINT_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("checkpoint cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let pointer = match BlobPointer::from_bytes(ptr_bytes) {
            Ok(p) => p,
            Err(e) => {
                set_last_error(e.to_string());
                return map_blob_error(&e);
            }
        };
        let (owner_device_id, store) =
            match open_pull_store(device_handle, chunk_dir_ptr, chunk_dir_len) {
                Ok(v) => v,
                Err(code) => return code,
            };
        let puller = match &store {
            PullStore::Memory(m) => match BlobPuller::resume_from_progress(&pointer, checkpoint, m)
            {
                Ok(p) => p,
                Err(e) => {
                    set_last_error(e.to_string());
                    return map_blob_error(&e);
                }
            },
            PullStore::Fs(f) => {
                let res = with_device_ref(device_handle, |_, dev| {
                    let vault_store = VaultChunkStore::new(f.as_ref(), dev.storage());
                    BlobPuller::resume_from_progress(&pointer, checkpoint, &vault_store).map_err(
                        |e| {
                            set_last_error(e.to_string());
                            map_blob_error(&e)
                        },
                    )
                });
                match res {
                    Ok(p) => p,
                    Err(code) => return code,
                }
            }
        };
        let boxed = Box::new(BlobPullerHandle {
            owner_device_id,
            inner: Some((puller, store)),
            poisoned: false,
        });
        // SAFETY: `out_handle` checked non-null above.
        unsafe {
            *out_handle = Box::into_raw(boxed);
        }
        MESH_CHAT_OK
    })
}

/// Free a `BlobPullerHandle`.
///
/// # Safety
///
/// - `handle` must be null or a valid pointer returned by `mesh_chat_blob_puller_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_puller_free(handle: *mut BlobPullerHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            // SAFETY: Caller transfers ownership back to native code.
            unsafe {
                drop(Box::from_raw(handle));
            }
        }
    }));
}

/// Read `received_count`, `total_chunks`, and `is_complete` from `handle`.
///
/// # Safety
///
/// - `handle`, `out_received`, `out_total`, and `out_is_complete` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_puller_status(
    handle: *mut BlobPullerHandle,
    out_received: *mut u64,
    out_total: *mut u64,
    out_is_complete: *mut u8,
) -> i32 {
    ffi_guard_puller("mesh_chat_blob_puller_status", handle, || {
        if out_received.is_null() || out_total.is_null() || out_is_complete.is_null() {
            set_last_error("null status output pointer");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        match with_puller_mut(handle, |_, puller, _| {
            // SAFETY: Output pointers checked non-null above.
            unsafe {
                *out_received = puller.received_count();
                *out_total = puller.total_chunks();
                *out_is_complete = u8::from(puller.is_complete());
            }
            Ok(())
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Return the next `(start_chunk, chunk_count)` requests as a JSON array.
///
/// # Safety
///
/// - `handle`, `out_json_buf`, and `out_json_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_puller_next_requests(
    handle: *mut BlobPullerHandle,
    max_batch: usize,
    max_chunks_per_range: u64,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_puller("mesh_chat_blob_puller_next_requests", handle, || {
        if max_batch > 1024 {
            set_last_error("max_batch exceeds 1024");
            return MESH_CHAT_ERR_TOO_LARGE;
        }
        if max_chunks_per_range == 0 {
            set_last_error("max_chunks_per_range must be >= 1");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        if max_chunks_per_range > MAX_RANGE_CHUNKS {
            set_last_error(format!(
                "max_chunks_per_range {max_chunks_per_range} exceeds MAX_RANGE_CHUNKS ({MAX_RANGE_CHUNKS})"
            ));
            return MESH_CHAT_ERR_TOO_LARGE;
        }
        match with_puller_mut(handle, |_, puller, _| {
            let reqs = puller.next_requests(max_batch, max_chunks_per_range);
            let dtos: Vec<ChunkRangeRequestDto> = reqs
                .into_iter()
                .map(|(start_chunk, chunk_count)| ChunkRangeRequestDto {
                    start_chunk,
                    chunk_count,
                })
                .collect();
            let json = serde_json::to_vec(&dtos).map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_INTERNAL
            })?;
            write_owned_bytes(json, out_json_buf, out_json_len)
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Verify and ingest a Bao range response into `handle`'s chunk store.
///
/// # Safety
///
/// - `handle`, `device_handle` (if disk-backed), and `bao_ptr` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_puller_ingest_range(
    handle: *mut BlobPullerHandle,
    device_handle: *mut DeviceHandle,
    start_chunk: u64,
    chunk_count: u64,
    bao_ptr: *const u8,
    bao_len: usize,
) -> i32 {
    ffi_guard_puller("mesh_chat_blob_puller_ingest_range", handle, || {
        if chunk_count == 0 {
            set_last_error("chunk_count must be >= 1");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        if chunk_count > MAX_RANGE_CHUNKS {
            set_last_error(format!(
                "chunk_count {chunk_count} exceeds MAX_RANGE_CHUNKS ({MAX_RANGE_CHUNKS})"
            ));
            return MESH_CHAT_ERR_TOO_LARGE;
        }
        let bao = match read_bytes(bao_ptr, bao_len, MAX_RANGE_RESPONSE_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("bao range bytes cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        match with_puller_mut(handle, |owner_id, puller, store| match store {
            PullStore::Memory(m) => puller
                .ingest_range(start_chunk, chunk_count, bao, m)
                .map_err(|e| {
                    set_last_error(e.to_string());
                    map_blob_error(&e)
                }),
            PullStore::Fs(f) => with_device_ref(device_handle, |device_id, dev| {
                if owner_id != Some(device_id) {
                    set_last_error("blob puller does not belong to this device");
                    return Err(MESH_CHAT_ERR_INVALID_ARG);
                }
                let vault_store = VaultChunkStore::new(f.as_ref(), dev.storage());
                puller
                    .ingest_range(start_chunk, chunk_count, bao, &vault_store)
                    .map_err(|e| {
                        set_last_error(e.to_string());
                        map_blob_error(&e)
                    })
            }),
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Serialize a resumable progress checkpoint for `handle`.
///
/// # Safety
///
/// - `handle`, `out_buf`, and `out_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_puller_save_progress(
    handle: *mut BlobPullerHandle,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard_puller(
        "mesh_chat_blob_puller_save_progress",
        handle,
        || match with_puller_mut(handle, |_, puller, _| {
            let bytes = puller.save_progress().map_err(|e| {
                set_last_error(e.to_string());
                map_blob_error(&e)
            })?;
            write_owned_bytes(bytes, out_buf, out_len)
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        },
    )
}

/// Decrypt and assemble the complete verified plaintext from `handle`.
///
/// # Safety
///
/// - `handle`, `device_handle` (if disk-backed), `out_pt_buf`, and `out_pt_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_blob_puller_finish(
    handle: *mut BlobPullerHandle,
    device_handle: *mut DeviceHandle,
    out_pt_buf: *mut *mut u8,
    out_pt_len: *mut usize,
) -> i32 {
    ffi_guard_puller(
        "mesh_chat_blob_puller_finish",
        handle,
        || match with_puller_mut(handle, |owner_id, puller, store| {
            let mut out = Vec::new();
            match store {
                PullStore::Memory(m) => puller.finish(m, &mut out).map_err(|e| {
                    set_last_error(e.to_string());
                    map_blob_error(&e)
                })?,
                PullStore::Fs(f) => with_device_ref(device_handle, |device_id, dev| {
                    if owner_id != Some(device_id) {
                        set_last_error("blob puller does not belong to this device");
                        return Err(MESH_CHAT_ERR_INVALID_ARG);
                    }
                    let vault_store = VaultChunkStore::new(f.as_ref(), dev.storage());
                    puller.finish(&vault_store, &mut out).map_err(|e| {
                        set_last_error(e.to_string());
                        map_blob_error(&e)
                    })
                })?,
            }
            write_owned_bytes(out, out_pt_buf, out_pt_len)
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        },
    )
}

// ---------------------------------------------------------------------------
// History Bundle Import
// ---------------------------------------------------------------------------

/// Import a verified `HistoryBundle` into `group_handle` and persist updated history transactionally.
///
/// # Safety
///
/// - `group_handle`, `device_handle`, `bundle_ptr`, `out_json_buf`, and `out_json_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_import_history_bundle(
    group_handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    persona_join_epoch: u64,
    bundle_ptr: *const u8,
    bundle_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_import_history_bundle",
        group_handle,
        device_handle,
        || {
            let bundle_bytes = match read_bytes(bundle_ptr, bundle_len, MAX_HISTORY_BUNDLE_BYTES) {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => {
                    set_last_error("bundle bytes cannot be empty");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
            match with_group_mut_checked(group_handle, device_handle, |grp| {
                with_device_ref(device_handle, |_, dev| {
                    let applied = grp
                        .import_history_bundle(dev, persona_join_epoch, bundle_bytes)
                        .map_err(|e| {
                            set_last_error(e.to_string());
                            map_handle_error(&e)
                        })?;
                    let dto = HistoryBackfillAppliedDto {
                        imported_count: applied.imported_count,
                        deduplicated_count: applied.deduplicated_count,
                        next_cursor_hex: applied.next_cursor.as_ref().map(|c| encode_hex(c)),
                    };
                    let json = serde_json::to_vec(&dto).map_err(|e| {
                        set_last_error(e.to_string());
                        MESH_CHAT_ERR_INTERNAL
                    })?;
                    write_owned_bytes(json, out_json_buf, out_json_len)
                })
            }) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

// ---------------------------------------------------------------------------
// Device-Backed History Backfill (BackfillExporter & PendingBackfillRequest)
// ---------------------------------------------------------------------------

struct BackfillExporterState {
    exporter: BackfillExporter,
    chunk_source: InMemoryChunkSource,
    staged_records: BTreeMap<Vec<u8>, BTreeSet<[u8; 32]>>,
    active_offers: usize,
}

pub struct BackfillExporterHandle {
    owner_device_id: u64,
    handle_generation: u64,
    inner: Option<BackfillExporterState>,
    poisoned: bool,
}

pub struct PendingBackfillRequestHandle {
    owner_device_id: u64,
    inner: Option<PendingBackfillRequest>,
    poisoned: bool,
}

fn map_backfill_error(err: &BackfillError) -> i32 {
    match err {
        BackfillError::Auth(_) | BackfillError::DeviceMismatch | BackfillError::PersonaMismatch => {
            MESH_CHAT_ERR_AUTH
        }
        BackfillError::Blob(b) => map_blob_error(b),
        BackfillError::Cbor(mesh_chat::CborError::TooLarge { .. })
        | BackfillError::RequestTooLarge(_)
        | BackfillError::OfferTooLarge(_)
        | BackfillError::BundleTooLarge(_) => MESH_CHAT_ERR_TOO_LARGE,
        _ => MESH_CHAT_ERR_PROTOCOL,
    }
}

fn ffi_guard_exporter(
    op_name: &str,
    handle: *mut BackfillExporterHandle,
    f: impl FnOnce() -> i32,
) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            if !handle.is_null() {
                // SAFETY: caller guarantees `handle` is valid.
                unsafe {
                    (*handle).poisoned = true;
                }
            }
            set_last_error(format!(
                "panic in {op_name}: {}",
                extract_panic_message(payload)
            ));
            MESH_CHAT_ERR_PANIC
        }
    }
}

fn ffi_guard_exporter_device(
    op_name: &str,
    handle: *mut BackfillExporterHandle,
    device_handle: *mut DeviceHandle,
    f: impl FnOnce() -> i32,
) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            if !handle.is_null() {
                // SAFETY: caller guarantees `handle` is valid.
                unsafe {
                    (*handle).poisoned = true;
                }
            }
            poison_device(device_handle);
            set_last_error(format!(
                "panic in {op_name}: {}",
                extract_panic_message(payload)
            ));
            MESH_CHAT_ERR_PANIC
        }
    }
}

fn ffi_guard_exporter_group_device(
    op_name: &str,
    handle: *mut BackfillExporterHandle,
    group_handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    f: impl FnOnce() -> i32,
) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            if !handle.is_null() {
                // SAFETY: caller guarantees `handle` is valid.
                unsafe {
                    (*handle).poisoned = true;
                }
            }
            poison_group(group_handle);
            poison_device(device_handle);
            set_last_error(format!(
                "panic in {op_name}: {}",
                extract_panic_message(payload)
            ));
            MESH_CHAT_ERR_PANIC
        }
    }
}

fn ffi_guard_backfill_req_device(
    op_name: &str,
    handle: *mut PendingBackfillRequestHandle,
    device_handle: *mut DeviceHandle,
    f: impl FnOnce() -> i32,
) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            if !handle.is_null() {
                // SAFETY: caller guarantees `handle` is valid.
                unsafe {
                    (*handle).poisoned = true;
                }
            }
            poison_device(device_handle);
            set_last_error(format!(
                "panic in {op_name}: {}",
                extract_panic_message(payload)
            ));
            MESH_CHAT_ERR_PANIC
        }
    }
}

fn with_exporter_mut<T>(
    handle: *mut BackfillExporterHandle,
    f: impl FnOnce(u64, &mut BackfillExporterState) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null BackfillExporterHandle");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: caller guarantees `handle` is valid on the calling thread.
    let wrapper = unsafe { &mut *handle };
    if wrapper.poisoned {
        set_last_error("BackfillExporterHandle is poisoned");
        return Err(MESH_CHAT_ERR_POISONED);
    }
    let state = wrapper.inner.as_mut().ok_or_else(|| {
        set_last_error("BackfillExporterHandle is disposed");
        MESH_CHAT_ERR_INVALID_ARG
    })?;
    f(wrapper.owner_device_id, state)
}

fn with_exporter_mut_checked<T>(
    handle: *mut BackfillExporterHandle,
    device_handle: *const DeviceHandle,
    f: impl FnOnce(u64, &mut BackfillExporterState) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null BackfillExporterHandle");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: caller guarantees `handle` is valid on the calling thread.
    let wrapper = unsafe { &mut *handle };
    if wrapper.poisoned {
        set_last_error("BackfillExporterHandle is poisoned");
        return Err(MESH_CHAT_ERR_POISONED);
    }
    check_exporter_active(
        wrapper.owner_device_id,
        wrapper.handle_generation,
        device_handle,
    )?;
    let state = wrapper.inner.as_mut().ok_or_else(|| {
        set_last_error("BackfillExporterHandle is disposed");
        MESH_CHAT_ERR_INVALID_ARG
    })?;
    f(wrapper.owner_device_id, state)
}

fn with_backfill_req_mut<T>(
    handle: *mut PendingBackfillRequestHandle,
    f: impl FnOnce(u64, &mut PendingBackfillRequest) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null PendingBackfillRequestHandle");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: caller guarantees `handle` is valid on the calling thread.
    let wrapper = unsafe { &mut *handle };
    if wrapper.poisoned {
        set_last_error("PendingBackfillRequestHandle is poisoned");
        return Err(MESH_CHAT_ERR_POISONED);
    }
    let req = wrapper.inner.as_mut().ok_or_else(|| {
        set_last_error("PendingBackfillRequestHandle is disposed");
        MESH_CHAT_ERR_INVALID_ARG
    })?;
    f(wrapper.owner_device_id, req)
}

/// Construct a [`BackfillExporterHandle`] directly from a vault-backed `ChatDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_backfill_exporter_from_device(
    device_handle: *mut DeviceHandle,
    out_handle: *mut *mut BackfillExporterHandle,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_backfill_exporter_from_device",
        device_handle,
        || {
            if out_handle.is_null() {
                set_last_error("null out_handle");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            let res = with_device_wrapper_mut(device_handle, |dev_wrapper, dev| {
                let exporter = BackfillExporter::from_device(dev).map_err(|e| {
                    set_last_error(e.to_string());
                    map_backfill_error(&e)
                })?;
                let owner_device_id = dev_wrapper.device_id;
                let handle_generation = register_exporter_handle(dev_wrapper);
                let boxed = Box::new(BackfillExporterHandle {
                    owner_device_id,
                    handle_generation,
                    inner: Some(BackfillExporterState {
                        exporter,
                        chunk_source: InMemoryChunkSource::default(),
                        staged_records: BTreeMap::new(),
                        active_offers: 0,
                    }),
                    poisoned: false,
                });
                // SAFETY: `out_handle` checked non-null above.
                unsafe {
                    *out_handle = Box::into_raw(boxed);
                }
                Ok(())
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Free a [`BackfillExporterHandle`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_backfill_exporter_free(handle: *mut BackfillExporterHandle) {
    if !handle.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: caller transfers ownership back to Rust.
            let _ = unsafe { Box::from_raw(handle) };
        }));
    }
}

/// Enable or disable backfill export for `group_id` starting at `history_from_epoch`,
/// persisting the updated opt-in state into `device_handle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_backfill_exporter_set_group_opt_in(
    handle: *mut BackfillExporterHandle,
    device_handle: *mut DeviceHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    enabled: u8,
    history_from_epoch: u64,
) -> i32 {
    ffi_guard_exporter_device(
        "mesh_chat_backfill_exporter_set_group_opt_in",
        handle,
        device_handle,
        || {
            let group_id = match read_bytes(group_id_ptr, group_id_len, MAX_GROUP_ID_BYTES) {
                Ok(b) if !b.is_empty() => b.to_vec(),
                Ok(_) => {
                    set_last_error("group_id cannot be empty");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
            let res = with_exporter_mut_checked(handle, device_handle, |_, state| {
                with_device_ref(device_handle, |_, dev| {
                    state
                        .exporter
                        .set_group_opt_in_persisted(dev, group_id, enabled != 0, history_from_epoch)
                        .map_err(|e| {
                            set_last_error(e.to_string());
                            map_backfill_error(&e)
                        })
                })
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Stage all non-`Control` envelopes from `group_handle.chat_archive()` into `exporter`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_backfill_exporter_push_group_archive(
    handle: *mut BackfillExporterHandle,
    device_handle: *mut DeviceHandle,
    group_handle: *mut GroupHandle,
    out_pushed: *mut u64,
) -> i32 {
    ffi_guard_exporter_group_device(
        "mesh_chat_backfill_exporter_push_group_archive",
        handle,
        group_handle,
        device_handle,
        || {
            if out_pushed.is_null() {
                set_last_error("null out_pushed");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            let res = with_exporter_mut_checked(handle, device_handle, |_, state| {
                with_group_mut_checked(group_handle, device_handle, |grp| {
                    with_device_ref(device_handle, |_, _| {
                        let group_id = grp.group_id().to_vec();
                        let mut pushed = 0u64;
                        let history = grp.history();
                        let staged = state.staged_records.entry(group_id.clone()).or_default();
                        for msg_id in history.released_order() {
                            let Some(stored) = history.get(msg_id) else {
                                continue;
                            };
                            let env = &stored.envelope;
                            if matches!(env.channel, mesh_chat::Channel::Control) {
                                continue;
                            }
                            if staged.contains(&env.msg_id) {
                                continue;
                            }
                            state
                                .exporter
                                .push_record(group_id.clone(), env.clone())
                                .map_err(|e| {
                                    set_last_error(e.to_string());
                                    map_backfill_error(&e)
                                })?;
                            staged.insert(env.msg_id);
                            pushed = pushed.saturating_add(1);
                        }
                        // SAFETY: `out_pushed` checked non-null above.
                        unsafe {
                            *out_pushed = pushed;
                        }
                        Ok(())
                    })
                })
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Serve a `BackfillRequest` against `group_handle`'s admission state and return a signed `HistoryOffer`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn mesh_chat_backfill_exporter_serve_request(
    handle: *mut BackfillExporterHandle,
    device_handle: *mut DeviceHandle,
    group_handle: *mut GroupHandle,
    req_ptr: *const u8,
    req_len: usize,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    now: u64,
    offer_ttl_secs: u64,
    out_offer_buf: *mut *mut u8,
    out_offer_len: *mut usize,
) -> i32 {
    ffi_guard_exporter_group_device(
        "mesh_chat_backfill_exporter_serve_request",
        handle,
        group_handle,
        device_handle,
        || {
            let req_bytes = match read_bytes(req_ptr, req_len, MAX_BACKFILL_REQUEST_BYTES) {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => {
                    set_last_error("request bytes cannot be empty");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
            let roster_pks =
                match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
            let res = with_exporter_mut_checked(handle, device_handle, |_, state| {
                with_group_mut_checked(group_handle, device_handle, |grp| {
                    with_device_ref(device_handle, |_, dev| {
                        let pruned = state
                            .exporter
                            .prune_expired_offers_persisted(dev, now, &mut state.chunk_source)
                            .map_err(|e| {
                                set_last_error(e.to_string());
                                map_backfill_error(&e)
                            })?;
                        state.active_offers = state.active_offers.saturating_sub(pruned);
                        if state.active_offers >= MAX_ACTIVE_BACKFILL_OFFERS {
                            set_last_error(format!(
                                "active backfill offer limit reached ({MAX_ACTIVE_BACKFILL_OFFERS})"
                            ));
                            return Err(MESH_CHAT_ERR_TOO_LARGE);
                        }
                        let mut roster = StaticRoster::from_members(roster_pks);
                        roster.insert(dev.persona_pk());
                        let admission = HandleAdmissionProvider::new(grp, &roster);
                        let offer = state
                            .exporter
                            .serve_request_persisted(
                                dev,
                                req_bytes,
                                &roster,
                                &admission,
                                &dev.revocations,
                                now,
                                offer_ttl_secs,
                                &mut state.chunk_source,
                            )
                            .map_err(|e| {
                                set_last_error(e.to_string());
                                map_backfill_error(&e)
                            })?;
                        state.active_offers = state.active_offers.saturating_add(1);
                        write_owned_bytes(offer, out_offer_buf, out_offer_len)
                    })
                })
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Serve a Bao-verified range from the exporter's in-memory `InMemoryChunkSource`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_backfill_exporter_serve_range(
    handle: *mut BackfillExporterHandle,
    blob_hash_ptr: *const u8,
    blob_hash_len: usize,
    start_chunk: u64,
    chunk_count: u64,
    out_bao_buf: *mut *mut u8,
    out_bao_len: *mut usize,
) -> i32 {
    ffi_guard_exporter("mesh_chat_backfill_exporter_serve_range", handle, || {
        let blob_hash = match read_fixed_32(blob_hash_ptr, blob_hash_len, "blob_hash") {
            Ok(h) => h,
            Err(code) => return code,
        };
        if chunk_count == 0 || chunk_count > MAX_RANGE_CHUNKS {
            set_last_error(format!(
                "chunk_count must be 1..={MAX_RANGE_CHUNKS}, got {chunk_count}"
            ));
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        match with_exporter_mut(handle, |_, state| {
            let bao = state
                .chunk_source
                .serve_range(&blob_hash, start_chunk, chunk_count)
                .map_err(|e| {
                    set_last_error(e.to_string());
                    map_blob_error(&e)
                })?;
            write_owned_bytes(bao, out_bao_buf, out_bao_len)
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Mark an offer completed and remove its staged blob from the exporter's chunk source.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_backfill_exporter_complete_offer(
    handle: *mut BackfillExporterHandle,
    blob_hash_ptr: *const u8,
    blob_hash_len: usize,
) -> i32 {
    ffi_guard_exporter("mesh_chat_backfill_exporter_complete_offer", handle, || {
        let blob_hash = match read_fixed_32(blob_hash_ptr, blob_hash_len, "blob_hash") {
            Ok(h) => h,
            Err(code) => return code,
        };
        match with_exporter_mut(handle, |_, state| {
            state
                .exporter
                .complete_offer(&blob_hash, &mut state.chunk_source);
            state.active_offers = state.active_offers.saturating_sub(1);
            Ok(())
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Prune expired offers from the exporter's chunk source and persist replay cleanup,
/// returning the count pruned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_backfill_exporter_prune_expired(
    handle: *mut BackfillExporterHandle,
    device_handle: *mut DeviceHandle,
    now: u64,
    out_pruned: *mut u64,
) -> i32 {
    ffi_guard_exporter_device(
        "mesh_chat_backfill_exporter_prune_expired",
        handle,
        device_handle,
        || {
            if out_pruned.is_null() {
                set_last_error("null out_pruned");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            let res = with_exporter_mut_checked(handle, device_handle, |_, state| {
                with_device_ref(device_handle, |_, dev| {
                    let pruned = state
                        .exporter
                        .prune_expired_offers_persisted(dev, now, &mut state.chunk_source)
                        .map_err(|e| {
                            set_last_error(e.to_string());
                            map_backfill_error(&e)
                        })?;
                    state.active_offers = state.active_offers.saturating_sub(pruned);
                    // SAFETY: `out_pruned` checked non-null above.
                    unsafe {
                        *out_pruned = pruned as u64;
                    }
                    Ok(())
                })
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Create a signed `BackfillRequest` and its `PendingBackfillRequestHandle` for `device_handle`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn mesh_chat_backfill_request_create_for_device(
    device_handle: *mut DeviceHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    d2_join_epoch: u64,
    expires_at: u64,
    cursor_ptr: *const u8,
    cursor_len: usize,
    out_handle: *mut *mut PendingBackfillRequestHandle,
    out_req_buf: *mut *mut u8,
    out_req_len: *mut usize,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_backfill_request_create_for_device",
        device_handle,
        || {
            if out_handle.is_null() {
                set_last_error("null out_handle");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            let group_id = match read_bytes(group_id_ptr, group_id_len, MAX_GROUP_ID_BYTES) {
                Ok(b) if !b.is_empty() => b.to_vec(),
                Ok(_) => {
                    set_last_error("group_id cannot be empty");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
            let cursor: Option<[u8; 32]> = if cursor_len == 0 {
                if !cursor_ptr.is_null() {
                    set_last_error("cursor cannot be empty when pointer is non-null");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                None
            } else {
                match read_fixed_32(cursor_ptr, cursor_len, "cursor") {
                    Ok(c) => Some(c),
                    Err(code) => return code,
                }
            };
            let res = with_device_ref(device_handle, |device_id, dev| {
                let (pending, req_bytes) = PendingBackfillRequest::create_for_device(
                    dev,
                    group_id,
                    d2_join_epoch,
                    expires_at,
                    cursor,
                )
                .map_err(|e| {
                    set_last_error(e.to_string());
                    map_backfill_error(&e)
                })?;
                write_owned_bytes(req_bytes, out_req_buf, out_req_len)?;
                let boxed = Box::new(PendingBackfillRequestHandle {
                    owner_device_id: device_id,
                    inner: Some(pending),
                    poisoned: false,
                });
                // SAFETY: `out_handle` checked non-null above.
                unsafe {
                    *out_handle = Box::into_raw(boxed);
                }
                Ok(())
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Free a [`PendingBackfillRequestHandle`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_backfill_request_free(
    handle: *mut PendingBackfillRequestHandle,
) {
    if !handle.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: caller transfers ownership back to Rust.
            let _ = unsafe { Box::from_raw(handle) };
        }));
    }
}

/// Verify and HPKE-unseal a `HistoryOffer`, returning canonical CBOR `BlobPointer` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_backfill_request_unseal_offer(
    handle: *mut PendingBackfillRequestHandle,
    device_handle: *mut DeviceHandle,
    offer_ptr: *const u8,
    offer_len: usize,
    now: u64,
    out_ptr_cbor_buf: *mut *mut u8,
    out_ptr_cbor_len: *mut usize,
) -> i32 {
    ffi_guard_backfill_req_device(
        "mesh_chat_backfill_request_unseal_offer",
        handle,
        device_handle,
        || {
            let offer_bytes = match read_bytes(offer_ptr, offer_len, MAX_HISTORY_OFFER_BYTES) {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => {
                    set_last_error("offer bytes cannot be empty");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
            let res = with_backfill_req_mut(handle, |owner_id, pending| {
                with_device_ref(device_handle, |device_id, dev| {
                    if owner_id != device_id {
                        set_last_error("backfill request does not belong to this device");
                        return Err(MESH_CHAT_ERR_INVALID_ARG);
                    }
                    let mut ptr = pending
                        .unseal_offer(offer_bytes, &dev.revocations, now)
                        .map_err(|e| {
                            set_last_error(e.to_string());
                            map_backfill_error(&e)
                        })?;
                    let cbor = ptr.to_bytes().map_err(|e| {
                        ptr.zeroize_key();
                        set_last_error(e.to_string());
                        map_blob_error(&e)
                    })?;
                    ptr.zeroize_key();
                    write_owned_bytes(cbor, out_ptr_cbor_buf, out_ptr_cbor_len)
                })
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_encode_keyless_serve_pull_and_tamper_rejection() {
        let pt = vec![0xABu8; 40_000];
        let mime = b"application/octet-stream";
        let mut ptr_buf: *mut u8 = std::ptr::null_mut();
        let mut ptr_len: usize = 0;
        let mut ct_buf: *mut u8 = std::ptr::null_mut();
        let mut ct_len: usize = 0;
        assert_eq!(
            unsafe {
                mesh_chat_blob_encode(
                    pt.as_ptr(),
                    pt.len(),
                    mime.as_ptr(),
                    mime.len(),
                    &mut ptr_buf,
                    &mut ptr_len,
                    &mut ct_buf,
                    &mut ct_len,
                )
            },
            MESH_CHAT_OK
        );

        let ptr_slice = unsafe { std::slice::from_raw_parts(ptr_buf, ptr_len) };
        let parsed = BlobPointer::from_bytes(ptr_slice).unwrap();
        let blob_hash = parsed.blob_hash;
        let total_pt = parsed.plaintext_bytes;

        let mut puller: *mut BlobPullerHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                mesh_chat_blob_puller_start(
                    ptr_buf,
                    ptr_len,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    0,
                    &mut puller,
                )
            },
            MESH_CHAT_OK
        );

        let mut received: u64 = 0;
        let mut total: u64 = 0;
        let mut complete: u8 = 0;
        assert_eq!(
            unsafe {
                mesh_chat_blob_puller_status(puller, &mut received, &mut total, &mut complete)
            },
            MESH_CHAT_OK
        );
        assert_eq!(complete, 0);
        assert!(total >= 3);

        let mut bao_buf: *mut u8 = std::ptr::null_mut();
        let mut bao_len: usize = 0;
        assert_eq!(
            unsafe {
                mesh_chat_blob_serve_range(
                    ct_buf,
                    ct_len,
                    blob_hash.as_ptr(),
                    32,
                    total_pt,
                    0,
                    total,
                    &mut bao_buf,
                    &mut bao_len,
                )
            },
            MESH_CHAT_OK
        );

        // Tampered Bao range must be rejected
        let mut bad_bao = unsafe { std::slice::from_raw_parts(bao_buf, bao_len) }.to_vec();
        bad_bao[0] ^= 0xFF;
        assert_eq!(
            unsafe {
                mesh_chat_blob_puller_ingest_range(
                    puller,
                    std::ptr::null_mut(),
                    0,
                    total,
                    bad_bao.as_ptr(),
                    bad_bao.len(),
                )
            },
            MESH_CHAT_ERR_PROTOCOL
        );

        assert_eq!(
            unsafe {
                mesh_chat_blob_puller_ingest_range(
                    puller,
                    std::ptr::null_mut(),
                    0,
                    total,
                    bao_buf,
                    bao_len,
                )
            },
            MESH_CHAT_OK
        );

        let mut out_pt_buf: *mut u8 = std::ptr::null_mut();
        let mut out_pt_len: usize = 0;
        assert_eq!(
            unsafe {
                mesh_chat_blob_puller_finish(
                    puller,
                    std::ptr::null_mut(),
                    &mut out_pt_buf,
                    &mut out_pt_len,
                )
            },
            MESH_CHAT_OK
        );
        let recovered = unsafe { std::slice::from_raw_parts(out_pt_buf, out_pt_len) };
        assert_eq!(recovered, pt.as_slice());

        unsafe {
            crate::mesh_chat_secret_buffer_free(ptr_buf, ptr_len);
            crate::mesh_chat_buffer_free(ct_buf, ct_len);
            crate::mesh_chat_buffer_free(bao_buf, bao_len);
            crate::mesh_chat_secret_buffer_free(out_pt_buf, out_pt_len);
            mesh_chat_blob_puller_free(puller);
        }
    }

    #[test]
    fn shared_fs_chunk_store_reuses_arc_for_same_directory() {
        let dir = tempfile::tempdir().unwrap();
        let p1 = dir.path().join("chunks");
        let p2 = dir.path().join("chunks/.");
        let s1 = open_or_get_shared_fs_store(p1).unwrap();
        let s2 = open_or_get_shared_fs_store(p2).unwrap();
        assert!(Arc::ptr_eq(&s1, &s2));
    }
}
