use ed25519_dalek::SigningKey;
use mesh_chat::{
    AnchorProvider, AppArtifact, Argon2Params, BackupArchive, BackupGroupMetadata, Channel,
    ChatContent, ChatDevice, ChatEvent, ChatGroupHandle, ChatPersonaBinding, ContactBook,
    ContactProfile, ControlMessage, DeviceAuthorization, DeviceRevocation, Envelope, HandleError,
    MAX_ARTIFACT_PAYLOAD_BYTES, MAX_BACKUP_BYTES, MAX_CAUSAL_PARENTS, MAX_CONTACTS,
    MAX_DRAFT_BYTES, MAX_ENVELOPE_BYTES, MAX_GROUP_ID_BYTES, MAX_GROUP_LEAVES,
    MAX_IMPORT_FILE_BYTES, MAX_KEY_PACKAGE_BYTES, MAX_MIME_BYTES, MAX_PASSPHRASE_LEN,
    MAX_WELCOME_FRAME_BYTES, MAX_WIRE_FRAME_BYTES, MasterKey, MuteSetting, NotificationPrefs,
    P2pReceiveOutcome, PresenceControl, QolError, RecoveryKey, SafetyNumber, StaticRoster,
    StorageError, TrustLevel, WRAPPED_MASTER_KEY_BYTES, clear_draft, compute_p2p_delivery_id,
    export_backup, export_csv, export_vcard, import_csv, import_vcard, load_draft, restore_backup,
    save_draft, search_messages, unwrap_master_key, wrap_master_key,
};
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::raw::c_char;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::slice;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::{Zeroize, Zeroizing};

mod blobs;
mod transport;

pub const MESH_CHAT_OK: i32 = 0;
pub const MESH_CHAT_ERR_PANIC: i32 = -1;
pub const MESH_CHAT_ERR_INVALID_ARG: i32 = -2;
pub const MESH_CHAT_ERR_STORAGE: i32 = -3;
pub const MESH_CHAT_ERR_PROTOCOL: i32 = -4;
pub const MESH_CHAT_ERR_AUTH: i32 = -5;
pub const MESH_CHAT_ERR_QOL: i32 = -6;
pub const MESH_CHAT_ERR_NOT_FOUND: i32 = -7;
pub const MESH_CHAT_ERR_TOO_LARGE: i32 = -8;
pub const MESH_CHAT_ERR_INTERNAL: i32 = -9;
pub const MESH_CHAT_ERR_POISONED: i32 = -10;
pub const MESH_CHAT_ERR_RETRYABLE: i32 = -11;

pub(crate) const MAX_PATH_BYTES: usize = 4096;
pub(crate) const MAX_ROSTER_MEMBERS: usize = MAX_GROUP_LEAVES;
const MAX_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_BACKUP_EXPORT_JSON_BYTES: usize = MAX_BACKUP_BYTES * 2 + 1024 * 1024;
const MAX_ADD_LEAVES_JSON_BYTES: usize = MAX_GROUP_LEAVES * MAX_KEY_PACKAGE_BYTES * 2 + 65_536;
const MAX_PRESENCE_BYTES: usize = 256;
const MAX_SEARCH_RESULTS: usize = 10_000;

static NEXT_DEVICE_ID: AtomicU64 = AtomicU64::new(1);
static ANCHOR_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static LAST_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

pub(crate) fn clear_last_error() {
    LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = None;
    });
}

pub(crate) fn set_last_error(msg: impl Into<String>) {
    LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = Some(msg.into());
    });
}

pub(crate) fn extract_panic_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown native panic".to_owned()
    }
}

pub(crate) fn ffi_guard(op_name: &str, f: impl FnOnce() -> i32) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            let detail = extract_panic_message(payload);
            set_last_error(format!("native panic in {op_name}: {detail}"));
            MESH_CHAT_ERR_PANIC
        }
    }
}

pub(crate) fn ffi_guard_device(
    op_name: &str,
    device: *mut DeviceHandle,
    f: impl FnOnce() -> i32,
) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            poison_device(device);
            let detail = extract_panic_message(payload);
            set_last_error(format!("native panic in {op_name}: {detail}"));
            MESH_CHAT_ERR_PANIC
        }
    }
}

fn ffi_guard_group(op_name: &str, group: *mut GroupHandle, f: impl FnOnce() -> i32) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            poison_group(group);
            let detail = extract_panic_message(payload);
            set_last_error(format!("native panic in {op_name}: {detail}"));
            MESH_CHAT_ERR_PANIC
        }
    }
}

pub(crate) fn ffi_guard_group_device(
    op_name: &str,
    group: *mut GroupHandle,
    device: *mut DeviceHandle,
    f: impl FnOnce() -> i32,
) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            poison_group(group);
            poison_device(device);
            let detail = extract_panic_message(payload);
            set_last_error(format!("native panic in {op_name}: {detail}"));
            MESH_CHAT_ERR_PANIC
        }
    }
}

struct FileAnchor {
    path: PathBuf,
    mu: Mutex<()>,
}

impl FileAnchor {
    fn new(path: PathBuf) -> Self {
        if let (Some(parent), Some(base)) = (path.parent(), path.file_name()) {
            let mut prefix = base.to_os_string();
            prefix.push(".tmp.");
            if let Ok(entries) = fs::read_dir(parent) {
                for entry in entries.flatten() {
                    if entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(&prefix.to_string_lossy().into_owned())
                    {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
        Self {
            path,
            mu: Mutex::new(()),
        }
    }
}

impl AnchorProvider for FileAnchor {
    fn read_commit_seq(&self) -> Result<u64, StorageError> {
        let _guard = self
            .mu
            .lock()
            .map_err(|_| StorageError::Anchor("anchor mutex poisoned".into()))?;
        match fs::read(&self.path) {
            Ok(bytes) => {
                if bytes.len() != 8 {
                    return Err(StorageError::Anchor(format!(
                        "corrupt anchor file length: {}",
                        bytes.len()
                    )));
                }
                let arr: [u8; 8] = bytes.try_into().expect("8 bytes");
                Ok(u64::from_le_bytes(arr))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(StorageError::Anchor(format!("read anchor failed: {e}"))),
        }
    }

    fn advance_commit_seq(&self, new_seq: u64) -> Result<(), StorageError> {
        let _guard = self
            .mu
            .lock()
            .map_err(|_| StorageError::Anchor("anchor mutex poisoned".into()))?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| StorageError::Anchor(format!("create anchor dir failed: {e}")))?;
        }
        let current = match fs::read(&self.path) {
            Ok(bytes) => {
                if bytes.len() != 8 {
                    return Err(StorageError::Anchor(format!(
                        "corrupt anchor file length: {}",
                        bytes.len()
                    )));
                }
                u64::from_le_bytes(bytes.try_into().expect("8 bytes"))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(StorageError::Anchor(format!("read anchor failed: {e}"))),
        };
        if new_seq <= current {
            return Ok(());
        }
        let seq = ANCHOR_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
        let tmp_path = PathBuf::from(tmp_os);
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| StorageError::Anchor(format!("open tmp anchor failed: {e}")))?;
        f.write_all(&new_seq.to_le_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| StorageError::Anchor(format!("write tmp anchor failed: {e}")))?;
        drop(f);
        fs::rename(&tmp_path, &self.path)
            .map_err(|e| StorageError::Anchor(format!("rename anchor failed: {e}")))?;
        #[cfg(unix)]
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

pub struct DeviceHandle {
    device_id: u64,
    next_group_gen: u64,
    active_group_generations: HashMap<Vec<u8>, u64>,
    active_exporter_gen: u64,
    inner: Option<ChatDevice>,
    poisoned: bool,
}

pub struct GroupHandle {
    owner_device_id: u64,
    group_id: Vec<u8>,
    handle_generation: u64,
    inner: Option<ChatGroupHandle>,
    poisoned: bool,
}

pub(crate) fn map_handle_error(err: &HandleError) -> i32 {
    if err.is_retryable() {
        return MESH_CHAT_ERR_RETRYABLE;
    }
    match err {
        HandleError::Storage(_) => MESH_CHAT_ERR_STORAGE,
        HandleError::Auth(_) => MESH_CHAT_ERR_AUTH,
        HandleError::Qol(_) => MESH_CHAT_ERR_QOL,
        HandleError::FrameTooLarge { .. } => MESH_CHAT_ERR_TOO_LARGE,
        _ => MESH_CHAT_ERR_PROTOCOL,
    }
}

fn map_qol_error(err: &QolError) -> i32 {
    match err {
        QolError::Storage(_) => MESH_CHAT_ERR_STORAGE,
        QolError::BackupTooLarge { .. } => MESH_CHAT_ERR_TOO_LARGE,
        _ => MESH_CHAT_ERR_QOL,
    }
}

pub(crate) fn read_bytes<'a>(ptr: *const u8, len: usize, max_len: usize) -> Result<&'a [u8], i32> {
    if len > max_len {
        set_last_error(format!("input length {len} exceeds ceiling {max_len}"));
        return Err(MESH_CHAT_ERR_TOO_LARGE);
    }
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        set_last_error("null pointer for non-empty buffer");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len` bytes for the duration of the FFI call.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

pub(crate) fn read_utf8(ptr: *const u8, len: usize, max_len: usize) -> Result<String, i32> {
    let bytes = read_bytes(ptr, len, max_len)?;
    std::str::from_utf8(bytes)
        .map(|s| s.to_owned())
        .map_err(|e| {
            set_last_error(format!("invalid UTF-8: {e}"));
            MESH_CHAT_ERR_INVALID_ARG
        })
}

pub(crate) fn read_fixed_32(ptr: *const u8, len: usize, label: &str) -> Result<[u8; 32], i32> {
    if len != 32 {
        set_last_error(format!("{label} must be exactly 32 bytes (got {len})"));
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    let slice = read_bytes(ptr, 32, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(slice);
    Ok(out)
}

pub(crate) fn read_fixed_16(ptr: *const u8, len: usize, label: &str) -> Result<[u8; 16], i32> {
    if len != 16 {
        set_last_error(format!("{label} must be exactly 16 bytes (got {len})"));
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    let slice = read_bytes(ptr, 16, 16)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(slice);
    Ok(out)
}

pub(crate) fn read_key_list_32(
    ptr: *const u8,
    count: usize,
    max_count: usize,
) -> Result<Vec<[u8; 32]>, i32> {
    if count > max_count {
        set_last_error(format!("key count {count} exceeds ceiling {max_count}"));
        return Err(MESH_CHAT_ERR_TOO_LARGE);
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let total = count.checked_mul(32).ok_or_else(|| {
        set_last_error("key list byte length overflow");
        MESH_CHAT_ERR_TOO_LARGE
    })?;
    let bytes = read_bytes(ptr, total, max_count * 32)?;
    let mut out = Vec::with_capacity(count);
    for &chunk in bytes.as_chunks::<32>().0 {
        out.push(chunk);
    }
    Ok(out)
}

pub(crate) fn write_owned_bytes(
    data: Vec<u8>,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> Result<(), i32> {
    if out_buf.is_null() || out_len.is_null() {
        set_last_error("null output buffer pointer");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    let len = data.len();
    let boxed = data.into_boxed_slice();
    let raw = Box::into_raw(boxed) as *mut u8;
    // SAFETY: Caller guarantees `out_buf` and `out_len` are valid writable pointers.
    unsafe {
        *out_buf = raw;
        *out_len = len;
    }
    Ok(())
}

pub(crate) fn write_two_owned_bytes(
    first: Vec<u8>,
    out_first_buf: *mut *mut u8,
    out_first_len: *mut usize,
    second: Vec<u8>,
    out_second_buf: *mut *mut u8,
    out_second_len: *mut usize,
) -> Result<(), i32> {
    if out_first_buf.is_null()
        || out_first_len.is_null()
        || out_second_buf.is_null()
        || out_second_len.is_null()
    {
        set_last_error("null output buffer pointer");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    write_owned_bytes(first, out_first_buf, out_first_len)?;
    write_owned_bytes(second, out_second_buf, out_second_len)
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub(crate) fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("hex string must have even length".into());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{b:02x}")),
    }
}

pub(crate) fn decode_hex_32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = decode_hex(s)?;
    if raw.len() != 32 {
        return Err(format!(
            "{label} must be 32 bytes (64 hex chars), got {}",
            raw.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub(crate) fn with_device_ref<T>(
    handle: *const DeviceHandle,
    f: impl FnOnce(u64, &ChatDevice) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null device handle");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: Caller passes an opaque handle created by `mesh_chat_device_open_or_create`.
    let wrapper = unsafe { &*handle };
    if wrapper.poisoned {
        set_last_error("device handle is poisoned after an earlier native panic");
        return Err(MESH_CHAT_ERR_POISONED);
    }
    let Some(ref dev) = wrapper.inner else {
        set_last_error("device handle has been freed or moved");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    };
    f(wrapper.device_id, dev)
}

pub(crate) fn with_device_mut<T>(
    handle: *mut DeviceHandle,
    f: impl FnOnce(u64, &mut ChatDevice) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null device handle");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: Caller passes a unique mutable opaque handle on the owning isolate.
    let wrapper = unsafe { &mut *handle };
    if wrapper.poisoned {
        set_last_error("device handle is poisoned after an earlier native panic");
        return Err(MESH_CHAT_ERR_POISONED);
    }
    let Some(ref mut dev) = wrapper.inner else {
        set_last_error("device handle has been freed or moved");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    };
    f(wrapper.device_id, dev)
}

pub(crate) fn with_device_wrapper_mut<T>(
    handle: *mut DeviceHandle,
    f: impl FnOnce(&mut DeviceHandle, &mut ChatDevice) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null device handle");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: Caller passes a unique mutable opaque handle on the owning isolate.
    let wrapper = unsafe { &mut *handle };
    if wrapper.poisoned {
        set_last_error("device handle is poisoned after an earlier native panic");
        return Err(MESH_CHAT_ERR_POISONED);
    }
    let Some(mut dev) = wrapper.inner.take() else {
        set_last_error("device handle has been freed or moved");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    };
    let res = f(wrapper, &mut dev);
    wrapper.inner = Some(dev);
    res
}

pub(crate) fn register_group_handle(wrapper: &mut DeviceHandle, group_id: Vec<u8>) -> u64 {
    wrapper.next_group_gen = wrapper.next_group_gen.saturating_add(1);
    let gen_id = wrapper.next_group_gen;
    wrapper.active_group_generations.insert(group_id, gen_id);
    gen_id
}

pub(crate) fn check_group_active(
    owner_device_id: u64,
    group_id: &[u8],
    handle_generation: u64,
    device_handle: *const DeviceHandle,
) -> Result<(), i32> {
    if device_handle.is_null() {
        set_last_error("null device handle");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: Caller passes an opaque handle created by `mesh_chat_device_open_or_create`.
    let dev_wrapper = unsafe { &*device_handle };
    if dev_wrapper.poisoned {
        set_last_error("device handle is poisoned after an earlier native panic");
        return Err(MESH_CHAT_ERR_POISONED);
    }
    if owner_device_id != dev_wrapper.device_id {
        set_last_error("group handle does not belong to this device");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    if dev_wrapper.active_group_generations.get(group_id).copied() != Some(handle_generation) {
        set_last_error("stale group handle superseded by a newer handle for this group");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    Ok(())
}

pub(crate) fn register_exporter_handle(wrapper: &mut DeviceHandle) -> u64 {
    wrapper.active_exporter_gen = wrapper.active_exporter_gen.saturating_add(1);
    wrapper.active_exporter_gen
}

pub(crate) fn check_exporter_active(
    owner_device_id: u64,
    handle_generation: u64,
    device_handle: *const DeviceHandle,
) -> Result<(), i32> {
    if device_handle.is_null() {
        set_last_error("null device handle");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: Caller passes an opaque handle created by `mesh_chat_device_open_*`.
    let dev_wrapper = unsafe { &*device_handle };
    if dev_wrapper.poisoned {
        set_last_error("device handle is poisoned after an earlier native panic");
        return Err(MESH_CHAT_ERR_POISONED);
    }
    if owner_device_id != dev_wrapper.device_id {
        set_last_error("backfill exporter does not belong to this device");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    if dev_wrapper.active_exporter_gen != handle_generation {
        set_last_error(
            "stale backfill exporter handle superseded by a newer handle for this device",
        );
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    Ok(())
}

pub(crate) fn poison_device(handle: *mut DeviceHandle) {
    if !handle.is_null() {
        // SAFETY: Only called from catch_unwind after a panic on `handle`.
        unsafe {
            (*handle).poisoned = true;
        }
    }
}

pub(crate) fn with_group_ref<T>(
    handle: *const GroupHandle,
    f: impl FnOnce(u64, &ChatGroupHandle) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null group handle");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: Caller passes an opaque handle created by `mesh_chat_group_*`.
    let wrapper = unsafe { &*handle };
    if wrapper.poisoned {
        set_last_error("group handle is poisoned after an earlier native panic");
        return Err(MESH_CHAT_ERR_POISONED);
    }
    let Some(ref grp) = wrapper.inner else {
        set_last_error("group handle has been freed or moved");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    };
    f(wrapper.owner_device_id, grp)
}

pub(crate) fn with_group_mut_checked<T>(
    handle: *mut GroupHandle,
    device_handle: *const DeviceHandle,
    f: impl FnOnce(&mut ChatGroupHandle) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null group handle");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    // SAFETY: Caller passes a unique mutable opaque handle on the owning isolate.
    let wrapper = unsafe { &mut *handle };
    if wrapper.poisoned {
        set_last_error("group handle is poisoned after an earlier native panic");
        return Err(MESH_CHAT_ERR_POISONED);
    }
    check_group_active(
        wrapper.owner_device_id,
        &wrapper.group_id,
        wrapper.handle_generation,
        device_handle,
    )?;
    let Some(ref mut grp) = wrapper.inner else {
        set_last_error("group handle has been freed or moved");
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    };
    f(grp)
}

pub(crate) fn poison_group(handle: *mut GroupHandle) {
    if !handle.is_null() {
        // SAFETY: Only called from catch_unwind after a panic on `handle`.
        unsafe {
            (*handle).poisoned = true;
        }
    }
}

// ---------------------------------------------------------------------------
// JSON DTOs for FFI serialization
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ChatContentDto {
    Text {
        body: String,
    },
    Blob {
        pointer_cbor_hex: String,
        caption: Option<String>,
    },
    Reply {
        target_msg_id: String,
        body: String,
    },
    Reaction {
        target_msg_id: String,
        emoji: String,
        add: bool,
    },
    Edit {
        target_msg_id: String,
        new_body: String,
    },
    Delete {
        target_msg_id: String,
    },
}

impl ChatContentDto {
    fn from_domain(content: &ChatContent) -> Self {
        match content {
            ChatContent::Text { body } => Self::Text { body: body.clone() },
            ChatContent::Blob {
                pointer_cbor,
                caption,
            } => Self::Blob {
                pointer_cbor_hex: encode_hex(pointer_cbor),
                caption: caption.clone(),
            },
            ChatContent::Reply {
                target_msg_id,
                body,
            } => Self::Reply {
                target_msg_id: encode_hex(target_msg_id),
                body: body.clone(),
            },
            ChatContent::Reaction {
                target_msg_id,
                emoji,
                add,
            } => Self::Reaction {
                target_msg_id: encode_hex(target_msg_id),
                emoji: emoji.clone(),
                add: *add,
            },
            ChatContent::Edit {
                target_msg_id,
                new_body,
            } => Self::Edit {
                target_msg_id: encode_hex(target_msg_id),
                new_body: new_body.clone(),
            },
            ChatContent::Delete { target_msg_id } => Self::Delete {
                target_msg_id: encode_hex(target_msg_id),
            },
        }
    }

    fn to_domain(&self) -> Result<ChatContent, String> {
        match self {
            Self::Text { body } => Ok(ChatContent::Text { body: body.clone() }),
            Self::Blob {
                pointer_cbor_hex,
                caption,
            } => Ok(ChatContent::Blob {
                pointer_cbor: decode_hex(pointer_cbor_hex)?,
                caption: caption.clone(),
            }),
            Self::Reply {
                target_msg_id,
                body,
            } => Ok(ChatContent::Reply {
                target_msg_id: decode_hex_32(target_msg_id, "target_msg_id")?,
                body: body.clone(),
            }),
            Self::Reaction {
                target_msg_id,
                emoji,
                add,
            } => Ok(ChatContent::Reaction {
                target_msg_id: decode_hex_32(target_msg_id, "target_msg_id")?,
                emoji: emoji.clone(),
                add: *add,
            }),
            Self::Edit {
                target_msg_id,
                new_body,
            } => Ok(ChatContent::Edit {
                target_msg_id: decode_hex_32(target_msg_id, "target_msg_id")?,
                new_body: new_body.clone(),
            }),
            Self::Delete { target_msg_id } => Ok(ChatContent::Delete {
                target_msg_id: decode_hex_32(target_msg_id, "target_msg_id")?,
            }),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct EnvelopeDto {
    version: u8,
    group_id_hex: String,
    channel: String,
    app_namespace: Option<String>,
    epoch: u64,
    author_persona_hex: String,
    author_device_leaf_pk_hex: String,
    parents_hex: Vec<String>,
    body_hex: String,
    text: Option<String>,
    content: Option<ChatContentDto>,
    msg_id_hex: String,
}

impl EnvelopeDto {
    fn from_domain(env: &Envelope) -> Self {
        let (channel, app_namespace) = match &env.channel {
            Channel::Chat => ("chat".to_owned(), None),
            Channel::AppState(ns) => ("app_state".to_owned(), Some(ns.clone())),
            Channel::Control => ("control".to_owned(), None),
        };
        let (text, content) = if matches!(env.channel, Channel::Chat) {
            if let Ok(parsed) = ChatContent::from_bytes(&env.body) {
                let text = match &parsed {
                    ChatContent::Text { body } => Some(body.clone()),
                    ChatContent::Reply { body, .. } => Some(body.clone()),
                    ChatContent::Edit { new_body, .. } => Some(new_body.clone()),
                    _ => None,
                };
                (text, Some(ChatContentDto::from_domain(&parsed)))
            } else {
                (std::str::from_utf8(&env.body).ok().map(str::to_owned), None)
            }
        } else {
            (None, None)
        };

        Self {
            version: env.version,
            group_id_hex: encode_hex(&env.group_id),
            channel,
            app_namespace,
            epoch: env.epoch,
            author_persona_hex: encode_hex(&env.author_persona),
            author_device_leaf_pk_hex: encode_hex(&env.author_device_leaf_pk),
            parents_hex: env.parents.iter().map(|p| encode_hex(p)).collect(),
            body_hex: encode_hex(&env.body),
            text,
            content,
            msg_id_hex: encode_hex(&env.msg_id),
        }
    }

    fn to_domain(&self) -> Result<Envelope, String> {
        let group_id = decode_hex(&self.group_id_hex)?;
        let channel = match self.channel.as_str() {
            "chat" => Channel::Chat,
            "app_state" => Channel::AppState(
                self.app_namespace
                    .clone()
                    .ok_or_else(|| "missing app_namespace".to_owned())?,
            ),
            "control" => return Err("control channel envelopes cannot be persisted".to_owned()),
            other => return Err(format!("unknown channel: {other}")),
        };
        let author_persona = decode_hex_32(&self.author_persona_hex, "author_persona_hex")?;
        let author_device_leaf_pk =
            decode_hex_32(&self.author_device_leaf_pk_hex, "author_device_leaf_pk_hex")?;
        let mut parents = Vec::with_capacity(self.parents_hex.len());
        for p in &self.parents_hex {
            parents.push(decode_hex_32(p, "parent_hex")?);
        }
        let body = decode_hex(&self.body_hex)?;
        let msg_id = decode_hex_32(&self.msg_id_hex, "msg_id_hex")?;
        let env = Envelope {
            version: self.version,
            group_id,
            channel,
            epoch: self.epoch,
            author_persona,
            author_device_leaf_pk,
            parents,
            body,
            msg_id,
        };
        env.validate().map_err(|e| e.to_string())?;
        Ok(env)
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum ChatEventDto {
    ChatMessageReceived {
        envelope: EnvelopeDto,
    },
    AppStateReceived {
        envelope: EnvelopeDto,
        namespace: String,
        payload_hex: String,
    },
    ControlReceived {
        envelope: EnvelopeDto,
    },
    MessageBuffered {
        msg_id_hex: String,
        missing_parents_hex: Vec<String>,
    },
    DuplicateIgnored {
        msg_id_hex: String,
    },
    MemberJoined {
        epoch: u64,
        added_personas_hex: Vec<String>,
    },
    CommitMerged {
        epoch: u64,
        removed_personas_hex: Vec<String>,
        self_removed: bool,
    },
    GroupArchived,
    ProposalQueued,
}

impl ChatEventDto {
    fn from_domain(ev: &ChatEvent) -> Self {
        match ev {
            ChatEvent::ChatMessageReceived(env) => Self::ChatMessageReceived {
                envelope: EnvelopeDto::from_domain(env),
            },
            ChatEvent::AppStateReceived { envelope, artifact } => Self::AppStateReceived {
                envelope: EnvelopeDto::from_domain(envelope),
                namespace: artifact.namespace.clone(),
                payload_hex: encode_hex(&artifact.payload),
            },
            ChatEvent::ControlReceived(env) => Self::ControlReceived {
                envelope: EnvelopeDto::from_domain(env),
            },
            ChatEvent::MessageBuffered {
                msg_id,
                missing_parents,
            } => Self::MessageBuffered {
                msg_id_hex: encode_hex(msg_id),
                missing_parents_hex: missing_parents.iter().map(|p| encode_hex(p)).collect(),
            },
            ChatEvent::DuplicateIgnored(msg_id) => Self::DuplicateIgnored {
                msg_id_hex: encode_hex(msg_id),
            },
            ChatEvent::MemberJoined {
                epoch,
                added_personas,
            } => Self::MemberJoined {
                epoch: *epoch,
                added_personas_hex: added_personas.iter().map(|p| encode_hex(p)).collect(),
            },
            ChatEvent::CommitMerged {
                epoch,
                removed_personas,
                self_removed,
            } => Self::CommitMerged {
                epoch: *epoch,
                removed_personas_hex: removed_personas.iter().map(|p| encode_hex(p)).collect(),
                self_removed: *self_removed,
            },
            ChatEvent::GroupArchived => Self::GroupArchived,
            ChatEvent::ProposalQueued => Self::ProposalQueued,
        }
    }
}

#[derive(Serialize)]
struct AddLeavesDto {
    commit_hex: String,
    welcome_hex: String,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TrustLevelDto {
    UnverifiedTofu,
    VerifiedSafetyNumber,
    VerifiedInPersonQr,
}

impl From<TrustLevel> for TrustLevelDto {
    fn from(v: TrustLevel) -> Self {
        match v {
            TrustLevel::UnverifiedTofu => Self::UnverifiedTofu,
            TrustLevel::VerifiedSafetyNumber => Self::VerifiedSafetyNumber,
            TrustLevel::VerifiedInPersonQr => Self::VerifiedInPersonQr,
        }
    }
}

impl From<TrustLevelDto> for TrustLevel {
    fn from(v: TrustLevelDto) -> Self {
        match v {
            TrustLevelDto::UnverifiedTofu => Self::UnverifiedTofu,
            TrustLevelDto::VerifiedSafetyNumber => Self::VerifiedSafetyNumber,
            TrustLevelDto::VerifiedInPersonQr => Self::VerifiedInPersonQr,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ContactProfileDto {
    persona_pk_hex: String,
    display_name: String,
    nickname: Option<String>,
    notes: String,
    tags: Vec<String>,
    custom_fields: BTreeMap<String, String>,
    trust_level: TrustLevelDto,
    relay_hints: Vec<String>,
    knock_token_hex: Option<String>,
}

impl ContactProfileDto {
    fn from_domain(p: &ContactProfile) -> Self {
        Self {
            persona_pk_hex: encode_hex(&p.persona_pk),
            display_name: p.display_name.clone(),
            nickname: p.nickname.clone(),
            notes: p.notes.clone(),
            tags: p.tags.clone(),
            custom_fields: p.custom_fields.clone(),
            trust_level: p.trust_level.into(),
            relay_hints: p.relay_hints.clone(),
            knock_token_hex: p.knock_token.as_ref().map(|t| encode_hex(t)),
        }
    }

    fn to_domain(&self) -> Result<ContactProfile, String> {
        let persona_pk = decode_hex_32(&self.persona_pk_hex, "persona_pk_hex")?;
        let knock_token = match &self.knock_token_hex {
            Some(hex_str) => {
                let raw = decode_hex(hex_str)?;
                if raw.len() != 16 {
                    return Err(format!(
                        "knock_token_hex must be 16 bytes, got {}",
                        raw.len()
                    ));
                }
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&raw);
                Some(arr)
            }
            None => None,
        };
        Ok(ContactProfile {
            persona_pk,
            display_name: self.display_name.clone(),
            nickname: self.nickname.clone(),
            notes: self.notes.clone(),
            tags: self.tags.clone(),
            custom_fields: self.custom_fields.clone(),
            trust_level: self.trust_level.into(),
            relay_hints: self.relay_hints.clone(),
            knock_token,
        })
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MuteSettingDto {
    All,
    MentionsOnly,
    Muted,
}

impl From<MuteSetting> for MuteSettingDto {
    fn from(v: MuteSetting) -> Self {
        match v {
            MuteSetting::All => Self::All,
            MuteSetting::MentionsOnly => Self::MentionsOnly,
            MuteSetting::Muted => Self::Muted,
        }
    }
}

impl From<MuteSettingDto> for MuteSetting {
    fn from(v: MuteSettingDto) -> Self {
        match v {
            MuteSettingDto::All => Self::All,
            MuteSettingDto::MentionsOnly => Self::MentionsOnly,
            MuteSettingDto::Muted => Self::Muted,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct BackupGroupMetadataDto {
    group_id_hex: String,
    title: Option<String>,
    relay_hints: Vec<String>,
    mute: MuteSettingDto,
    retention_secs: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct NotificationPrefsDto {
    global_mute: bool,
    group_mutes: BTreeMap<String, MuteSettingDto>,
    send_read_receipts: bool,
    send_typing_indicators: bool,
}

#[derive(Serialize, Deserialize)]
struct AppArtifactDto {
    group_id_hex: String,
    namespace: String,
    author_persona_hex: String,
    payload_hex: String,
    signature_hex: String,
}

impl AppArtifactDto {
    fn from_domain(a: &AppArtifact) -> Self {
        Self {
            group_id_hex: encode_hex(&a.group_id),
            namespace: a.namespace.clone(),
            author_persona_hex: encode_hex(&a.author_persona),
            payload_hex: encode_hex(&a.payload),
            signature_hex: encode_hex(&a.signature),
        }
    }

    fn to_domain(&self) -> Result<AppArtifact, String> {
        let sig_bytes = decode_hex(&self.signature_hex)?;
        let signature: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "signature_hex must be 64 bytes".to_owned())?;
        Ok(AppArtifact {
            group_id: decode_hex(&self.group_id_hex)?,
            namespace: self.namespace.clone(),
            author_persona: decode_hex_32(&self.author_persona_hex, "author_persona_hex")?,
            payload: decode_hex(&self.payload_hex)?,
            signature,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct ActiveLeafDto {
    leaf_index: u32,
    persona_pk_hex: String,
    device_mls_pk_hex: String,
    device_nonce_hex: String,
    issued_seq: u64,
    signature_hex: String,
}

#[derive(Serialize, Deserialize)]
struct DeviceRevocationDto {
    persona_pk_hex: String,
    revoked_device_mls_pk_hex: String,
    revoked_seq: u64,
    signature_hex: String,
}

impl DeviceRevocationDto {
    fn from_domain(rev: &DeviceRevocation) -> Self {
        Self {
            persona_pk_hex: encode_hex(&rev.persona_pk),
            revoked_device_mls_pk_hex: encode_hex(&rev.revoked_device_mls_pk),
            revoked_seq: rev.revoked_seq,
            signature_hex: encode_hex(&rev.signature),
        }
    }

    fn to_domain(&self) -> Result<DeviceRevocation, String> {
        let sig_bytes = decode_hex(&self.signature_hex)?;
        let signature: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "signature_hex must be 64 bytes".to_owned())?;
        Ok(DeviceRevocation {
            persona_pk: decode_hex_32(&self.persona_pk_hex, "persona_pk_hex")?,
            revoked_device_mls_pk: decode_hex_32(
                &self.revoked_device_mls_pk_hex,
                "revoked_device_mls_pk_hex",
            )?,
            revoked_seq: self.revoked_seq,
            signature,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum PresenceControlDto {
    Typing { active: bool },
    ReadReceipt { up_to_msg_id_hex: String },
}

impl PresenceControlDto {
    fn from_domain(p: &PresenceControl) -> Self {
        match p {
            PresenceControl::Typing { active } => Self::Typing { active: *active },
            PresenceControl::ReadReceipt { up_to_msg_id } => Self::ReadReceipt {
                up_to_msg_id_hex: encode_hex(up_to_msg_id),
            },
        }
    }

    fn to_domain(&self) -> Result<PresenceControl, String> {
        match self {
            Self::Typing { active } => Ok(PresenceControl::Typing { active: *active }),
            Self::ReadReceipt { up_to_msg_id_hex } => Ok(PresenceControl::ReadReceipt {
                up_to_msg_id: decode_hex_32(up_to_msg_id_hex, "up_to_msg_id_hex")?,
            }),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct BackupArchiveDto {
    schema_version: u32,
    exported_at: u64,
    contacts: Vec<ContactProfileDto>,
    groups: Vec<BackupGroupMetadataDto>,
    messages: Vec<EnvelopeDto>,
    artifacts: Vec<AppArtifactDto>,
    notification_prefs: NotificationPrefsDto,
}

impl BackupArchiveDto {
    fn from_domain(arch: &BackupArchive) -> Self {
        let mut group_mutes = BTreeMap::new();
        for (gid, setting) in &arch.notification_prefs.group_mutes {
            group_mutes.insert(encode_hex(gid), (*setting).into());
        }
        Self {
            schema_version: arch.schema_version,
            exported_at: arch.exported_at,
            contacts: arch
                .contacts
                .iter()
                .map(ContactProfileDto::from_domain)
                .collect(),
            groups: arch
                .groups
                .iter()
                .map(|g| BackupGroupMetadataDto {
                    group_id_hex: encode_hex(&g.group_id),
                    title: g.title.clone(),
                    relay_hints: g.relay_hints.clone(),
                    mute: g.mute.into(),
                    retention_secs: g.retention_secs,
                })
                .collect(),
            messages: arch.messages.iter().map(EnvelopeDto::from_domain).collect(),
            artifacts: arch
                .artifacts
                .iter()
                .map(|a| AppArtifactDto {
                    group_id_hex: encode_hex(&a.group_id),
                    namespace: a.namespace.clone(),
                    author_persona_hex: encode_hex(&a.author_persona),
                    payload_hex: encode_hex(&a.payload),
                    signature_hex: encode_hex(&a.signature),
                })
                .collect(),
            notification_prefs: NotificationPrefsDto {
                global_mute: arch.notification_prefs.global_mute,
                group_mutes,
                send_read_receipts: arch.notification_prefs.send_read_receipts,
                send_typing_indicators: arch.notification_prefs.send_typing_indicators,
            },
        }
    }

    fn into_domain(self, persona_seed: Option<[u8; 32]>) -> Result<BackupArchive, String> {
        if self.contacts.len() > MAX_CONTACTS {
            return Err(format!("contacts exceed MAX_CONTACTS ({MAX_CONTACTS})"));
        }
        let mut contacts = Vec::with_capacity(self.contacts.len());
        for c in &self.contacts {
            contacts.push(c.to_domain()?);
        }
        let mut groups = Vec::with_capacity(self.groups.len());
        for g in &self.groups {
            groups.push(BackupGroupMetadata {
                group_id: decode_hex(&g.group_id_hex)?,
                title: g.title.clone(),
                relay_hints: g.relay_hints.clone(),
                mute: g.mute.into(),
                retention_secs: g.retention_secs,
            });
        }
        let mut messages = Vec::with_capacity(self.messages.len());
        for m in &self.messages {
            messages.push(m.to_domain()?);
        }
        let mut artifacts = Vec::with_capacity(self.artifacts.len());
        for a in &self.artifacts {
            let sig_bytes = decode_hex(&a.signature_hex)?;
            let signature: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| "signature_hex must be 64 bytes".to_owned())?;
            let artifact = AppArtifact {
                group_id: decode_hex(&a.group_id_hex)?,
                namespace: a.namespace.clone(),
                author_persona: decode_hex_32(&a.author_persona_hex, "author_persona_hex")?,
                payload: decode_hex(&a.payload_hex)?,
                signature,
            };
            artifact
                .verify_for_group(&artifact.group_id)
                .map_err(|e| e.to_string())?;
            artifacts.push(artifact);
        }
        let mut group_mutes = BTreeMap::new();
        for (gid_hex, mute) in &self.notification_prefs.group_mutes {
            group_mutes.insert(decode_hex(gid_hex)?, (*mute).into());
        }
        Ok(BackupArchive {
            schema_version: self.schema_version,
            exported_at: self.exported_at,
            persona_seed,
            contacts,
            groups,
            messages,
            artifacts,
            notification_prefs: NotificationPrefs {
                global_mute: self.notification_prefs.global_mute,
                group_mutes,
                send_read_receipts: self.notification_prefs.send_read_receipts,
                send_typing_indicators: self.notification_prefs.send_typing_indicators,
            },
        })
    }
}

// ---------------------------------------------------------------------------
// Error & Buffer Management
// ---------------------------------------------------------------------------

/// Retrieve and clear the last recorded error message on the calling thread.
///
/// # Safety
///
/// - `out_buf` must be a valid writable pointer to at least `max_len` bytes.
/// - `max_len` must be greater than 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_last_error(out_buf: *mut c_char, max_len: usize) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_buf.is_null() || max_len == 0 {
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        LAST_ERROR.with(|cell| {
            let raw = cell.borrow_mut().take().unwrap_or_default();
            let sanitized = raw.replace('\0', " ");
            let c_str = match CString::new(sanitized) {
                Ok(s) => s,
                Err(_) => return MESH_CHAT_ERR_INTERNAL,
            };
            let bytes = c_str.as_bytes_with_nul();
            let copy_len = bytes.len().min(max_len);
            // SAFETY: `out_buf` is valid for `max_len` bytes per safety contract.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, out_buf, copy_len);
                if copy_len == max_len {
                    *out_buf.add(max_len - 1) = 0;
                }
            }
            MESH_CHAT_OK
        })
    }));
    result.unwrap_or(MESH_CHAT_ERR_PANIC)
}

/// Free a byte buffer allocated by `mesh_chat_ffi`.
///
/// # Safety
///
/// - `buf` must either be null or have been returned by a `mesh_chat_ffi` function with the exact `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_buffer_free(buf: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if buf.is_null() {
            return;
        }
        // SAFETY: `buf` and `len` came from `Box::into_raw(vec.into_boxed_slice())`.
        unsafe {
            let slice_ptr = std::ptr::slice_from_raw_parts_mut(buf, len);
            let _ = Box::from_raw(slice_ptr);
        }
    }));
}

/// Zeroize and free a secret byte buffer allocated by `mesh_chat_ffi`.
///
/// # Safety
///
/// - `buf` must either be null or have been returned by a `mesh_chat_ffi` function with the exact `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_secret_buffer_free(buf: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if buf.is_null() {
            return;
        }
        // SAFETY: `buf` and `len` came from `Box::into_raw(vec.into_boxed_slice())`.
        unsafe {
            let slice_ptr = std::ptr::slice_from_raw_parts_mut(buf, len);
            let mut boxed = Box::from_raw(slice_ptr);
            boxed.zeroize();
        }
    }));
}

// ---------------------------------------------------------------------------
// Device Lifecycle
// ---------------------------------------------------------------------------

/// Open or create an encrypted `ChatDevice` vault at `db_path`.
///
/// # Safety
///
/// - `db_path_ptr`, `master_key_ptr`, `persona_seed_ptr` must be valid for their respective lengths.
/// - `out_handle` must be a valid writable pointer.
fn extract_effective_text(env: &Envelope, edits: &BTreeMap<[u8; 32], String>) -> String {
    if let Some(edited) = edits.get(&env.msg_id) {
        return edited.clone();
    }
    if let Ok(parsed) = ChatContent::from_bytes(&env.body) {
        return match parsed {
            ChatContent::Text { body } | ChatContent::Reply { body, .. } => body,
            ChatContent::Edit { new_body, .. } => new_body,
            ChatContent::Blob { caption, .. } => caption.unwrap_or_default(),
            ChatContent::Reaction { emoji, .. } => emoji,
            ChatContent::Delete { .. } => String::new(),
        };
    }
    String::from_utf8_lossy(&env.body).into_owned()
}

fn build_edit_map(archive: &[Envelope]) -> BTreeMap<[u8; 32], String> {
    let authors: BTreeMap<[u8; 32], [u8; 32]> = archive
        .iter()
        .map(|e| (e.msg_id, e.author_persona))
        .collect();
    let mut edits = BTreeMap::new();
    for env in archive {
        if matches!(env.channel, Channel::Chat)
            && let Ok(ChatContent::Edit {
                target_msg_id,
                new_body,
            }) = ChatContent::from_bytes(&env.body)
            && authors.get(&target_msg_id) == Some(&env.author_persona)
        {
            edits.insert(target_msg_id, new_body);
        }
    }
    edits
}

#[derive(Serialize)]
struct SearchHitDto {
    envelope: EnvelopeDto,
    effective_text: String,
}

/// Open or create an encrypted `ChatDevice` vault at `db_path`, optionally with a file-backed rollback `anchor_path`.
///
/// # Safety
///
/// - `db_path_ptr`, `master_key_ptr`, `persona_seed_ptr` must be valid for their respective lengths.
/// - `anchor_path_ptr` must be null (if `anchor_path_len == 0`) or valid UTF-8 for `anchor_path_len` bytes.
/// - `out_handle` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_open_or_create(
    db_path_ptr: *const u8,
    db_path_len: usize,
    anchor_path_ptr: *const u8,
    anchor_path_len: usize,
    master_key_ptr: *const u8,
    master_key_len: usize,
    persona_seed_ptr: *const u8,
    persona_seed_len: usize,
    issued_seq: u64,
    out_handle: *mut *mut DeviceHandle,
) -> i32 {
    ffi_guard("mesh_chat_device_open_or_create", || {
        if out_handle.is_null() {
            set_last_error("null out_handle");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let db_path = match read_utf8(db_path_ptr, db_path_len, MAX_PATH_BYTES) {
            Ok(p) if !p.is_empty() => p,
            Ok(_) => {
                set_last_error("db_path cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let anchor: Option<Box<dyn AnchorProvider + Send + Sync>> = if anchor_path_len == 0 {
            if !anchor_path_ptr.is_null() {
                set_last_error("anchor_path cannot be empty when pointer is non-null");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            None
        } else {
            match read_utf8(anchor_path_ptr, anchor_path_len, MAX_PATH_BYTES) {
                Ok(p) => Some(Box::new(FileAnchor::new(PathBuf::from(p)))),
                Err(code) => return code,
            }
        };
        let mut master_bytes = match read_fixed_32(master_key_ptr, master_key_len, "master_key") {
            Ok(b) => b,
            Err(code) => return code,
        };
        let mut seed_bytes = match read_fixed_32(persona_seed_ptr, persona_seed_len, "persona_seed")
        {
            Ok(b) => b,
            Err(code) => {
                master_bytes.zeroize();
                return code;
            }
        };

        let master_key = MasterKey(master_bytes);
        let persona_key = SigningKey::from_bytes(&seed_bytes);
        master_bytes.zeroize();
        seed_bytes.zeroize();

        match ChatDevice::open_or_create(db_path, &master_key, anchor, &persona_key, issued_seq) {
            Ok(device) => {
                let device_id = NEXT_DEVICE_ID.fetch_add(1, Ordering::Relaxed);
                let boxed = Box::new(DeviceHandle {
                    device_id,
                    next_group_gen: 0,
                    active_group_generations: HashMap::new(),
                    active_exporter_gen: 0,
                    inner: Some(device),
                    poisoned: false,
                });
                // SAFETY: `out_handle` checked non-null above.
                unsafe {
                    *out_handle = Box::into_raw(boxed);
                }
                MESH_CHAT_OK
            }
            Err(e) => {
                set_last_error(e.to_string());
                map_handle_error(&e)
            }
        }
    })
}

/// Open an already-initialized encrypted device vault without requiring `persona_seed`.
///
/// Never creates a vault file on a missing path.
///
/// # Safety
///
/// - `db_path_ptr`, `master_key_ptr`, and `out_handle` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_open_existing(
    db_path_ptr: *const u8,
    db_path_len: usize,
    anchor_path_ptr: *const u8,
    anchor_path_len: usize,
    master_key_ptr: *const u8,
    master_key_len: usize,
    out_handle: *mut *mut DeviceHandle,
) -> i32 {
    ffi_guard("mesh_chat_device_open_existing", || {
        if out_handle.is_null() {
            set_last_error("null out_handle");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let db_path = match read_utf8(db_path_ptr, db_path_len, MAX_PATH_BYTES) {
            Ok(p) if !p.is_empty() => p,
            Ok(_) => {
                set_last_error("db_path cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let anchor: Option<Box<dyn AnchorProvider + Send + Sync>> = if anchor_path_len == 0 {
            if !anchor_path_ptr.is_null() {
                set_last_error("anchor_path cannot be empty when pointer is non-null");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            None
        } else {
            match read_utf8(anchor_path_ptr, anchor_path_len, MAX_PATH_BYTES) {
                Ok(p) => Some(Box::new(FileAnchor::new(PathBuf::from(p)))),
                Err(code) => return code,
            }
        };
        let mut master_bytes = match read_fixed_32(master_key_ptr, master_key_len, "master_key") {
            Ok(b) => b,
            Err(code) => return code,
        };
        let master_key = MasterKey(master_bytes);
        master_bytes.zeroize();

        match ChatDevice::open_existing(db_path, &master_key, anchor) {
            Ok(device) => {
                let device_id = NEXT_DEVICE_ID.fetch_add(1, Ordering::Relaxed);
                let boxed = Box::new(DeviceHandle {
                    device_id,
                    next_group_gen: 0,
                    active_group_generations: HashMap::new(),
                    active_exporter_gen: 0,
                    inner: Some(device),
                    poisoned: false,
                });
                // SAFETY: `out_handle` checked non-null above.
                unsafe {
                    *out_handle = Box::into_raw(boxed);
                }
                MESH_CHAT_OK
            }
            Err(e) => {
                set_last_error(e.to_string());
                map_handle_error(&e)
            }
        }
    })
}

/// Free a `DeviceHandle`.
///
/// # Safety
///
/// - `handle` must be null or a valid pointer returned by `mesh_chat_device_open_or_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_free(handle: *mut DeviceHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            // SAFETY: Caller transfers ownership back to native code.
            unsafe {
                drop(Box::from_raw(handle));
            }
        }
    }));
}

/// Copy the 32-byte persona Ed25519 public key into `out_pk`.
///
/// # Safety
///
/// - `handle` must be a valid `DeviceHandle`.
/// - `out_pk` must be valid and writable for at least `out_pk_len` (>= 32) bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_persona_pk(
    handle: *mut DeviceHandle,
    out_pk: *mut u8,
    out_pk_len: usize,
) -> i32 {
    ffi_guard_device("mesh_chat_device_persona_pk", handle, || {
        if out_pk.is_null() || out_pk_len < 32 {
            set_last_error("out_pk must be non-null and >= 32 bytes");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        match with_device_ref(handle, |_, dev| {
            let pk = dev.persona_pk();
            // SAFETY: `out_pk` checked non-null and >= 32 bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(pk.as_ptr(), out_pk, 32);
            }
            Ok(())
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Copy the 32-byte device MLS Ed25519 public key into `out_pk`.
///
/// # Safety
///
/// - `handle` must be a valid `DeviceHandle`.
/// - `out_pk` must be valid and writable for at least `out_pk_len` (>= 32) bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_mls_pk(
    handle: *mut DeviceHandle,
    out_pk: *mut u8,
    out_pk_len: usize,
) -> i32 {
    ffi_guard_device("mesh_chat_device_mls_pk", handle, || {
        if out_pk.is_null() || out_pk_len < 32 {
            set_last_error("out_pk must be non-null and >= 32 bytes");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        match with_device_ref(handle, |_, dev| {
            let pk = dev.device_mls_pk();
            // SAFETY: `out_pk` checked non-null and >= 32 bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(pk.as_ptr(), out_pk, 32);
            }
            Ok(())
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Read the device vault's authenticated monotonic `commit_seq`.
///
/// # Safety
///
/// - `handle` must be a valid `DeviceHandle`.
/// - `out_seq` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_commit_seq(
    handle: *mut DeviceHandle,
    out_seq: *mut u64,
) -> i32 {
    ffi_guard_device("mesh_chat_device_commit_seq", handle, || {
        if out_seq.is_null() {
            set_last_error("null out_seq");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        match with_device_ref(handle, |_, dev| {
            let seq = dev.storage().commit_seq().map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_STORAGE
            })?;
            // SAFETY: `out_seq` checked non-null above.
            unsafe {
                *out_seq = seq;
            }
            Ok(())
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Create a serialized MLS `KeyPackage` for `handle`.
///
/// # Safety
///
/// - `handle` must be a valid `DeviceHandle`.
/// - `out_buf` and `out_len` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_create_key_package(
    handle: *mut DeviceHandle,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_device_create_key_package",
        handle,
        || match with_device_ref(handle, |_, dev| match dev.create_key_package() {
            Ok(bytes) => {
                write_owned_bytes(bytes, out_buf, out_len)?;
                Ok(())
            }
            Err(e) => {
                set_last_error(e.to_string());
                Err(map_handle_error(&e))
            }
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        },
    )
}

// ---------------------------------------------------------------------------
// Group Lifecycle & Messaging
// ---------------------------------------------------------------------------

/// Create and persist a new MLS group.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `group_id_ptr`, `roster_pks_ptr`, `out_handle` must be valid for their respective sizes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_create(
    device_handle: *mut DeviceHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    is_one_to_one: u8,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    out_handle: *mut *mut GroupHandle,
) -> i32 {
    ffi_guard_device("mesh_chat_group_create", device_handle, || {
        if out_handle.is_null() {
            set_last_error("null out_handle");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let group_id = match read_bytes(group_id_ptr, group_id_len, MAX_GROUP_ID_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("group_id cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let roster_pks = match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
            Ok(v) => v,
            Err(code) => return code,
        };
        match with_device_wrapper_mut(device_handle, |dev_wrapper, dev| {
            let mut roster = StaticRoster::from_members(roster_pks);
            roster.insert(dev.persona_pk());
            match ChatGroupHandle::create_group(dev, group_id, is_one_to_one != 0, &roster) {
                Ok(grp) => {
                    let gid = grp.group_id().to_vec();
                    let device_id = dev_wrapper.device_id;
                    let handle_generation = register_group_handle(dev_wrapper, gid.clone());
                    let boxed = Box::new(GroupHandle {
                        owner_device_id: device_id,
                        group_id: gid,
                        handle_generation,
                        inner: Some(grp),
                        poisoned: false,
                    });
                    // SAFETY: `out_handle` checked non-null above.
                    unsafe {
                        *out_handle = Box::into_raw(boxed);
                    }
                    Ok(())
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    Err(map_handle_error(&e))
                }
            }
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Join an existing MLS group from a `Welcome` frame, optionally enforcing `expected_group_id`.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `welcome_ptr`, `expected_group_id_ptr`, `roster_pks_ptr`, `out_handle` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_join_from_welcome(
    device_handle: *mut DeviceHandle,
    welcome_ptr: *const u8,
    welcome_len: usize,
    expected_group_id_ptr: *const u8,
    expected_group_id_len: usize,
    is_one_to_one: u8,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    out_handle: *mut *mut GroupHandle,
) -> i32 {
    ffi_guard_device("mesh_chat_group_join_from_welcome", device_handle, || {
        if out_handle.is_null() {
            set_last_error("null out_handle");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let welcome = match read_bytes(welcome_ptr, welcome_len, MAX_WELCOME_FRAME_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("welcome bytes cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let expected_group_id = if expected_group_id_len == 0 {
            if !expected_group_id_ptr.is_null() {
                set_last_error("expected_group_id cannot be empty when pointer is non-null");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            None
        } else {
            match read_bytes(
                expected_group_id_ptr,
                expected_group_id_len,
                MAX_GROUP_ID_BYTES,
            ) {
                Ok(b) => Some(b),
                Err(code) => return code,
            }
        };
        let roster_pks = match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
            Ok(v) => v,
            Err(code) => return code,
        };
        match with_device_wrapper_mut(device_handle, |dev_wrapper, dev| {
            let mut roster = StaticRoster::from_members(roster_pks);
            roster.insert(dev.persona_pk());
            match ChatGroupHandle::join_from_welcome(
                dev,
                welcome,
                expected_group_id,
                is_one_to_one != 0,
                &roster,
            ) {
                Ok(grp) => {
                    let gid = grp.group_id().to_vec();
                    let device_id = dev_wrapper.device_id;
                    let handle_generation = register_group_handle(dev_wrapper, gid.clone());
                    let boxed = Box::new(GroupHandle {
                        owner_device_id: device_id,
                        group_id: gid,
                        handle_generation,
                        inner: Some(grp),
                        poisoned: false,
                    });
                    // SAFETY: `out_handle` checked non-null above.
                    unsafe {
                        *out_handle = Box::into_raw(boxed);
                    }
                    Ok(())
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    Err(map_handle_error(&e))
                }
            }
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Reload a persisted `ChatGroupHandle` from `device_handle`'s encrypted storage.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `group_id_ptr` and `out_handle` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_load(
    device_handle: *mut DeviceHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    is_one_to_one: u8,
    out_handle: *mut *mut GroupHandle,
) -> i32 {
    ffi_guard_device("mesh_chat_group_load", device_handle, || {
        if out_handle.is_null() {
            set_last_error("null out_handle");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let group_id = match read_bytes(group_id_ptr, group_id_len, MAX_GROUP_ID_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("group_id cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        match with_device_wrapper_mut(device_handle, |dev_wrapper, dev| {
            match ChatGroupHandle::load_from_storage(dev, group_id, is_one_to_one != 0) {
                Ok(Some(grp)) => {
                    let gid = grp.group_id().to_vec();
                    let device_id = dev_wrapper.device_id;
                    let handle_generation = register_group_handle(dev_wrapper, gid.clone());
                    let boxed = Box::new(GroupHandle {
                        owner_device_id: device_id,
                        group_id: gid,
                        handle_generation,
                        inner: Some(grp),
                        poisoned: false,
                    });
                    // SAFETY: `out_handle` checked non-null above.
                    unsafe {
                        *out_handle = Box::into_raw(boxed);
                    }
                    Ok(())
                }
                Ok(None) => {
                    set_last_error("group not found in storage");
                    Err(MESH_CHAT_ERR_NOT_FOUND)
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    Err(map_handle_error(&e))
                }
            }
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Free a `GroupHandle`.
///
/// # Safety
///
/// - `handle` must be null or a valid pointer returned by `mesh_chat_group_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_free(handle: *mut GroupHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            // SAFETY: Caller transfers ownership back to native code.
            unsafe {
                drop(Box::from_raw(handle));
            }
        }
    }));
}

/// Read the current MLS epoch of `handle`.
///
/// # Safety
///
/// - `handle` must be a valid `GroupHandle`.
/// - `out_epoch` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_epoch(
    handle: *mut GroupHandle,
    out_epoch: *mut u64,
) -> i32 {
    ffi_guard_group("mesh_chat_group_epoch", handle, || {
        if out_epoch.is_null() {
            set_last_error("null out_epoch");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        match with_group_ref(handle, |_, grp| {
            // SAFETY: `out_epoch` checked non-null above.
            unsafe {
                *out_epoch = grp.epoch();
            }
            Ok(())
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Copy the group identifier bytes of `handle`.
///
/// # Safety
///
/// - `handle` must be a valid `GroupHandle`.
/// - `out_buf` and `out_len` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_id(
    handle: *mut GroupHandle,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard_group("mesh_chat_group_id", handle, || {
        match with_group_ref(handle, |_, grp| {
            write_owned_bytes(grp.group_id().to_vec(), out_buf, out_len)
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Derive an epoch-bound MLS exporter secret from `handle` using `label` and `context`.
///
/// # Safety
///
/// - `handle` and `device_handle` must be valid handles.
/// - `label_ptr`, `context_ptr`, `out_buf`, and `out_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_export_secret(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    label_ptr: *const u8,
    label_len: usize,
    context_ptr: *const u8,
    context_len: usize,
    key_length: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_export_secret",
        handle,
        device_handle,
        || {
            let label = match read_utf8(label_ptr, label_len, 256) {
                Ok(s) if !s.is_empty() => s,
                Ok(_) => {
                    set_last_error("export_secret label cannot be empty");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
            let context = match read_bytes(context_ptr, context_len, 1024) {
                Ok(b) => b,
                Err(code) => return code,
            };
            if key_length == 0 || key_length > 256 {
                set_last_error("export_secret key_length must be in 1..=256");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            match with_group_ref(handle, |owner_id, grp| {
                with_device_ref(device_handle, |dev_id, dev| {
                    if dev_id != owner_id {
                        set_last_error("group handle does not belong to device_handle");
                        return Err(MESH_CHAT_ERR_INVALID_ARG);
                    }
                    let mut secret = grp
                        .export_secret(dev, &label, context, key_length)
                        .map_err(|e| {
                            set_last_error(e.to_string());
                            map_handle_error(&e)
                        })?;
                    let res = write_owned_bytes(secret.clone(), out_buf, out_len);
                    secret.zeroize();
                    res
                })
            }) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Add member leaves using hex-encoded key packages JSON array, returning `{"commit_hex":...,"welcome_hex":...}`.
///
/// # Safety
///
/// - `handle` must be a valid mutable `GroupHandle`.
/// - `device_handle` must be the owning `DeviceHandle`.
/// - `key_packages_json_ptr`, `roster_pks_ptr`, `out_json_buf`, `out_json_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_add_leaves(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    key_packages_json_ptr: *const u8,
    key_packages_json_len: usize,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_group_device("mesh_chat_group_add_leaves", handle, device_handle, || {
        let kp_json = match read_utf8(
            key_packages_json_ptr,
            key_packages_json_len,
            MAX_ADD_LEAVES_JSON_BYTES,
        ) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let kp_hex_list: Vec<String> = match serde_json::from_str(&kp_json) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid key packages JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        if kp_hex_list.is_empty() {
            set_last_error("key_packages cannot be empty");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        if kp_hex_list.len() > MAX_GROUP_LEAVES {
            set_last_error(format!(
                "key_packages count {} exceeds MAX_GROUP_LEAVES ({MAX_GROUP_LEAVES})",
                kp_hex_list.len()
            ));
            return MESH_CHAT_ERR_TOO_LARGE;
        }
        let mut kp_owned = Vec::with_capacity(kp_hex_list.len());
        for hex_str in &kp_hex_list {
            if hex_str.len() > MAX_KEY_PACKAGE_BYTES * 2 {
                set_last_error(format!(
                    "key package hex length {} exceeds MAX_KEY_PACKAGE_BYTES",
                    hex_str.len() / 2
                ));
                return MESH_CHAT_ERR_TOO_LARGE;
            }
            match decode_hex(hex_str) {
                Ok(b) if b.is_empty() => {
                    set_last_error("key package cannot be empty");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Ok(b) if b.len() > MAX_KEY_PACKAGE_BYTES => {
                    set_last_error(format!(
                        "key package length {} exceeds MAX_KEY_PACKAGE_BYTES ({MAX_KEY_PACKAGE_BYTES})",
                        b.len()
                    ));
                    return MESH_CHAT_ERR_TOO_LARGE;
                }
                Ok(b) => kp_owned.push(b),
                Err(e) => {
                    set_last_error(format!("invalid key package hex: {e}"));
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            }
        }
        let kp_refs: Vec<&[u8]> = kp_owned.iter().map(Vec::as_slice).collect();
        let roster_pks = match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
            Ok(v) => v,
            Err(code) => return code,
        };

        let out = with_group_mut_checked(handle, device_handle, |grp| {
            with_device_ref(device_handle, |_, dev| {
                let mut roster = StaticRoster::from_members(roster_pks);
                roster.insert(dev.persona_pk());
                let (commit, welcome) = grp.add_leaves(dev, &kp_refs, &roster).map_err(|e| {
                    set_last_error(e.to_string());
                    map_handle_error(&e)
                })?;
                let dto = AddLeavesDto {
                    commit_hex: encode_hex(&commit),
                    welcome_hex: encode_hex(&welcome),
                };
                let json = serde_json::to_vec(&dto).map_err(|e| {
                    set_last_error(e.to_string());
                    MESH_CHAT_ERR_INTERNAL
                })?;
                write_owned_bytes(json, out_json_buf, out_json_len)
            })
        });
        match out {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Encrypt and persist a UTF-8 chat message, returning the wire frame bytes and JSON-encoded envelope.
///
/// # Safety
///
/// - `handle` must be a valid mutable `GroupHandle`.
/// - `device_handle` must be the owning `DeviceHandle`.
/// - `text_ptr`, `parents_ptr`, `out_frame_buf`, `out_frame_len`, `out_env_json_buf`, `out_env_json_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_send_chat(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    text_ptr: *const u8,
    text_len: usize,
    parents_ptr: *const u8,
    parents_count: usize,
    out_frame_buf: *mut *mut u8,
    out_frame_len: *mut usize,
    out_env_json_buf: *mut *mut u8,
    out_env_json_len: *mut usize,
) -> i32 {
    ffi_guard_group_device("mesh_chat_group_send_chat", handle, device_handle, || {
        let text = match read_utf8(text_ptr, text_len, MAX_ENVELOPE_BYTES) {
            Ok(t) => t,
            Err(code) => return code,
        };
        let parents = match read_key_list_32(parents_ptr, parents_count, MAX_CAUSAL_PARENTS) {
            Ok(p) => p,
            Err(code) => return code,
        };
        let out = with_group_mut_checked(handle, device_handle, |grp| {
            with_device_ref(device_handle, |_, dev| {
                let (env, frame) = grp.send_chat(dev, &text, parents).map_err(|e| {
                    set_last_error(e.to_string());
                    map_handle_error(&e)
                })?;
                let env_json =
                    serde_json::to_vec(&EnvelopeDto::from_domain(&env)).map_err(|e| {
                        set_last_error(e.to_string());
                        MESH_CHAT_ERR_INTERNAL
                    })?;
                write_two_owned_bytes(
                    frame,
                    out_frame_buf,
                    out_frame_len,
                    env_json,
                    out_env_json_buf,
                    out_env_json_len,
                )
            })
        });
        match out {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Encrypt and persist a typed `ChatContent` JSON payload, returning wire frame bytes and JSON-encoded envelope.
///
/// # Safety
///
/// - `handle` must be a valid mutable `GroupHandle`.
/// - `device_handle` must be the owning `DeviceHandle`.
/// - `content_json_ptr`, `parents_ptr`, and output pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_send_content(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    content_json_ptr: *const u8,
    content_json_len: usize,
    parents_ptr: *const u8,
    parents_count: usize,
    out_frame_buf: *mut *mut u8,
    out_frame_len: *mut usize,
    out_env_json_buf: *mut *mut u8,
    out_env_json_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_send_content",
        handle,
        device_handle,
        || {
            let json_str =
                match read_utf8(content_json_ptr, content_json_len, MAX_ENVELOPE_BYTES * 2) {
                    Ok(s) => s,
                    Err(code) => return code,
                };
            let dto: ChatContentDto = match serde_json::from_str(&json_str) {
                Ok(v) => v,
                Err(e) => {
                    set_last_error(format!("invalid ChatContent JSON: {e}"));
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            let content = match dto.to_domain() {
                Ok(c) => c,
                Err(e) => {
                    set_last_error(e);
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            let parents = match read_key_list_32(parents_ptr, parents_count, MAX_CAUSAL_PARENTS) {
                Ok(p) => p,
                Err(code) => return code,
            };
            let out = with_group_mut_checked(handle, device_handle, |grp| {
                with_device_ref(device_handle, |_, dev| {
                    let (env, frame) =
                        grp.send_chat_content(dev, &content, parents).map_err(|e| {
                            set_last_error(e.to_string());
                            map_handle_error(&e)
                        })?;
                    let env_json =
                        serde_json::to_vec(&EnvelopeDto::from_domain(&env)).map_err(|e| {
                            set_last_error(e.to_string());
                            MESH_CHAT_ERR_INTERNAL
                        })?;
                    write_two_owned_bytes(
                        frame,
                        out_frame_buf,
                        out_frame_len,
                        env_json,
                        out_env_json_buf,
                        out_env_json_len,
                    )
                })
            });
            match out {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Process an inbound wire frame and return a JSON array of emitted `ChatEvent`s.
///
/// # Safety
///
/// - `handle` must be a valid mutable `GroupHandle`.
/// - `device_handle` must be the owning mutable `DeviceHandle`.
/// - `frame_ptr`, `roster_pks_ptr`, `out_events_json_buf`, `out_events_json_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_receive_frame(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    frame_ptr: *const u8,
    frame_len: usize,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    out_events_json_buf: *mut *mut u8,
    out_events_json_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_receive_frame",
        handle,
        device_handle,
        || {
            let frame = match read_bytes(frame_ptr, frame_len, MAX_WIRE_FRAME_BYTES) {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => {
                    set_last_error("frame cannot be empty");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
            let roster_pks =
                match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
            let out = with_group_mut_checked(handle, device_handle, |grp| {
                with_device_mut(device_handle, |_, dev| {
                    let mut roster = StaticRoster::from_members(roster_pks);
                    roster.insert(dev.persona_pk());
                    let primary = grp.receive_frame(dev, frame, &roster).map_err(|e| {
                        set_last_error(e.to_string());
                        map_handle_error(&e)
                    })?;
                    let mut events = Vec::new();
                    events.push(ChatEventDto::from_domain(&primary));
                    for extra in grp.drain_events() {
                        events.push(ChatEventDto::from_domain(&extra));
                    }
                    let json = serde_json::to_vec(&events).map_err(|e| {
                        set_last_error(e.to_string());
                        MESH_CHAT_ERR_INTERNAL
                    })?;
                    write_owned_bytes(json, out_events_json_buf, out_events_json_len)
                })
            });
            match out {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Return the group's released causal chat archive as a JSON array of `EnvelopeDto`.
///
/// # Safety
///
/// - `handle` must be a valid `GroupHandle`.
/// - `out_json_buf` and `out_json_len` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_archive_json(
    handle: *mut GroupHandle,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_group(
        "mesh_chat_group_archive_json",
        handle,
        || match with_group_ref(handle, |_, grp| {
            let dtos: Vec<EnvelopeDto> = grp
                .chat_archive()
                .iter()
                .map(EnvelopeDto::from_domain)
                .collect();
            let json = serde_json::to_vec(&dtos).map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_INTERNAL
            })?;
            write_owned_bytes(json, out_json_buf, out_json_len)
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        },
    )
}

// ---------------------------------------------------------------------------
// QoL: Safety Numbers, Recovery Keys, Backups, Contacts, Drafts
// ---------------------------------------------------------------------------

/// Compute a symmetric 60-digit safety number and 32-byte digest from two 32-byte persona keys.
///
/// # Safety
///
/// - `pk_a_ptr` and `pk_b_ptr` must be valid for 32 bytes.
/// - `out_numeric_buf`, `out_numeric_len`, and `out_digest` (>= 32 bytes) must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_safety_number_compute(
    pk_a_ptr: *const u8,
    pk_a_len: usize,
    pk_b_ptr: *const u8,
    pk_b_len: usize,
    out_numeric_buf: *mut *mut u8,
    out_numeric_len: *mut usize,
    out_digest: *mut u8,
    out_digest_len: usize,
) -> i32 {
    ffi_guard("mesh_chat_safety_number_compute", || {
        if out_digest.is_null() || out_digest_len < 32 {
            set_last_error("out_digest must be non-null and >= 32 bytes");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let pk_a = match read_fixed_32(pk_a_ptr, pk_a_len, "pk_a") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let pk_b = match read_fixed_32(pk_b_ptr, pk_b_len, "pk_b") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let sn = SafetyNumber::compute(&pk_a, &pk_b);
        // SAFETY: `out_digest` checked non-null and >= 32 bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(sn.digest().as_ptr(), out_digest, 32);
        }
        match write_owned_bytes(
            sn.numeric().as_bytes().to_vec(),
            out_numeric_buf,
            out_numeric_len,
        ) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Generate a fresh 32-byte `RecoveryKey`.
///
/// # Safety
///
/// - `out_key` must be valid and writable for at least `out_key_len` (>= 32) bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_recovery_key_generate(
    out_key: *mut u8,
    out_key_len: usize,
) -> i32 {
    ffi_guard("mesh_chat_recovery_key_generate", || {
        if out_key.is_null() || out_key_len < 32 {
            set_last_error("out_key must be non-null and >= 32 bytes");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let key = RecoveryKey::generate();
        // SAFETY: `out_key` checked non-null and >= 32 bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(key.as_bytes().as_ptr(), out_key, 32);
        }
        MESH_CHAT_OK
    })
}

/// Format a 32-byte `RecoveryKey` as checksummed Base32 UTF-8 bytes.
///
/// # Safety
///
/// - `key_ptr` must be valid for 32 bytes.
/// - `out_buf` and `out_len` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_recovery_key_to_base32(
    key_ptr: *const u8,
    key_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_recovery_key_to_base32", || {
        let mut raw = match read_fixed_32(key_ptr, key_len, "recovery_key") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let key = RecoveryKey::from_bytes(raw);
        raw.zeroize();
        let encoded = key.to_base32_checksummed();
        match write_owned_bytes(encoded.into_bytes(), out_buf, out_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Parse and verify a checksummed Base32 `RecoveryKey`.
///
/// # Safety
///
/// - `str_ptr` must be valid for `str_len` bytes.
/// - `out_key` must be valid and writable for at least `out_key_len` (>= 32) bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_recovery_key_from_base32(
    str_ptr: *const u8,
    str_len: usize,
    out_key: *mut u8,
    out_key_len: usize,
) -> i32 {
    ffi_guard("mesh_chat_recovery_key_from_base32", || {
        if out_key.is_null() || out_key_len < 32 {
            set_last_error("out_key must be non-null and >= 32 bytes");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let text = match read_utf8(str_ptr, str_len, 256) {
            Ok(s) => Zeroizing::new(s),
            Err(code) => return code,
        };
        match RecoveryKey::from_base32_checksummed(&text) {
            Ok(key) => {
                // SAFETY: `out_key` checked non-null and >= 32 bytes.
                unsafe {
                    std::ptr::copy_nonoverlapping(key.as_bytes().as_ptr(), out_key, 32);
                }
                MESH_CHAT_OK
            }
            Err(e) => {
                set_last_error(e.to_string());
                map_qol_error(&e)
            }
        }
    })
}

/// Encrypt a JSON-encoded `BackupArchive` and optional 32-byte `persona_seed` into a `.meshbak` blob.
///
/// # Safety
///
/// - `key_ptr` must be valid for 32 bytes.
/// - `persona_seed_ptr` must be null (if `persona_seed_len == 0`) or valid for 32 bytes.
/// - `archive_json_ptr`, `out_buf`, and `out_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_backup_export(
    key_ptr: *const u8,
    key_len: usize,
    persona_seed_ptr: *const u8,
    persona_seed_len: usize,
    archive_json_ptr: *const u8,
    archive_json_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_backup_export", || {
        let mut raw_key = match read_fixed_32(key_ptr, key_len, "recovery_key") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let key = RecoveryKey::from_bytes(raw_key);
        raw_key.zeroize();

        let persona_seed = if persona_seed_len == 0 {
            if !persona_seed_ptr.is_null() {
                set_last_error("persona_seed pointer must be null when persona_seed_len is 0");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            None
        } else {
            match read_fixed_32(persona_seed_ptr, persona_seed_len, "persona_seed") {
                Ok(seed) => Some(seed),
                Err(code) => return code,
            }
        };

        let json_str = match read_utf8(
            archive_json_ptr,
            archive_json_len,
            MAX_BACKUP_EXPORT_JSON_BYTES,
        ) {
            Ok(s) => Zeroizing::new(s),
            Err(code) => return code,
        };
        let dto: BackupArchiveDto = match serde_json::from_str(&json_str) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid BackupArchive JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };

        let archive = match dto.into_domain(persona_seed) {
            Ok(a) => a,
            Err(e) => {
                set_last_error(e);
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        match export_backup(&archive, &key) {
            Ok(blob) => match write_owned_bytes(blob, out_buf, out_len) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            },
            Err(e) => {
                set_last_error(e.to_string());
                map_qol_error(&e)
            }
        }
    })
}

/// Decrypt and validate a `.meshbak` binary blob into a JSON-encoded `BackupArchive` and optional 32-byte `persona_seed`.
///
/// # Safety
///
/// - `key_ptr` must be valid for 32 bytes.
/// - `blob_ptr`, `out_json_buf`, `out_json_len`, `out_persona_seed` (>= 32 bytes), `out_has_persona_seed` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_backup_restore(
    key_ptr: *const u8,
    key_len: usize,
    blob_ptr: *const u8,
    blob_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
    out_persona_seed: *mut u8,
    out_persona_seed_len: usize,
    out_has_persona_seed: *mut u8,
) -> i32 {
    ffi_guard("mesh_chat_backup_restore", || {
        if out_persona_seed.is_null() || out_persona_seed_len < 32 || out_has_persona_seed.is_null()
        {
            set_last_error(
                "out_persona_seed must be >= 32 bytes and out_has_persona_seed must be non-null",
            );
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let mut raw_key = match read_fixed_32(key_ptr, key_len, "recovery_key") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let key = RecoveryKey::from_bytes(raw_key);
        raw_key.zeroize();

        let blob = match read_bytes(blob_ptr, blob_len, MAX_BACKUP_BYTES) {
            Ok(b) => b,
            Err(code) => return code,
        };
        let archive = match restore_backup(blob, &key) {
            Ok(a) => a,
            Err(e) => {
                set_last_error(e.to_string());
                return map_qol_error(&e);
            }
        };
        let dto = BackupArchiveDto::from_domain(&archive);
        let json = match serde_json::to_vec(&dto) {
            Ok(j) => j,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_INTERNAL;
            }
        };
        if let Err(code) = write_owned_bytes(json, out_json_buf, out_json_len) {
            return code;
        }
        if let Some(seed) = archive.persona_seed {
            // SAFETY: Checked non-null and >= 32 bytes above.
            unsafe {
                std::ptr::copy_nonoverlapping(seed.as_ptr(), out_persona_seed, 32);
                *out_has_persona_seed = 1;
            }
        } else {
            // SAFETY: Checked non-null above.
            unsafe {
                *out_has_persona_seed = 0;
            }
        }
        MESH_CHAT_OK
    })
}

/// Load the encrypted `ContactBook` from `device_handle` as a JSON array of `ContactProfile`.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `out_json_buf` and `out_json_len` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contacts_load_json(
    device_handle: *mut DeviceHandle,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_contacts_load_json",
        device_handle,
        || match with_device_ref(device_handle, |_, dev| {
            let book = ContactBook::load(dev.storage()).map_err(|e| {
                set_last_error(e.to_string());
                map_qol_error(&e)
            })?;
            let dtos: Vec<ContactProfileDto> = book
                .list()
                .into_iter()
                .map(ContactProfileDto::from_domain)
                .collect();
            let json = serde_json::to_vec(&dtos).map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_INTERNAL
            })?;
            write_owned_bytes(json, out_json_buf, out_json_len)
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        },
    )
}

/// Replace and persist the encrypted `ContactBook` from a JSON array of `ContactProfile`.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `json_ptr` must be valid for `json_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contacts_save_json(
    device_handle: *mut DeviceHandle,
    json_ptr: *const u8,
    json_len: usize,
) -> i32 {
    ffi_guard_device("mesh_chat_contacts_save_json", device_handle, || {
        let json_str = match read_utf8(json_ptr, json_len, MAX_JSON_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let dtos: Vec<ContactProfileDto> = match serde_json::from_str(&json_str) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid contacts JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        if dtos.len() > MAX_CONTACTS {
            set_last_error(format!(
                "contact count exceeds MAX_CONTACTS ({MAX_CONTACTS})"
            ));
            return MESH_CHAT_ERR_TOO_LARGE;
        }
        let mut book = ContactBook::new();
        for dto in dtos {
            let profile = match dto.to_domain() {
                Ok(p) => p,
                Err(e) => {
                    set_last_error(e);
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            if let Err(e) = book.upsert(profile) {
                set_last_error(e.to_string());
                return map_qol_error(&e);
            }
        }
        match with_device_ref(device_handle, |_, dev| {
            book.save(dev.storage()).map_err(|e| {
                set_last_error(e.to_string());
                map_qol_error(&e)
            })
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Export a JSON array of `ContactProfile` to vCard 4.0 UTF-8 text.
///
/// # Safety
///
/// - `json_ptr`, `out_buf`, and `out_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contacts_export_vcard(
    json_ptr: *const u8,
    json_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_contacts_export_vcard", || {
        let json_str = match read_utf8(json_ptr, json_len, MAX_JSON_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let dtos: Vec<ContactProfileDto> = match serde_json::from_str(&json_str) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid contacts JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        if dtos.len() > MAX_CONTACTS {
            set_last_error(format!(
                "contact count exceeds MAX_CONTACTS ({MAX_CONTACTS})"
            ));
            return MESH_CHAT_ERR_TOO_LARGE;
        }
        let mut profiles = Vec::with_capacity(dtos.len());
        for dto in dtos {
            match dto.to_domain() {
                Ok(p) => profiles.push(p),
                Err(e) => {
                    set_last_error(e);
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            }
        }
        match export_vcard(&profiles) {
            Ok(vcf) => match write_owned_bytes(vcf.into_bytes(), out_buf, out_len) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            },
            Err(e) => {
                set_last_error(e.to_string());
                map_qol_error(&e)
            }
        }
    })
}

/// Import vCard 4.0 UTF-8 text into a JSON array of `ContactProfile`.
///
/// # Safety
///
/// - `vcard_ptr`, `out_json_buf`, and `out_json_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contacts_import_vcard(
    vcard_ptr: *const u8,
    vcard_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_contacts_import_vcard", || {
        let vcf = match read_utf8(vcard_ptr, vcard_len, MAX_IMPORT_FILE_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let profiles = match import_vcard(&vcf) {
            Ok(p) => p,
            Err(e) => {
                set_last_error(e.to_string());
                return map_qol_error(&e);
            }
        };
        let dtos: Vec<ContactProfileDto> = profiles
            .iter()
            .map(ContactProfileDto::from_domain)
            .collect();
        match serde_json::to_vec(&dtos) {
            Ok(json) => match write_owned_bytes(json, out_json_buf, out_json_len) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            },
            Err(e) => {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_INTERNAL
            }
        }
    })
}

/// Export a JSON array of `ContactProfile` to CSV UTF-8 text.
///
/// # Safety
///
/// - `json_ptr`, `out_buf`, and `out_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contacts_export_csv(
    json_ptr: *const u8,
    json_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_contacts_export_csv", || {
        let json_str = match read_utf8(json_ptr, json_len, MAX_JSON_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let dtos: Vec<ContactProfileDto> = match serde_json::from_str(&json_str) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid contacts JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        if dtos.len() > MAX_CONTACTS {
            set_last_error(format!(
                "contact count exceeds MAX_CONTACTS ({MAX_CONTACTS})"
            ));
            return MESH_CHAT_ERR_TOO_LARGE;
        }
        let mut profiles = Vec::with_capacity(dtos.len());
        for dto in dtos {
            match dto.to_domain() {
                Ok(p) => profiles.push(p),
                Err(e) => {
                    set_last_error(e);
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            }
        }
        match export_csv(&profiles) {
            Ok(csv) => match write_owned_bytes(csv.into_bytes(), out_buf, out_len) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            },
            Err(e) => {
                set_last_error(e.to_string());
                map_qol_error(&e)
            }
        }
    })
}

/// Import CSV UTF-8 text into a JSON array of `ContactProfile`.
///
/// # Safety
///
/// - `csv_ptr`, `out_json_buf`, and `out_json_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contacts_import_csv(
    csv_ptr: *const u8,
    csv_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_contacts_import_csv", || {
        let csv = match read_utf8(csv_ptr, csv_len, MAX_IMPORT_FILE_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let profiles = match import_csv(&csv) {
            Ok(p) => p,
            Err(e) => {
                set_last_error(e.to_string());
                return map_qol_error(&e);
            }
        };
        let dtos: Vec<ContactProfileDto> = profiles
            .iter()
            .map(ContactProfileDto::from_domain)
            .collect();
        match serde_json::to_vec(&dtos) {
            Ok(json) => match write_owned_bytes(json, out_json_buf, out_json_len) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            },
            Err(e) => {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_INTERNAL
            }
        }
    })
}

/// Save an unsent UTF-8 draft for `group_id` into encrypted storage.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `group_id_ptr` and `text_ptr` must be valid for their respective lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_draft_save(
    device_handle: *mut DeviceHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    text_ptr: *const u8,
    text_len: usize,
) -> i32 {
    ffi_guard_device("mesh_chat_draft_save", device_handle, || {
        let group_id = match read_bytes(group_id_ptr, group_id_len, MAX_GROUP_ID_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("group_id cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let text = match read_utf8(text_ptr, text_len, MAX_DRAFT_BYTES) {
            Ok(t) => t,
            Err(code) => return code,
        };
        match with_device_ref(device_handle, |_, dev| {
            save_draft(dev.storage(), group_id, &text).map_err(|e| {
                set_last_error(e.to_string());
                map_qol_error(&e)
            })
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Load an unsent UTF-8 draft for `group_id` from encrypted storage.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `group_id_ptr`, `out_buf`, `out_len`, and `out_found` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_draft_load(
    device_handle: *mut DeviceHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
    out_found: *mut u8,
) -> i32 {
    ffi_guard_device("mesh_chat_draft_load", device_handle, || {
        if out_found.is_null() {
            set_last_error("null out_found");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let group_id = match read_bytes(group_id_ptr, group_id_len, MAX_GROUP_ID_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("group_id cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        match with_device_ref(device_handle, |_, dev| {
            match load_draft(dev.storage(), group_id) {
                Ok(Some(text)) => {
                    write_owned_bytes(text.into_bytes(), out_buf, out_len)?;
                    // SAFETY: `out_found` checked non-null above.
                    unsafe {
                        *out_found = 1;
                    }
                    Ok(())
                }
                Ok(None) => {
                    if out_buf.is_null() || out_len.is_null() {
                        set_last_error("null output buffer pointer");
                        return Err(MESH_CHAT_ERR_INVALID_ARG);
                    }
                    // SAFETY: `out_found`, `out_buf`, `out_len` checked non-null.
                    unsafe {
                        *out_found = 0;
                        *out_buf = std::ptr::null_mut();
                        *out_len = 0;
                    }
                    Ok(())
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    Err(map_qol_error(&e))
                }
            }
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Clear any stored draft for `group_id`.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `group_id_ptr` must be valid for `group_id_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_draft_clear(
    device_handle: *mut DeviceHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
) -> i32 {
    ffi_guard_device("mesh_chat_draft_clear", device_handle, || {
        let group_id = match read_bytes(group_id_ptr, group_id_len, MAX_GROUP_ID_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("group_id cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        match with_device_ref(device_handle, |_, dev| {
            clear_draft(dev.storage(), group_id).map_err(|e| {
                set_last_error(e.to_string());
                map_qol_error(&e)
            })
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

// ---------------------------------------------------------------------------
// Extended Group Governance, AppState, Search & Revocations
// ---------------------------------------------------------------------------

/// Rejoin an existing MLS group from a `Welcome` frame, replacing stale provider state.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `welcome_ptr`, `expected_group_id_ptr`, `roster_pks_ptr`, `out_handle` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_rejoin_from_welcome(
    device_handle: *mut DeviceHandle,
    welcome_ptr: *const u8,
    welcome_len: usize,
    expected_group_id_ptr: *const u8,
    expected_group_id_len: usize,
    is_one_to_one: u8,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    out_handle: *mut *mut GroupHandle,
) -> i32 {
    ffi_guard_device("mesh_chat_group_rejoin_from_welcome", device_handle, || {
        if out_handle.is_null() {
            set_last_error("null out_handle");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let welcome = match read_bytes(welcome_ptr, welcome_len, MAX_WELCOME_FRAME_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("welcome bytes cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let expected_group_id = if expected_group_id_len == 0 {
            if !expected_group_id_ptr.is_null() {
                set_last_error("expected_group_id cannot be empty when pointer is non-null");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            None
        } else {
            match read_bytes(
                expected_group_id_ptr,
                expected_group_id_len,
                MAX_GROUP_ID_BYTES,
            ) {
                Ok(b) => Some(b),
                Err(code) => return code,
            }
        };
        let roster_pks = match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
            Ok(v) => v,
            Err(code) => return code,
        };
        match with_device_wrapper_mut(device_handle, |dev_wrapper, dev| {
            let mut roster = StaticRoster::from_members(roster_pks);
            roster.insert(dev.persona_pk());
            match ChatGroupHandle::rejoin_from_welcome(
                dev,
                welcome,
                expected_group_id,
                is_one_to_one != 0,
                &roster,
            ) {
                Ok(grp) => {
                    let gid = grp.group_id().to_vec();
                    let device_id = dev_wrapper.device_id;
                    let handle_generation = register_group_handle(dev_wrapper, gid.clone());
                    let boxed = Box::new(GroupHandle {
                        owner_device_id: device_id,
                        group_id: gid,
                        handle_generation,
                        inner: Some(grp),
                        poisoned: false,
                    });
                    // SAFETY: `out_handle` checked non-null above.
                    unsafe {
                        *out_handle = Box::into_raw(boxed);
                    }
                    Ok(())
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    Err(map_handle_error(&e))
                }
            }
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Check whether `handle` has been archived (e.g., 1:1 departure).
///
/// # Safety
///
/// - `handle` must be a valid `GroupHandle`.
/// - `out_archived` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_is_archived(
    handle: *mut GroupHandle,
    out_archived: *mut u8,
) -> i32 {
    ffi_guard_group("mesh_chat_group_is_archived", handle, || {
        if out_archived.is_null() {
            set_last_error("null out_archived");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        match with_group_ref(handle, |_, grp| {
            // SAFETY: `out_archived` checked non-null above.
            unsafe {
                *out_archived = u8::from(grp.is_archived());
            }
            Ok(())
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Return the group's active MLS leaves as a JSON array of `ActiveLeafDto`.
///
/// # Safety
///
/// - `handle` must be a valid `GroupHandle`.
/// - `out_json_buf` and `out_json_len` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_active_leaves_json(
    handle: *mut GroupHandle,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_group(
        "mesh_chat_group_active_leaves_json",
        handle,
        || match with_group_ref(handle, |_, grp| {
            let leaves = grp.active_leaves().map_err(|e| {
                set_last_error(e.to_string());
                map_handle_error(&e)
            })?;
            let dtos: Vec<ActiveLeafDto> = leaves
                .into_iter()
                .map(|(idx, auth)| ActiveLeafDto {
                    leaf_index: idx.u32(),
                    persona_pk_hex: encode_hex(&auth.persona_pk),
                    device_mls_pk_hex: encode_hex(&auth.device_mls_pk),
                    device_nonce_hex: encode_hex(&auth.device_nonce),
                    issued_seq: auth.issued_seq,
                    signature_hex: encode_hex(&auth.signature),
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
        },
    )
}

/// Issue a self-update Commit for PCS key rotation.
///
/// # Safety
///
/// - `handle` must be a valid mutable `GroupHandle`.
/// - `device_handle` must be the owning `DeviceHandle`.
/// - `roster_pks_ptr`, `out_frame_buf`, and `out_frame_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_self_update_commit(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    out_frame_buf: *mut *mut u8,
    out_frame_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_self_update_commit",
        handle,
        device_handle,
        || {
            let roster_pks =
                match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
            match with_group_mut_checked(handle, device_handle, |grp| {
                with_device_ref(device_handle, |_, dev| {
                    let mut roster = StaticRoster::from_members(roster_pks);
                    roster.insert(dev.persona_pk());
                    let frame = grp.self_update_commit(dev, &roster).map_err(|e| {
                        set_last_error(e.to_string());
                        map_handle_error(&e)
                    })?;
                    write_owned_bytes(frame, out_frame_buf, out_frame_len)
                })
            }) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Commit any queued MLS proposals in `handle`.
///
/// # Safety
///
/// - `handle` must be a valid mutable `GroupHandle`.
/// - `device_handle` must be the owning `DeviceHandle`.
/// - `roster_pks_ptr`, `out_frame_buf`, and `out_frame_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_commit_pending_proposals(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    out_frame_buf: *mut *mut u8,
    out_frame_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_commit_pending_proposals",
        handle,
        device_handle,
        || {
            let roster_pks =
                match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
            match with_group_mut_checked(handle, device_handle, |grp| {
                with_device_ref(device_handle, |_, dev| {
                    let mut roster = StaticRoster::from_members(roster_pks);
                    roster.insert(dev.persona_pk());
                    let frame = grp.commit_pending_proposals(dev, &roster).map_err(|e| {
                        set_last_error(e.to_string());
                        map_handle_error(&e)
                    })?;
                    write_owned_bytes(frame, out_frame_buf, out_frame_len)
                })
            }) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Produce a self-remove proposal / leave wire frame for `handle`.
///
/// # Safety
///
/// - `handle` must be a valid mutable `GroupHandle`.
/// - `device_handle` must be the owning `DeviceHandle`.
/// - `out_frame_buf` and `out_frame_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_leave(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    out_frame_buf: *mut *mut u8,
    out_frame_len: *mut usize,
) -> i32 {
    ffi_guard_group_device("mesh_chat_group_leave", handle, device_handle, || {
        match with_group_mut_checked(handle, device_handle, |grp| {
            with_device_ref(device_handle, |_, dev| {
                let frame = grp.leave_group(dev).map_err(|e| {
                    set_last_error(e.to_string());
                    map_handle_error(&e)
                })?;
                write_owned_bytes(frame, out_frame_buf, out_frame_len)
            })
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Remove all leaves belonging to `target_persona_pk` (which must be absent from `roster_pks`).
///
/// # Safety
///
/// - `handle` must be a valid mutable `GroupHandle`.
/// - `device_handle` must be the owning `DeviceHandle`.
/// - `target_persona_pk_ptr` (32 bytes), `roster_pks_ptr`, `out_frame_buf`, and `out_frame_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_remove_persona(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    target_persona_pk_ptr: *const u8,
    target_persona_pk_len: usize,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    out_frame_buf: *mut *mut u8,
    out_frame_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_remove_persona",
        handle,
        device_handle,
        || {
            let target_pk = match read_fixed_32(
                target_persona_pk_ptr,
                target_persona_pk_len,
                "target_persona_pk",
            ) {
                Ok(v) => v,
                Err(code) => return code,
            };
            let roster_pks =
                match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
            match with_group_mut_checked(handle, device_handle, |grp| {
                with_device_ref(device_handle, |_, dev| {
                    let roster = StaticRoster::from_members(roster_pks);
                    let frame = grp.remove_persona(dev, target_pk, &roster).map_err(|e| {
                        set_last_error(e.to_string());
                        map_handle_error(&e)
                    })?;
                    write_owned_bytes(frame, out_frame_buf, out_frame_len)
                })
            }) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Revoke a specific device leaf in `handle` using a signed `DeviceRevocation` JSON payload.
///
/// # Safety
///
/// - `handle` must be a valid mutable `GroupHandle`.
/// - `device_handle` must be the owning mutable `DeviceHandle`.
/// - `rev_json_ptr`, `roster_pks_ptr`, `out_frame_buf`, and `out_frame_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_revoke_device(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    rev_json_ptr: *const u8,
    rev_json_len: usize,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    out_frame_buf: *mut *mut u8,
    out_frame_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_revoke_device",
        handle,
        device_handle,
        || {
            let json_str = match read_utf8(rev_json_ptr, rev_json_len, MAX_ENVELOPE_BYTES) {
                Ok(s) => s,
                Err(code) => return code,
            };
            let dto: DeviceRevocationDto = match serde_json::from_str(&json_str) {
                Ok(v) => v,
                Err(e) => {
                    set_last_error(format!("invalid DeviceRevocation JSON: {e}"));
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            let rev = match dto.to_domain() {
                Ok(r) => r,
                Err(e) => {
                    set_last_error(e);
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            let roster_pks =
                match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
            match with_group_mut_checked(handle, device_handle, |grp| {
                with_device_mut(device_handle, |_, dev| {
                    let mut roster = StaticRoster::from_members(roster_pks);
                    roster.insert(dev.persona_pk());
                    let frame = grp.revoke_device(dev, &rev, &roster).map_err(|e| {
                        set_last_error(e.to_string());
                        map_handle_error(&e)
                    })?;
                    write_owned_bytes(frame, out_frame_buf, out_frame_len)
                })
            }) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Encrypt and persist a `Channel::AppState` message carrying a signed `AppArtifact`.
///
/// # Safety
///
/// - `handle` must be a valid mutable `GroupHandle`.
/// - `device_handle` must be the owning `DeviceHandle`.
/// - `artifact_json_ptr`, `parents_ptr`, and output pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_send_app_state(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    artifact_json_ptr: *const u8,
    artifact_json_len: usize,
    parents_ptr: *const u8,
    parents_count: usize,
    out_frame_buf: *mut *mut u8,
    out_frame_len: *mut usize,
    out_env_json_buf: *mut *mut u8,
    out_env_json_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_send_app_state",
        handle,
        device_handle,
        || {
            let json_str =
                match read_utf8(artifact_json_ptr, artifact_json_len, MAX_ENVELOPE_BYTES * 2) {
                    Ok(s) => s,
                    Err(code) => return code,
                };
            let dto: AppArtifactDto = match serde_json::from_str(&json_str) {
                Ok(v) => v,
                Err(e) => {
                    set_last_error(format!("invalid AppArtifact JSON: {e}"));
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            let artifact = match dto.to_domain() {
                Ok(a) => a,
                Err(e) => {
                    set_last_error(e);
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            let parents = match read_key_list_32(parents_ptr, parents_count, MAX_CAUSAL_PARENTS) {
                Ok(p) => p,
                Err(code) => return code,
            };
            match with_group_mut_checked(handle, device_handle, |grp| {
                with_device_ref(device_handle, |_, dev| {
                    if artifact.author_persona != dev.persona_pk() {
                        set_last_error("AppArtifact author_persona does not match sending device");
                        return Err(MESH_CHAT_ERR_AUTH);
                    }
                    let (env, frame) =
                        grp.send_app_state(dev, &artifact, parents).map_err(|e| {
                            set_last_error(e.to_string());
                            map_handle_error(&e)
                        })?;
                    let env_json =
                        serde_json::to_vec(&EnvelopeDto::from_domain(&env)).map_err(|e| {
                            set_last_error(e.to_string());
                            MESH_CHAT_ERR_INTERNAL
                        })?;
                    write_two_owned_bytes(
                        frame,
                        out_frame_buf,
                        out_frame_len,
                        env_json,
                        out_env_json_buf,
                        out_env_json_len,
                    )
                })
            }) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Return all delivered `AppArtifact`s for `handle` as a JSON array.
///
/// # Safety
///
/// - `handle` must be a valid `GroupHandle`.
/// - `out_json_buf` and `out_json_len` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_app_artifacts_json(
    handle: *mut GroupHandle,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_group(
        "mesh_chat_group_app_artifacts_json",
        handle,
        || match with_group_ref(handle, |_, grp| {
            let dtos: Vec<AppArtifactDto> = grp
                .app_artifacts()
                .iter()
                .map(AppArtifactDto::from_domain)
                .collect();
            let json = serde_json::to_vec(&dtos).map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_INTERNAL
            })?;
            write_owned_bytes(json, out_json_buf, out_json_len)
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        },
    )
}

/// Search `handle`'s released chat archive for `query` (case-insensitive, honoring edits/deletes).
///
/// # Safety
///
/// - `handle` must be a valid `GroupHandle`.
/// - `query_ptr`, `out_json_buf`, and `out_json_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_search_messages_json(
    handle: *mut GroupHandle,
    query_ptr: *const u8,
    query_len: usize,
    max_results: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_group("mesh_chat_group_search_messages_json", handle, || {
        if max_results > MAX_SEARCH_RESULTS {
            set_last_error(format!(
                "max_results {max_results} exceeds MAX_SEARCH_RESULTS ({MAX_SEARCH_RESULTS})"
            ));
            return MESH_CHAT_ERR_TOO_LARGE;
        }
        let query = match read_utf8(query_ptr, query_len, MAX_ENVELOPE_BYTES) {
            Ok(q) => q,
            Err(code) => return code,
        };
        match with_group_ref(handle, |_, grp| {
            let archive = grp.chat_archive();
            let edits = build_edit_map(archive);
            let matches = search_messages(archive, &query, max_results);
            let dtos: Vec<SearchHitDto> = matches
                .into_iter()
                .map(|env| SearchHitDto {
                    effective_text: extract_effective_text(env, &edits),
                    envelope: EnvelopeDto::from_domain(env),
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

/// Sign a `DeviceRevocation` using `persona_seed` and return its JSON representation.
///
/// # Safety
///
/// - `persona_seed_ptr` and `revoked_device_mls_pk_ptr` must be valid for 32 bytes.
/// - `out_json_buf` and `out_json_len` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_revocation_sign(
    persona_seed_ptr: *const u8,
    persona_seed_len: usize,
    revoked_device_mls_pk_ptr: *const u8,
    revoked_device_mls_pk_len: usize,
    revoked_seq: u64,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_device_revocation_sign", || {
        let mut seed_bytes = match read_fixed_32(persona_seed_ptr, persona_seed_len, "persona_seed")
        {
            Ok(b) => b,
            Err(code) => return code,
        };
        let revoked_pk = match read_fixed_32(
            revoked_device_mls_pk_ptr,
            revoked_device_mls_pk_len,
            "revoked_device_mls_pk",
        ) {
            Ok(b) => b,
            Err(code) => {
                seed_bytes.zeroize();
                return code;
            }
        };
        let signing_key = SigningKey::from_bytes(&seed_bytes);
        seed_bytes.zeroize();
        let rev = match DeviceRevocation::sign(&signing_key, revoked_pk, revoked_seq) {
            Ok(r) => r,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_AUTH;
            }
        };
        let json = match serde_json::to_vec(&DeviceRevocationDto::from_domain(&rev)) {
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

/// Record a verified `DeviceRevocation` in `device_handle`'s persistent registry.
///
/// # Safety
///
/// - `device_handle` must be a valid mutable `DeviceHandle`.
/// - `rev_json_ptr` and `roster_pks_ptr` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_record_revocation(
    device_handle: *mut DeviceHandle,
    rev_json_ptr: *const u8,
    rev_json_len: usize,
    roster_pks_ptr: *const u8,
    roster_count: usize,
) -> i32 {
    ffi_guard_device("mesh_chat_device_record_revocation", device_handle, || {
        let json_str = match read_utf8(rev_json_ptr, rev_json_len, MAX_ENVELOPE_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let dto: DeviceRevocationDto = match serde_json::from_str(&json_str) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid DeviceRevocation JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let rev = match dto.to_domain() {
            Ok(r) => r,
            Err(e) => {
                set_last_error(e);
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let roster_pks = match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
            Ok(v) => v,
            Err(code) => return code,
        };
        match with_device_mut(device_handle, |_, dev| {
            let mut roster = StaticRoster::from_members(roster_pks);
            roster.insert(dev.persona_pk());
            dev.record_revocation(&rev, &roster).map_err(|e| {
                set_last_error(e.to_string());
                map_handle_error(&e)
            })
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Sign a group-bound `AppArtifact` using `author_seed` and return its JSON representation.
///
/// # Safety
///
/// - `author_seed_ptr` must be valid for 32 bytes.
/// - `group_id_ptr`, `namespace_ptr`, `payload_ptr`, `out_json_buf`, `out_json_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_app_artifact_sign(
    author_seed_ptr: *const u8,
    author_seed_len: usize,
    group_id_ptr: *const u8,
    group_id_len: usize,
    namespace_ptr: *const u8,
    namespace_len: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_app_artifact_sign", || {
        let mut seed_bytes = match read_fixed_32(author_seed_ptr, author_seed_len, "author_seed") {
            Ok(b) => b,
            Err(code) => return code,
        };
        let group_id = match read_bytes(group_id_ptr, group_id_len, MAX_GROUP_ID_BYTES) {
            Ok(b) if !b.is_empty() => b.to_vec(),
            Ok(_) => {
                seed_bytes.zeroize();
                set_last_error("group_id cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => {
                seed_bytes.zeroize();
                return code;
            }
        };
        let namespace = match read_utf8(namespace_ptr, namespace_len, MAX_MIME_BYTES) {
            Ok(s) if !s.is_empty() => s,
            Ok(_) => {
                seed_bytes.zeroize();
                set_last_error("namespace cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => {
                seed_bytes.zeroize();
                return code;
            }
        };
        let payload = match read_bytes(payload_ptr, payload_len, MAX_ARTIFACT_PAYLOAD_BYTES) {
            Ok(b) => b.to_vec(),
            Err(code) => {
                seed_bytes.zeroize();
                return code;
            }
        };
        let signing_key = SigningKey::from_bytes(&seed_bytes);
        seed_bytes.zeroize();
        let artifact = match AppArtifact::sign(&signing_key, group_id, namespace, payload) {
            Ok(a) => a,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_PROTOCOL;
            }
        };
        let json = match serde_json::to_vec(&AppArtifactDto::from_domain(&artifact)) {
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

/// Insert or update a single `ContactProfile` in `device_handle`'s encrypted contact book.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `profile_json_ptr` must be valid for `profile_json_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contacts_upsert_json(
    device_handle: *mut DeviceHandle,
    profile_json_ptr: *const u8,
    profile_json_len: usize,
) -> i32 {
    ffi_guard_device("mesh_chat_contacts_upsert_json", device_handle, || {
        let json_str = match read_utf8(profile_json_ptr, profile_json_len, MAX_ENVELOPE_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let dto: ContactProfileDto = match serde_json::from_str(&json_str) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid ContactProfile JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let profile = match dto.to_domain() {
            Ok(p) => p,
            Err(e) => {
                set_last_error(e);
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        match with_device_ref(device_handle, |_, dev| {
            let mut book = ContactBook::load(dev.storage()).map_err(|e| {
                set_last_error(e.to_string());
                map_qol_error(&e)
            })?;
            book.upsert(profile).map_err(|e| {
                set_last_error(e.to_string());
                map_qol_error(&e)
            })?;
            book.save(dev.storage()).map_err(|e| {
                set_last_error(e.to_string());
                map_qol_error(&e)
            })
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Merge an imported `ContactProfile` without overwriting existing trust levels or notes.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `profile_json_ptr` must be valid for `profile_json_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contacts_merge_imported_json(
    device_handle: *mut DeviceHandle,
    profile_json_ptr: *const u8,
    profile_json_len: usize,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_contacts_merge_imported_json",
        device_handle,
        || {
            let json_str = match read_utf8(profile_json_ptr, profile_json_len, MAX_ENVELOPE_BYTES) {
                Ok(s) => s,
                Err(code) => return code,
            };
            let dto: ContactProfileDto = match serde_json::from_str(&json_str) {
                Ok(v) => v,
                Err(e) => {
                    set_last_error(format!("invalid ContactProfile JSON: {e}"));
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            let profile = match dto.to_domain() {
                Ok(p) => p,
                Err(e) => {
                    set_last_error(e);
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            match with_device_ref(device_handle, |_, dev| {
                let mut book = ContactBook::load(dev.storage()).map_err(|e| {
                    set_last_error(e.to_string());
                    map_qol_error(&e)
                })?;
                book.merge_imported(profile).map_err(|e| {
                    set_last_error(e.to_string());
                    map_qol_error(&e)
                })?;
                book.save(dev.storage()).map_err(|e| {
                    set_last_error(e.to_string());
                    map_qol_error(&e)
                })
            }) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Remove a contact by 32-byte `persona_pk` from `device_handle`'s encrypted contact book.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `persona_pk_ptr` (32 bytes) and `out_removed` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contacts_remove(
    device_handle: *mut DeviceHandle,
    persona_pk_ptr: *const u8,
    persona_pk_len: usize,
    out_removed: *mut u8,
) -> i32 {
    ffi_guard_device("mesh_chat_contacts_remove", device_handle, || {
        if out_removed.is_null() {
            set_last_error("null out_removed");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let pk = match read_fixed_32(persona_pk_ptr, persona_pk_len, "persona_pk") {
            Ok(v) => v,
            Err(code) => return code,
        };
        match with_device_ref(device_handle, |_, dev| {
            let mut book = ContactBook::load(dev.storage()).map_err(|e| {
                set_last_error(e.to_string());
                map_qol_error(&e)
            })?;
            let removed = book.remove(&pk).is_some();
            if removed {
                book.save(dev.storage()).map_err(|e| {
                    set_last_error(e.to_string());
                    map_qol_error(&e)
                })?;
            }
            // SAFETY: `out_removed` checked non-null above.
            unsafe {
                *out_removed = u8::from(removed);
            }
            Ok(())
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Update `trust_level` (`0`=UnverifiedTofu, `1`=VerifiedSafetyNumber, `2`=VerifiedInPersonQr) for a contact.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `persona_pk_ptr` (32 bytes) and `out_updated` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contacts_set_trust_level(
    device_handle: *mut DeviceHandle,
    persona_pk_ptr: *const u8,
    persona_pk_len: usize,
    trust_level_u8: u8,
    out_updated: *mut u8,
) -> i32 {
    ffi_guard_device("mesh_chat_contacts_set_trust_level", device_handle, || {
        if out_updated.is_null() {
            set_last_error("null out_updated");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let pk = match read_fixed_32(persona_pk_ptr, persona_pk_len, "persona_pk") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let level = match trust_level_u8 {
            0 => TrustLevel::UnverifiedTofu,
            1 => TrustLevel::VerifiedSafetyNumber,
            2 => TrustLevel::VerifiedInPersonQr,
            _ => {
                set_last_error(format!("invalid trust_level code: {trust_level_u8}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        match with_device_ref(device_handle, |_, dev| {
            let mut book = ContactBook::load(dev.storage()).map_err(|e| {
                set_last_error(e.to_string());
                map_qol_error(&e)
            })?;
            let updated = book.set_trust_level(&pk, level);
            if updated {
                book.save(dev.storage()).map_err(|e| {
                    set_last_error(e.to_string());
                    map_qol_error(&e)
                })?;
            }
            // SAFETY: `out_updated` checked non-null above.
            unsafe {
                *out_updated = u8::from(updated);
            }
            Ok(())
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Load encrypted `NotificationPrefs` from `device_handle` as JSON.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `out_json_buf` and `out_json_len` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_prefs_load_json(
    device_handle: *mut DeviceHandle,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_prefs_load_json",
        device_handle,
        || match with_device_ref(device_handle, |_, dev| {
            let prefs = NotificationPrefs::load(dev.storage()).map_err(|e| {
                set_last_error(e.to_string());
                map_qol_error(&e)
            })?;
            let mut group_mutes = BTreeMap::new();
            for (gid, setting) in &prefs.group_mutes {
                group_mutes.insert(encode_hex(gid), (*setting).into());
            }
            let dto = NotificationPrefsDto {
                global_mute: prefs.global_mute,
                group_mutes,
                send_read_receipts: prefs.send_read_receipts,
                send_typing_indicators: prefs.send_typing_indicators,
            };
            let json = serde_json::to_vec(&dto).map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_INTERNAL
            })?;
            write_owned_bytes(json, out_json_buf, out_json_len)
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        },
    )
}

/// Persist `NotificationPrefs` JSON into `device_handle`'s encrypted storage.
///
/// # Safety
///
/// - `device_handle` must be a valid `DeviceHandle`.
/// - `json_ptr` must be valid for `json_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_prefs_save_json(
    device_handle: *mut DeviceHandle,
    json_ptr: *const u8,
    json_len: usize,
) -> i32 {
    ffi_guard_device("mesh_chat_prefs_save_json", device_handle, || {
        let json_str = match read_utf8(json_ptr, json_len, MAX_JSON_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let dto: NotificationPrefsDto = match serde_json::from_str(&json_str) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid NotificationPrefs JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let mut group_mutes = BTreeMap::new();
        for (gid_hex, setting) in &dto.group_mutes {
            let gid = match decode_hex(gid_hex) {
                Ok(b) if !b.is_empty() && b.len() <= MAX_GROUP_ID_BYTES => b,
                Ok(_) => {
                    set_last_error("group_id in group_mutes must be 1..=64 bytes");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Err(e) => {
                    set_last_error(e);
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            group_mutes.insert(gid, (*setting).into());
        }
        let prefs = NotificationPrefs {
            global_mute: dto.global_mute,
            group_mutes,
            send_read_receipts: dto.send_read_receipts,
            send_typing_indicators: dto.send_typing_indicators,
        };
        match with_device_ref(device_handle, |_, dev| {
            prefs.save(dev.storage()).map_err(|e| {
                set_last_error(e.to_string());
                map_qol_error(&e)
            })
        }) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Encode a `PresenceControl` JSON payload into canonical CBOR (`<= 256` bytes).
///
/// # Safety
///
/// - `json_ptr`, `out_buf`, and `out_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_presence_encode(
    json_ptr: *const u8,
    json_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_presence_encode", || {
        let json_str = match read_utf8(json_ptr, json_len, 4096) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let dto: PresenceControlDto = match serde_json::from_str(&json_str) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid PresenceControl JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let presence = match dto.to_domain() {
            Ok(p) => p,
            Err(e) => {
                set_last_error(e);
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        match presence.to_bytes() {
            Ok(bytes) => match write_owned_bytes(bytes, out_buf, out_len) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            },
            Err(e) => {
                set_last_error(e.to_string());
                map_qol_error(&e)
            }
        }
    })
}

/// Decode canonical CBOR (`<= 256` bytes) into a `PresenceControl` JSON payload.
///
/// # Safety
///
/// - `bytes_ptr`, `out_json_buf`, and `out_json_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_presence_decode(
    bytes_ptr: *const u8,
    bytes_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_presence_decode", || {
        let bytes = match read_bytes(bytes_ptr, bytes_len, MAX_PRESENCE_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("presence bytes cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let presence = match PresenceControl::from_bytes(bytes) {
            Ok(p) => p,
            Err(e) => {
                set_last_error(e.to_string());
                return map_qol_error(&e);
            }
        };
        let json = match serde_json::to_vec(&PresenceControlDto::from_domain(&presence)) {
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

// ---------------------------------------------------------------------------
// 0.1.2 APIs: P2P receipts/dedup, ChatPersonaBinding, Argon2id wrap, D2 delegation
// ---------------------------------------------------------------------------

fn parse_anchor_arg(
    anchor_path_ptr: *const u8,
    anchor_path_len: usize,
) -> Result<Option<Box<dyn AnchorProvider + Send + Sync>>, i32> {
    if anchor_path_len == 0 {
        if !anchor_path_ptr.is_null() {
            set_last_error("anchor_path cannot be empty when pointer is non-null");
            return Err(MESH_CHAT_ERR_INVALID_ARG);
        }
        Ok(None)
    } else {
        read_utf8(anchor_path_ptr, anchor_path_len, MAX_PATH_BYTES).map(|p| {
            Some(Box::new(FileAnchor::new(PathBuf::from(p)))
                as Box<dyn AnchorProvider + Send + Sync>)
        })
    }
}

/// Compute the deterministic, frame-scoped 32-byte P2P `delivery_id` for `(group_id, frame_bytes)`.
///
/// # Safety
///
/// - `group_id_ptr`, `frame_ptr`, and `out_delivery_id_ptr` (>= 32 bytes) must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_delivery_id(
    group_id_ptr: *const u8,
    group_id_len: usize,
    frame_ptr: *const u8,
    frame_len: usize,
    out_delivery_id_ptr: *mut u8,
    out_delivery_id_len: usize,
) -> i32 {
    ffi_guard("mesh_chat_p2p_delivery_id", || {
        if out_delivery_id_ptr.is_null() || out_delivery_id_len < 32 {
            set_last_error("out_delivery_id must be non-null and at least 32 bytes");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let group_id = match read_bytes(group_id_ptr, group_id_len, MAX_GROUP_ID_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("group_id cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let frame = match read_bytes(frame_ptr, frame_len, MAX_WIRE_FRAME_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("frame cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let id = compute_p2p_delivery_id(group_id, frame);
        // SAFETY: `out_delivery_id_ptr` checked non-null and >= 32 bytes above.
        unsafe {
            std::ptr::copy_nonoverlapping(id.as_ptr(), out_delivery_id_ptr, 32);
        }
        MESH_CHAT_OK
    })
}

/// Send an authenticated `ControlMessage::DeliveryReceipt` for `delivery_id`.
///
/// # Safety
///
/// - `handle` and `device_handle` must be valid owning handles; `delivery_id_ptr`, `out_frame_buf`, and `out_frame_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_send_delivery_receipt(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    delivery_id_ptr: *const u8,
    delivery_id_len: usize,
    out_frame_buf: *mut *mut u8,
    out_frame_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_send_delivery_receipt",
        handle,
        device_handle,
        || {
            let delivery_id = match read_fixed_32(delivery_id_ptr, delivery_id_len, "delivery_id") {
                Ok(v) => v,
                Err(code) => return code,
            };
            let out = with_group_mut_checked(handle, device_handle, |grp| {
                with_device_ref(device_handle, |_, dev| {
                    let (_env, frame) =
                        grp.send_delivery_receipt(dev, delivery_id).map_err(|e| {
                            set_last_error(e.to_string());
                            map_handle_error(&e)
                        })?;
                    write_owned_bytes(frame, out_frame_buf, out_frame_len)
                })
            });
            match out {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Receive a P2P MLS wire frame with durable `delivery_id` dedup and pending receipt tracking.
///
/// # Safety
///
/// - `handle` and `device_handle` must be valid owning handles; input/output pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_receive_p2p_frame(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    frame_ptr: *const u8,
    frame_len: usize,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    send_receipts: u8,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_receive_p2p_frame",
        handle,
        device_handle,
        || {
            let frame = match read_bytes(frame_ptr, frame_len, MAX_WIRE_FRAME_BYTES) {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => {
                    set_last_error("frame cannot be empty");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
            let roster_pks =
                match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
            let out = with_group_mut_checked(handle, device_handle, |grp| {
                with_device_mut(device_handle, |_, dev| {
                    let mut roster = StaticRoster::from_members(roster_pks);
                    roster.insert(dev.persona_pk());
                    let outcome = grp
                        .receive_p2p_frame(dev, frame, &roster, send_receipts != 0)
                        .map_err(|e| {
                            set_last_error(e.to_string());
                            map_handle_error(&e)
                        })?;
                    let json_val = match outcome {
                        P2pReceiveOutcome::Processed {
                            event,
                            delivery_id,
                            receipt_needed,
                        } => {
                            let mut events = vec![ChatEventDto::from_domain(&event)];
                            for extra in grp.drain_events() {
                                events.push(ChatEventDto::from_domain(&extra));
                            }
                            serde_json::json!({
                                "status": "processed",
                                "events": events,
                                "delivery_id_hex": encode_hex(&delivery_id),
                                "receipt_needed": receipt_needed,
                            })
                        }
                        P2pReceiveOutcome::AlreadyProcessed {
                            delivery_id,
                            receipt_needed,
                        } => serde_json::json!({
                            "status": "already_processed",
                            "delivery_id_hex": encode_hex(&delivery_id),
                            "receipt_needed": receipt_needed,
                        }),
                    };
                    let json = serde_json::to_vec(&json_val).map_err(|e| {
                        set_last_error(e.to_string());
                        MESH_CHAT_ERR_INTERNAL
                    })?;
                    write_owned_bytes(json, out_json_buf, out_json_len)
                })
            });
            match out {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Decode and authenticate a `ControlMessage::DeliveryReceipt` envelope via
/// [`ControlMessage::verify_delivery_receipt_envelope`], returning JSON with
/// `delivery_id_hex` and `author_device_leaf_pk_hex`.
///
/// # Safety
///
/// - `channel_ptr`, `author_device_pk_ptr`, `body_ptr`, `out_json_buf`, and `out_json_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_control_verify_delivery_receipt(
    channel_ptr: *const u8,
    channel_len: usize,
    author_device_pk_ptr: *const u8,
    author_device_pk_len: usize,
    body_ptr: *const u8,
    body_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_control_verify_delivery_receipt", || {
        let channel_str = match read_utf8(channel_ptr, channel_len, MAX_MIME_BYTES) {
            Ok(s) if !s.is_empty() => s,
            Ok(_) => {
                set_last_error("channel cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let channel = match channel_str.as_str() {
            "control" => Channel::Control,
            "chat" => Channel::Chat,
            other => Channel::AppState(other.to_owned()),
        };
        let author_device_pk = match read_fixed_32(
            author_device_pk_ptr,
            author_device_pk_len,
            "author_device_pk",
        ) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let body = match read_bytes(body_ptr, body_len, MAX_ENVELOPE_BYTES) {
            Ok(b) if !b.is_empty() => b.to_vec(),
            Ok(_) => {
                set_last_error("control body cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let env = Envelope {
            version: 1,
            group_id: Vec::new(),
            channel,
            epoch: 0,
            author_persona: [0u8; 32],
            author_device_leaf_pk: author_device_pk,
            parents: Vec::new(),
            body,
            msg_id: [0u8; 32],
        };
        let (delivery_id, verified_author_pk) =
            match ControlMessage::verify_delivery_receipt_envelope(&env) {
                Ok(pair) => pair,
                Err(e) => {
                    set_last_error(e.to_string());
                    return map_handle_error(&e);
                }
            };
        let json = match serde_json::to_vec(&serde_json::json!({
            "delivery_id_hex": encode_hex(&delivery_id),
            "author_device_leaf_pk_hex": encode_hex(&verified_author_pk),
        })) {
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

/// Return all pending P2P delivery receipt obligations persisted on `device_handle` as JSON.
///
/// # Safety
///
/// - `device_handle`, `out_json_buf`, and `out_json_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_pending_receipt_obligations(
    device_handle: *mut DeviceHandle,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_device_pending_receipt_obligations",
        device_handle,
        || match with_device_ref(device_handle, |_, dev| {
            let obligations = dev.pending_receipt_obligations().map_err(|e| {
                set_last_error(e.to_string());
                map_handle_error(&e)
            })?;
            let dtos: Vec<serde_json::Value> = obligations
                .into_iter()
                .map(|o| {
                    serde_json::json!({
                        "group_id_hex": encode_hex(&o.group_id),
                        "delivery_id_hex": encode_hex(&o.delivery_id),
                        "recipient_device_pk_hex": encode_hex(&o.recipient_device_pk),
                    })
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
        },
    )
}

/// Acknowledge and remove a pending P2P delivery receipt obligation for `(group_id, delivery_id)`.
///
/// # Safety
///
/// - `device_handle`, `group_id_ptr`, `delivery_id_ptr`, and `out_removed` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_acknowledge_receipt_sent(
    device_handle: *mut DeviceHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    delivery_id_ptr: *const u8,
    delivery_id_len: usize,
    out_removed: *mut u8,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_device_acknowledge_receipt_sent",
        device_handle,
        || {
            if out_removed.is_null() {
                set_last_error("null out_removed");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            let group_id = match read_bytes(group_id_ptr, group_id_len, MAX_GROUP_ID_BYTES) {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => {
                    set_last_error("group_id cannot be empty");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
            let delivery_id = match read_fixed_32(delivery_id_ptr, delivery_id_len, "delivery_id") {
                Ok(v) => v,
                Err(code) => return code,
            };
            match with_device_ref(device_handle, |_, dev| {
                let removed = dev
                    .acknowledge_receipt_sent(group_id, &delivery_id)
                    .map_err(|e| {
                        set_last_error(e.to_string());
                        map_handle_error(&e)
                    })?;
                // SAFETY: `out_removed` checked non-null above.
                unsafe {
                    *out_removed = u8::from(removed);
                }
                Ok(())
            }) {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Sign a [`ChatPersonaBinding`] cross-linking `encounter_seed`, `persona_seed`, and `card_cbor`.
///
/// # Safety
///
/// - `encounter_seed_ptr`, `persona_seed_ptr`, `card_cbor_ptr`, `out_buf`, and `out_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_persona_binding_sign(
    encounter_seed_ptr: *const u8,
    encounter_seed_len: usize,
    persona_seed_ptr: *const u8,
    persona_seed_len: usize,
    card_cbor_ptr: *const u8,
    card_cbor_len: usize,
    expires_at: u64,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_persona_binding_sign", || {
        let encounter_seed = Zeroizing::new(
            match read_fixed_32(encounter_seed_ptr, encounter_seed_len, "encounter_seed") {
                Ok(b) => b,
                Err(code) => return code,
            },
        );
        let persona_seed = Zeroizing::new(
            match read_fixed_32(persona_seed_ptr, persona_seed_len, "persona_seed") {
                Ok(b) => b,
                Err(code) => return code,
            },
        );
        let card_cbor = match read_bytes(card_cbor_ptr, card_cbor_len, MAX_ENVELOPE_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("card_cbor cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let encounter_key = SigningKey::from_bytes(&encounter_seed);
        let persona_key = SigningKey::from_bytes(&persona_seed);
        let binding =
            match ChatPersonaBinding::sign(&encounter_key, &persona_key, card_cbor, expires_at) {
                Ok(b) => b,
                Err(e) => {
                    set_last_error(e.to_string());
                    return MESH_CHAT_ERR_AUTH;
                }
            };
        let cbor = match binding.to_cbor_bytes() {
            Ok(c) => c,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_INTERNAL;
            }
        };
        match write_owned_bytes(cbor, out_buf, out_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Verify a CBOR-encoded [`ChatPersonaBinding`] against `expected_encounter_pk`, `card_cbor`, and `now`.
///
/// # Safety
///
/// - All input buffer and output pointers must be valid for their respective lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_persona_binding_verify_with_contact_card(
    binding_cbor_ptr: *const u8,
    binding_cbor_len: usize,
    expected_encounter_pk_ptr: *const u8,
    expected_encounter_pk_len: usize,
    card_cbor_ptr: *const u8,
    card_cbor_len: usize,
    now: u64,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_persona_binding_verify_with_contact_card", || {
        let binding_cbor = match read_bytes(binding_cbor_ptr, binding_cbor_len, MAX_ENVELOPE_BYTES)
        {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("binding_cbor cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let expected_encounter_pk = match read_fixed_32(
            expected_encounter_pk_ptr,
            expected_encounter_pk_len,
            "expected_encounter_pk",
        ) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let card_cbor = match read_bytes(card_cbor_ptr, card_cbor_len, MAX_ENVELOPE_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("card_cbor cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let binding = match ChatPersonaBinding::from_cbor_bytes(binding_cbor) {
            Ok(b) => b,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_AUTH;
            }
        };
        if let Err(e) = binding.verify_with_contact_card(&expected_encounter_pk, card_cbor, now) {
            set_last_error(e.to_string());
            return MESH_CHAT_ERR_AUTH;
        }
        let json = match serde_json::to_vec(&serde_json::json!({
            "chat_persona_pk_hex": encode_hex(&binding.chat_persona_pk),
            "encounter_identity_pk_hex": encode_hex(&binding.encounter_identity_pk),
            "contact_card_hash_hex": encode_hex(&binding.contact_card_hash),
            "expires_at": binding.expires_at,
        })) {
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

/// Verify a CBOR-encoded [`ChatPersonaBinding`] against `expected_encounter_pk`, `expected_persona_pk`, `card_cbor`, and `now`.
///
/// # Safety
///
/// - All input buffer and output pointers must be valid for their respective lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_persona_binding_verify_for_persona(
    binding_cbor_ptr: *const u8,
    binding_cbor_len: usize,
    expected_encounter_pk_ptr: *const u8,
    expected_encounter_pk_len: usize,
    expected_persona_pk_ptr: *const u8,
    expected_persona_pk_len: usize,
    card_cbor_ptr: *const u8,
    card_cbor_len: usize,
    now: u64,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_persona_binding_verify_for_persona", || {
        let binding_cbor = match read_bytes(binding_cbor_ptr, binding_cbor_len, MAX_ENVELOPE_BYTES)
        {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("binding_cbor cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let expected_encounter_pk = match read_fixed_32(
            expected_encounter_pk_ptr,
            expected_encounter_pk_len,
            "expected_encounter_pk",
        ) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let expected_persona_pk = match read_fixed_32(
            expected_persona_pk_ptr,
            expected_persona_pk_len,
            "expected_persona_pk",
        ) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let card_cbor = match read_bytes(card_cbor_ptr, card_cbor_len, MAX_ENVELOPE_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("card_cbor cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let binding = match ChatPersonaBinding::from_cbor_bytes(binding_cbor) {
            Ok(b) => b,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_AUTH;
            }
        };
        if let Err(e) =
            binding.verify_for_persona(&expected_encounter_pk, &expected_persona_pk, card_cbor, now)
        {
            set_last_error(e.to_string());
            return MESH_CHAT_ERR_AUTH;
        }
        let json = match serde_json::to_vec(&serde_json::json!({
            "chat_persona_pk_hex": encode_hex(&binding.chat_persona_pk),
            "encounter_identity_pk_hex": encode_hex(&binding.encounter_identity_pk),
            "contact_card_hash_hex": encode_hex(&binding.contact_card_hash),
            "expires_at": binding.expires_at,
        })) {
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

/// Wrap a 32-byte `MasterKey` with an Argon2id + ChaCha20Poly1305 passphrase envelope.
///
/// # Safety
///
/// - `master_key_ptr`, `passphrase_ptr`, `out_buf`, and `out_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_master_key_wrap(
    master_key_ptr: *const u8,
    master_key_len: usize,
    passphrase_ptr: *const u8,
    passphrase_len: usize,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_master_key_wrap", || {
        let master_bytes = Zeroizing::new(
            match read_fixed_32(master_key_ptr, master_key_len, "master_key") {
                Ok(b) => b,
                Err(code) => return code,
            },
        );
        let passphrase_bytes = Zeroizing::new(
            match read_bytes(passphrase_ptr, passphrase_len, MAX_PASSPHRASE_LEN) {
                Ok(b) => b.to_vec(),
                Err(code) => return code,
            },
        );
        let passphrase_str = match std::str::from_utf8(&passphrase_bytes) {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("invalid UTF-8 passphrase: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let params = if m_cost_kib == 0 && t_cost == 0 && p_cost == 0 {
            Argon2Params::default()
        } else {
            Argon2Params {
                m_cost_kib,
                t_cost,
                p_cost,
            }
        };
        let master_key = MasterKey(*master_bytes);
        let wrapped = match wrap_master_key(&master_key, passphrase_str, params) {
            Ok(w) => w,
            Err(StorageError::AuthFailed) => {
                set_last_error("master key wrap failed");
                return MESH_CHAT_ERR_AUTH;
            }
            Err(StorageError::InvalidKeyWrap(msg)) => {
                set_last_error(msg);
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_STORAGE;
            }
        };
        match write_owned_bytes(wrapped, out_buf, out_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Unwrap an Argon2id + ChaCha20Poly1305 wrapped `MasterKey` envelope into `out_key_ptr` (32 bytes).
///
/// # Safety
///
/// - `wrapped_ptr`, `passphrase_ptr`, and `out_key_ptr` (32 bytes) must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_master_key_unwrap(
    wrapped_ptr: *const u8,
    wrapped_len: usize,
    passphrase_ptr: *const u8,
    passphrase_len: usize,
    out_key_ptr: *mut u8,
    out_key_len: usize,
) -> i32 {
    ffi_guard("mesh_chat_master_key_unwrap", || {
        if out_key_ptr.is_null() || out_key_len != 32 {
            set_last_error("out_key_ptr must be non-null and exactly 32 bytes");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        if wrapped_len != WRAPPED_MASTER_KEY_BYTES {
            set_last_error(format!(
                "wrapped key length {wrapped_len} != {WRAPPED_MASTER_KEY_BYTES}"
            ));
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let wrapped = match read_bytes(wrapped_ptr, wrapped_len, WRAPPED_MASTER_KEY_BYTES) {
            Ok(b) => b,
            Err(code) => return code,
        };
        let passphrase_bytes = Zeroizing::new(
            match read_bytes(passphrase_ptr, passphrase_len, MAX_PASSPHRASE_LEN) {
                Ok(b) => b.to_vec(),
                Err(code) => return code,
            },
        );
        let passphrase_str = match std::str::from_utf8(&passphrase_bytes) {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("invalid UTF-8 passphrase: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        match unwrap_master_key(wrapped, passphrase_str) {
            Ok(key) => {
                // SAFETY: `out_key_ptr` checked non-null and 32 bytes above.
                unsafe {
                    std::ptr::copy_nonoverlapping(key.0.as_ptr(), out_key_ptr, 32);
                }
                MESH_CHAT_OK
            }
            Err(StorageError::AuthFailed) => {
                set_last_error("master key unwrap authentication failed");
                MESH_CHAT_ERR_AUTH
            }
            Err(StorageError::InvalidKeyWrap(msg)) => {
                set_last_error(msg);
                MESH_CHAT_ERR_INVALID_ARG
            }
            Err(e) => {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_STORAGE
            }
        }
    })
}

/// Generate a fresh device leaf keypair on a new D2 vault and persist a [`PendingDeviceEnrollment`].
///
/// # Safety
///
/// - `db_path_ptr`, `master_key_ptr`, `out_json_buf`, and `out_json_len` must be valid; `anchor_path_ptr` may be null if `anchor_path_len == 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_prepare_delegated_enrollment(
    db_path_ptr: *const u8,
    db_path_len: usize,
    anchor_path_ptr: *const u8,
    anchor_path_len: usize,
    master_key_ptr: *const u8,
    master_key_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_device_prepare_delegated_enrollment", || {
        let db_path = match read_utf8(db_path_ptr, db_path_len, MAX_PATH_BYTES) {
            Ok(p) if !p.is_empty() => p,
            Ok(_) => {
                set_last_error("db_path cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let anchor = match parse_anchor_arg(anchor_path_ptr, anchor_path_len) {
            Ok(a) => a,
            Err(code) => return code,
        };
        let master_bytes = Zeroizing::new(
            match read_fixed_32(master_key_ptr, master_key_len, "master_key") {
                Ok(b) => b,
                Err(code) => return code,
            },
        );
        let master_key = MasterKey(*master_bytes);
        let pending = match ChatDevice::prepare_delegated_enrollment(db_path, &master_key, anchor) {
            Ok(p) => p,
            Err(e) => {
                set_last_error(e.to_string());
                return map_handle_error(&e);
            }
        };
        let json = match serde_json::to_vec(&serde_json::json!({
            "device_mls_pk_hex": encode_hex(&pending.device_mls_pk),
            "device_nonce_hex": encode_hex(&pending.device_nonce),
        })) {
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

/// Sign a [`DeviceAuthorization`] on D1 for a secondary device's [`PendingDeviceEnrollment`].
///
/// # Safety
///
/// - `persona_seed_ptr`, `device_mls_pk_ptr`, `device_nonce_ptr`, `out_buf`, and `out_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_authorization_sign(
    persona_seed_ptr: *const u8,
    persona_seed_len: usize,
    device_mls_pk_ptr: *const u8,
    device_mls_pk_len: usize,
    device_nonce_ptr: *const u8,
    device_nonce_len: usize,
    issued_seq: u64,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_device_authorization_sign", || {
        let persona_seed = Zeroizing::new(
            match read_fixed_32(persona_seed_ptr, persona_seed_len, "persona_seed") {
                Ok(b) => b,
                Err(code) => return code,
            },
        );
        let device_mls_pk =
            match read_fixed_32(device_mls_pk_ptr, device_mls_pk_len, "device_mls_pk") {
                Ok(b) => b,
                Err(code) => return code,
            };
        let device_nonce = match read_fixed_16(device_nonce_ptr, device_nonce_len, "device_nonce") {
            Ok(b) => b,
            Err(code) => return code,
        };
        let persona_key = SigningKey::from_bytes(&persona_seed);
        let auth = match DeviceAuthorization::sign(
            &persona_key,
            device_mls_pk,
            device_nonce,
            issued_seq,
        ) {
            Ok(a) => a,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_AUTH;
            }
        };
        let cbor = match auth.to_credential_bytes() {
            Ok(c) => c,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_INTERNAL;
            }
        };
        match write_owned_bytes(cbor, out_buf, out_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Complete delegated D2 enrollment by installing a D1-signed [`DeviceAuthorization`] and opening `DeviceHandle`.
///
/// # Safety
///
/// - `db_path_ptr`, `master_key_ptr`, `auth_cbor_ptr`, and `out_handle` must be valid; `anchor_path_ptr` may be null if `anchor_path_len == 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_open_with_authorization(
    db_path_ptr: *const u8,
    db_path_len: usize,
    anchor_path_ptr: *const u8,
    anchor_path_len: usize,
    master_key_ptr: *const u8,
    master_key_len: usize,
    auth_cbor_ptr: *const u8,
    auth_cbor_len: usize,
    out_handle: *mut *mut DeviceHandle,
) -> i32 {
    ffi_guard("mesh_chat_device_open_with_authorization", || {
        if out_handle.is_null() {
            set_last_error("null out_handle");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let db_path = match read_utf8(db_path_ptr, db_path_len, MAX_PATH_BYTES) {
            Ok(p) if !p.is_empty() => p,
            Ok(_) => {
                set_last_error("db_path cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let anchor = match parse_anchor_arg(anchor_path_ptr, anchor_path_len) {
            Ok(a) => a,
            Err(code) => return code,
        };
        let master_bytes = Zeroizing::new(
            match read_fixed_32(master_key_ptr, master_key_len, "master_key") {
                Ok(b) => b,
                Err(code) => return code,
            },
        );
        let auth_cbor = match read_bytes(auth_cbor_ptr, auth_cbor_len, MAX_ENVELOPE_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("auth_cbor cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let auth = match DeviceAuthorization::from_credential_bytes(auth_cbor) {
            Ok(a) => a,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_AUTH;
            }
        };
        let master_key = MasterKey(*master_bytes);
        match ChatDevice::open_with_device_authorization(db_path, &master_key, anchor, auth) {
            Ok(device) => {
                let device_id = NEXT_DEVICE_ID.fetch_add(1, Ordering::Relaxed);
                let boxed = Box::new(DeviceHandle {
                    device_id,
                    next_group_gen: 0,
                    active_group_generations: HashMap::new(),
                    active_exporter_gen: 0,
                    inner: Some(device),
                    poisoned: false,
                });
                // SAFETY: `out_handle` checked non-null above.
                unsafe {
                    *out_handle = Box::into_raw(boxed);
                }
                MESH_CHAT_OK
            }
            Err(e) => {
                set_last_error(e.to_string());
                map_handle_error(&e)
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn read_last_err_string() -> String {
        let mut buf = [0 as c_char; 512];
        let rc = unsafe { mesh_chat_last_error(buf.as_mut_ptr(), buf.len()) };
        assert_eq!(rc, MESH_CHAT_OK);
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn cross_device_group_mutation_is_rejected_without_mutating_either_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.redb").to_string_lossy().into_owned();
        let path_b = dir.path().join("b.redb").to_string_lossy().into_owned();
        let master = [7u8; 32];
        let seed_a = [1u8; 32];
        let seed_b = [2u8; 32];

        let mut dev_a: *mut DeviceHandle = std::ptr::null_mut();
        let mut dev_b: *mut DeviceHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                mesh_chat_device_open_or_create(
                    path_a.as_ptr(),
                    path_a.len(),
                    std::ptr::null(),
                    0,
                    master.as_ptr(),
                    32,
                    seed_a.as_ptr(),
                    32,
                    0,
                    &mut dev_a,
                )
            },
            MESH_CHAT_OK
        );
        assert_eq!(
            unsafe {
                mesh_chat_device_open_or_create(
                    path_b.as_ptr(),
                    path_b.len(),
                    std::ptr::null(),
                    0,
                    master.as_ptr(),
                    32,
                    seed_b.as_ptr(),
                    32,
                    0,
                    &mut dev_b,
                )
            },
            MESH_CHAT_OK
        );

        let gid = b"room-1";
        let mut grp_a: *mut GroupHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                mesh_chat_group_create(
                    dev_a,
                    gid.as_ptr(),
                    gid.len(),
                    0,
                    std::ptr::null(),
                    0,
                    &mut grp_a,
                )
            },
            MESH_CHAT_OK
        );

        let mut out_frame: *mut u8 = std::ptr::null_mut();
        let mut out_frame_len: usize = 0;
        let mut out_env: *mut u8 = std::ptr::null_mut();
        let mut out_env_len: usize = 0;
        let text = b"should fail";
        let rc = unsafe {
            mesh_chat_group_send_chat(
                grp_a,
                dev_b,
                text.as_ptr(),
                text.len(),
                std::ptr::null(),
                0,
                &mut out_frame,
                &mut out_frame_len,
                &mut out_env,
                &mut out_env_len,
            )
        };
        assert_eq!(rc, MESH_CHAT_ERR_INVALID_ARG);
        assert!(read_last_err_string().contains("does not belong"));

        let mut leave_frame: *mut u8 = std::ptr::null_mut();
        let mut leave_len: usize = 0;
        let rc_leave =
            unsafe { mesh_chat_group_leave(grp_a, dev_b, &mut leave_frame, &mut leave_len) };
        assert_eq!(rc_leave, MESH_CHAT_ERR_INVALID_ARG);
        assert!(read_last_err_string().contains("does not belong"));

        let mut upd_frame: *mut u8 = std::ptr::null_mut();
        let mut upd_len: usize = 0;
        let rc_upd = unsafe {
            mesh_chat_group_self_update_commit(
                grp_a,
                dev_b,
                std::ptr::null(),
                0,
                &mut upd_frame,
                &mut upd_len,
            )
        };
        assert_eq!(rc_upd, MESH_CHAT_ERR_INVALID_ARG);
        assert!(read_last_err_string().contains("does not belong"));

        // Neither vault has any archived chat messages
        let mut arch_buf: *mut u8 = std::ptr::null_mut();
        let mut arch_len: usize = 0;
        assert_eq!(
            unsafe { mesh_chat_group_archive_json(grp_a, &mut arch_buf, &mut arch_len) },
            MESH_CHAT_OK
        );
        let arch_slice = unsafe { slice::from_raw_parts(arch_buf, arch_len) };
        assert_eq!(arch_slice, b"[]");
        unsafe {
            mesh_chat_buffer_free(arch_buf, arch_len);
            mesh_chat_group_free(grp_a);
            mesh_chat_device_free(dev_b);
            mesh_chat_device_free(dev_a);
        }
    }

    #[test]
    fn null_and_wrong_length_inputs_report_error_and_poisoned_handle_fails() {
        let mut out_handle: *mut DeviceHandle = std::ptr::null_mut();
        let rc = unsafe {
            mesh_chat_device_open_or_create(
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                16,
                std::ptr::null(),
                32,
                0,
                &mut out_handle,
            )
        };
        assert_eq!(rc, MESH_CHAT_ERR_INVALID_ARG);
        assert!(!read_last_err_string().is_empty());

        let mut poisoned = DeviceHandle {
            device_id: 999,
            next_group_gen: 0,
            active_group_generations: HashMap::new(),
            active_exporter_gen: 0,
            inner: None,
            poisoned: true,
        };
        let mut pk = [0u8; 32];
        let rc_poison =
            unsafe { mesh_chat_device_persona_pk(&mut poisoned, pk.as_mut_ptr(), pk.len()) };
        assert_eq!(rc_poison, MESH_CHAT_ERR_POISONED);
        assert!(read_last_err_string().contains("poisoned"));
    }

    #[test]
    fn last_error_sanitizes_interior_nul_bytes() {
        set_last_error("before\0after");
        let msg = read_last_err_string();
        assert_eq!(msg, "before after");
    }

    #[test]
    fn stale_group_handle_after_reopen_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dev.redb").to_string_lossy().into_owned();
        let master = [9u8; 32];
        let seed = [3u8; 32];
        let mut dev: *mut DeviceHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                mesh_chat_device_open_or_create(
                    path.as_ptr(),
                    path.len(),
                    std::ptr::null(),
                    0,
                    master.as_ptr(),
                    32,
                    seed.as_ptr(),
                    32,
                    0,
                    &mut dev,
                )
            },
            MESH_CHAT_OK
        );

        let gid = b"room-stale";
        let mut grp1: *mut GroupHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                mesh_chat_group_create(
                    dev,
                    gid.as_ptr(),
                    gid.len(),
                    0,
                    std::ptr::null(),
                    0,
                    &mut grp1,
                )
            },
            MESH_CHAT_OK
        );

        let mut grp2: *mut GroupHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe { mesh_chat_group_load(dev, gid.as_ptr(), gid.len(), 0, &mut grp2) },
            MESH_CHAT_OK
        );

        let text = b"stale";
        let mut out_frame: *mut u8 = std::ptr::null_mut();
        let mut out_frame_len: usize = 0;
        let mut out_env: *mut u8 = std::ptr::null_mut();
        let mut out_env_len: usize = 0;
        let rc = unsafe {
            mesh_chat_group_send_chat(
                grp1,
                dev,
                text.as_ptr(),
                text.len(),
                std::ptr::null(),
                0,
                &mut out_frame,
                &mut out_frame_len,
                &mut out_env,
                &mut out_env_len,
            )
        };
        assert_eq!(rc, MESH_CHAT_ERR_INVALID_ARG);
        assert!(read_last_err_string().contains("stale group handle"));

        // Newer handle still works
        assert_eq!(
            unsafe {
                mesh_chat_group_send_chat(
                    grp2,
                    dev,
                    text.as_ptr(),
                    text.len(),
                    std::ptr::null(),
                    0,
                    &mut out_frame,
                    &mut out_frame_len,
                    &mut out_env,
                    &mut out_env_len,
                )
            },
            MESH_CHAT_OK
        );
        unsafe {
            mesh_chat_buffer_free(out_frame, out_frame_len);
            mesh_chat_buffer_free(out_env, out_env_len);
            mesh_chat_group_free(grp1);
            mesh_chat_group_free(grp2);
            mesh_chat_device_free(dev);
        }
    }
}
