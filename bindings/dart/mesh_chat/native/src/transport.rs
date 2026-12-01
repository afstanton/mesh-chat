use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::SigningKey;
use mesh_chat::cbor::{from_det_slice, to_det_vec};
use mesh_chat::{
    AuthProof, ContactCard, FrameKind, MAX_AUTH_WIRE_BYTES, MAX_CONTACT_CARD_BYTES,
    MAX_KEY_PACKAGE_BYTES, MAX_STD_FRAME_BYTES, MAX_STORAGE_VALUE_BYTES, MAX_WELCOME_FRAME_BYTES,
    MAX_WIRE_FRAME_BYTES, MAX_WS_CONTROL_BYTES, OUTBOX_ROUTES_META_KEY, OutboxFrameClass,
    OutboxTracker, PostFrameReq, ProtocolError, RelayCursor, StaticRoster, WsClientMsg,
    WsServerMsg, mailbox_id, relay_cursor_meta_key, token_hash, verify_claimed_key_package,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    ChatEventDto, DeviceHandle, GroupHandle, MAX_ROSTER_MEMBERS, MESH_CHAT_ERR_AUTH,
    MESH_CHAT_ERR_INTERNAL, MESH_CHAT_ERR_INVALID_ARG, MESH_CHAT_ERR_PROTOCOL,
    MESH_CHAT_ERR_RETRYABLE, MESH_CHAT_ERR_STORAGE, MESH_CHAT_ERR_TOO_LARGE, MESH_CHAT_OK,
    decode_hex, decode_hex_32, encode_hex, ffi_guard, ffi_guard_device, ffi_guard_group_device,
    read_bytes, read_fixed_32, read_key_list_32, read_utf8, set_last_error, with_device_mut,
    with_device_ref, with_group_mut_checked, write_owned_bytes, write_two_owned_bytes,
};

const MAX_TOKEN_BYTES: usize = 4096;
const MAX_ORIGIN_BYTES: usize = 512;
const MAX_INVITE_URI_BYTES: usize = 2048;
const MAX_TRANSPORT_JSON_BYTES: usize = 1024 * 1024;
const MAX_CAPABILITY_BYTES: usize = 4096;

fn load_relay_cursor(
    dev: &mesh_chat::ChatDevice,
    mbox: &[u8; 32],
) -> Result<Option<RelayCursor>, i32> {
    let key = relay_cursor_meta_key(mbox);
    match dev.storage().get_group_meta(&key) {
        Ok(Some(bytes)) => from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)
            .map(Some)
            .map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_PROTOCOL
            }),
        Ok(None) => Ok(None),
        Err(e) => {
            set_last_error(e.to_string());
            Err(MESH_CHAT_ERR_STORAGE)
        }
    }
}

fn map_protocol_error(err: &ProtocolError) -> i32 {
    match err {
        ProtocolError::Auth(_) => MESH_CHAT_ERR_AUTH,
        ProtocolError::ContactCardTooLarge(_)
        | ProtocolError::DisplayHintTooLong(_)
        | ProtocolError::FrameTooLarge { .. } => MESH_CHAT_ERR_TOO_LARGE,
        ProtocolError::Cbor(mesh_chat::CborError::TooLarge { .. }) => MESH_CHAT_ERR_TOO_LARGE,
        _ => MESH_CHAT_ERR_PROTOCOL,
    }
}

fn read_fixed_16(ptr: *const u8, len: usize, label: &str) -> Result<[u8; 16], i32> {
    let bytes = read_bytes(ptr, len, 16)?;
    if bytes.len() != 16 {
        set_last_error(format!("{label} must be 16 bytes, got {}", bytes.len()));
        return Err(MESH_CHAT_ERR_INVALID_ARG);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn decode_hex_16(s: &str, label: &str) -> Result<[u8; 16], String> {
    let bytes = decode_hex(s)?;
    if bytes.len() != 16 {
        return Err(format!("{label} must be 16 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_frame_kind(kind: u32) -> Result<FrameKind, i32> {
    match kind {
        0 => Ok(FrameKind::Standard),
        1 => Ok(FrameKind::Welcome),
        _ => {
            set_last_error(format!("invalid FrameKind: {kind}"));
            Err(MESH_CHAT_ERR_INVALID_ARG)
        }
    }
}

fn frame_kind_code(kind: FrameKind) -> u32 {
    match kind {
        FrameKind::Standard => 0,
        FrameKind::Welcome => 1,
    }
}

fn parse_outbox_frame_class(class: u32) -> Result<OutboxFrameClass, i32> {
    match class {
        0 => Ok(OutboxFrameClass::PrivateMessage),
        1 => Ok(OutboxFrameClass::Commit),
        2 => Ok(OutboxFrameClass::Welcome),
        _ => {
            set_last_error(format!("invalid OutboxFrameClass: {class}"));
            Err(MESH_CHAT_ERR_INVALID_ARG)
        }
    }
}

fn outbox_frame_class_code(class: OutboxFrameClass) -> u32 {
    match class {
        OutboxFrameClass::PrivateMessage => 0,
        OutboxFrameClass::Commit => 1,
        OutboxFrameClass::Welcome => 2,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthProofDto {
    domain: String,
    nonce_hex: String,
    relay_origin: String,
    device_pk_hex: String,
    expires_at: u64,
    signature_hex: String,
}

impl AuthProofDto {
    fn from_domain(p: &AuthProof) -> Self {
        Self {
            domain: p.domain.clone(),
            nonce_hex: encode_hex(&p.nonce),
            relay_origin: p.relay_origin.clone(),
            device_pk_hex: encode_hex(&p.device_pk),
            expires_at: p.expires_at,
            signature_hex: encode_hex(&p.signature),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContactCardSignReqDto {
    display_hint: String,
    relay_hints: Vec<String>,
    knock_token_hex: String,
    expires_at: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ContactCardDto {
    domain: String,
    persona_pk_hex: String,
    device_pk_hex: String,
    display_hint: String,
    relay_hints: Vec<String>,
    knock_token_hex: String,
    expires_at: u64,
    signature_hex: String,
}

impl ContactCardDto {
    fn from_domain(c: &ContactCard) -> Self {
        Self {
            domain: c.domain.clone(),
            persona_pk_hex: encode_hex(&c.persona_pk),
            device_pk_hex: encode_hex(&c.device_pk),
            display_hint: c.display_hint.clone(),
            relay_hints: c.relay_hints.clone(),
            knock_token_hex: encode_hex(&c.knock_token),
            expires_at: c.expires_at,
            signature_hex: encode_hex(&c.signature),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaimedKeyPackageAuthDto {
    persona_pk_hex: String,
    device_mls_pk_hex: String,
    issued_seq: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PostFrameReqMetaDto {
    frame_id_hex: String,
    kind: u32,
    capability_hex: String,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum WsClientMsgReqDto {
    Auth,
    #[serde(rename_all = "camelCase")]
    Subscribe {
        since_seq: u64,
        client_boot_id_hex: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    Ack {
        up_to_seq: u64,
    },
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum WsServerMsgDto {
    #[serde(rename_all = "camelCase")]
    Challenge {
        nonce_hex: String,
        expires_at: u64,
        boot_id_hex: String,
    },
    #[serde(rename_all = "camelCase")]
    Authenticated { mailbox_id_hex: String },
    #[serde(rename_all = "camelCase")]
    Subscribed {
        boot_id_hex: String,
        latest_seq: u64,
    },
    #[serde(rename_all = "camelCase")]
    CursorExpired {
        boot_id_hex: String,
        oldest_seq: u64,
        latest_seq: u64,
    },
    #[serde(rename_all = "camelCase")]
    Frame {
        seq: u64,
        frame_id_hex: String,
        kind: u32,
    },
    #[serde(rename_all = "camelCase")]
    Acked { up_to_seq: u64 },
    #[serde(rename_all = "camelCase")]
    Error { code: String },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OutboxDestinationDto {
    mailbox_id_hex: String,
    capability_hex: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PendingOutboxDispatchDto {
    outbox_seq: u64,
    frame_class: u32,
    frame_id_hex: String,
    mailbox_id_hex: String,
    capability_hex: String,
    frame_bytes_base64: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnroutedOutboxFrameDto {
    outbox_seq: u64,
    frame_bytes_base64: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RelayCursorDto {
    boot_id_hex: String,
    last_seq: u64,
}

#[derive(Serialize)]
#[serde(tag = "outcome", rename_all = "camelCase")]
enum MailboxFrameOutcomeDto {
    #[serde(rename_all = "camelCase")]
    Processed { events: Vec<ChatEventDto> },
    #[serde(rename_all = "camelCase")]
    AlreadyProcessed,
    #[serde(rename_all = "camelCase")]
    RejectedPermanent { seq: u64, reason: String },
}

fn load_tracker(dev: &mesh_chat::ChatDevice) -> Result<OutboxTracker, i32> {
    match dev.storage().get_group_meta(OUTBOX_ROUTES_META_KEY) {
        Ok(Some(bytes)) => from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES).map_err(|e| {
            set_last_error(e.to_string());
            MESH_CHAT_ERR_PROTOCOL
        }),
        Ok(None) => Ok(OutboxTracker::new()),
        Err(e) => {
            set_last_error(e.to_string());
            Err(MESH_CHAT_ERR_STORAGE)
        }
    }
}

fn persist_tracker(
    dev: &mesh_chat::ChatDevice,
    tracker: &OutboxTracker,
    retire_outbox_seq: Option<u64>,
) -> Result<(), i32> {
    persist_tracker_retiring(dev, tracker, retire_outbox_seq.as_slice())
}

fn persist_tracker_retiring(
    dev: &mesh_chat::ChatDevice,
    tracker: &OutboxTracker,
    retire_outbox_seqs: &[u64],
) -> Result<(), i32> {
    let encoded = to_det_vec(tracker).map_err(|e| {
        set_last_error(e.to_string());
        MESH_CHAT_ERR_PROTOCOL
    })?;
    let tx = dev.storage().begin_tx().map_err(|e| {
        set_last_error(e.to_string());
        MESH_CHAT_ERR_STORAGE
    })?;
    dev.storage()
        .put_group_meta(OUTBOX_ROUTES_META_KEY, encoded)
        .map_err(|e| {
            set_last_error(e.to_string());
            MESH_CHAT_ERR_STORAGE
        })?;
    for &seq in retire_outbox_seqs {
        dev.storage().ack_outbox_frame(seq).map_err(|e| {
            set_last_error(e.to_string());
            MESH_CHAT_ERR_STORAGE
        })?;
    }
    tx.commit().map_err(|e| {
        set_last_error(e.to_string());
        MESH_CHAT_ERR_STORAGE
    })?;
    Ok(())
}

/// Compute `mailbox_id(device_pk)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_mailbox_id(
    device_pk_ptr: *const u8,
    device_pk_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_mailbox_id", || {
        let pk = match read_fixed_32(device_pk_ptr, device_pk_len, "device_pk") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let id = mailbox_id(&pk);
        match write_owned_bytes(id.to_vec(), out_buf, out_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Compute `SHA-256(token)` for capability token registration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_token_hash(
    token_ptr: *const u8,
    token_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_token_hash", || {
        let token = match read_bytes(token_ptr, token_len, MAX_TOKEN_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("token cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let hash = token_hash(token);
        match write_owned_bytes(hash.to_vec(), out_buf, out_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Sign an `AuthProof` and return canonical CBOR bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_auth_proof_sign(
    device_seed_ptr: *const u8,
    device_seed_len: usize,
    nonce_ptr: *const u8,
    nonce_len: usize,
    origin_ptr: *const u8,
    origin_len: usize,
    expires_at: u64,
    out_cbor_buf: *mut *mut u8,
    out_cbor_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_auth_proof_sign", || {
        let seed = Zeroizing::new(
            match read_fixed_32(device_seed_ptr, device_seed_len, "device_seed") {
                Ok(v) => v,
                Err(code) => return code,
            },
        );
        let nonce = match read_fixed_32(nonce_ptr, nonce_len, "nonce") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let origin = match read_utf8(origin_ptr, origin_len, MAX_ORIGIN_BYTES) {
            Ok(s) if !s.is_empty() => s,
            Ok(_) => {
                set_last_error("relay_origin cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let key = SigningKey::from_bytes(&seed);
        let proof = AuthProof::sign(&key, nonce, origin, expires_at);
        let bytes = match proof.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        match write_owned_bytes(bytes, out_cbor_buf, out_cbor_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Sign an `AuthProof` using `device_ptr`'s vault-resident MLS leaf key and return canonical CBOR.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_sign_auth_proof(
    device_ptr: *mut DeviceHandle,
    nonce_ptr: *const u8,
    nonce_len: usize,
    origin_ptr: *const u8,
    origin_len: usize,
    expires_at: u64,
    out_cbor_buf: *mut *mut u8,
    out_cbor_len: *mut usize,
) -> i32 {
    ffi_guard_device("mesh_chat_device_sign_auth_proof", device_ptr, || {
        let nonce = match read_fixed_32(nonce_ptr, nonce_len, "nonce") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let origin = match read_utf8(origin_ptr, origin_len, MAX_ORIGIN_BYTES) {
            Ok(s) if !s.is_empty() => s,
            Ok(_) => {
                set_last_error("relay_origin cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let res = with_device_ref(device_ptr, |_, dev| {
            let proof = dev
                .sign_auth_proof(nonce, origin, expires_at)
                .map_err(|e| {
                    set_last_error(e.to_string());
                    MESH_CHAT_ERR_PROTOCOL
                })?;
            let bytes = proof.to_bytes().map_err(|e| {
                set_last_error(e.to_string());
                map_protocol_error(&e)
            })?;
            write_owned_bytes(bytes, out_cbor_buf, out_cbor_len)
        });
        match res {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Decode and verify an `AuthProof` against `expected_origin`, returning JSON.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_auth_proof_verify(
    cbor_ptr: *const u8,
    cbor_len: usize,
    expected_origin_ptr: *const u8,
    expected_origin_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_auth_proof_verify", || {
        let cbor = match read_bytes(cbor_ptr, cbor_len, MAX_AUTH_WIRE_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("auth proof cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let expected_origin =
            match read_utf8(expected_origin_ptr, expected_origin_len, MAX_ORIGIN_BYTES) {
                Ok(s) if !s.is_empty() => s,
                Ok(_) => {
                    set_last_error("expected_origin cannot be empty");
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
        let proof = match AuthProof::from_bytes(cbor) {
            Ok(p) => p,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        if let Err(e) = proof.verify(&expected_origin) {
            set_last_error(e.to_string());
            return map_protocol_error(&e);
        }
        let json = match serde_json::to_vec(&AuthProofDto::from_domain(&proof)) {
            Ok(v) => v,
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

/// Sign a `ContactCard` and return canonical CBOR bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contact_card_sign(
    persona_seed_ptr: *const u8,
    persona_seed_len: usize,
    device_pk_ptr: *const u8,
    device_pk_len: usize,
    req_json_ptr: *const u8,
    req_json_len: usize,
    out_cbor_buf: *mut *mut u8,
    out_cbor_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_contact_card_sign", || {
        let persona_seed = Zeroizing::new(
            match read_fixed_32(persona_seed_ptr, persona_seed_len, "persona_seed") {
                Ok(v) => v,
                Err(code) => return code,
            },
        );
        let device_pk = match read_fixed_32(device_pk_ptr, device_pk_len, "device_pk") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let req_json = match read_utf8(req_json_ptr, req_json_len, MAX_TRANSPORT_JSON_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let req: ContactCardSignReqDto = match serde_json::from_str(&req_json) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid ContactCard sign JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let knock_token = match decode_hex_16(&req.knock_token_hex, "knockTokenHex") {
            Ok(v) => v,
            Err(e) => {
                set_last_error(e);
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let persona_key = SigningKey::from_bytes(&persona_seed);
        let card = match ContactCard::sign(
            &persona_key,
            device_pk,
            req.display_hint,
            req.relay_hints,
            knock_token,
            req.expires_at,
        ) {
            Ok(c) => c,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        let bytes = match card.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        match write_owned_bytes(bytes, out_cbor_buf, out_cbor_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Verify a `ContactCard` at `now` and encode it as `mesh://invite/v1/...`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contact_card_to_uri(
    cbor_ptr: *const u8,
    cbor_len: usize,
    now: u64,
    out_uri_buf: *mut *mut u8,
    out_uri_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_contact_card_to_uri", || {
        let cbor = match read_bytes(cbor_ptr, cbor_len, MAX_CONTACT_CARD_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("contact card CBOR cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let card = match ContactCard::from_bytes(cbor, now) {
            Ok(c) => c,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        let uri = match card.to_invite_uri() {
            Ok(u) => u,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        match write_owned_bytes(uri.into_bytes(), out_uri_buf, out_uri_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Parse and verify a `mesh://invite/v1/...` URI at `now`, returning canonical CBOR and JSON.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contact_card_from_uri(
    uri_ptr: *const u8,
    uri_len: usize,
    now: u64,
    out_cbor_buf: *mut *mut u8,
    out_cbor_len: *mut usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_contact_card_from_uri", || {
        let uri = match read_utf8(uri_ptr, uri_len, MAX_INVITE_URI_BYTES) {
            Ok(s) if !s.is_empty() => s,
            Ok(_) => {
                set_last_error("invite URI cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let card = match ContactCard::from_invite_uri(&uri, now) {
            Ok(c) => c,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        let cbor = match card.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        let json = match serde_json::to_vec(&ContactCardDto::from_domain(&card)) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_INTERNAL;
            }
        };
        match write_two_owned_bytes(
            cbor,
            out_cbor_buf,
            out_cbor_len,
            json,
            out_json_buf,
            out_json_len,
        ) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Decode and verify a `ContactCard` from canonical CBOR at `now`, returning JSON.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_contact_card_from_bytes(
    cbor_ptr: *const u8,
    cbor_len: usize,
    now: u64,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_contact_card_from_bytes", || {
        let cbor = match read_bytes(cbor_ptr, cbor_len, MAX_CONTACT_CARD_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("contact card CBOR cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let card = match ContactCard::from_bytes(cbor, now) {
            Ok(c) => c,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        let json = match serde_json::to_vec(&ContactCardDto::from_domain(&card)) {
            Ok(v) => v,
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

/// Verify a relay-claimed `KeyPackage` against a `ContactCard` and the device's revocation registry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_verify_claimed_key_package(
    device_ptr: *mut DeviceHandle,
    card_cbor_ptr: *const u8,
    card_cbor_len: usize,
    kp_ptr: *const u8,
    kp_len: usize,
    now: u64,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_device("mesh_chat_verify_claimed_key_package", device_ptr, || {
        let card_cbor = match read_bytes(card_cbor_ptr, card_cbor_len, MAX_CONTACT_CARD_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("contact card CBOR cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let kp_bytes = match read_bytes(kp_ptr, kp_len, MAX_KEY_PACKAGE_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("key package cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let card = match ContactCard::from_bytes(card_cbor, now) {
            Ok(c) => c,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        let res = with_device_ref(device_ptr, |_, dev| {
            let auth = verify_claimed_key_package(&card, kp_bytes, &dev.revocations, now).map_err(
                |e| {
                    set_last_error(e.to_string());
                    map_protocol_error(&e)
                },
            )?;
            let dto = ClaimedKeyPackageAuthDto {
                persona_pk_hex: encode_hex(&auth.persona_pk),
                device_mls_pk_hex: encode_hex(&auth.device_mls_pk),
                issued_seq: auth.issued_seq,
            };
            let json = serde_json::to_vec(&dto).map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_INTERNAL
            })?;
            write_owned_bytes(json, out_json_buf, out_json_len)
        });
        match res {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Encode a `PostFrameReq` to canonical CBOR.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_post_frame_req_encode(
    meta_json_ptr: *const u8,
    meta_json_len: usize,
    frame_ptr: *const u8,
    frame_len: usize,
    out_cbor_buf: *mut *mut u8,
    out_cbor_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_post_frame_req_encode", || {
        let meta_json = match read_utf8(meta_json_ptr, meta_json_len, MAX_TRANSPORT_JSON_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let meta: PostFrameReqMetaDto = match serde_json::from_str(&meta_json) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid PostFrameReq metadata JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let kind = match parse_frame_kind(meta.kind) {
            Ok(k) => k,
            Err(code) => return code,
        };
        let max_frame = match kind {
            FrameKind::Standard => MAX_STD_FRAME_BYTES,
            FrameKind::Welcome => MAX_WELCOME_FRAME_BYTES,
        };
        let frame_bytes = match read_bytes(frame_ptr, frame_len, max_frame) {
            Ok(b) if !b.is_empty() => b.to_vec(),
            Ok(_) => {
                set_last_error("frame_bytes cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let frame_id = match decode_hex_32(&meta.frame_id_hex, "frameIdHex") {
            Ok(v) => v,
            Err(e) => {
                set_last_error(e);
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let capability = match decode_hex(&meta.capability_hex) {
            Ok(v) if v.len() <= MAX_CAPABILITY_BYTES => v,
            Ok(_) => {
                set_last_error("capability exceeds maximum length");
                return MESH_CHAT_ERR_TOO_LARGE;
            }
            Err(e) => {
                set_last_error(e);
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let req = PostFrameReq {
            frame_id,
            kind,
            capability,
            frame_bytes,
        };
        let cbor = match req.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        match write_owned_bytes(cbor, out_cbor_buf, out_cbor_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Decode a canonical CBOR `PostFrameReq` into metadata JSON and raw `frame_bytes`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_post_frame_req_decode(
    cbor_ptr: *const u8,
    cbor_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
    out_frame_buf: *mut *mut u8,
    out_frame_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_post_frame_req_decode", || {
        let cbor = match read_bytes(cbor_ptr, cbor_len, MAX_WELCOME_FRAME_BYTES + 4_096) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("PostFrameReq CBOR cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let req = match PostFrameReq::from_bytes(cbor) {
            Ok(r) => r,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        let max_frame = match req.kind {
            FrameKind::Standard => MAX_STD_FRAME_BYTES,
            FrameKind::Welcome => MAX_WELCOME_FRAME_BYTES,
        };
        if req.frame_bytes.len() > max_frame {
            set_last_error(format!(
                "frame exceeds {max_frame} bytes: {}",
                req.frame_bytes.len()
            ));
            return MESH_CHAT_ERR_TOO_LARGE;
        }
        let meta = PostFrameReqMetaDto {
            frame_id_hex: encode_hex(&req.frame_id),
            kind: frame_kind_code(req.kind),
            capability_hex: encode_hex(&req.capability),
        };
        let json = match serde_json::to_vec(&meta) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_INTERNAL;
            }
        };
        match write_two_owned_bytes(
            json,
            out_json_buf,
            out_json_len,
            req.frame_bytes,
            out_frame_buf,
            out_frame_len,
        ) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Encode a `WsClientMsg` to canonical CBOR (`<= MAX_WS_CONTROL_BYTES`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_ws_client_msg_encode(
    json_ptr: *const u8,
    json_len: usize,
    auth_cbor_ptr: *const u8,
    auth_cbor_len: usize,
    out_cbor_buf: *mut *mut u8,
    out_cbor_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_ws_client_msg_encode", || {
        let json = match read_utf8(json_ptr, json_len, MAX_WS_CONTROL_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let dto: WsClientMsgReqDto = match serde_json::from_str(&json) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid WsClientMsg JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let msg = match dto {
            WsClientMsgReqDto::Auth => {
                let auth_cbor = match read_bytes(auth_cbor_ptr, auth_cbor_len, MAX_AUTH_WIRE_BYTES)
                {
                    Ok(b) if !b.is_empty() => b,
                    Ok(_) => {
                        set_last_error("auth_cbor cannot be empty for WsClientMsg::Auth");
                        return MESH_CHAT_ERR_INVALID_ARG;
                    }
                    Err(code) => return code,
                };
                let proof = match AuthProof::from_bytes(auth_cbor) {
                    Ok(p) => p,
                    Err(e) => {
                        set_last_error(e.to_string());
                        return map_protocol_error(&e);
                    }
                };
                WsClientMsg::Auth(proof)
            }
            WsClientMsgReqDto::Subscribe {
                since_seq,
                client_boot_id_hex,
            } => {
                let client_boot_id = match client_boot_id_hex {
                    Some(hex) => match decode_hex_16(&hex, "clientBootIdHex") {
                        Ok(b) => Some(b),
                        Err(e) => {
                            set_last_error(e);
                            return MESH_CHAT_ERR_INVALID_ARG;
                        }
                    },
                    None => None,
                };
                WsClientMsg::Subscribe {
                    since_seq,
                    client_boot_id,
                }
            }
            WsClientMsgReqDto::Ack { up_to_seq } => WsClientMsg::Ack { up_to_seq },
        };
        let cbor = match msg.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        match write_owned_bytes(cbor, out_cbor_buf, out_cbor_len) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Decode a `WsServerMsg` from canonical CBOR, returning tagged JSON and optional raw frame bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_ws_server_msg_decode(
    cbor_ptr: *const u8,
    cbor_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
    out_frame_buf: *mut *mut u8,
    out_frame_len: *mut usize,
) -> i32 {
    ffi_guard("mesh_chat_ws_server_msg_decode", || {
        let cbor = match read_bytes(cbor_ptr, cbor_len, MAX_WELCOME_FRAME_BYTES + 4_096) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("WsServerMsg CBOR cannot be empty");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let msg = match WsServerMsg::from_bytes(cbor) {
            Ok(m) => m,
            Err(e) => {
                set_last_error(e.to_string());
                return map_protocol_error(&e);
            }
        };
        let (dto, frame_bytes) = match msg {
            WsServerMsg::Challenge {
                nonce,
                expires_at,
                boot_id,
            } => (
                WsServerMsgDto::Challenge {
                    nonce_hex: encode_hex(&nonce),
                    expires_at,
                    boot_id_hex: encode_hex(&boot_id),
                },
                Vec::new(),
            ),
            WsServerMsg::Authenticated { mailbox_id } => (
                WsServerMsgDto::Authenticated {
                    mailbox_id_hex: encode_hex(&mailbox_id),
                },
                Vec::new(),
            ),
            WsServerMsg::Subscribed {
                boot_id,
                latest_seq,
            } => (
                WsServerMsgDto::Subscribed {
                    boot_id_hex: encode_hex(&boot_id),
                    latest_seq,
                },
                Vec::new(),
            ),
            WsServerMsg::CursorExpired {
                boot_id,
                oldest_seq,
                latest_seq,
            } => (
                WsServerMsgDto::CursorExpired {
                    boot_id_hex: encode_hex(&boot_id),
                    oldest_seq,
                    latest_seq,
                },
                Vec::new(),
            ),
            WsServerMsg::Frame {
                seq,
                frame_id,
                kind,
                frame_bytes,
            } => (
                WsServerMsgDto::Frame {
                    seq,
                    frame_id_hex: encode_hex(&frame_id),
                    kind: frame_kind_code(kind),
                },
                frame_bytes,
            ),
            WsServerMsg::Acked { up_to_seq } => (WsServerMsgDto::Acked { up_to_seq }, Vec::new()),
            WsServerMsg::Error { code } => (WsServerMsgDto::Error { code }, Vec::new()),
        };
        let json = match serde_json::to_vec(&dto) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(e.to_string());
                return MESH_CHAT_ERR_INTERNAL;
            }
        };
        match write_two_owned_bytes(
            json,
            out_json_buf,
            out_json_len,
            frame_bytes,
            out_frame_buf,
            out_frame_len,
        ) {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Durably register per-destination outbox delivery obligations for `outbox_seq`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_outbox_register(
    device_ptr: *mut DeviceHandle,
    outbox_seq: u64,
    frame_class: u32,
    frame_id_ptr: *const u8,
    frame_id_len: usize,
    dests_json_ptr: *const u8,
    dests_json_len: usize,
) -> i32 {
    ffi_guard_device("mesh_chat_device_outbox_register", device_ptr, || {
        let class = match parse_outbox_frame_class(frame_class) {
            Ok(c) => c,
            Err(code) => return code,
        };
        let frame_id = match read_fixed_32(frame_id_ptr, frame_id_len, "frame_id") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let dests_json = match read_utf8(dests_json_ptr, dests_json_len, MAX_TRANSPORT_JSON_BYTES) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let dest_dtos: Vec<OutboxDestinationDto> = match serde_json::from_str(&dests_json) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(format!("invalid outbox destinations JSON: {e}"));
                return MESH_CHAT_ERR_INVALID_ARG;
            }
        };
        let mut destinations = Vec::with_capacity(dest_dtos.len());
        for d in dest_dtos {
            let mbox = match decode_hex_32(&d.mailbox_id_hex, "mailboxIdHex") {
                Ok(v) => v,
                Err(e) => {
                    set_last_error(e);
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            let cap = match decode_hex(&d.capability_hex) {
                Ok(v) if v.len() <= MAX_CAPABILITY_BYTES => v,
                Ok(_) => {
                    set_last_error("capability exceeds maximum length");
                    return MESH_CHAT_ERR_TOO_LARGE;
                }
                Err(e) => {
                    set_last_error(e);
                    return MESH_CHAT_ERR_INVALID_ARG;
                }
            };
            destinations.push((mbox, cap));
        }
        let res = with_device_mut(device_ptr, |_, dev| {
            let mut tracker = load_tracker(dev)?;
            tracker.register_obligation(outbox_seq, class, frame_id, destinations);
            persist_tracker(dev, &tracker, None)
        });
        match res {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Handle relay `Enqueued` acknowledgement for `(outbox_seq, mailbox_id)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_outbox_on_enqueued(
    device_ptr: *mut DeviceHandle,
    outbox_seq: u64,
    mbox_ptr: *const u8,
    mbox_len: usize,
    boot_id_ptr: *const u8,
    boot_id_len: usize,
    relay_seq: u64,
    out_retired: *mut u8,
) -> i32 {
    ffi_guard_device("mesh_chat_device_outbox_on_enqueued", device_ptr, || {
        if out_retired.is_null() {
            set_last_error("out_retired pointer is null");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let mbox = match read_fixed_32(mbox_ptr, mbox_len, "mailbox_id") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let boot_id = match read_fixed_16(boot_id_ptr, boot_id_len, "boot_id") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let res = with_device_mut(device_ptr, |_, dev| {
            let mut tracker = load_tracker(dev)?;
            let retired = tracker.on_enqueued(outbox_seq, &mbox, boot_id, relay_seq);
            let retire_seq = if retired { Some(outbox_seq) } else { None };
            persist_tracker(dev, &tracker, retire_seq)?;
            // SAFETY: out_retired was checked non-null above.
            unsafe {
                *out_retired = u8::from(retired);
            }
            Ok(())
        });
        match res {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Confirm delivery of an `InFlight` `Commit` or `Welcome` destination.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_outbox_confirm_delivered(
    device_ptr: *mut DeviceHandle,
    outbox_seq: u64,
    mbox_ptr: *const u8,
    mbox_len: usize,
    out_retired: *mut u8,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_device_outbox_confirm_delivered",
        device_ptr,
        || {
            if out_retired.is_null() {
                set_last_error("out_retired pointer is null");
                return MESH_CHAT_ERR_INVALID_ARG;
            }
            let mbox = match read_fixed_32(mbox_ptr, mbox_len, "mailbox_id") {
                Ok(v) => v,
                Err(code) => return code,
            };
            let res = with_device_mut(device_ptr, |_, dev| {
                let mut tracker = load_tracker(dev)?;
                let retired = tracker.confirm_delivered(outbox_seq, &mbox);
                let retire_seq = if retired { Some(outbox_seq) } else { None };
                persist_tracker(dev, &tracker, retire_seq)?;
                // SAFETY: out_retired was checked non-null above.
                unsafe {
                    *out_retired = u8::from(retired);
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

/// Mark a `(outbox_seq, mailbox_id)` destination as P2P `Forwarded`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_outbox_mark_forwarded(
    device_ptr: *mut DeviceHandle,
    outbox_seq: u64,
    mbox_ptr: *const u8,
    mbox_len: usize,
    delivery_id_ptr: *const u8,
    delivery_id_len: usize,
    now: u64,
    out_marked: *mut u8,
) -> i32 {
    ffi_guard_device("mesh_chat_device_outbox_mark_forwarded", device_ptr, || {
        if out_marked.is_null() {
            set_last_error("out_marked pointer is null");
            return MESH_CHAT_ERR_INVALID_ARG;
        }
        let mbox = match read_fixed_32(mbox_ptr, mbox_len, "mailbox_id") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let delivery_id = match read_fixed_32(delivery_id_ptr, delivery_id_len, "delivery_id") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let res = with_device_mut(device_ptr, |_, dev| {
            let mut tracker = load_tracker(dev)?;
            let marked = tracker.mark_forwarded(outbox_seq, &mbox, delivery_id, now);
            if marked {
                persist_tracker(dev, &tracker, None)?;
            }
            // SAFETY: out_marked was checked non-null above.
            unsafe {
                *out_marked = u8::from(marked);
            }
            Ok(())
        });
        match res {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Confirm delivery of an `InFlight` or `Forwarded` destination by `(delivery_id, mailbox_id)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_outbox_confirm_delivered_by_delivery_id(
    device_ptr: *mut DeviceHandle,
    delivery_id_ptr: *const u8,
    delivery_id_len: usize,
    mbox_ptr: *const u8,
    mbox_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_device_outbox_confirm_delivered_by_delivery_id",
        device_ptr,
        || {
            let delivery_id = match read_fixed_32(delivery_id_ptr, delivery_id_len, "delivery_id") {
                Ok(v) => v,
                Err(code) => return code,
            };
            let mbox = match read_fixed_32(mbox_ptr, mbox_len, "mailbox_id") {
                Ok(v) => v,
                Err(code) => return code,
            };
            let res = with_device_mut(device_ptr, |_, dev| {
                let mut tracker = load_tracker(dev)?;
                let retired = tracker.confirm_delivered_by_delivery_id(&delivery_id, &mbox);
                persist_tracker_retiring(dev, &tracker, &retired)?;
                let json = serde_json::to_vec(&retired).map_err(|e| {
                    set_last_error(e.to_string());
                    MESH_CHAT_ERR_INTERNAL
                })?;
                write_owned_bytes(json, out_json_buf, out_json_len)
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Transition `Forwarded` entries older than `max_age_secs` back to `Pending`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_outbox_expire_forwarded(
    device_ptr: *mut DeviceHandle,
    now: u64,
    max_age_secs: u64,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_device_outbox_expire_forwarded",
        device_ptr,
        || {
            let res = with_device_mut(device_ptr, |_, dev| {
                let mut tracker = load_tracker(dev)?;
                let retired = tracker.expire_forwarded(now, max_age_secs);
                persist_tracker_retiring(dev, &tracker, &retired)?;
                let json = serde_json::to_vec(&retired).map_err(|e| {
                    set_last_error(e.to_string());
                    MESH_CHAT_ERR_INTERNAL
                })?;
                write_owned_bytes(json, out_json_buf, out_json_len)
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// List all destinations currently in the `Forwarded` state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_outbox_forwarded_destinations(
    device_ptr: *mut DeviceHandle,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_device_outbox_forwarded_destinations",
        device_ptr,
        || {
            let res = with_device_ref(device_ptr, |_, dev| {
                let tracker = load_tracker(dev)?;
                let dtos: Vec<serde_json::Value> = tracker
                    .forwarded_destinations()
                    .into_iter()
                    .map(|(outbox_seq, mbox, delivery_id, forwarded_at)| {
                        serde_json::json!({
                            "outboxSeq": outbox_seq,
                            "mailboxIdHex": encode_hex(&mbox),
                            "deliveryIdHex": encode_hex(&delivery_id),
                            "forwardedAt": forwarded_at,
                        })
                    })
                    .collect();
                let json = serde_json::to_vec(&dtos).map_err(|e| {
                    set_last_error(e.to_string());
                    MESH_CHAT_ERR_INTERNAL
                })?;
                write_owned_bytes(json, out_json_buf, out_json_len)
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Transition `InFlight` `Commit`/`Welcome` entries affected by `CursorExpired` back to `Pending`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_outbox_on_cursor_expired(
    device_ptr: *mut DeviceHandle,
    mbox_ptr: *const u8,
    mbox_len: usize,
    new_boot_id_ptr: *const u8,
    new_boot_id_len: usize,
    oldest_seq: u64,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_device_outbox_on_cursor_expired",
        device_ptr,
        || {
            let mbox = match read_fixed_32(mbox_ptr, mbox_len, "mailbox_id") {
                Ok(v) => v,
                Err(code) => return code,
            };
            let new_boot_id = match read_fixed_16(new_boot_id_ptr, new_boot_id_len, "new_boot_id") {
                Ok(v) => v,
                Err(code) => return code,
            };
            let res = with_device_mut(device_ptr, |_, dev| {
                let mut tracker = load_tracker(dev)?;
                let affected = tracker.on_cursor_expired(&mbox, new_boot_id, oldest_seq);
                if !affected.is_empty() {
                    persist_tracker(dev, &tracker, None)?;
                }
                let json = serde_json::to_vec(&affected).map_err(|e| {
                    set_last_error(e.to_string());
                    MESH_CHAT_ERR_INTERNAL
                })?;
                write_owned_bytes(json, out_json_buf, out_json_len)
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Reconstruct all `Pending` per-destination dispatches by joining `OutboxTracker` with vault rows.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_outbox_resume(
    device_ptr: *mut DeviceHandle,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_device("mesh_chat_device_outbox_resume", device_ptr, || {
        let res = with_device_ref(device_ptr, |_, dev| {
            let tracker = load_tracker(dev)?;
            let frames: std::collections::BTreeMap<u64, Vec<u8>> = dev
                .storage()
                .pending_outbox_frames()
                .map_err(|e| {
                    set_last_error(e.to_string());
                    MESH_CHAT_ERR_STORAGE
                })?
                .into_iter()
                .collect();
            let mut out = Vec::new();
            for pending in tracker.pending_destinations() {
                if let Some(frame_bytes) = frames.get(&pending.outbox_seq) {
                    out.push(PendingOutboxDispatchDto {
                        outbox_seq: pending.outbox_seq,
                        frame_class: outbox_frame_class_code(pending.frame_class),
                        frame_id_hex: encode_hex(&pending.frame_id),
                        mailbox_id_hex: encode_hex(&pending.mailbox_id),
                        capability_hex: encode_hex(&pending.capability),
                        frame_bytes_base64: BASE64_STANDARD.encode(frame_bytes),
                    });
                }
            }
            let json = serde_json::to_vec(&out).map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_INTERNAL
            })?;
            write_owned_bytes(json, out_json_buf, out_json_len)
        });
        match res {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Return all vault outbox rows that do not yet have any registered route obligation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_outbox_unrouted(
    device_ptr: *mut DeviceHandle,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_device("mesh_chat_device_outbox_unrouted", device_ptr, || {
        let res = with_device_ref(device_ptr, |_, dev| {
            let tracker = load_tracker(dev)?;
            let rows = dev.storage().pending_outbox_frames().map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_STORAGE
            })?;
            let out: Vec<UnroutedOutboxFrameDto> = rows
                .into_iter()
                .filter(|(seq, _)| tracker.obligation(*seq).is_none())
                .map(|(outbox_seq, frame_bytes)| UnroutedOutboxFrameDto {
                    outbox_seq,
                    frame_bytes_base64: BASE64_STANDARD.encode(frame_bytes),
                })
                .collect();
            let json = serde_json::to_vec(&out).map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_INTERNAL
            })?;
            write_owned_bytes(json, out_json_buf, out_json_len)
        });
        match res {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Read the persisted `RelayCursor` for `mailbox_id` (`"null"` if absent).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_relay_cursor_get(
    device_ptr: *mut DeviceHandle,
    mbox_ptr: *const u8,
    mbox_len: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_device("mesh_chat_device_relay_cursor_get", device_ptr, || {
        let mbox = match read_fixed_32(mbox_ptr, mbox_len, "mailbox_id") {
            Ok(v) => v,
            Err(code) => return code,
        };
        let res = with_device_ref(device_ptr, |_, dev| {
            let cursor = load_relay_cursor(dev, &mbox)?;
            let cursor_dto = cursor.map(|c| RelayCursorDto {
                boot_id_hex: encode_hex(&c.boot_id),
                last_seq: c.last_seq,
            });
            let json = serde_json::to_vec(&cursor_dto).map_err(|e| {
                set_last_error(e.to_string());
                MESH_CHAT_ERR_INTERNAL
            })?;
            write_owned_bytes(json, out_json_buf, out_json_len)
        });
        match res {
            Ok(()) => MESH_CHAT_OK,
            Err(code) => code,
        }
    })
}

/// Advance the persisted `RelayCursor` after a relay `CursorExpired` notification.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_device_relay_cursor_advance_expiry(
    device_ptr: *mut DeviceHandle,
    mbox_ptr: *const u8,
    mbox_len: usize,
    boot_id_ptr: *const u8,
    boot_id_len: usize,
    oldest_seq: u64,
) -> i32 {
    ffi_guard_device(
        "mesh_chat_device_relay_cursor_advance_expiry",
        device_ptr,
        || {
            let mbox = match read_fixed_32(mbox_ptr, mbox_len, "mailbox_id") {
                Ok(v) => v,
                Err(code) => return code,
            };
            let boot_id = match read_fixed_16(boot_id_ptr, boot_id_len, "boot_id") {
                Ok(v) => v,
                Err(code) => return code,
            };
            let res = with_device_mut(device_ptr, |_, dev| {
                let target_seq = oldest_seq.saturating_sub(1);
                if let Some(existing) = load_relay_cursor(dev, &mbox)?
                    && existing.boot_id == boot_id
                    && existing.last_seq >= target_seq
                {
                    return Ok(());
                }
                let cursor_key = relay_cursor_meta_key(&mbox);
                let next_cursor = RelayCursor {
                    boot_id,
                    last_seq: target_seq,
                };
                let encoded = to_det_vec(&next_cursor).map_err(|e| {
                    set_last_error(e.to_string());
                    MESH_CHAT_ERR_PROTOCOL
                })?;
                let tx = dev.storage().begin_tx().map_err(|e| {
                    set_last_error(e.to_string());
                    MESH_CHAT_ERR_STORAGE
                })?;
                dev.storage()
                    .put_group_meta(&cursor_key, encoded)
                    .map_err(|e| {
                        set_last_error(e.to_string());
                        MESH_CHAT_ERR_STORAGE
                    })?;
                tx.commit().map_err(|e| {
                    set_last_error(e.to_string());
                    MESH_CHAT_ERR_STORAGE
                })?;
                Ok(())
            });
            match res {
                Ok(()) => MESH_CHAT_OK,
                Err(code) => code,
            }
        },
    )
}

/// Atomically process a WebSocket-delivered mailbox frame alongside the persisted `RelayCursor`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_group_process_mailbox_frame(
    handle: *mut GroupHandle,
    device_handle: *mut DeviceHandle,
    mbox_ptr: *const u8,
    mbox_len: usize,
    boot_id_ptr: *const u8,
    boot_id_len: usize,
    expected_next_seq: u64,
    seq: u64,
    frame_ptr: *const u8,
    frame_len: usize,
    roster_pks_ptr: *const u8,
    roster_count: usize,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_group_device(
        "mesh_chat_group_process_mailbox_frame",
        handle,
        device_handle,
        || {
            let mbox = match read_fixed_32(mbox_ptr, mbox_len, "mailbox_id") {
                Ok(v) => v,
                Err(code) => return code,
            };
            let boot_id = match read_fixed_16(boot_id_ptr, boot_id_len, "boot_id") {
                Ok(v) => v,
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
            let roster_pks =
                match read_key_list_32(roster_pks_ptr, roster_count, MAX_ROSTER_MEMBERS) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
            let out = with_group_mut_checked(handle, device_handle, |grp| {
                with_device_mut(device_handle, |_, dev| {
                    let cursor_key = relay_cursor_meta_key(&mbox);
                    if let Some(existing) = load_relay_cursor(dev, &mbox)? {
                        if existing.boot_id == boot_id {
                            if seq <= existing.last_seq {
                                let json =
                                    serde_json::to_vec(&MailboxFrameOutcomeDto::AlreadyProcessed)
                                        .map_err(|e| {
                                        set_last_error(e.to_string());
                                        MESH_CHAT_ERR_INTERNAL
                                    })?;
                                return write_owned_bytes(json, out_json_buf, out_json_len);
                            }
                            let expected = existing.last_seq.saturating_add(1);
                            if seq > expected {
                                set_last_error(format!(
                                    "mailbox sequence gap: expected {expected}, got {seq}"
                                ));
                                return Err(MESH_CHAT_ERR_PROTOCOL);
                            }
                        } else if seq > expected_next_seq {
                            set_last_error(format!(
                                "mailbox sequence gap: expected {expected_next_seq}, got {seq}"
                            ));
                            return Err(MESH_CHAT_ERR_PROTOCOL);
                        }
                    } else if seq > expected_next_seq {
                        set_last_error(format!(
                            "mailbox sequence gap: expected {expected_next_seq}, got {seq}"
                        ));
                        return Err(MESH_CHAT_ERR_PROTOCOL);
                    }

                    let next_cursor = RelayCursor {
                        boot_id,
                        last_seq: seq,
                    };
                    let mut roster = StaticRoster::from_members(roster_pks);
                    roster.insert(dev.persona_pk());
                    let outcome = match grp.receive_frame_with_relay_cursor(
                        dev,
                        frame,
                        &roster,
                        &mbox,
                        &next_cursor,
                    ) {
                        Ok(primary) => {
                            let mut events = Vec::new();
                            events.push(ChatEventDto::from_domain(&primary));
                            for extra in grp.drain_events() {
                                events.push(ChatEventDto::from_domain(&extra));
                            }
                            MailboxFrameOutcomeDto::Processed { events }
                        }
                        Err(err) if err.is_retryable() => {
                            set_last_error(err.to_string());
                            return Err(MESH_CHAT_ERR_RETRYABLE);
                        }
                        Err(perm_err) => {
                            let cursor_bytes = to_det_vec(&next_cursor).map_err(|e| {
                                set_last_error(e.to_string());
                                MESH_CHAT_ERR_PROTOCOL
                            })?;
                            let tx = dev.storage().begin_tx().map_err(|e| {
                                set_last_error(e.to_string());
                                MESH_CHAT_ERR_STORAGE
                            })?;
                            dev.storage()
                                .put_group_meta(&cursor_key, cursor_bytes)
                                .map_err(|e| {
                                    set_last_error(e.to_string());
                                    MESH_CHAT_ERR_STORAGE
                                })?;
                            tx.commit().map_err(|e| {
                                set_last_error(e.to_string());
                                MESH_CHAT_ERR_STORAGE
                            })?;
                            MailboxFrameOutcomeDto::RejectedPermanent {
                                seq,
                                reason: perm_err.to_string(),
                            }
                        }
                    };
                    let json = serde_json::to_vec(&outcome).map_err(|e| {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        mesh_chat_buffer_free, mesh_chat_device_free, mesh_chat_device_open_or_create,
        mesh_chat_group_create, mesh_chat_group_free,
    };
    use mesh_chat::MasterKey;
    use tempfile::TempDir;

    unsafe fn take_bytes(ptr: *mut u8, len: usize) -> Vec<u8> {
        let out = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
        unsafe { mesh_chat_buffer_free(ptr, len) };
        out
    }

    #[test]
    fn auth_proof_contact_card_and_wire_codecs_round_trip() {
        let dev_seed = [0x22u8; 32];
        let dev_pk = SigningKey::from_bytes(&dev_seed).verifying_key().to_bytes();
        let persona_seed = [0x11u8; 32];
        let nonce = [0x33u8; 32];
        let origin = "https://relay.example.invalid";

        let mut proof_ptr = std::ptr::null_mut();
        let mut proof_len = 0usize;
        let rc = unsafe {
            mesh_chat_auth_proof_sign(
                dev_seed.as_ptr(),
                dev_seed.len(),
                nonce.as_ptr(),
                nonce.len(),
                origin.as_ptr(),
                origin.len(),
                2_000_000_000,
                &mut proof_ptr,
                &mut proof_len,
            )
        };
        assert_eq!(rc, MESH_CHAT_OK);
        let proof_cbor = unsafe { take_bytes(proof_ptr, proof_len) };

        let mut verify_ptr = std::ptr::null_mut();
        let mut verify_len = 0usize;
        assert_eq!(
            unsafe {
                mesh_chat_auth_proof_verify(
                    proof_cbor.as_ptr(),
                    proof_cbor.len(),
                    origin.as_ptr(),
                    origin.len(),
                    &mut verify_ptr,
                    &mut verify_len,
                )
            },
            MESH_CHAT_OK
        );
        let _ = unsafe { take_bytes(verify_ptr, verify_len) };

        let wrong_origin = "https://other.example.invalid";
        assert_ne!(
            unsafe {
                mesh_chat_auth_proof_verify(
                    proof_cbor.as_ptr(),
                    proof_cbor.len(),
                    wrong_origin.as_ptr(),
                    wrong_origin.len(),
                    &mut verify_ptr,
                    &mut verify_len,
                )
            },
            MESH_CHAT_OK
        );

        let card_req = serde_json::json!({
            "displayHint": "Alice",
            "relayHints": ["wss://relay.example.invalid/ws"],
            "knockTokenHex": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "expiresAt": 2_000_000_000u64,
        })
        .to_string();
        let mut card_ptr = std::ptr::null_mut();
        let mut card_len = 0usize;
        assert_eq!(
            unsafe {
                mesh_chat_contact_card_sign(
                    persona_seed.as_ptr(),
                    persona_seed.len(),
                    dev_pk.as_ptr(),
                    dev_pk.len(),
                    card_req.as_ptr(),
                    card_req.len(),
                    &mut card_ptr,
                    &mut card_len,
                )
            },
            MESH_CHAT_OK
        );
        let card_cbor = unsafe { take_bytes(card_ptr, card_len) };

        let mut uri_ptr = std::ptr::null_mut();
        let mut uri_len = 0usize;
        assert_eq!(
            unsafe {
                mesh_chat_contact_card_to_uri(
                    card_cbor.as_ptr(),
                    card_cbor.len(),
                    1_700_000_000,
                    &mut uri_ptr,
                    &mut uri_len,
                )
            },
            MESH_CHAT_OK
        );
        let uri_bytes = unsafe { take_bytes(uri_ptr, uri_len) };

        let mut cbor2_ptr = std::ptr::null_mut();
        let mut cbor2_len = 0usize;
        let mut json2_ptr = std::ptr::null_mut();
        let mut json2_len = 0usize;
        assert_eq!(
            unsafe {
                mesh_chat_contact_card_from_uri(
                    uri_bytes.as_ptr(),
                    uri_bytes.len(),
                    1_700_000_000,
                    &mut cbor2_ptr,
                    &mut cbor2_len,
                    &mut json2_ptr,
                    &mut json2_len,
                )
            },
            MESH_CHAT_OK
        );
        let cbor2 = unsafe { take_bytes(cbor2_ptr, cbor2_len) };
        let _ = unsafe { take_bytes(json2_ptr, json2_len) };
        assert_eq!(cbor2, card_cbor);
    }

    #[test]
    fn vault_outbox_tracker_and_process_mailbox_frame_work() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("alice.redb");
        let path_str = path.to_str().unwrap();
        let mk = MasterKey([0x55u8; 32]);
        let persona_seed = [0x66u8; 32];

        let mut alice: *mut DeviceHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                mesh_chat_device_open_or_create(
                    path_str.as_ptr(),
                    path_str.len(),
                    std::ptr::null(),
                    0,
                    mk.0.as_ptr(),
                    mk.0.len(),
                    persona_seed.as_ptr(),
                    persona_seed.len(),
                    1,
                    &mut alice,
                )
            },
            MESH_CHAT_OK
        );

        let group_id = b"transport-test-group";
        let mut grp: *mut GroupHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                mesh_chat_group_create(
                    alice,
                    group_id.as_ptr(),
                    group_id.len(),
                    0,
                    std::ptr::null(),
                    0,
                    &mut grp,
                )
            },
            MESH_CHAT_OK
        );

        let mbox_a = [0xA1u8; 32];
        let mbox_b = [0xB2u8; 32];
        let boot_id = [0x99u8; 16];
        let frame_id = [0x12u8; 32];
        let dests = serde_json::json!([
            {"mailboxIdHex": encode_hex(&mbox_a), "capabilityHex": "0102"},
            {"mailboxIdHex": encode_hex(&mbox_b), "capabilityHex": "0304"}
        ])
        .to_string();

        assert_eq!(
            unsafe {
                mesh_chat_device_outbox_register(
                    alice,
                    7,
                    1, // Commit
                    frame_id.as_ptr(),
                    frame_id.len(),
                    dests.as_ptr(),
                    dests.len(),
                )
            },
            MESH_CHAT_OK
        );

        let mut retired = 9u8;
        assert_eq!(
            unsafe {
                mesh_chat_device_outbox_on_enqueued(
                    alice,
                    7,
                    mbox_a.as_ptr(),
                    mbox_a.len(),
                    boot_id.as_ptr(),
                    boot_id.len(),
                    10,
                    &mut retired,
                )
            },
            MESH_CHAT_OK
        );
        assert_eq!(retired, 0);

        let mut affected_ptr = std::ptr::null_mut();
        let mut affected_len = 0usize;
        assert_eq!(
            unsafe {
                mesh_chat_device_outbox_on_cursor_expired(
                    alice,
                    mbox_a.as_ptr(),
                    mbox_a.len(),
                    boot_id.as_ptr(),
                    boot_id.len(),
                    11,
                    &mut affected_ptr,
                    &mut affected_len,
                )
            },
            MESH_CHAT_OK
        );
        let affected_json = unsafe { take_bytes(affected_ptr, affected_len) };
        let affected: Vec<u64> = serde_json::from_slice(&affected_json).unwrap();
        assert_eq!(affected, vec![7]);

        assert_eq!(
            unsafe {
                mesh_chat_device_outbox_confirm_delivered(
                    alice,
                    7,
                    mbox_a.as_ptr(),
                    mbox_a.len(),
                    &mut retired,
                )
            },
            MESH_CHAT_OK
        );
        assert_eq!(retired, 0);
        assert_eq!(
            unsafe {
                mesh_chat_device_outbox_confirm_delivered(
                    alice,
                    7,
                    mbox_b.as_ptr(),
                    mbox_b.len(),
                    &mut retired,
                )
            },
            MESH_CHAT_OK
        );
        assert_eq!(retired, 1);

        // Permanent bad frame advances cursor & returns RejectedPermanent
        let bad_frame = [0xFFu8; 8];
        let mut out_ptr = std::ptr::null_mut();
        let mut out_len = 0usize;
        assert_eq!(
            unsafe {
                mesh_chat_group_process_mailbox_frame(
                    grp,
                    alice,
                    mbox_a.as_ptr(),
                    mbox_a.len(),
                    boot_id.as_ptr(),
                    boot_id.len(),
                    1,
                    1,
                    bad_frame.as_ptr(),
                    bad_frame.len(),
                    std::ptr::null(),
                    0,
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            MESH_CHAT_OK
        );
        let out_json = unsafe { take_bytes(out_ptr, out_len) };
        let v: serde_json::Value = serde_json::from_slice(&out_json).unwrap();
        assert_eq!(v["outcome"], "rejectedPermanent");

        // Redelivery of seq 1 returns alreadyProcessed
        assert_eq!(
            unsafe {
                mesh_chat_group_process_mailbox_frame(
                    grp,
                    alice,
                    mbox_a.as_ptr(),
                    mbox_a.len(),
                    boot_id.as_ptr(),
                    boot_id.len(),
                    2,
                    1,
                    bad_frame.as_ptr(),
                    bad_frame.len(),
                    std::ptr::null(),
                    0,
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            MESH_CHAT_OK
        );
        let out_json2 = unsafe { take_bytes(out_ptr, out_len) };
        let v2: serde_json::Value = serde_json::from_slice(&out_json2).unwrap();
        assert_eq!(v2["outcome"], "alreadyProcessed");

        unsafe {
            mesh_chat_group_free(grp);
            mesh_chat_device_free(alice);
        }
    }

    #[test]
    fn crash_between_receive_frame_and_cursor_commit_recovers_atomically() {
        let dir = TempDir::new().unwrap();
        let alice_path = dir.path().join("alice.redb");
        let bob_path = dir.path().join("bob.redb");
        let mk = MasterKey([0x77u8; 32]);
        let alice_seed = [0x11u8; 32];
        let bob_seed = [0x22u8; 32];

        let mut alice: *mut DeviceHandle = std::ptr::null_mut();
        let mut bob: *mut DeviceHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                mesh_chat_device_open_or_create(
                    alice_path.to_str().unwrap().as_ptr(),
                    alice_path.to_str().unwrap().len(),
                    std::ptr::null(),
                    0,
                    mk.0.as_ptr(),
                    mk.0.len(),
                    alice_seed.as_ptr(),
                    alice_seed.len(),
                    1,
                    &mut alice,
                )
            },
            MESH_CHAT_OK
        );
        assert_eq!(
            unsafe {
                mesh_chat_device_open_or_create(
                    bob_path.to_str().unwrap().as_ptr(),
                    bob_path.to_str().unwrap().len(),
                    std::ptr::null(),
                    0,
                    mk.0.as_ptr(),
                    mk.0.len(),
                    bob_seed.as_ptr(),
                    bob_seed.len(),
                    1,
                    &mut bob,
                )
            },
            MESH_CHAT_OK
        );

        let bob_kp = with_device_ref(bob, |_, dev| Ok(dev.create_key_package().unwrap())).unwrap();
        let bob_persona_pk = SigningKey::from_bytes(&bob_seed).verifying_key().to_bytes();
        let alice_persona_pk = SigningKey::from_bytes(&alice_seed)
            .verifying_key()
            .to_bytes();

        let (welcome_bytes, chat_frame) = with_device_mut(alice, |_, alice_dev| {
            let mut roster = StaticRoster::from_members(vec![alice_persona_pk, bob_persona_pk]);
            roster.insert(alice_persona_pk);
            let mut alice_grp =
                mesh_chat::ChatGroupHandle::create_group(alice_dev, b"crash-test", false, &roster)
                    .unwrap();
            let (_, welcome) = alice_grp
                .add_leaves(alice_dev, &[bob_kp.as_slice()], &roster)
                .unwrap();
            let (_, wf) = alice_grp
                .send_chat(alice_dev, "hello before crash", vec![])
                .unwrap();
            Ok((welcome, wf))
        })
        .unwrap();

        let mut bob_grp_ptr: *mut GroupHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                crate::mesh_chat_group_join_from_welcome(
                    bob,
                    welcome_bytes.as_ptr(),
                    welcome_bytes.len(),
                    b"crash-test".as_ptr(),
                    b"crash-test".len(),
                    0,
                    alice_persona_pk.as_ptr(),
                    1,
                    &mut bob_grp_ptr,
                )
            },
            MESH_CHAT_OK
        );

        let mbox = [0xC1u8; 32];
        let boot_id = [0xD2u8; 16];

        // Test vault-resident AuthProof signing via mesh_chat_device_sign_auth_proof
        let mut proof_ptr = std::ptr::null_mut();
        let mut proof_len = 0usize;
        let nonce = [0xEEu8; 32];
        let origin = "https://relay.example.invalid";
        assert_eq!(
            unsafe {
                mesh_chat_device_sign_auth_proof(
                    bob,
                    nonce.as_ptr(),
                    nonce.len(),
                    origin.as_ptr(),
                    origin.len(),
                    2_000_000_000,
                    &mut proof_ptr,
                    &mut proof_len,
                )
            },
            MESH_CHAT_OK
        );
        let proof_cbor = unsafe { take_bytes(proof_ptr, proof_len) };
        let proof = AuthProof::from_bytes(&proof_cbor).unwrap();
        proof.verify(origin).unwrap();

        // Single-transaction atomic receive_frame_with_relay_cursor:
        // 1. Sequence gap does not advance cursor.
        let mut out_ptr = std::ptr::null_mut();
        let mut out_len = 0usize;
        assert_ne!(
            unsafe {
                mesh_chat_group_process_mailbox_frame(
                    bob_grp_ptr,
                    bob,
                    mbox.as_ptr(),
                    mbox.len(),
                    boot_id.as_ptr(),
                    boot_id.len(),
                    1,
                    2,
                    chat_frame.as_ptr(),
                    chat_frame.len(),
                    alice_persona_pk.as_ptr(),
                    1,
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            MESH_CHAT_OK
        );

        // 2. Valid seq 1 commits MLS state and RelayCursor atomically
        assert_eq!(
            unsafe {
                mesh_chat_group_process_mailbox_frame(
                    bob_grp_ptr,
                    bob,
                    mbox.as_ptr(),
                    mbox.len(),
                    boot_id.as_ptr(),
                    boot_id.len(),
                    1,
                    1,
                    chat_frame.as_ptr(),
                    chat_frame.len(),
                    alice_persona_pk.as_ptr(),
                    1,
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            MESH_CHAT_OK
        );
        let out_json1 = unsafe { take_bytes(out_ptr, out_len) };
        let v1: serde_json::Value = serde_json::from_slice(&out_json1).unwrap();
        assert_eq!(v1["outcome"], "processed");

        // Reading RelayCursor reports seq 1
        let mut cursor_ptr = std::ptr::null_mut();
        let mut cursor_len = 0usize;
        assert_eq!(
            unsafe {
                mesh_chat_device_relay_cursor_get(
                    bob,
                    mbox.as_ptr(),
                    mbox.len(),
                    &mut cursor_ptr,
                    &mut cursor_len,
                )
            },
            MESH_CHAT_OK
        );
        let cursor_json = unsafe { take_bytes(cursor_ptr, cursor_len) };
        let cursor_val: serde_json::Value = serde_json::from_slice(&cursor_json).unwrap();
        assert_eq!(cursor_val["lastSeq"], 1);

        // Redelivering seq 1 returns alreadyProcessed
        assert_eq!(
            unsafe {
                mesh_chat_group_process_mailbox_frame(
                    bob_grp_ptr,
                    bob,
                    mbox.as_ptr(),
                    mbox.len(),
                    boot_id.as_ptr(),
                    boot_id.len(),
                    2,
                    1,
                    chat_frame.as_ptr(),
                    chat_frame.len(),
                    alice_persona_pk.as_ptr(),
                    1,
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            MESH_CHAT_OK
        );
        let out_json = unsafe { take_bytes(out_ptr, out_len) };
        let v: serde_json::Value = serde_json::from_slice(&out_json).unwrap();
        assert_eq!(v["outcome"], "alreadyProcessed");

        unsafe {
            mesh_chat_group_free(bob_grp_ptr);
            mesh_chat_device_free(bob);
            mesh_chat_device_free(alice);
        }
    }

    #[test]
    fn same_boot_cursor_expiry_preserves_newer_cursor() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("dev.redb");
        let mk = MasterKey([0x44u8; 32]);
        let seed = [0x55u8; 32];
        let mut dev: *mut DeviceHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                mesh_chat_device_open_or_create(
                    path.to_str().unwrap().as_ptr(),
                    path.to_str().unwrap().len(),
                    std::ptr::null(),
                    0,
                    mk.0.as_ptr(),
                    mk.0.len(),
                    seed.as_ptr(),
                    seed.len(),
                    1,
                    &mut dev,
                )
            },
            MESH_CHAT_OK
        );

        let mbox = [0xAAu8; 32];
        let boot1 = [0x11u8; 16];
        let boot2 = [0x22u8; 16];

        // Advance to seq 5 on boot1
        assert_eq!(
            unsafe {
                mesh_chat_device_relay_cursor_advance_expiry(
                    dev,
                    mbox.as_ptr(),
                    mbox.len(),
                    boot1.as_ptr(),
                    boot1.len(),
                    6,
                )
            },
            MESH_CHAT_OK
        );
        // Delayed expiry for same boot1 with oldest_seq=3 (target=2) must NOT rewind seq 5
        assert_eq!(
            unsafe {
                mesh_chat_device_relay_cursor_advance_expiry(
                    dev,
                    mbox.as_ptr(),
                    mbox.len(),
                    boot1.as_ptr(),
                    boot1.len(),
                    3,
                )
            },
            MESH_CHAT_OK
        );
        let mut ptr = std::ptr::null_mut();
        let mut len = 0usize;
        assert_eq!(
            unsafe {
                mesh_chat_device_relay_cursor_get(
                    dev,
                    mbox.as_ptr(),
                    mbox.len(),
                    &mut ptr,
                    &mut len,
                )
            },
            MESH_CHAT_OK
        );
        let v1: serde_json::Value =
            serde_json::from_slice(&unsafe { take_bytes(ptr, len) }).unwrap();
        assert_eq!(v1["lastSeq"], 5);

        // New boot2 with oldest_seq=3 updates cursor to 2
        assert_eq!(
            unsafe {
                mesh_chat_device_relay_cursor_advance_expiry(
                    dev,
                    mbox.as_ptr(),
                    mbox.len(),
                    boot2.as_ptr(),
                    boot2.len(),
                    3,
                )
            },
            MESH_CHAT_OK
        );
        assert_eq!(
            unsafe {
                mesh_chat_device_relay_cursor_get(
                    dev,
                    mbox.as_ptr(),
                    mbox.len(),
                    &mut ptr,
                    &mut len,
                )
            },
            MESH_CHAT_OK
        );
        let v2: serde_json::Value =
            serde_json::from_slice(&unsafe { take_bytes(ptr, len) }).unwrap();
        assert_eq!(v2["lastSeq"], 2);
        assert_eq!(v2["bootIdHex"], encode_hex(&boot2));

        unsafe { mesh_chat_device_free(dev) };
    }
}
