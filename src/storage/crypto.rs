//! Key hierarchy (HKDF-SHA256), HMAC key tags, and per-record ChaCha20Poly1305 AEAD.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use cbor2::Value;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::limits::SCHEMA_VERSION;
use crate::storage::vault::StorageError;

const DOMAIN_CANARY: &str = "mesh/chat/storage/canary/v1";
const DOMAIN_COMMIT_SEQ: &str = "mesh/chat/storage/commit-seq/v1";
const DOMAIN_OUTBOX_SEQ: &str = "mesh/chat/storage/outbox-seq/v1";
const DOMAIN_RECORD: &str = "mesh/chat/storage/rec/v1";
const INFO_HEADER: &[u8] = b"mesh/chat/storage/header/v1";
const INFO_KEY_HASH: &[u8] = b"mesh/chat/storage/key-hash/v1";
const INFO_MLS: &[u8] = b"mesh/chat/storage/mls/v1";
const INFO_APP: &[u8] = b"mesh/chat/storage/app/v1";
const INFO_BAO: &[u8] = b"mesh/chat/storage/bao/v1";

/// Byte length of a ChaCha20Poly1305 nonce.
pub const NONCE_LEN: usize = 12;

/// Byte length of a ChaCha20Poly1305 authentication tag.
pub const TAG_LEN: usize = 16;

/// Uniform 32-byte master key supplied by the host (zeroized on drop, redacted in `Debug`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey(pub [u8; 32]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Domain-separated subkeys derived via HKDF-SHA256 from [`MasterKey`] and `db_salt`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultKeys {
    /// Subkey for encrypting vault header metadata (canary, commit sequence).
    pub k_header: [u8; 32],
    /// Subkey for HMAC-SHA256 key tags.
    pub k_key_hash: [u8; 32],
    /// Subkey for MLS state records.
    pub k_mls: [u8; 32],
    /// Subkey for application metadata, messages, checkpoints, snapshots, and outbox.
    pub k_app: [u8; 32],
    /// Subkey for Bao parent hash records.
    pub k_bao: [u8; 32],
}

impl VaultKeys {
    /// Derive all domain-separated vault subkeys from `master` and `db_salt`.
    pub fn derive(master: &MasterKey, db_salt: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(db_salt), &master.0);
        let mut k_header = [0u8; 32];
        let mut k_key_hash = [0u8; 32];
        let mut k_mls = [0u8; 32];
        let mut k_app = [0u8; 32];
        let mut k_bao = [0u8; 32];
        hk.expand(INFO_HEADER, &mut k_header)
            .expect("32-byte HKDF expand");
        hk.expand(INFO_KEY_HASH, &mut k_key_hash)
            .expect("32-byte HKDF expand");
        hk.expand(INFO_MLS, &mut k_mls)
            .expect("32-byte HKDF expand");
        hk.expand(INFO_APP, &mut k_app)
            .expect("32-byte HKDF expand");
        hk.expand(INFO_BAO, &mut k_bao)
            .expect("32-byte HKDF expand");
        Self {
            k_header,
            k_key_hash,
            k_mls,
            k_app,
            k_bao,
        }
    }
}

/// Compute a 32-byte HMAC-SHA256 key tag so raw keys never appear in plaintext on disk.
pub fn hmac_key_tag(k_key_hash: &[u8; 32], raw_key: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(k_key_hash).expect("HMAC key");
    mac.update(raw_key);
    mac.finalize().into_bytes().into()
}

/// Build associated data for the vault header canary record.
pub fn canary_aad(db_salt: &[u8; 32]) -> Vec<u8> {
    let arr = Value::Array(vec![
        Value::Text(DOMAIN_CANARY.to_string()),
        Value::Integer(SCHEMA_VERSION.into()),
        Value::Bytes(db_salt.to_vec()),
    ]);
    cbor2::to_vec(&arr).expect("canonical CBOR array")
}

/// Build associated data for the vault header commit-sequence record.
pub fn commit_seq_aad(db_salt: &[u8; 32]) -> Vec<u8> {
    let arr = Value::Array(vec![
        Value::Text(DOMAIN_COMMIT_SEQ.to_string()),
        Value::Integer(SCHEMA_VERSION.into()),
        Value::Bytes(db_salt.to_vec()),
    ]);
    cbor2::to_vec(&arr).expect("canonical CBOR array")
}

/// Build associated data for the vault header outbox high-water sequence record.
pub fn outbox_seq_aad(db_salt: &[u8; 32]) -> Vec<u8> {
    let arr = Value::Array(vec![
        Value::Text(DOMAIN_OUTBOX_SEQ.to_string()),
        Value::Integer(SCHEMA_VERSION.into()),
        Value::Bytes(db_salt.to_vec()),
    ]);
    cbor2::to_vec(&arr).expect("canonical CBOR array")
}

/// Build associated data binding a record to its `db_salt`, `table_id`, and `raw_key`.
pub fn record_aad(db_salt: &[u8; 32], table_id: u8, raw_key: &[u8]) -> Vec<u8> {
    let arr = Value::Array(vec![
        Value::Text(DOMAIN_RECORD.to_string()),
        Value::Integer(SCHEMA_VERSION.into()),
        Value::Bytes(db_salt.to_vec()),
        Value::Integer(table_id.into()),
        Value::Bytes(raw_key.to_vec()),
    ]);
    cbor2::to_vec(&arr).expect("canonical CBOR array")
}

/// AEAD encryption or authentication failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadError;

/// Encrypt `plaintext` as `nonce (12 B) || ciphertext || tag (16 B)` with a fresh OS nonce.
pub fn encrypt_aead(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, AeadError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = ChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AeadError)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt `nonce (12 B) || ciphertext || tag (16 B)` with `aad`.
pub fn decrypt_aead(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, AeadError> {
    if blob.len() < NONCE_LEN + TAG_LEN {
        return Err(AeadError);
    }
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ct, aad })
        .map_err(|_| AeadError)
}

/// Format version byte for Argon2id-wrapped [`MasterKey`] blobs.
pub const WRAPPED_KEY_VERSION: u8 = 1;

/// Minimum passphrase length (in bytes) required for [`wrap_master_key`].
pub const MIN_PASSPHRASE_LEN: usize = 12;

/// Maximum passphrase length (in bytes) accepted by [`wrap_master_key`] / [`unwrap_master_key`].
pub const MAX_PASSPHRASE_LEN: usize = 1024;

/// Exact byte length of a wrapped [`MasterKey`] blob (`41`-byte header + `32`-byte key + `16`-byte tag).
pub const WRAPPED_MASTER_KEY_BYTES: usize = 89;

const WRAPPED_HEADER_LEN: usize = 1 + 4 + 4 + 4 + 16 + NONCE_LEN;

/// Tunable Argon2id cost parameters for [`wrap_master_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (`8_192..=524_288`, default `65_536` = 64 MiB).
    pub m_cost_kib: u32,
    /// Time cost / iterations (`1..=16`, default `3`).
    pub t_cost: u32,
    /// Parallelism lanes (`1..=8`, default `1`).
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl Argon2Params {
    /// Validate that parameters fall within defensive resource bounds.
    pub fn validate(&self) -> Result<(), StorageError> {
        if !(8_192..=524_288).contains(&self.m_cost_kib) {
            return Err(StorageError::InvalidKeyWrap(format!(
                "m_cost_kib {} must be in 8192..=524288",
                self.m_cost_kib
            )));
        }
        if !(1..=16).contains(&self.t_cost) {
            return Err(StorageError::InvalidKeyWrap(format!(
                "t_cost {} must be in 1..=16",
                self.t_cost
            )));
        }
        if !(1..=8).contains(&self.p_cost) {
            return Err(StorageError::InvalidKeyWrap(format!(
                "p_cost {} must be in 1..=8",
                self.p_cost
            )));
        }
        Ok(())
    }
}

fn derive_wrapping_key(
    passphrase: &str,
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<Zeroizing<[u8; 32]>, StorageError> {
    params.validate()?;
    if passphrase.len() < MIN_PASSPHRASE_LEN {
        return Err(StorageError::InvalidKeyWrap(format!(
            "passphrase must be at least {MIN_PASSPHRASE_LEN} bytes"
        )));
    }
    if passphrase.len() > MAX_PASSPHRASE_LEN {
        return Err(StorageError::InvalidKeyWrap(format!(
            "passphrase exceeds {MAX_PASSPHRASE_LEN} bytes"
        )));
    }
    let a2_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| StorageError::InvalidKeyWrap(format!("argon2 params: {e}")))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, a2_params);
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| StorageError::InvalidKeyWrap(format!("argon2 kdf: {e}")))?;
    Ok(out)
}

/// Derive a 32-byte wrapping key from `passphrase` using Argon2id and encrypt `master_key`
/// with ChaCha20Poly1305 (binding the versioned KDF header as AAD).
pub fn wrap_master_key(
    master_key: &MasterKey,
    passphrase: &str,
    params: Argon2Params,
) -> Result<Vec<u8>, StorageError> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_wrapping_key(passphrase, &salt, params)?;
    let mut out = Vec::with_capacity(WRAPPED_MASTER_KEY_BYTES);
    out.push(WRAPPED_KEY_VERSION);
    out.extend_from_slice(&params.m_cost_kib.to_be_bytes());
    out.extend_from_slice(&params.t_cost.to_be_bytes());
    out.extend_from_slice(&params.p_cost.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);

    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &master_key.0,
                aad: &out,
            },
        )
        .map_err(|_| StorageError::AuthFailed)?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Unwrap an Argon2id + ChaCha20Poly1305 wrapped [`MasterKey`] blob using `passphrase`.
pub fn unwrap_master_key(wrapped: &[u8], passphrase: &str) -> Result<MasterKey, StorageError> {
    if wrapped.len() != WRAPPED_MASTER_KEY_BYTES {
        return Err(StorageError::InvalidKeyWrap(format!(
            "wrapped key length {} != {WRAPPED_MASTER_KEY_BYTES}",
            wrapped.len()
        )));
    }
    if wrapped[0] != WRAPPED_KEY_VERSION {
        return Err(StorageError::InvalidKeyWrap(format!(
            "unsupported wrapped key version {}",
            wrapped[0]
        )));
    }
    let m_cost_kib = u32::from_be_bytes(wrapped[1..5].try_into().expect("4 bytes"));
    let t_cost = u32::from_be_bytes(wrapped[5..9].try_into().expect("4 bytes"));
    let p_cost = u32::from_be_bytes(wrapped[9..13].try_into().expect("4 bytes"));
    let salt: [u8; 16] = wrapped[13..29].try_into().expect("16 bytes");
    let nonce_bytes: [u8; NONCE_LEN] = wrapped[29..WRAPPED_HEADER_LEN]
        .try_into()
        .expect("12 bytes");
    let header = &wrapped[..WRAPPED_HEADER_LEN];
    let ct = &wrapped[WRAPPED_HEADER_LEN..];

    let params = Argon2Params {
        m_cost_kib,
        t_cost,
        p_cost,
    };
    let key = derive_wrapping_key(passphrase, &salt, params)?;
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ct,
                    aad: header,
                },
            )
            .map_err(|_| StorageError::AuthFailed)?,
    );
    let arr: [u8; 32] = pt
        .as_slice()
        .try_into()
        .map_err(|_| StorageError::AuthFailed)?;
    Ok(MasterKey(arr))
}
