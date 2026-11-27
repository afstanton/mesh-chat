//! Key hierarchy (HKDF-SHA256), HMAC key tags, and per-record ChaCha20Poly1305 AEAD.

use std::fmt;

use cbor2::Value;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::limits::SCHEMA_VERSION;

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
