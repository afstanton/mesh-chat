//! `RecoveryKey` generation/formatting and encrypted `.meshbak` archive export/restore.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::cbor::{from_det_slice, to_det_vec};
use crate::envelope::{AppArtifact, Channel, Envelope};
use crate::limits::{
    MAX_BACKUP_BYTES, MAX_CONTACT_TEXT_BYTES, MAX_CONTACTS, MAX_GROUP_ID_BYTES, MAX_RELAY_HINTS,
};
use crate::qol::QolError;
use crate::qol::contacts::{ContactProfile, validate_relay_hint};
use crate::qol::messaging::{MuteSetting, NotificationPrefs};

/// Current `.meshbak` archive format version (decoupled from vault storage schema version).
pub const BACKUP_SCHEMA_VERSION: u32 = 1;

const BACKUP_MAGIC: &[u8; 8] = b"MESHBAK1";
const BACKUP_HEADER_LEN: usize = 8 + 4;
const BACKUP_NONCE_LEN: usize = 12;
const BACKUP_HKDF_INFO: &[u8] = b"mesh/chat/backup/v1";
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// 256-bit user-held recovery key for encrypting/restoring `.meshbak` archives.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey([u8; 32]);

impl RecoveryKey {
    /// Generate a fresh 256-bit [`RecoveryKey`] from OS randomness.
    pub fn generate() -> Self {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        Self(raw)
    }

    /// Construct a [`RecoveryKey`] from raw 32-byte material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte key material.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Format as a hyphen-grouped, checksummed RFC 4648 Base32 string (`34` bytes -> `55` chars).
    pub fn to_base32_checksummed(&self) -> String {
        let checksum: [u8; 32] = Sha256::digest(self.0).into();
        let mut payload = [0u8; 34];
        payload[..32].copy_from_slice(&self.0);
        payload[32..34].copy_from_slice(&checksum[..2]);
        let mut raw = base32_encode(&payload);
        payload.zeroize();
        let formatted = raw
            .as_bytes()
            .chunks(5)
            .map(|c| std::str::from_utf8(c).expect("ASCII base32"))
            .collect::<Vec<_>>()
            .join("-");
        raw.zeroize();
        formatted
    }

    /// Parse and verify a checksummed Base32 [`RecoveryKey`] (ignoring hyphens and whitespace).
    pub fn from_base32_checksummed(input: &str) -> Result<Self, QolError> {
        let mut cleaned: String = input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let bytes_res = base32_decode(&cleaned);
        cleaned.zeroize();
        let mut bytes = bytes_res?;
        if bytes.len() != 34 {
            bytes.zeroize();
            return Err(QolError::InvalidRecoveryKey(
                "expected 34 decoded bytes (32 key + 2 checksum)".into(),
            ));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes[..32]);
        let expected_sum: [u8; 32] = Sha256::digest(key).into();
        let sum_ok = expected_sum[..2] == bytes[32..34];
        bytes.zeroize();
        if !sum_ok {
            key.zeroize();
            return Err(QolError::InvalidRecoveryKey(
                "recovery key checksum mismatch".into(),
            ));
        }
        Ok(Self(key))
    }

    /// Derive the 256-bit backup AEAD key via `HKDF-SHA256(RecoveryKey, "mesh/chat/backup/v1")`.
    pub fn derive_backup_key(&self) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(None, &self.0);
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(BACKUP_HKDF_INFO, out.as_mut())
            .expect("32-byte HKDF output");
        out
    }
}

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &b in data {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

fn base32_decode(s: &str) -> Result<Vec<u8>, QolError> {
    let mut out = Vec::with_capacity((s.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for b in s.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'2'..=b'7' => b - b'2' + 26,
            _ => {
                return Err(QolError::InvalidRecoveryKey(format!(
                    "invalid Base32 character: {}",
                    b as char
                )));
            }
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    if bits_left > 0 && (buffer & ((1 << bits_left) - 1)) != 0 {
        return Err(QolError::InvalidRecoveryKey(
            "non-canonical Base32 trailing bits".into(),
        ));
    }
    Ok(out)
}

/// Per-group metadata exported inside a `.meshbak` [`BackupArchive`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupGroupMetadata {
    /// Group identifier bytes (`1..=MAX_GROUP_ID_BYTES`).
    #[serde(with = "serde_bytes")]
    pub group_id: Vec<u8>,
    /// Optional human-readable group title (`<= MAX_CONTACT_TEXT_BYTES`).
    pub title: Option<String>,
    /// Validated `https://` / `wss://` relay URLs associated with the group.
    pub relay_hints: Vec<String>,
    /// Notification mute setting for the group.
    pub mute: MuteSetting,
    /// Optional disappearing-message retention TTL in seconds.
    pub retention_secs: Option<u64>,
}

impl BackupGroupMetadata {
    /// Validate group identifier, title, and relay hint bounds/schemes.
    pub fn validate(&self) -> Result<(), QolError> {
        if self.group_id.is_empty() || self.group_id.len() > MAX_GROUP_ID_BYTES {
            return Err(QolError::InvalidBackup(
                "group_id must be 1..=64 bytes".into(),
            ));
        }
        if let Some(ref title) = self.title
            && title.len() > MAX_CONTACT_TEXT_BYTES
        {
            return Err(QolError::InvalidBackup(
                "group title exceeds 512 bytes".into(),
            ));
        }
        if self.relay_hints.len() > MAX_RELAY_HINTS {
            return Err(QolError::InvalidBackup(
                "group relay_hints exceeds MAX_RELAY_HINTS".into(),
            ));
        }
        for hint in &self.relay_hints {
            validate_relay_hint(hint)?;
        }
        Ok(())
    }
}

/// Portable, encrypted `.meshbak` archive payload.
///
/// **MLS safety invariant:** Never stores live MLS secret-tree ratchets or `KeyPackage` private
/// keys. Restored devices rejoin groups as fresh leaves to prevent sender-ratchet nonce reuse.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupArchive {
    /// Archive format version (must equal [`BACKUP_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Export timestamp in Unix seconds.
    pub exported_at: u64,
    /// Optional opt-in persona Ed25519 seed (`None` unless user explicitly exports identity).
    pub persona_seed: Option<[u8; 32]>,
    /// Exported [`ContactProfile`] records.
    pub contacts: Vec<ContactProfile>,
    /// Exported group metadata records.
    pub groups: Vec<BackupGroupMetadata>,
    /// Exported decrypted `Envelope` history records (`Channel::Control` rejected).
    pub messages: Vec<Envelope>,
    /// Exported `AppArtifact` records.
    pub artifacts: Vec<AppArtifact>,
    /// Exported notification and privacy preferences.
    pub notification_prefs: NotificationPrefs,
}

impl fmt::Debug for BackupArchive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupArchive")
            .field("schema_version", &self.schema_version)
            .field("exported_at", &self.exported_at)
            .field(
                "persona_seed",
                &self.persona_seed.as_ref().map(|_| "<redacted>"),
            )
            .field("contacts_len", &self.contacts.len())
            .field("groups_len", &self.groups.len())
            .field("messages_len", &self.messages.len())
            .field("artifacts_len", &self.artifacts.len())
            .finish()
    }
}

impl Drop for BackupArchive {
    fn drop(&mut self) {
        if let Some(ref mut seed) = self.persona_seed {
            seed.zeroize();
        }
        for env in &mut self.messages {
            env.body.zeroize();
        }
        for art in &mut self.artifacts {
            art.payload.zeroize();
        }
    }
}

impl BackupArchive {
    /// Validate archive schema version, contact bounds, group metadata, envelopes, and artifacts.
    pub fn validate(&self) -> Result<(), QolError> {
        if self.schema_version != BACKUP_SCHEMA_VERSION {
            return Err(QolError::InvalidBackup(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        if self.contacts.len() > MAX_CONTACTS {
            return Err(QolError::InvalidBackup(format!(
                "contacts count exceeds {MAX_CONTACTS}"
            )));
        }
        for c in &self.contacts {
            c.validate()?;
        }
        for g in &self.groups {
            g.validate()?;
        }
        for env in &self.messages {
            if env.channel == Channel::Control {
                return Err(QolError::InvalidBackup(
                    "Channel::Control envelopes are not permitted in backups".into(),
                ));
            }
            env.validate()
                .map_err(|e| QolError::InvalidBackup(format!("invalid message envelope: {e}")))?;
        }
        for art in &self.artifacts {
            art.verify_for_group(&art.group_id)
                .map_err(|e| QolError::InvalidBackup(format!("invalid artifact signature: {e}")))?;
        }
        Ok(())
    }
}

/// Encrypt and authenticate `archive` into a `.meshbak` binary blob using `recovery_key`.
pub fn export_backup(
    archive: &BackupArchive,
    recovery_key: &RecoveryKey,
) -> Result<Vec<u8>, QolError> {
    archive.validate()?;
    let pt = Zeroizing::new(to_det_vec(archive)?);
    let total_est = BACKUP_HEADER_LEN + BACKUP_NONCE_LEN + pt.len() + 16;
    if total_est > MAX_BACKUP_BYTES {
        return Err(QolError::BackupTooLarge {
            actual: total_est,
            max: MAX_BACKUP_BYTES,
        });
    }

    let mut header = [0u8; BACKUP_HEADER_LEN];
    header[..8].copy_from_slice(BACKUP_MAGIC);
    header[8..12].copy_from_slice(&archive.schema_version.to_be_bytes());

    let mut nonce_bytes = [0u8; BACKUP_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = recovery_key.derive_backup_key();
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref()).expect("32-byte key");
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: pt.as_slice(),
                aad: &header,
            },
        )
        .map_err(|_| QolError::InvalidBackup("AEAD encryption failed".into()))?;

    let mut out = Vec::with_capacity(BACKUP_HEADER_LEN + BACKUP_NONCE_LEN + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Authenticate, decrypt, and validate a `.meshbak` binary archive using `recovery_key`.
pub fn restore_backup(bytes: &[u8], recovery_key: &RecoveryKey) -> Result<BackupArchive, QolError> {
    if bytes.len() > MAX_BACKUP_BYTES {
        return Err(QolError::BackupTooLarge {
            actual: bytes.len(),
            max: MAX_BACKUP_BYTES,
        });
    }
    if bytes.len() < BACKUP_HEADER_LEN + BACKUP_NONCE_LEN + 16 {
        return Err(QolError::InvalidBackup("archive truncated".into()));
    }
    if &bytes[..8] != BACKUP_MAGIC {
        return Err(QolError::InvalidBackup("invalid .meshbak magic".into()));
    }
    let version = u32::from_be_bytes(bytes[8..12].try_into().expect("4-byte version"));
    if version != BACKUP_SCHEMA_VERSION {
        return Err(QolError::InvalidBackup(format!(
            "unsupported .meshbak version {version}"
        )));
    }

    let header = &bytes[..BACKUP_HEADER_LEN];
    let nonce_bytes = &bytes[BACKUP_HEADER_LEN..BACKUP_HEADER_LEN + BACKUP_NONCE_LEN];
    let ct = &bytes[BACKUP_HEADER_LEN + BACKUP_NONCE_LEN..];

    let key = recovery_key.derive_backup_key();
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref()).expect("32-byte key");
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct,
                    aad: header,
                },
            )
            .map_err(|_| QolError::InvalidBackup("decryption or authentication failed".into()))?,
    );

    let archive: BackupArchive = from_det_slice(&pt, MAX_BACKUP_BYTES)?;
    archive.validate()?;
    Ok(archive)
}
