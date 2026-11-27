//! Rich `ChatContent` variants, `SafetyNumber`, `NotificationPrefs`, `PresenceControl`,
//! unsent drafts, disappearing message pruning, and local encrypted search.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cbor::{from_det_slice, to_det_vec};
use crate::envelope::{Channel, Envelope};
use crate::limits::{
    MAX_CHAT_REACTION_BYTES, MAX_DRAFT_BYTES, MAX_ENVELOPE_BYTES, MAX_GROUP_ID_BYTES,
    MAX_STORAGE_VALUE_BYTES,
};
use crate::qol::QolError;
use crate::storage::EncryptedRedbStorage;

const PREFS_META_KEY: &[u8] = b"mesh/chat/qol/prefs/v1";
const DRAFT_META_PREFIX: &[u8] = b"mesh/chat/qol/draft/v1/";
const DOMAIN_SAFETY_NUMBER: &[u8] = b"mesh/chat/safety-number/v1";
const MAX_PRESENCE_BYTES: usize = 256;

/// Rich structured payload carried inside `Channel::Chat` envelopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatContent {
    /// Standard UTF-8 chat message text.
    Text {
        /// Message body.
        body: String,
    },
    /// Lazy-pulled encrypted blob pointer with optional caption.
    Blob {
        /// Canonical CBOR-encoded `BlobPointer`.
        #[serde(with = "serde_bytes")]
        pointer_cbor: Vec<u8>,
        /// Optional caption text.
        caption: Option<String>,
    },
    /// Threaded reply referencing `target_msg_id`.
    Reply {
        /// Referenced message identifier.
        #[serde(with = "serde_bytes")]
        target_msg_id: [u8; 32],
        /// Reply text body.
        body: String,
    },
    /// Emoji reaction toggle referencing `target_msg_id`.
    Reaction {
        /// Referenced message identifier.
        #[serde(with = "serde_bytes")]
        target_msg_id: [u8; 32],
        /// Emoji token (bounded by [`MAX_CHAT_REACTION_BYTES`]).
        emoji: String,
        /// `true` to add reaction, `false` to remove.
        add: bool,
    },
    /// Message edit referencing `target_msg_id`.
    Edit {
        /// Referenced message identifier.
        #[serde(with = "serde_bytes")]
        target_msg_id: [u8; 32],
        /// Replacement text body.
        new_body: String,
    },
    /// Author-issued deletion tombstone referencing `target_msg_id`.
    Delete {
        /// Referenced message identifier.
        #[serde(with = "serde_bytes")]
        target_msg_id: [u8; 32],
    },
}

impl ChatContent {
    /// Validate field bounds and encode to canonical CBOR.
    pub fn to_bytes(&self) -> Result<Vec<u8>, QolError> {
        if let Self::Reaction { emoji, .. } = self
            && (emoji.is_empty() || emoji.len() > MAX_CHAT_REACTION_BYTES)
        {
            return Err(QolError::InvalidContent(
                "reaction emoji must be 1..=32 bytes".into(),
            ));
        }
        let bytes = to_det_vec(self)?;
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(QolError::InvalidContent(
                "chat content exceeds MAX_ENVELOPE_BYTES".into(),
            ));
        }
        Ok(bytes)
    }

    /// Decode and validate a [`ChatContent`] from untrusted canonical CBOR.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, QolError> {
        let parsed: Self = from_det_slice(bytes, MAX_ENVELOPE_BYTES)?;
        if let Self::Reaction { ref emoji, .. } = parsed
            && (emoji.is_empty() || emoji.len() > MAX_CHAT_REACTION_BYTES)
        {
            return Err(QolError::InvalidContent(
                "reaction emoji must be 1..=32 bytes".into(),
            ));
        }
        Ok(parsed)
    }
}

/// Symmetric out-of-band safety number derived from two persona Ed25519 public keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyNumber {
    numeric: String,
    digest: [u8; 32],
}

impl SafetyNumber {
    /// Compute the deterministic, symmetric 60-digit [`SafetyNumber`] for `(pk_a, pk_b)`.
    pub fn compute(pk_a: &[u8; 32], pk_b: &[u8; 32]) -> Self {
        let (first, second) = if pk_a <= pk_b {
            (pk_a, pk_b)
        } else {
            (pk_b, pk_a)
        };
        let mut h = Sha256::new();
        h.update(DOMAIN_SAFETY_NUMBER);
        h.update(first);
        h.update(second);
        let digest: [u8; 32] = h.finalize().into();

        // Produce 12 5-digit blocks (60 digits total) via iterated SHA-256.
        let mut state = digest;
        let mut blocks = Vec::with_capacity(12);
        for chunk_idx in 0..3u8 {
            let mut step = Sha256::new();
            step.update(state);
            step.update([chunk_idx]);
            state = step.finalize().into();
            for i in 0..4 {
                let slice = &state[i * 8..(i + 1) * 8];
                let val = u64::from_be_bytes(slice.try_into().expect("8 bytes"));
                blocks.push(format!("{:05}", val % 100_000));
            }
        }
        Self {
            numeric: blocks.join(" "),
            digest,
        }
    }

    /// 60-digit human-readable safety number (12 space-separated 5-digit groups).
    pub fn numeric(&self) -> &str {
        &self.numeric
    }

    /// Raw 32-byte digest suitable for compact QR verification payloads.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Return `true` if `other` matches both the numeric and binary digest.
    pub fn verify_match(&self, other: &Self) -> bool {
        self.digest == other.digest && self.numeric == other.numeric
    }
}

/// Per-group notification mute policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MuteSetting {
    /// Deliver all notifications.
    #[default]
    All,
    /// Deliver notifications only for mentions or replies.
    MentionsOnly,
    /// Suppress notifications for this group.
    Muted,
}

/// Persisted notification and ephemeral-presence privacy preferences.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationPrefs {
    /// Global mute override across all groups.
    pub global_mute: bool,
    /// Per-group mute settings keyed by `group_id`.
    pub group_mutes: BTreeMap<Vec<u8>, MuteSetting>,
    /// Opt-in flag controlling outbound read receipts.
    pub send_read_receipts: bool,
    /// Opt-in flag controlling outbound typing indicators.
    pub send_typing_indicators: bool,
}

impl NotificationPrefs {
    /// Load [`NotificationPrefs`] from encrypted `storage` (returning defaults if absent).
    pub fn load(storage: &EncryptedRedbStorage) -> Result<Self, QolError> {
        match storage.get_group_meta(PREFS_META_KEY)? {
            Some(bytes) => Ok(from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?),
            None => Ok(Self::default()),
        }
    }

    /// Persist [`NotificationPrefs`] atomically to encrypted `storage`.
    pub fn save(&self, storage: &EncryptedRedbStorage) -> Result<(), QolError> {
        let encoded = to_det_vec(self)?;
        let tx = storage.begin_tx()?;
        storage.put_group_meta(PREFS_META_KEY, encoded)?;
        tx.commit()?;
        Ok(())
    }

    /// Query the effective [`MuteSetting`] for `group_id`.
    pub fn mute_setting(&self, group_id: &[u8]) -> MuteSetting {
        if self.global_mute {
            return MuteSetting::Muted;
        }
        self.group_mutes
            .get(group_id)
            .copied()
            .unwrap_or(MuteSetting::All)
    }

    /// Return `true` if `group_id` is effectively muted (via `global_mute` or per-group setting).
    pub fn is_group_muted(&self, group_id: &[u8]) -> bool {
        self.mute_setting(group_id) == MuteSetting::Muted
    }
}

/// Ephemeral presence control frame (never persisted to causal history).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresenceControl {
    /// Typing indicator state.
    Typing {
        /// `true` when actively typing, `false` when stopped.
        active: bool,
    },
    /// Read receipt watermark up to `up_to_msg_id`.
    ReadReceipt {
        /// Highest message identifier read by the sender.
        #[serde(with = "serde_bytes")]
        up_to_msg_id: [u8; 32],
    },
}

impl PresenceControl {
    /// Return `true` if sending this presence control is permitted by `prefs`.
    pub fn should_send(&self, prefs: &NotificationPrefs) -> bool {
        match self {
            Self::Typing { .. } => prefs.send_typing_indicators,
            Self::ReadReceipt { .. } => prefs.send_read_receipts,
        }
    }

    /// Encode to canonical CBOR (`<= 256` bytes).
    pub fn to_bytes(&self) -> Result<Vec<u8>, QolError> {
        let bytes = to_det_vec(self)?;
        if bytes.len() > MAX_PRESENCE_BYTES {
            return Err(QolError::InvalidContent(
                "presence control exceeds 256 bytes".into(),
            ));
        }
        Ok(bytes)
    }

    /// Decode from untrusted canonical CBOR (`<= 256` bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, QolError> {
        Ok(from_det_slice(bytes, MAX_PRESENCE_BYTES)?)
    }
}

fn draft_meta_key(group_id: &[u8]) -> Result<Vec<u8>, QolError> {
    if group_id.is_empty() || group_id.len() > MAX_GROUP_ID_BYTES {
        return Err(QolError::InvalidContent(
            "group_id must be 1..=64 bytes".into(),
        ));
    }
    let mut key = Vec::with_capacity(DRAFT_META_PREFIX.len() + group_id.len());
    key.extend_from_slice(DRAFT_META_PREFIX);
    key.extend_from_slice(group_id);
    Ok(key)
}

/// Persist an unsent draft for `group_id` in encrypted `storage` (`<= MAX_DRAFT_BYTES`).
pub fn save_draft(
    storage: &EncryptedRedbStorage,
    group_id: &[u8],
    text: &str,
) -> Result<(), QolError> {
    if text.len() > MAX_DRAFT_BYTES {
        return Err(QolError::InvalidContent(format!(
            "draft exceeds MAX_DRAFT_BYTES ({MAX_DRAFT_BYTES})"
        )));
    }
    let key = draft_meta_key(group_id)?;
    let tx = storage.begin_tx()?;
    storage.put_group_meta(&key, text.as_bytes().to_vec())?;
    tx.commit()?;
    Ok(())
}

/// Load any saved unsent draft for `group_id` from encrypted `storage`.
pub fn load_draft(
    storage: &EncryptedRedbStorage,
    group_id: &[u8],
) -> Result<Option<String>, QolError> {
    let key = draft_meta_key(group_id)?;
    match storage.get_group_meta(&key)? {
        Some(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| QolError::InvalidContent("draft is not valid UTF-8".into())),
        None => Ok(None),
    }
}

/// Delete any saved unsent draft for `group_id` from encrypted `storage`.
pub fn clear_draft(storage: &EncryptedRedbStorage, group_id: &[u8]) -> Result<(), QolError> {
    let key = draft_meta_key(group_id)?;
    let tx = storage.begin_tx()?;
    storage.delete_group_meta(&key)?;
    tx.commit()?;
    Ok(())
}

/// Per-group disappearing-message retention policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Retention TTL in seconds (`None` disables automatic expiration).
    pub retention_secs: Option<u64>,
}

/// Partition `(envelope, received_at_secs)` pairs into `(retained, expired_msg_ids)` at
/// `now_secs` for a disappearing-message `retention_secs` TTL.
pub fn prune_expired_envelopes(
    envelopes: &[(Envelope, u64)],
    now_secs: u64,
    retention_secs: u64,
) -> (Vec<Envelope>, Vec<[u8; 32]>) {
    let mut retained = Vec::new();
    let mut expired = Vec::new();
    for (env, received_at_secs) in envelopes {
        if received_at_secs.saturating_add(retention_secs) <= now_secs {
            expired.push(env.msg_id);
        } else {
            retained.push(env.clone());
        }
    }
    (retained, expired)
}

/// Local case-insensitive substring search over decrypted `Channel::Chat` envelopes.
///
/// Respects author-authenticated [`ChatContent::Delete`] tombstones and applies the latest
/// author-authenticated [`ChatContent::Edit`] replacement text before matching `query`.
pub fn search_messages<'a>(
    envelopes: &'a [Envelope],
    query: &str,
    max_results: usize,
) -> Vec<&'a Envelope> {
    if query.is_empty() || max_results == 0 {
        return Vec::new();
    }
    let needle = query.to_lowercase();
    let authors: BTreeMap<[u8; 32], [u8; 32]> = envelopes
        .iter()
        .map(|e| (e.msg_id, e.author_persona))
        .collect();

    let mut deleted = BTreeSet::new();
    let mut edited_body: BTreeMap<[u8; 32], String> = BTreeMap::new();

    for env in envelopes {
        if env.channel != Channel::Chat {
            continue;
        }
        if let Ok(content) = ChatContent::from_bytes(&env.body) {
            match content {
                ChatContent::Delete { target_msg_id }
                    if authors.get(&target_msg_id) == Some(&env.author_persona) =>
                {
                    deleted.insert(target_msg_id);
                }
                ChatContent::Edit {
                    target_msg_id,
                    new_body,
                } if authors.get(&target_msg_id) == Some(&env.author_persona) => {
                    edited_body.insert(target_msg_id, new_body);
                }
                _ => {}
            }
        }
    }

    let mut matches = Vec::new();
    for env in envelopes {
        if env.channel != Channel::Chat || deleted.contains(&env.msg_id) {
            continue;
        }
        let text: Option<String> = if let Some(edited) = edited_body.get(&env.msg_id) {
            Some(edited.clone())
        } else if let Ok(content) = ChatContent::from_bytes(&env.body) {
            match content {
                ChatContent::Text { body } | ChatContent::Reply { body, .. } => Some(body),
                ChatContent::Blob { caption, .. } => caption,
                ChatContent::Reaction { .. }
                | ChatContent::Edit { .. }
                | ChatContent::Delete { .. } => None,
            }
        } else {
            std::str::from_utf8(&env.body).ok().map(str::to_string)
        };

        if let Some(t) = text
            && t.to_lowercase().contains(&needle)
        {
            matches.push(env);
            if matches.len() >= max_results {
                break;
            }
        }
    }
    matches
}
