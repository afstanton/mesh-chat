//! Wire types for relay transport: `ContactCard`, `AuthProof`, `TokenKind`,
//! `PostFrameReq`, WebSocket control messages, KeyPackage trust checks, and `OutboxTracker`.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cbor2::Value;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use openmls::prelude::{
    BasicCredential, CredentialType, MlsMessageBodyIn, MlsMessageIn, ProtocolVersion,
    tls_codec::Deserialize as TlsDeserialize,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::auth::{AuthError, DeviceAuthorization, RevocationRegistry};
use crate::cbor::{CborError, from_det_slice, to_det_vec};
use crate::limits::{
    MAX_AUTH_WIRE_BYTES, MAX_CONTACT_CARD_BYTES, MAX_DISPLAY_HINT_BYTES, MAX_KEY_PACKAGE_BYTES,
    MAX_RELAY_HINTS, MAX_STD_FRAME_BYTES, MAX_WELCOME_FRAME_BYTES, MAX_WS_CONTROL_BYTES,
};

const DOMAIN_MAILBOX: &str = "mesh/chat/mailbox/v1";
const DOMAIN_RELAY_AUTH: &str = "mesh/chat/relay-auth/v1";
const DOMAIN_CONTACT_CARD: &str = "mesh/chat/contact-card/v1";
const INVITE_URI_PREFIX: &str = "mesh://invite/v1/";

/// Errors returned while encoding, decoding, or validating transport protocol messages.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// Deterministic CBOR encoding or decoding failed.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),
    /// Device authorization or revocation check failed.
    #[error("auth error: {0}")]
    Auth(#[from] AuthError),
    /// Domain separation tag or relay origin did not match.
    #[error("invalid domain")]
    InvalidDomain,
    /// Ed25519 public key was invalid or weak.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// Ed25519 signature verification failed.
    #[error("invalid signature")]
    InvalidSignature,
    /// Invite URI prefix or base64url payload was invalid.
    #[error("invalid invite URI")]
    InvalidInviteUri,
    /// Serialized [`ContactCard`] exceeded [`MAX_CONTACT_CARD_BYTES`].
    #[error("ContactCard exceeds {MAX_CONTACT_CARD_BYTES} bytes: {0}")]
    ContactCardTooLarge(usize),
    /// Display hint exceeded [`MAX_DISPLAY_HINT_BYTES`].
    #[error("display_hint exceeds {MAX_DISPLAY_HINT_BYTES} bytes: {0}")]
    DisplayHintTooLong(usize),
    /// Relay hints count was empty or exceeded [`MAX_RELAY_HINTS`].
    #[error("relay_hints count {0} must be 1..={MAX_RELAY_HINTS}")]
    InvalidRelayHints(usize),
    /// A relay hint URL failed scheme or syntax validation.
    #[error("invalid relay hint: {0}")]
    InvalidRelayHint(String),
    /// Signed [`ContactCard`] has expired.
    #[error("expired")]
    Expired,
    /// Claimed MLS `KeyPackage` was malformed, oversized, or did not match the [`ContactCard`].
    #[error("invalid KeyPackage: {0}")]
    InvalidKeyPackage(String),
    /// Frame payload exceeded the per-kind maximum byte ceiling.
    #[error("frame exceeds {max} bytes: {actual}")]
    FrameTooLarge {
        /// Actual frame byte length.
        actual: usize,
        /// Maximum permitted frame byte length.
        max: usize,
    },
}

/// Device-bound mailbox identifier: `SHA-256("mesh/chat/mailbox/v1" || device_pk)`.
pub fn mailbox_id(device_pk: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_MAILBOX.as_bytes());
    h.update(device_pk);
    h.finalize().into()
}

/// Compute `SHA-256(token)` for capability token registration and lookup.
pub fn token_hash(token: &[u8]) -> [u8; 32] {
    Sha256::digest(token).into()
}

/// Encode a byte slice as lowercase hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Decode a 64-character lowercase hexadecimal string into `[u8; 32]`.
pub fn from_hex_32(s: &str) -> Option<[u8; 32]> {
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

/// Signed challenge-response authentication proof bound to a specific relay origin and nonce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthProof {
    /// Domain separation tag (`"mesh/chat/relay-auth/v1"`).
    pub domain: String,
    /// Relay-issued random challenge nonce.
    #[serde(with = "serde_bytes")]
    pub nonce: [u8; 32],
    /// Expected relay HTTP origin (e.g. `"http://127.0.0.1:8080"`).
    pub relay_origin: String,
    /// Authenticating device Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub device_pk: [u8; 32],
    /// Challenge expiration timestamp.
    pub expires_at: u64,
    /// Device Ed25519 signature over all proof fields.
    #[serde(with = "serde_bytes")]
    pub signature: [u8; 64],
}

impl AuthProof {
    fn signing_bytes(
        nonce: &[u8; 32],
        relay_origin: &str,
        device_pk: &[u8; 32],
        expires_at: u64,
    ) -> Vec<u8> {
        let arr = Value::Array(vec![
            Value::Text(DOMAIN_RELAY_AUTH.to_string()),
            Value::Bytes(nonce.to_vec()),
            Value::Text(relay_origin.to_string()),
            Value::Bytes(device_pk.to_vec()),
            Value::Integer(expires_at.into()),
        ]);
        cbor2::to_vec(&arr).expect("canonical CBOR array")
    }

    /// Sign a new [`AuthProof`] for `nonce` and `relay_origin`.
    pub fn sign(
        device_key: &SigningKey,
        nonce: [u8; 32],
        relay_origin: impl Into<String>,
        expires_at: u64,
    ) -> Self {
        let relay_origin = relay_origin.into();
        let device_pk = device_key.verifying_key().to_bytes();
        let msg = Self::signing_bytes(&nonce, &relay_origin, &device_pk, expires_at);
        let sig = device_key.sign(&msg);
        Self {
            domain: DOMAIN_RELAY_AUTH.to_string(),
            nonce,
            relay_origin,
            device_pk,
            expires_at,
            signature: sig.to_bytes(),
        }
    }

    /// Sign a new [`AuthProof`] using an external signer callback for `device_pk`.
    ///
    /// Validates `device_pk` and strictly verifies the returned signature before returning.
    pub fn sign_with_signer(
        device_pk: [u8; 32],
        sign_fn: impl FnOnce(&[u8]) -> Result<[u8; 64], ProtocolError>,
        nonce: [u8; 32],
        relay_origin: impl Into<String>,
        expires_at: u64,
    ) -> Result<Self, ProtocolError> {
        let vk =
            VerifyingKey::from_bytes(&device_pk).map_err(|_| ProtocolError::InvalidPublicKey)?;
        if vk.is_weak() {
            return Err(ProtocolError::InvalidPublicKey);
        }
        let relay_origin = relay_origin.into();
        let msg = Self::signing_bytes(&nonce, &relay_origin, &device_pk, expires_at);
        let signature = sign_fn(&msg)?;
        let sig = Signature::from_bytes(&signature);
        vk.verify_strict(&msg, &sig)
            .map_err(|_| ProtocolError::InvalidSignature)?;
        Ok(Self {
            domain: DOMAIN_RELAY_AUTH.to_string(),
            nonce,
            relay_origin,
            device_pk,
            expires_at,
            signature,
        })
    }

    /// Verify domain tag, `expected_origin`, key validity, and strict Ed25519 signature.
    pub fn verify(&self, expected_origin: &str) -> Result<(), ProtocolError> {
        if self.domain != DOMAIN_RELAY_AUTH || self.relay_origin != expected_origin {
            return Err(ProtocolError::InvalidDomain);
        }
        let vk = VerifyingKey::from_bytes(&self.device_pk)
            .map_err(|_| ProtocolError::InvalidPublicKey)?;
        if vk.is_weak() {
            return Err(ProtocolError::InvalidPublicKey);
        }
        let msg = Self::signing_bytes(
            &self.nonce,
            &self.relay_origin,
            &self.device_pk,
            self.expires_at,
        );
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&msg, &sig)
            .map_err(|_| ProtocolError::InvalidSignature)
    }

    /// Encode this proof to canonical CBOR (`<= MAX_AUTH_WIRE_BYTES`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let bytes = to_det_vec(self)?;
        if bytes.len() > MAX_AUTH_WIRE_BYTES {
            return Err(CborError::TooLarge {
                actual: bytes.len(),
                max: MAX_AUTH_WIRE_BYTES,
            }
            .into());
        }
        Ok(bytes)
    }

    /// Decode an [`AuthProof`] from untrusted canonical CBOR bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        from_det_slice(bytes, MAX_AUTH_WIRE_BYTES).map_err(Into::into)
    }
}

/// Persona-signed contact invite card (`mesh://invite/v1/...`, `<= 768` bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactCard {
    /// Domain separation tag (`"mesh/chat/contact-card/v1"`).
    pub domain: String,
    /// Persona Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub persona_pk: [u8; 32],
    /// Target device Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub device_pk: [u8; 32],
    /// Human-readable display hint (bounded by [`MAX_DISPLAY_HINT_BYTES`]).
    pub display_hint: String,
    /// Ordered list of relay URLs (`1..=MAX_RELAY_HINTS`).
    pub relay_hints: Vec<String>,
    /// Capability knock token for claiming a `KeyPackage`.
    #[serde(with = "serde_bytes")]
    pub knock_token: [u8; 16],
    /// Expiration timestamp of this invite card.
    pub expires_at: u64,
    /// Persona Ed25519 signature over all card fields.
    #[serde(with = "serde_bytes")]
    pub signature: [u8; 64],
}

const MAX_RELAY_HINT_BYTES: usize = 256;

fn validate_relay_hints(hints: &[String]) -> Result<(), ProtocolError> {
    if hints.is_empty() || hints.len() > MAX_RELAY_HINTS {
        return Err(ProtocolError::InvalidRelayHints(hints.len()));
    }
    for hint in hints {
        if hint.is_empty() || hint.len() > MAX_RELAY_HINT_BYTES {
            return Err(ProtocolError::InvalidRelayHint(
                "hint length must be 1..=256 bytes".into(),
            ));
        }
        if !(hint.starts_with("wss://") || hint.starts_with("https://")) {
            return Err(ProtocolError::InvalidRelayHint(
                "relay hint must use https:// or wss://".into(),
            ));
        }
        if hint.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ProtocolError::InvalidRelayHint(
                "relay hint must not contain whitespace or control characters".into(),
            ));
        }
    }
    Ok(())
}

impl ContactCard {
    #[allow(clippy::too_many_arguments)]
    fn signing_bytes(
        persona_pk: &[u8; 32],
        device_pk: &[u8; 32],
        display_hint: &str,
        relay_hints: &[String],
        knock_token: &[u8; 16],
        expires_at: u64,
    ) -> Vec<u8> {
        let hints = relay_hints
            .iter()
            .map(|h| Value::Text(h.clone()))
            .collect::<Vec<_>>();
        let arr = Value::Array(vec![
            Value::Text(DOMAIN_CONTACT_CARD.to_string()),
            Value::Bytes(persona_pk.to_vec()),
            Value::Bytes(device_pk.to_vec()),
            Value::Text(display_hint.to_string()),
            Value::Array(hints),
            Value::Bytes(knock_token.to_vec()),
            Value::Integer(expires_at.into()),
        ]);
        cbor2::to_vec(&arr).expect("canonical CBOR array")
    }

    /// Sign a new [`ContactCard`] with `persona_key` and validate size ceilings.
    pub fn sign(
        persona_key: &SigningKey,
        device_pk: [u8; 32],
        display_hint: impl Into<String>,
        relay_hints: Vec<String>,
        knock_token: [u8; 16],
        expires_at: u64,
    ) -> Result<Self, ProtocolError> {
        let display_hint = display_hint.into();
        if display_hint.len() > MAX_DISPLAY_HINT_BYTES {
            return Err(ProtocolError::DisplayHintTooLong(display_hint.len()));
        }
        validate_relay_hints(&relay_hints)?;
        let persona_pk = persona_key.verifying_key().to_bytes();
        let msg = Self::signing_bytes(
            &persona_pk,
            &device_pk,
            &display_hint,
            &relay_hints,
            &knock_token,
            expires_at,
        );
        let sig = persona_key.sign(&msg);
        let card = Self {
            domain: DOMAIN_CONTACT_CARD.to_string(),
            persona_pk,
            device_pk,
            display_hint,
            relay_hints,
            knock_token,
            expires_at,
            signature: sig.to_bytes(),
        };
        let _ = card.to_bytes()?;
        Ok(card)
    }

    /// Verify domain, field bounds, expiration against `now`, key validity, and strict signature.
    pub fn verify(&self, now: u64) -> Result<(), ProtocolError> {
        if self.domain != DOMAIN_CONTACT_CARD {
            return Err(ProtocolError::InvalidDomain);
        }
        if self.display_hint.len() > MAX_DISPLAY_HINT_BYTES {
            return Err(ProtocolError::DisplayHintTooLong(self.display_hint.len()));
        }
        validate_relay_hints(&self.relay_hints)?;
        if now > self.expires_at {
            return Err(ProtocolError::Expired);
        }
        let vk = VerifyingKey::from_bytes(&self.persona_pk)
            .map_err(|_| ProtocolError::InvalidPublicKey)?;
        if vk.is_weak() {
            return Err(ProtocolError::InvalidPublicKey);
        }
        let dev_vk = VerifyingKey::from_bytes(&self.device_pk)
            .map_err(|_| ProtocolError::InvalidPublicKey)?;
        if dev_vk.is_weak() {
            return Err(ProtocolError::InvalidPublicKey);
        }
        let msg = Self::signing_bytes(
            &self.persona_pk,
            &self.device_pk,
            &self.display_hint,
            &self.relay_hints,
            &self.knock_token,
            self.expires_at,
        );
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&msg, &sig)
            .map_err(|_| ProtocolError::InvalidSignature)
    }

    /// Encode this card to canonical CBOR (`<= MAX_CONTACT_CARD_BYTES`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let bytes = to_det_vec(self)?;
        if bytes.len() > MAX_CONTACT_CARD_BYTES {
            return Err(ProtocolError::ContactCardTooLarge(bytes.len()));
        }
        Ok(bytes)
    }

    /// Decode and verify a [`ContactCard`] from untrusted canonical CBOR bytes.
    pub fn from_bytes(bytes: &[u8], now: u64) -> Result<Self, ProtocolError> {
        let card: Self = from_det_slice(bytes, MAX_CONTACT_CARD_BYTES)?;
        card.verify(now)?;
        Ok(card)
    }

    /// Encode this card as a `mesh://invite/v1/<base64url>` URI.
    pub fn to_invite_uri(&self) -> Result<String, ProtocolError> {
        let bytes = self.to_bytes()?;
        Ok(format!(
            "{INVITE_URI_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(bytes)
        ))
    }

    /// Parse and verify a `mesh://invite/v1/<base64url>` URI against `now`.
    pub fn from_invite_uri(uri: &str, now: u64) -> Result<Self, ProtocolError> {
        let b64 = uri
            .strip_prefix(INVITE_URI_PREFIX)
            .ok_or(ProtocolError::InvalidInviteUri)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| ProtocolError::InvalidInviteUri)?;
        Self::from_bytes(&bytes, now)
    }
}

/// Verify that `card` is valid at `now` and that a relay-claimed `KeyPackage` contains a valid,
/// unrevoked [`DeviceAuthorization`] matching `(card.persona_pk, card.device_pk)`, the expected
/// ciphersuite, an acceptable lifetime covering `now`, and a leaf key matching `card.device_pk`.
///
/// Fails closed if a relay substitutes a stale, revoked, expired, or foreign `KeyPackage`.
pub fn verify_claimed_key_package(
    card: &ContactCard,
    key_package_bytes: &[u8],
    revocations: &RevocationRegistry,
    now: u64,
) -> Result<DeviceAuthorization, ProtocolError> {
    card.verify(now)?;
    if key_package_bytes.len() > MAX_KEY_PACKAGE_BYTES {
        return Err(ProtocolError::InvalidKeyPackage(format!(
            "exceeds {MAX_KEY_PACKAGE_BYTES} bytes: {}",
            key_package_bytes.len()
        )));
    }
    let msg_in = MlsMessageIn::tls_deserialize_exact(key_package_bytes)
        .map_err(|e| ProtocolError::InvalidKeyPackage(e.to_string()))?;
    let MlsMessageBodyIn::KeyPackage(kp_in) = msg_in.extract() else {
        return Err(ProtocolError::InvalidKeyPackage(
            "TLS message is not a KeyPackage".into(),
        ));
    };
    let crypto = OpenMlsRustCrypto::default();
    let kp = kp_in
        .validate(crypto.crypto(), ProtocolVersion::Mls10)
        .map_err(|e| ProtocolError::InvalidKeyPackage(format!("KeyPackage validation: {e:?}")))?;
    if kp.ciphersuite() != crate::handle::CHAT_CIPHERSUITE {
        return Err(ProtocolError::InvalidKeyPackage(
            "KeyPackage ciphersuite does not match CHAT_CIPHERSUITE".into(),
        ));
    }
    let lt = kp.life_time();
    if !lt.has_acceptable_range() || now < lt.not_before() || now >= lt.not_after() {
        return Err(ProtocolError::InvalidKeyPackage(
            "KeyPackage lifetime invalid or expired".into(),
        ));
    }
    let leaf = kp.leaf_node();
    let cred = leaf.credential();
    if cred.credential_type() != CredentialType::Basic {
        return Err(ProtocolError::InvalidKeyPackage(
            "expected BasicCredential".into(),
        ));
    }
    let basic = BasicCredential::try_from(cred.clone())
        .map_err(|e| ProtocolError::InvalidKeyPackage(format!("BasicCredential: {e:?}")))?;
    let auth = DeviceAuthorization::from_credential_bytes(basic.identity())?;
    revocations.verify_unrevoked(&auth)?;
    if auth.persona_pk != card.persona_pk
        || auth.device_mls_pk != card.device_pk
        || leaf.signature_key().as_slice() != card.device_pk.as_slice()
    {
        return Err(ProtocolError::InvalidKeyPackage(
            "KeyPackage credential/leaf key does not match ContactCard".into(),
        ));
    }
    Ok(auth)
}

/// Relay capability token kind registered by a mailbox owner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenKind {
    /// Knock token permitting `KeyPackage` claims and issuing single-use `Welcome` tickets.
    ContactKnock {
        /// Maximum number of `KeyPackage` claims allowed.
        max_claims: u32,
        /// Maximum number of `Welcome` frames allowed.
        max_welcomes: u32,
        /// Token expiration timestamp.
        expires_at: u64,
    },
    /// Group posting capability token authorizing `FrameKind::Standard` posts.
    GroupPost {
        /// Opaque group/channel label hash.
        #[serde(with = "serde_bytes")]
        label_hash: [u8; 32],
        /// Token expiration timestamp.
        expires_at: u64,
    },
}

/// Relay mailbox frame classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FrameKind {
    /// Standard MLS frame (`<= MAX_STD_FRAME_BYTES`).
    Standard,
    /// MLS `Welcome` frame (`<= MAX_WELCOME_FRAME_BYTES`).
    Welcome,
}

/// Storage metadata key under which serialized [`OutboxTracker`] obligations are persisted.
pub const OUTBOX_ROUTES_META_KEY: &[u8] = b"mesh/chat/outbox-routes/v1";

/// Storage metadata key prefix under which per-mailbox [`RelayCursor`] state is persisted.
pub const RELAY_CURSOR_META_PREFIX: &[u8] = b"mesh/chat/relay-cursor/v1/";

/// Build the vault metadata key for storing a mailbox's [`RelayCursor`].
pub fn relay_cursor_meta_key(mailbox_id: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(RELAY_CURSOR_META_PREFIX.len() + 32);
    key.extend_from_slice(RELAY_CURSOR_META_PREFIX);
    key.extend_from_slice(mailbox_id);
    key
}

/// Persisted contiguous relay mailbox cursor (`boot_id`, `last_seq`) committed atomically with
/// inbound MLS frame processing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCursor {
    /// Relay boot identifier for `last_seq`.
    #[serde(with = "serde_bytes")]
    pub boot_id: [u8; 16],
    /// Highest contiguous sequence number durably processed/retired for this mailbox.
    pub last_seq: u64,
}

/// Outbox frame delivery classification for persist-before-send cleanup rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboxFrameClass {
    /// Application `PrivateMessage`: may be deleted from vault outbox on relay `Enqueued`.
    PrivateMessage,
    /// MLS `Commit`: stays `InFlight` until epoch/recipient confirmation; re-dispatched on reset.
    Commit,
    /// MLS `Welcome`: stays `InFlight` until recipient/epoch confirmation; re-dispatched on reset.
    Welcome,
}

/// Delivery state of a persisted outbox frame for a single destination mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboxDeliveryState {
    /// Not yet acknowledged by a relay, or reset for re-dispatch after relay `boot_id`/cursor loss.
    Pending,
    /// Accepted into relay buffer under `(relay_boot_id, relay_seq)`.
    InFlight {
        /// Relay boot identifier that accepted this frame.
        #[serde(with = "serde_bytes")]
        relay_boot_id: [u8; 16],
        /// Sequence number assigned by that relay.
        relay_seq: u64,
    },
    /// Forwarded to a direct P2P peer or group carrier; durable frame retained until confirmed.
    Forwarded {
        /// Frame-scoped P2P delivery identifier.
        #[serde(with = "serde_bytes")]
        delivery_id: [u8; 32],
        /// Unix timestamp (seconds) when forwarding was recorded.
        forwarded_at: u64,
    },
}

/// Single destination mailbox obligation for a persisted outbox frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxDestination {
    /// Target device mailbox identifier.
    #[serde(with = "serde_bytes")]
    pub mailbox_id: [u8; 32],
    /// Capability token or `welcome_ticket` required to post to `mailbox_id`.
    #[serde(with = "serde_bytes")]
    pub capability: Vec<u8>,
    /// Current delivery state for this destination.
    pub state: OutboxDeliveryState,
}

/// Per-frame delivery obligations across one or more destination mailboxes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxObligation {
    /// Durable vault outbox sequence number.
    pub outbox_seq: u64,
    /// Delivery classification of the frame.
    pub frame_class: OutboxFrameClass,
    /// Client-supplied idempotency frame identifier.
    #[serde(with = "serde_bytes")]
    pub frame_id: [u8; 32],
    /// Remaining unsatisfied destinations for this outbox frame.
    pub destinations: Vec<OutboxDestination>,
}

/// A single `Pending` per-destination outbox obligation returned by [`OutboxTracker::pending_destinations`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingOutboxDestination {
    /// Durable vault outbox sequence number.
    pub outbox_seq: u64,
    /// Delivery classification of the frame.
    pub frame_class: OutboxFrameClass,
    /// Client-supplied idempotency frame identifier.
    pub frame_id: [u8; 32],
    /// Target device mailbox identifier.
    pub mailbox_id: [u8; 32],
    /// Capability token or `welcome_ticket` required to post to `mailbox_id`.
    pub capability: Vec<u8>,
}

/// Tracks per-destination outbox delivery state (`Pending` -> `InFlight`) and cursor-expiry recovery.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxTracker {
    obligations: BTreeMap<u64, OutboxObligation>,
}

impl OutboxTracker {
    /// Create an empty [`OutboxTracker`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register per-destination delivery obligations for `outbox_seq` as `Pending`.
    ///
    /// Deduplicates `destinations` by `mailbox_id`, preserving any already-registered state for
    /// existing destinations.
    pub fn register_obligation(
        &mut self,
        outbox_seq: u64,
        frame_class: OutboxFrameClass,
        frame_id: [u8; 32],
        destinations: Vec<([u8; 32], Vec<u8>)>,
    ) {
        let entry = self
            .obligations
            .entry(outbox_seq)
            .or_insert_with(|| OutboxObligation {
                outbox_seq,
                frame_class,
                frame_id,
                destinations: Vec::new(),
            });
        entry.frame_class = frame_class;
        entry.frame_id = frame_id;
        for (mailbox_id, capability) in destinations {
            if let Some(existing) = entry
                .destinations
                .iter_mut()
                .find(|d| d.mailbox_id == mailbox_id)
            {
                existing.capability = capability;
            } else {
                entry.destinations.push(OutboxDestination {
                    mailbox_id,
                    capability,
                    state: OutboxDeliveryState::Pending,
                });
            }
        }
    }

    /// Handle relay `Enqueued` acknowledgement for `(outbox_seq, mailbox_id)`.
    ///
    /// For [`OutboxFrameClass::PrivateMessage`], removes `mailbox_id` from remaining obligations
    /// unless it is currently [`OutboxDeliveryState::Forwarded`] (P2P obligations are preserved
    /// until [`Self::confirm_delivered`], [`Self::confirm_delivered_by_delivery_id`], or
    /// [`Self::expire_forwarded`]).
    /// For [`OutboxFrameClass::Commit`] and [`OutboxFrameClass::Welcome`], transitions `mailbox_id`
    /// to `InFlight { relay_boot_id, relay_seq }`.
    ///
    /// Returns `true` only when every destination for `outbox_seq` is satisfied and the shared
    /// durable vault outbox row may be retired.
    pub fn on_enqueued(
        &mut self,
        outbox_seq: u64,
        mailbox_id: &[u8; 32],
        relay_boot_id: [u8; 16],
        relay_seq: u64,
    ) -> bool {
        let Some(ob) = self.obligations.get_mut(&outbox_seq) else {
            return false;
        };
        match ob.frame_class {
            OutboxFrameClass::PrivateMessage => {
                ob.destinations.retain(|d| {
                    &d.mailbox_id != mailbox_id
                        || matches!(d.state, OutboxDeliveryState::Forwarded { .. })
                });
            }
            OutboxFrameClass::Commit | OutboxFrameClass::Welcome => {
                if let Some(dest) = ob
                    .destinations
                    .iter_mut()
                    .find(|d| &d.mailbox_id == mailbox_id)
                {
                    dest.state = OutboxDeliveryState::InFlight {
                        relay_boot_id,
                        relay_seq,
                    };
                }
            }
        }
        if ob.destinations.is_empty() {
            self.obligations.remove(&outbox_seq);
            true
        } else {
            false
        }
    }

    /// Record that `(outbox_seq, mailbox_id)` was forwarded over P2P under `delivery_id`,
    /// preserving the durable vault outbox row until delivery is confirmed or expires.
    ///
    /// Returns `true` if a matching destination obligation was updated.
    pub fn mark_forwarded(
        &mut self,
        outbox_seq: u64,
        mailbox_id: &[u8; 32],
        delivery_id: [u8; 32],
        forwarded_at: u64,
    ) -> bool {
        let Some(ob) = self.obligations.get_mut(&outbox_seq) else {
            return false;
        };
        let Some(dest) = ob
            .destinations
            .iter_mut()
            .find(|d| &d.mailbox_id == mailbox_id)
        else {
            return false;
        };
        dest.state = OutboxDeliveryState::Forwarded {
            delivery_id,
            forwarded_at,
        };
        true
    }

    /// Confirm P2P delivery for `mailbox_id` matching `delivery_id`, removing that destination
    /// obligation and returning sorted `outbox_seq` values whose obligations are now empty.
    pub fn confirm_delivered_by_delivery_id(
        &mut self,
        delivery_id: &[u8; 32],
        mailbox_id: &[u8; 32],
    ) -> Vec<u64> {
        let mut retired = Vec::new();
        for (&seq, ob) in &mut self.obligations {
            ob.destinations.retain(|d| {
                !(&d.mailbox_id == mailbox_id
                    && matches!(
                        d.state,
                        OutboxDeliveryState::Forwarded { delivery_id: id, .. }
                            if id == *delivery_id
                    ))
            });
            if ob.destinations.is_empty() {
                retired.push(seq);
            }
        }
        for seq in &retired {
            self.obligations.remove(seq);
        }
        retired
    }

    /// Retire `Forwarded` P2P obligations whose `forwarded_at` age is `>= max_age_secs`,
    /// returning sorted `outbox_seq` values whose obligations are now empty.
    pub fn expire_forwarded(&mut self, now: u64, max_age_secs: u64) -> Vec<u64> {
        let mut retired = Vec::new();
        for (&seq, ob) in &mut self.obligations {
            ob.destinations.retain(|d| match d.state {
                OutboxDeliveryState::Forwarded { forwarded_at, .. } => {
                    now.saturating_sub(forwarded_at) < max_age_secs
                }
                _ => true,
            });
            if ob.destinations.is_empty() {
                retired.push(seq);
            }
        }
        for seq in &retired {
            self.obligations.remove(seq);
        }
        retired
    }

    /// Return all currently `Forwarded` destinations as
    /// `(outbox_seq, mailbox_id, delivery_id, forwarded_at)`.
    pub fn forwarded_destinations(&self) -> Vec<(u64, [u8; 32], [u8; 32], u64)> {
        let mut out = Vec::new();
        for (&seq, ob) in &self.obligations {
            for dest in &ob.destinations {
                if let OutboxDeliveryState::Forwarded {
                    delivery_id,
                    forwarded_at,
                } = dest.state
                {
                    out.push((seq, dest.mailbox_id, delivery_id, forwarded_at));
                }
            }
        }
        out
    }

    /// Confirm delivery of `(outbox_seq, mailbox_id)` and remove that destination obligation.
    ///
    /// Returns `true` only when every destination for `outbox_seq` has been confirmed and the
    /// shared durable vault outbox row may be retired.
    pub fn confirm_delivered(&mut self, outbox_seq: u64, mailbox_id: &[u8; 32]) -> bool {
        let Some(ob) = self.obligations.get_mut(&outbox_seq) else {
            return false;
        };
        ob.destinations.retain(|d| &d.mailbox_id != mailbox_id);
        if ob.destinations.is_empty() {
            self.obligations.remove(&outbox_seq);
            true
        } else {
            false
        }
    }

    /// Handle a relay `CursorExpired` (or relay restart) event for `mailbox_id`.
    ///
    /// Transitions any `InFlight` `Commit` or `Welcome` destination matching `mailbox_id` back to
    /// `Pending` if `relay_boot_id != new_boot_id || relay_seq < oldest_seq`. Entries on the same
    /// relay boot at or above `oldest_seq` remain `InFlight`.
    ///
    /// Returns the sorted list of affected `outbox_seq` values.
    pub fn on_cursor_expired(
        &mut self,
        mailbox_id: &[u8; 32],
        new_boot_id: [u8; 16],
        oldest_seq: u64,
    ) -> Vec<u64> {
        let mut out = Vec::new();
        for (&seq, ob) in &mut self.obligations {
            if !matches!(
                ob.frame_class,
                OutboxFrameClass::Commit | OutboxFrameClass::Welcome
            ) {
                continue;
            }
            let mut affected = false;
            for dest in &mut ob.destinations {
                if &dest.mailbox_id != mailbox_id {
                    continue;
                }
                match dest.state {
                    OutboxDeliveryState::InFlight {
                        relay_boot_id,
                        relay_seq,
                    } if relay_boot_id != new_boot_id || relay_seq < oldest_seq => {
                        dest.state = OutboxDeliveryState::Pending;
                        affected = true;
                    }
                    OutboxDeliveryState::Pending => {
                        affected = true;
                    }
                    OutboxDeliveryState::InFlight { .. }
                    | OutboxDeliveryState::Forwarded { .. } => {}
                }
            }
            if affected {
                out.push(seq);
            }
        }
        out
    }

    /// Return all `Pending` per-destination obligations.
    pub fn pending_destinations(&self) -> Vec<PendingOutboxDestination> {
        let mut out = Vec::new();
        for (&seq, ob) in &self.obligations {
            for dest in &ob.destinations {
                if matches!(dest.state, OutboxDeliveryState::Pending) {
                    out.push(PendingOutboxDestination {
                        outbox_seq: seq,
                        frame_class: ob.frame_class,
                        frame_id: ob.frame_id,
                        mailbox_id: dest.mailbox_id,
                        capability: dest.capability.clone(),
                    });
                }
            }
        }
        out
    }

    /// Query the current [`OutboxDeliveryState`] for `(outbox_seq, mailbox_id)`.
    pub fn state_of(&self, outbox_seq: u64, mailbox_id: &[u8; 32]) -> Option<OutboxDeliveryState> {
        self.obligations.get(&outbox_seq).and_then(|ob| {
            ob.destinations
                .iter()
                .find(|d| &d.mailbox_id == mailbox_id)
                .map(|d| d.state)
        })
    }

    /// Borrow the full [`OutboxObligation`] for `outbox_seq`, if any.
    pub fn obligation(&self, outbox_seq: u64) -> Option<&OutboxObligation> {
        self.obligations.get(&outbox_seq)
    }

    /// Number of outbox sequences with remaining unsatisfied obligations.
    pub fn len(&self) -> usize {
        self.obligations.len()
    }

    /// Return `true` if no outbox obligations remain.
    pub fn is_empty(&self) -> bool {
        self.obligations.is_empty()
    }
}

/// Relay HTTP challenge response (`POST /auth/challenge`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChallengeResponse {
    /// Random 32-byte challenge nonce.
    #[serde(with = "serde_bytes")]
    pub nonce: [u8; 32],
    /// Challenge expiration timestamp.
    pub expires_at: u64,
}

/// Request body for `POST /tokens/register`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterTokenReq {
    /// `SHA-256` hash of the capability token.
    #[serde(with = "serde_bytes")]
    pub token_hash: [u8; 32],
    /// Token policy kind and limits.
    pub kind: TokenKind,
}

/// Request body for `POST /tokens/revoke`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevokeTokenReq {
    /// `SHA-256` hash of the capability token to revoke.
    #[serde(with = "serde_bytes")]
    pub token_hash: [u8; 32],
}

/// Request body for `PUT /keypackages`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadKeyPackagesReq {
    /// Serialized MLS `KeyPackage`s to park on the relay.
    pub packages: Vec<serde_bytes::ByteBuf>,
}

/// Request body for `POST /keypackages/claim`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClaimKeyPackageReq {
    /// Target device mailbox identifier.
    #[serde(with = "serde_bytes")]
    pub mailbox_id: [u8; 32],
    /// Knock capability token from the recipient's [`ContactCard`].
    #[serde(with = "serde_bytes")]
    pub knock_token: Vec<u8>,
}

/// Response body from `POST /keypackages/claim`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClaimKeyPackageResp {
    /// Claimed serialized MLS `KeyPackage`.
    #[serde(with = "serde_bytes")]
    pub key_package: Vec<u8>,
    /// Single-use ticket authorizing a subsequent `FrameKind::Welcome` post.
    #[serde(with = "serde_bytes")]
    pub welcome_ticket: [u8; 32],
    /// Expiration timestamp of `welcome_ticket`.
    pub expires_at: u64,
}

/// Canonical CBOR request body for `POST /mailboxes/{id}/frames`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PostFrameReq {
    /// Client-supplied idempotency frame identifier.
    #[serde(with = "serde_bytes")]
    pub frame_id: [u8; 32],
    /// Frame classification (`Standard` or `Welcome`).
    pub kind: FrameKind,
    /// Capability token or `welcome_ticket`.
    #[serde(with = "serde_bytes")]
    pub capability: Vec<u8>,
    /// Opaque MLS wire frame bytes.
    #[serde(with = "serde_bytes")]
    pub frame_bytes: Vec<u8>,
}

impl PostFrameReq {
    /// Encode this frame post request to canonical CBOR.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let bytes = to_det_vec(self)?;
        let max = MAX_WELCOME_FRAME_BYTES + 4_096;
        if bytes.len() > max {
            return Err(CborError::TooLarge {
                actual: bytes.len(),
                max,
            }
            .into());
        }
        Ok(bytes)
    }

    /// Decode a [`PostFrameReq`] from untrusted canonical CBOR bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        from_det_slice(bytes, MAX_WELCOME_FRAME_BYTES + 4_096).map_err(Into::into)
    }
}

/// Response body returned when a frame is accepted into a relay mailbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnqueuedResp {
    /// Assigned mailbox sequence number.
    pub seq: u64,
    /// Relay boot identifier.
    #[serde(with = "serde_bytes")]
    pub boot_id: [u8; 16],
    /// `true` if `frame_id` was already present and deduplicated.
    pub deduped: bool,
}

/// Client-to-relay WebSocket binary canonical CBOR control message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WsClientMsg {
    /// Authenticate the WebSocket session using a signed challenge proof.
    Auth(AuthProof),
    /// Subscribe to mailbox frames strictly after `since_seq`.
    Subscribe {
        /// Last contiguous sequence processed by the client.
        since_seq: u64,
        /// Previously observed relay `boot_id`, if any.
        client_boot_id: Option<[u8; 16]>,
    },
    /// Acknowledge contiguous delivery up to `up_to_seq`.
    Ack {
        /// Highest contiguous sequence received and persisted by the client.
        up_to_seq: u64,
    },
}

impl WsClientMsg {
    /// Encode to canonical CBOR (`<= MAX_WS_CONTROL_BYTES`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let bytes = to_det_vec(self)?;
        if bytes.len() > MAX_WS_CONTROL_BYTES {
            return Err(CborError::TooLarge {
                actual: bytes.len(),
                max: MAX_WS_CONTROL_BYTES,
            }
            .into());
        }
        Ok(bytes)
    }

    /// Decode from untrusted canonical CBOR (`<= MAX_WS_CONTROL_BYTES`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        from_det_slice(bytes, MAX_WS_CONTROL_BYTES).map_err(Into::into)
    }
}

/// Relay-to-client WebSocket binary canonical CBOR message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WsServerMsg {
    /// Initial authentication challenge sent upon WebSocket upgrade.
    Challenge {
        /// Random challenge nonce.
        #[serde(with = "serde_bytes")]
        nonce: [u8; 32],
        /// Challenge expiration timestamp.
        expires_at: u64,
        /// Current relay boot identifier.
        #[serde(with = "serde_bytes")]
        boot_id: [u8; 16],
    },
    /// Authentication succeeded for `mailbox_id`.
    Authenticated {
        /// Authenticated device mailbox identifier.
        #[serde(with = "serde_bytes")]
        mailbox_id: [u8; 32],
    },
    /// Subscription active without cursor loss.
    Subscribed {
        /// Current relay boot identifier.
        #[serde(with = "serde_bytes")]
        boot_id: [u8; 16],
        /// Latest sequence number currently buffered in the mailbox.
        latest_seq: u64,
    },
    /// Client cursor was invalidated due to relay restart (`boot_id` change) or TTL expiry.
    CursorExpired {
        /// Current relay boot identifier.
        #[serde(with = "serde_bytes")]
        boot_id: [u8; 16],
        /// Oldest sequence number still retained in the mailbox.
        oldest_seq: u64,
        /// Latest sequence number currently buffered in the mailbox.
        latest_seq: u64,
    },
    /// Buffered or live mailbox frame.
    Frame {
        /// Mailbox sequence number.
        seq: u64,
        /// Client-supplied frame identifier.
        #[serde(with = "serde_bytes")]
        frame_id: [u8; 32],
        /// Frame classification.
        kind: FrameKind,
        /// Opaque MLS wire frame bytes.
        #[serde(with = "serde_bytes")]
        frame_bytes: Vec<u8>,
    },
    /// Acknowledgement confirmed up to `up_to_seq`.
    Acked {
        /// Confirmed sequence watermark.
        up_to_seq: u64,
    },
    /// Protocol or policy error code.
    Error {
        /// Machine-readable error code (e.g. `"AckBeyondSentFrontier"` or `"SlowConsumer"`).
        code: String,
    },
}

impl WsServerMsg {
    /// Encode to canonical CBOR.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        to_det_vec(self).map_err(Into::into)
    }

    /// Decode from untrusted canonical CBOR, enforcing per-kind frame size ceilings.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let msg: Self = from_det_slice(bytes, MAX_WELCOME_FRAME_BYTES + 4_096)?;
        if let Self::Frame {
            kind, frame_bytes, ..
        } = &msg
        {
            let max = match kind {
                FrameKind::Standard => MAX_STD_FRAME_BYTES,
                FrameKind::Welcome => MAX_WELCOME_FRAME_BYTES,
            };
            if frame_bytes.len() > max {
                return Err(ProtocolError::FrameTooLarge {
                    actual: frame_bytes.len(),
                    max,
                });
            }
        }
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_hex_32_rejects_signs_uppercase_and_multibyte_utf8() {
        let valid = "0123456789abcdef".repeat(4);
        assert!(from_hex_32(&valid).is_some());

        let plus = format!("+1{}", "0".repeat(62));
        assert_eq!(from_hex_32(&plus), None);

        let multibyte = format!("0é{}", "0".repeat(61));
        assert_eq!(from_hex_32(&multibyte), None);

        let uppercase = "0123456789ABCDEF".repeat(4);
        assert_eq!(from_hex_32(&uppercase), None);

        assert_eq!(from_hex_32("00"), None);
    }

    #[test]
    fn ws_server_msg_enforces_per_kind_frame_limits() {
        let oversized_std = WsServerMsg::Frame {
            seq: 1,
            frame_id: [1u8; 32],
            kind: FrameKind::Standard,
            frame_bytes: vec![0xAAu8; MAX_STD_FRAME_BYTES + 1],
        };
        let encoded = oversized_std.to_bytes().unwrap();
        assert!(matches!(
            WsServerMsg::from_bytes(&encoded),
            Err(ProtocolError::FrameTooLarge { .. })
        ));

        let valid_welcome = WsServerMsg::Frame {
            seq: 2,
            frame_id: [2u8; 32],
            kind: FrameKind::Welcome,
            frame_bytes: vec![0xBBu8; MAX_STD_FRAME_BYTES + 1],
        };
        let encoded_w = valid_welcome.to_bytes().unwrap();
        assert!(WsServerMsg::from_bytes(&encoded_w).is_ok());
    }

    #[test]
    fn contact_card_uri_and_multi_destination_outbox_tracker_work() {
        let persona = SigningKey::from_bytes(&[0x11u8; 32]);
        let dev_pk = SigningKey::from_bytes(&[0x22u8; 32])
            .verifying_key()
            .to_bytes();
        let card = ContactCard::sign(
            &persona,
            dev_pk,
            "Alice",
            vec!["wss://relay.example.invalid/ws".to_string()],
            [0xAAu8; 16],
            2_000_000_000,
        )
        .unwrap();
        let uri = card.to_invite_uri().unwrap();
        assert_eq!(
            ContactCard::from_invite_uri(&uri, 1_700_000_000).unwrap(),
            card
        );

        let mbox_a = [0xA1u8; 32];
        let mbox_b = [0xB2u8; 32];
        let mut tracker = OutboxTracker::new();
        tracker.register_obligation(
            1,
            OutboxFrameClass::PrivateMessage,
            [1u8; 32],
            vec![(mbox_a, vec![1]), (mbox_b, vec![2])],
        );
        // Only one destination enqueued -> must NOT retire shared outbox row yet.
        assert!(!tracker.on_enqueued(1, &mbox_a, [1u8; 16], 10));
        assert!(tracker.on_enqueued(1, &mbox_b, [1u8; 16], 11));
        assert!(tracker.obligation(1).is_none());

        // Same-boot CursorExpired re-queues relay_seq < oldest_seq while leaving >= oldest_seq InFlight.
        tracker.register_obligation(
            2,
            OutboxFrameClass::Commit,
            [2u8; 32],
            vec![(mbox_a, vec![3])],
        );
        tracker.register_obligation(
            3,
            OutboxFrameClass::Commit,
            [3u8; 32],
            vec![(mbox_a, vec![3])],
        );
        assert!(!tracker.on_enqueued(2, &mbox_a, [9u8; 16], 1));
        assert!(!tracker.on_enqueued(3, &mbox_a, [9u8; 16], 2));
        assert_eq!(tracker.on_cursor_expired(&mbox_a, [9u8; 16], 2), vec![2]);
        assert_eq!(
            tracker.state_of(2, &mbox_a),
            Some(OutboxDeliveryState::Pending)
        );
        assert_eq!(
            tracker.state_of(3, &mbox_a),
            Some(OutboxDeliveryState::InFlight {
                relay_boot_id: [9u8; 16],
                relay_seq: 2
            })
        );
        assert!(tracker.confirm_delivered(2, &mbox_a));
        assert!(tracker.confirm_delivered(3, &mbox_a));
        assert!(tracker.is_empty());
    }
}
