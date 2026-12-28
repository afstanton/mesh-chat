//! Application-level P2P wire messages, bounds, and transport-hardening primitives.
//!
//! This module is sans-I/O and transport-agnostic: it defines the canonical
//! versioned CBOR wire protocol (`0x01`–`0x0E`), optional legacy `[tag][JSON]`
//! parity serialization (under `transport-protocol`), and pure-Rust rate
//! limiting, knock-token replay protection, and error sanitization helpers.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::cbor::{CborError, from_det_slice, to_det_vec};

/// Current canonical CBOR P2P wire protocol version.
pub const P2P_WIRE_VERSION: u8 = 1;

/// Maximum serialized P2P wire payload length (`1 MiB`) before decoding untrusted input.
pub const MAX_P2P_WIRE_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Maximum JSON nesting depth accepted by the legacy `[tag][JSON]` decoder.
pub const MAX_P2P_WIRE_JSON_DEPTH: usize = 16;

/// Maximum UTF-8 byte length of a group title in [`P2pWireMessage::Welcome`].
pub const MAX_P2P_WIRE_TITLE_BYTES: usize = 128;

/// Maximum roster or peer-route entries in [`P2pWireMessage::Welcome`].
pub const MAX_P2P_WIRE_ROSTER_ENTRIES: usize = 64;

/// Maximum UTF-8 byte length of an origin or endpoint address string on the P2P wire.
pub const MAX_P2P_WIRE_ORIGIN_BYTES: usize = 256;

/// Maximum UTF-8 byte length of a rejection or error reason string on the P2P wire.
pub const MAX_P2P_WIRE_REASON_BYTES: usize = 256;

/// Maximum byte length of a [`P2pWireMessage::Presence`] CBOR payload.
pub const MAX_P2P_WIRE_PRESENCE_BYTES: usize = 256;

/// Maximum chunk count per [`P2pWireMessage::BlobRangeRequest`] or [`P2pWireMessage::BackfillRangeRequest`].
pub const MAX_P2P_WIRE_RANGE_CHUNKS: u64 = 64;

/// Maximum byte length of a serialized `BackfillRequest` on the P2P wire.
pub const MAX_P2P_WIRE_BACKFILL_REQUEST_BYTES: usize = 2048;

/// Maximum byte length of a serialized `HistoryOffer` on the P2P wire.
pub const MAX_P2P_WIRE_BACKFILL_OFFER_BYTES: usize = 4096;

/// Maximum byte length of a serialized `AuthProof` CBOR payload in [`P2pWireMessage::DeviceRoute`].
pub const MAX_P2P_WIRE_AUTH_PROOF_BYTES: usize = 1024;

/// Maximum distinct peers tracked concurrently by [`PeerRateLimiter`].
pub const MAX_P2P_RATE_LIMIT_PEERS: usize = 1024;

/// Maximum active knock tokens retained by [`KnockTokenRegistry`].
pub const MAX_ISSUED_KNOCK_TOKENS: usize = 64;

/// Maximum UTF-8 byte length of an error string returned by [`sanitize_transport_error`].
pub const MAX_SANITIZED_ERROR_BYTES: usize = 512;

/// Wire tag for [`P2pWireMessage::AuthChallenge`].
pub const TAG_AUTH_CHALLENGE: u8 = 0x01;
/// Wire tag for [`P2pWireMessage::AuthResponse`].
pub const TAG_AUTH_RESPONSE: u8 = 0x02;
/// Wire tag for [`P2pWireMessage::Welcome`].
pub const TAG_WELCOME: u8 = 0x03;
/// Wire tag for [`P2pWireMessage::GroupFrame`].
pub const TAG_GROUP_FRAME: u8 = 0x04;
/// Wire tag for [`P2pWireMessage::AuthReject`].
pub const TAG_AUTH_REJECT: u8 = 0x05;
/// Wire tag for [`P2pWireMessage::Presence`].
pub const TAG_PRESENCE: u8 = 0x06;
/// Wire tag for [`P2pWireMessage::BlobRangeRequest`].
pub const TAG_BLOB_RANGE_REQUEST: u8 = 0x07;
/// Wire tag for [`P2pWireMessage::BlobRangeResponse`].
pub const TAG_BLOB_RANGE_RESPONSE: u8 = 0x08;
/// Wire tag for [`P2pWireMessage::BackfillRequest`].
pub const TAG_BACKFILL_REQUEST: u8 = 0x09;
/// Wire tag for [`P2pWireMessage::BackfillOffer`].
pub const TAG_BACKFILL_OFFER: u8 = 0x0A;
/// Wire tag for [`P2pWireMessage::BackfillRangeRequest`].
pub const TAG_BACKFILL_RANGE_REQUEST: u8 = 0x0B;
/// Wire tag for [`P2pWireMessage::BackfillRangeResponse`].
pub const TAG_BACKFILL_RANGE_RESPONSE: u8 = 0x0C;
/// Wire tag for [`P2pWireMessage::BackfillComplete`].
pub const TAG_BACKFILL_COMPLETE: u8 = 0x0D;
/// Wire tag for [`P2pWireMessage::DeviceRoute`].
pub const TAG_DEVICE_ROUTE: u8 = 0x0E;

/// Errors returned while encoding, decoding, or validating [`P2pWireMessage`]s.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum P2pWireError {
    /// Input payload was empty.
    #[error("empty P2P wire message")]
    Empty,
    /// Payload exceeded [`MAX_P2P_WIRE_PAYLOAD_BYTES`].
    #[error("P2P wire payload ({actual} bytes) exceeds {max} byte ceiling")]
    PayloadTooLarge {
        /// Actual byte length.
        actual: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Wire format version is not supported.
    #[error("unsupported P2P wire version: {0}")]
    UnsupportedVersion(u8),
    /// Unknown legacy wire tag byte.
    #[error("unknown P2P wire tag: 0x{0:02x}")]
    UnknownTag(u8),
    /// Deterministic CBOR encoding or decoding failed.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),
    /// Legacy JSON encoding or decoding failed.
    #[error("JSON error: {0}")]
    Json(String),
    /// Legacy JSON input exceeded [`MAX_P2P_WIRE_JSON_DEPTH`].
    #[error("P2P wire JSON exceeds max nesting depth ({max})")]
    JsonDepthExceeded {
        /// Configured depth ceiling.
        max: usize,
    },
    /// A field violated structural or length bounds.
    #[error("invalid P2P wire field: {0}")]
    InvalidField(String),
}

mod serde_bytes_32 {
    use super::*;

    pub(super) fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let buf: serde_bytes::ByteBuf = serde_bytes::ByteBuf::deserialize(d)?;
        buf.into_vec()
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32-byte value"))
    }
}

mod serde_bytes_16_opt {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        bytes: &Option<[u8; 16]>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => s.serialize_some(&serde_bytes::Bytes::new(b)),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<[u8; 16]>, D::Error> {
        let opt: Option<serde_bytes::ByteBuf> = Option::deserialize(d)?;
        opt.map(|b| {
            b.into_vec()
                .try_into()
                .map_err(|_| serde::de::Error::custom("expected 16-byte value"))
        })
        .transpose()
    }
}

mod serde_bytes_opt {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => s.serialize_some(&serde_bytes::Bytes::new(b)),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let opt: Option<serde_bytes::ByteBuf> = Option::deserialize(d)?;
        Ok(opt.map(serde_bytes::ByteBuf::into_vec))
    }
}

mod serde_vec_bytes_32 {
    use super::*;

    pub(super) fn serialize<S: Serializer>(items: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        let refs: Vec<&serde_bytes::Bytes> = items
            .iter()
            .map(|b| serde_bytes::Bytes::new(b.as_slice()))
            .collect();
        refs.serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        let raw: Vec<serde_bytes::ByteBuf> = Vec::deserialize(d)?;
        raw.into_iter()
            .map(|b| {
                b.into_vec()
                    .try_into()
                    .map_err(|_| serde::de::Error::custom("expected 32-byte entry"))
            })
            .collect()
    }
}

/// Transport route entry shared in [`P2pWireMessage::Welcome`] so newly linked
/// devices can reach existing group participants directly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRouteInfo {
    /// Transport peer identifier (32-byte Ed25519 verifying key).
    #[serde(with = "serde_bytes_32")]
    pub peer_id: [u8; 32],
    /// Reachable transport endpoint address string.
    pub addr: String,
}

impl PeerRouteInfo {
    /// Validate `addr` UTF-8 byte length bounds.
    pub fn validate(&self) -> Result<(), P2pWireError> {
        self.validate_with_string_limit(false)
    }

    #[cfg_attr(not(feature = "transport-protocol"), allow(dead_code))]
    fn validate_with_string_limit(&self, legacy_compat: bool) -> Result<(), P2pWireError> {
        if !str_within_limit(&self.addr, MAX_P2P_WIRE_ORIGIN_BYTES, legacy_compat) {
            return Err(P2pWireError::InvalidField(format!(
                "PeerRouteInfo.addr exceeds {MAX_P2P_WIRE_ORIGIN_BYTES} {}",
                string_limit_unit(legacy_compat)
            )));
        }
        Ok(())
    }
}

/// Application-level P2P wire messages exchanged over `MeshTransport`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum P2pWireMessage {
    /// `0x01`: Mutual endpoint authentication challenge sent before `KeyPackage` exchange.
    AuthChallenge {
        /// Fresh 32-byte random challenge nonce.
        #[serde(with = "serde_bytes_32")]
        nonce: [u8; 32],
        /// Optional origin string (`<= 256` bytes).
        origin: String,
        /// Optional 16-byte knock token for reconnect authorization.
        #[serde(with = "serde_bytes_16_opt")]
        knock_token: Option<[u8; 16]>,
    },
    /// `0x02`: Responder's `AuthProof` + fresh MLS `KeyPackage` (+ optional `ContactCard`).
    AuthResponse {
        /// Canonical CBOR `AuthProof`.
        #[serde(with = "serde_bytes")]
        auth_proof_cbor: Vec<u8>,
        /// TLS-serialized MLS `KeyPackage`.
        #[serde(with = "serde_bytes")]
        key_package_bytes: Vec<u8>,
        /// Optional canonical CBOR `ContactCard`.
        #[serde(with = "serde_bytes_opt")]
        contact_card_cbor: Option<Vec<u8>>,
    },
    /// `0x03`: Inviter's MLS `Welcome` + initial group metadata.
    Welcome {
        /// Group identifier (`1..=64` bytes).
        #[serde(with = "serde_bytes")]
        group_id: Vec<u8>,
        /// Group display title (`<= 128` bytes).
        title: String,
        /// Whether this is a 1:1 direct conversation.
        is_one_to_one: bool,
        /// Certified persona verifying keys (`1..=64` entries).
        #[serde(with = "serde_vec_bytes_32")]
        roster_persona_pks: Vec<[u8; 32]>,
        /// Serialized MLS `Welcome` wire frame.
        #[serde(with = "serde_bytes")]
        welcome_frame: Vec<u8>,
        /// Direct peer routes for existing group members (`<= 64` entries).
        peer_routes: Vec<PeerRouteInfo>,
    },
    /// `0x04`: Encrypted MLS application or commit frame for an existing group.
    GroupFrame {
        /// Group identifier (`1..=64` bytes).
        #[serde(with = "serde_bytes")]
        group_id: Vec<u8>,
        /// Serialized `WireFrame` bytes.
        #[serde(with = "serde_bytes")]
        wire_frame: Vec<u8>,
    },
    /// `0x05`: Explicit rejection sent when mutual endpoint authentication fails.
    AuthReject {
        /// Sanitized human-readable rejection reason (`<= 256` bytes).
        reason: String,
    },
    /// `0x06`: Bounded typing / read-receipt presence frame (`1..=256` bytes CBOR).
    Presence {
        /// Group identifier (`1..=64` bytes).
        #[serde(with = "serde_bytes")]
        group_id: Vec<u8>,
        /// Encoded presence CBOR (`1..=256` bytes).
        #[serde(with = "serde_bytes")]
        presence_cbor: Vec<u8>,
    },
    /// `0x07`: Request for a bounded Bao-verified encrypted blob chunk range.
    BlobRangeRequest {
        /// Caller-assigned request identifier.
        request_id: u64,
        /// Group identifier (`1..=64` bytes).
        #[serde(with = "serde_bytes")]
        group_id: Vec<u8>,
        /// BLAKE3 root hash of the encrypted blob.
        #[serde(with = "serde_bytes_32")]
        blob_hash: [u8; 32],
        /// Starting chunk index.
        start_chunk: u64,
        /// Number of chunks requested (`1..=64`).
        chunk_count: u64,
    },
    /// `0x08`: Response to [`P2pWireMessage::BlobRangeRequest`].
    BlobRangeResponse {
        /// Matching request identifier.
        request_id: u64,
        /// Verified ciphertext range bytes + Bao proof, if successful.
        #[serde(with = "serde_bytes_opt")]
        range_bytes: Option<Vec<u8>>,
        /// Optional error string (`<= 256` bytes).
        error: Option<String>,
    },
    /// `0x09`: Secondary-device (`D2`) signed `BackfillRequest` for a group's history.
    BackfillRequest {
        /// Caller-assigned request identifier.
        request_id: u64,
        /// Group identifier (`1..=64` bytes).
        #[serde(with = "serde_bytes")]
        group_id: Vec<u8>,
        /// Canonical CBOR `BackfillRequest` (`1..=2048` bytes).
        #[serde(with = "serde_bytes")]
        request_bytes: Vec<u8>,
    },
    /// `0x0A`: Primary-device (`D1`) HPKE-sealed `HistoryOffer` or error response.
    BackfillOffer {
        /// Matching request identifier.
        request_id: u64,
        /// Canonical CBOR `HistoryOffer` (`1..=4096` bytes), if successful.
        #[serde(with = "serde_bytes_opt")]
        offer_bytes: Option<Vec<u8>>,
        /// Optional error string (`<= 256` bytes).
        error: Option<String>,
    },
    /// `0x0B`: Request for a bounded Bao-verified backfill archive chunk range.
    BackfillRangeRequest {
        /// Caller-assigned request identifier.
        request_id: u64,
        /// Group identifier (`1..=64` bytes).
        #[serde(with = "serde_bytes")]
        group_id: Vec<u8>,
        /// BLAKE3 root hash of the encrypted backfill archive.
        #[serde(with = "serde_bytes_32")]
        blob_hash: [u8; 32],
        /// Starting chunk index.
        start_chunk: u64,
        /// Number of chunks requested (`1..=64`).
        chunk_count: u64,
    },
    /// `0x0C`: Response to [`P2pWireMessage::BackfillRangeRequest`].
    BackfillRangeResponse {
        /// Matching request identifier.
        request_id: u64,
        /// Verified ciphertext range bytes + Bao proof, if successful.
        #[serde(with = "serde_bytes_opt")]
        range_bytes: Option<Vec<u8>>,
        /// Optional error string (`<= 256` bytes).
        error: Option<String>,
    },
    /// `0x0D`: Completion notification so `D1` can drop the staged backfill offer.
    BackfillComplete {
        /// Group identifier (`1..=64` bytes).
        #[serde(with = "serde_bytes")]
        group_id: Vec<u8>,
        /// BLAKE3 root hash of the completed backfill archive.
        #[serde(with = "serde_bytes_32")]
        blob_hash: [u8; 32],
    },
    /// `0x0E`: Authenticated device transport route announcement for a group member device.
    DeviceRoute {
        /// Group identifier (`1..=64` bytes).
        #[serde(with = "serde_bytes")]
        group_id: Vec<u8>,
        /// Transport peer identifier (32-byte Ed25519 verifying key).
        #[serde(with = "serde_bytes_32")]
        peer_id: [u8; 32],
        /// Reachable transport endpoint address (`<= 256` bytes).
        addr: String,
        /// Canonical CBOR `AuthProof` (`1..=1024` bytes).
        #[serde(with = "serde_bytes")]
        auth_proof_cbor: Vec<u8>,
    },
}

fn str_within_limit(s: &str, max: usize, legacy_utf16: bool) -> bool {
    if legacy_utf16 {
        s.encode_utf16().count() <= max
    } else {
        s.len() <= max
    }
}

fn string_limit_unit(legacy_utf16: bool) -> &'static str {
    if legacy_utf16 {
        "UTF-16 code units"
    } else {
        "bytes"
    }
}

fn check_group_id(group_id: &[u8], context: &str) -> Result<(), P2pWireError> {
    if group_id.is_empty() || group_id.len() > 64 {
        return Err(P2pWireError::InvalidField(format!(
            "{context} group_id must be 1..=64 bytes"
        )));
    }
    Ok(())
}

fn check_opt_error(
    err: &Option<String>,
    context: &str,
    legacy_utf16: bool,
) -> Result<(), P2pWireError> {
    if let Some(msg) = err
        && !str_within_limit(msg, MAX_P2P_WIRE_REASON_BYTES, legacy_utf16)
    {
        return Err(P2pWireError::InvalidField(format!(
            "{context} error exceeds {MAX_P2P_WIRE_REASON_BYTES} {}",
            string_limit_unit(legacy_utf16)
        )));
    }
    Ok(())
}

impl P2pWireMessage {
    /// Return the 1-byte wire tag (`0x01`–`0x0E`) corresponding to this variant.
    pub fn tag(&self) -> u8 {
        match self {
            Self::AuthChallenge { .. } => TAG_AUTH_CHALLENGE,
            Self::AuthResponse { .. } => TAG_AUTH_RESPONSE,
            Self::Welcome { .. } => TAG_WELCOME,
            Self::GroupFrame { .. } => TAG_GROUP_FRAME,
            Self::AuthReject { .. } => TAG_AUTH_REJECT,
            Self::Presence { .. } => TAG_PRESENCE,
            Self::BlobRangeRequest { .. } => TAG_BLOB_RANGE_REQUEST,
            Self::BlobRangeResponse { .. } => TAG_BLOB_RANGE_RESPONSE,
            Self::BackfillRequest { .. } => TAG_BACKFILL_REQUEST,
            Self::BackfillOffer { .. } => TAG_BACKFILL_OFFER,
            Self::BackfillRangeRequest { .. } => TAG_BACKFILL_RANGE_REQUEST,
            Self::BackfillRangeResponse { .. } => TAG_BACKFILL_RANGE_RESPONSE,
            Self::BackfillComplete { .. } => TAG_BACKFILL_COMPLETE,
            Self::DeviceRoute { .. } => TAG_DEVICE_ROUTE,
        }
    }

    /// Validate structural bounds and field ceilings on this message (UTF-8 byte limits).
    pub fn validate(&self) -> Result<(), P2pWireError> {
        self.validate_with_string_limit(false)
    }

    #[cfg_attr(not(feature = "transport-protocol"), allow(dead_code))]
    fn validate_with_string_limit(&self, legacy_compat: bool) -> Result<(), P2pWireError> {
        match self {
            Self::AuthChallenge { origin, .. } => {
                if !str_within_limit(origin, MAX_P2P_WIRE_ORIGIN_BYTES, legacy_compat) {
                    return Err(P2pWireError::InvalidField(format!(
                        "AuthChallenge.origin exceeds {MAX_P2P_WIRE_ORIGIN_BYTES} {}",
                        string_limit_unit(legacy_compat)
                    )));
                }
            }
            Self::AuthResponse {
                auth_proof_cbor,
                key_package_bytes,
                contact_card_cbor,
            } => {
                if auth_proof_cbor.is_empty() {
                    return Err(P2pWireError::InvalidField(
                        "AuthResponse.auth_proof_cbor cannot be empty".into(),
                    ));
                }
                if key_package_bytes.is_empty() {
                    return Err(P2pWireError::InvalidField(
                        "AuthResponse.key_package_bytes cannot be empty".into(),
                    ));
                }
                if !legacy_compat
                    && let Some(card) = contact_card_cbor
                    && card.is_empty()
                {
                    return Err(P2pWireError::InvalidField(
                        "AuthResponse.contact_card_cbor cannot be empty when present".into(),
                    ));
                }
            }
            Self::Welcome {
                group_id,
                title,
                roster_persona_pks,
                welcome_frame,
                peer_routes,
                ..
            } => {
                check_group_id(group_id, "Welcome")?;
                if !str_within_limit(title, MAX_P2P_WIRE_TITLE_BYTES, legacy_compat) {
                    return Err(P2pWireError::InvalidField(format!(
                        "Welcome.title exceeds {MAX_P2P_WIRE_TITLE_BYTES} {}",
                        string_limit_unit(legacy_compat)
                    )));
                }
                if roster_persona_pks.is_empty()
                    || roster_persona_pks.len() > MAX_P2P_WIRE_ROSTER_ENTRIES
                {
                    return Err(P2pWireError::InvalidField(format!(
                        "Welcome.roster_persona_pks must contain 1..={MAX_P2P_WIRE_ROSTER_ENTRIES} entries"
                    )));
                }
                if welcome_frame.is_empty() {
                    return Err(P2pWireError::InvalidField(
                        "Welcome.welcome_frame cannot be empty".into(),
                    ));
                }
                if peer_routes.len() > MAX_P2P_WIRE_ROSTER_ENTRIES {
                    return Err(P2pWireError::InvalidField(format!(
                        "Welcome.peer_routes exceeds {MAX_P2P_WIRE_ROSTER_ENTRIES} entries"
                    )));
                }
                for route in peer_routes {
                    route.validate_with_string_limit(legacy_compat)?;
                }
            }
            Self::GroupFrame {
                group_id,
                wire_frame,
            } => {
                check_group_id(group_id, "GroupFrame")?;
                if wire_frame.is_empty() {
                    return Err(P2pWireError::InvalidField(
                        "GroupFrame.wire_frame cannot be empty".into(),
                    ));
                }
            }
            Self::AuthReject { reason } => {
                if !str_within_limit(reason, MAX_P2P_WIRE_REASON_BYTES, legacy_compat) {
                    return Err(P2pWireError::InvalidField(format!(
                        "AuthReject.reason exceeds {MAX_P2P_WIRE_REASON_BYTES} {}",
                        string_limit_unit(legacy_compat)
                    )));
                }
            }
            Self::Presence {
                group_id,
                presence_cbor,
            } => {
                check_group_id(group_id, "Presence")?;
                if presence_cbor.is_empty() || presence_cbor.len() > MAX_P2P_WIRE_PRESENCE_BYTES {
                    return Err(P2pWireError::InvalidField(format!(
                        "Presence.presence_cbor must be 1..={MAX_P2P_WIRE_PRESENCE_BYTES} bytes"
                    )));
                }
            }
            Self::BlobRangeRequest {
                group_id,
                chunk_count,
                ..
            } => {
                check_group_id(group_id, "BlobRangeRequest")?;
                if *chunk_count == 0 || *chunk_count > MAX_P2P_WIRE_RANGE_CHUNKS {
                    return Err(P2pWireError::InvalidField(format!(
                        "BlobRangeRequest.chunk_count must be 1..={MAX_P2P_WIRE_RANGE_CHUNKS}"
                    )));
                }
            }
            Self::BlobRangeResponse {
                range_bytes, error, ..
            } => {
                if !legacy_compat
                    && let Some(bytes) = range_bytes
                    && bytes.is_empty()
                {
                    return Err(P2pWireError::InvalidField(
                        "BlobRangeResponse.range_bytes cannot be empty when present".into(),
                    ));
                }
                check_opt_error(error, "BlobRangeResponse", legacy_compat)?;
            }
            Self::BackfillRequest {
                group_id,
                request_bytes,
                ..
            } => {
                check_group_id(group_id, "BackfillRequest")?;
                if request_bytes.is_empty()
                    || request_bytes.len() > MAX_P2P_WIRE_BACKFILL_REQUEST_BYTES
                {
                    return Err(P2pWireError::InvalidField(format!(
                        "BackfillRequest.request_bytes must be 1..={MAX_P2P_WIRE_BACKFILL_REQUEST_BYTES} bytes"
                    )));
                }
            }
            Self::BackfillOffer {
                offer_bytes, error, ..
            } => {
                if let Some(bytes) = offer_bytes
                    && (bytes.is_empty() || bytes.len() > MAX_P2P_WIRE_BACKFILL_OFFER_BYTES)
                {
                    return Err(P2pWireError::InvalidField(format!(
                        "BackfillOffer.offer_bytes must be 1..={MAX_P2P_WIRE_BACKFILL_OFFER_BYTES} bytes"
                    )));
                }
                check_opt_error(error, "BackfillOffer", legacy_compat)?;
            }
            Self::BackfillRangeRequest {
                group_id,
                chunk_count,
                ..
            } => {
                check_group_id(group_id, "BackfillRangeRequest")?;
                if *chunk_count == 0 || *chunk_count > MAX_P2P_WIRE_RANGE_CHUNKS {
                    return Err(P2pWireError::InvalidField(format!(
                        "BackfillRangeRequest.chunk_count must be 1..={MAX_P2P_WIRE_RANGE_CHUNKS}"
                    )));
                }
            }
            Self::BackfillRangeResponse {
                range_bytes, error, ..
            } => {
                if !legacy_compat
                    && let Some(bytes) = range_bytes
                    && bytes.is_empty()
                {
                    return Err(P2pWireError::InvalidField(
                        "BackfillRangeResponse.range_bytes cannot be empty when present".into(),
                    ));
                }
                check_opt_error(error, "BackfillRangeResponse", legacy_compat)?;
            }
            Self::BackfillComplete { group_id, .. } => {
                check_group_id(group_id, "BackfillComplete")?;
            }
            Self::DeviceRoute {
                group_id,
                addr,
                auth_proof_cbor,
                ..
            } => {
                check_group_id(group_id, "DeviceRoute")?;
                if !str_within_limit(addr, MAX_P2P_WIRE_ORIGIN_BYTES, legacy_compat) {
                    return Err(P2pWireError::InvalidField(format!(
                        "DeviceRoute.addr exceeds {MAX_P2P_WIRE_ORIGIN_BYTES} {}",
                        string_limit_unit(legacy_compat)
                    )));
                }
                if auth_proof_cbor.is_empty()
                    || auth_proof_cbor.len() > MAX_P2P_WIRE_AUTH_PROOF_BYTES
                {
                    return Err(P2pWireError::InvalidField(format!(
                        "DeviceRoute.auth_proof_cbor must be 1..={MAX_P2P_WIRE_AUTH_PROOF_BYTES} bytes"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Encode this message as versioned canonical deterministic CBOR bytes.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, P2pWireError> {
        self.validate()?;
        let bytes = to_det_vec(&(P2P_WIRE_VERSION, self))?;
        if bytes.len() > MAX_P2P_WIRE_PAYLOAD_BYTES {
            return Err(P2pWireError::PayloadTooLarge {
                actual: bytes.len(),
                max: MAX_P2P_WIRE_PAYLOAD_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Decode and validate a versioned canonical CBOR [`P2pWireMessage`].
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, P2pWireError> {
        if bytes.is_empty() {
            return Err(P2pWireError::Empty);
        }
        if bytes.len() > MAX_P2P_WIRE_PAYLOAD_BYTES {
            return Err(P2pWireError::PayloadTooLarge {
                actual: bytes.len(),
                max: MAX_P2P_WIRE_PAYLOAD_BYTES,
            });
        }
        // Inspect the outer wire version before deserializing the message body so
        // future-version payloads with a different layout report UnsupportedVersion.
        let outer: cbor2::Value = from_det_slice(bytes, MAX_P2P_WIRE_PAYLOAD_BYTES)?;
        if let cbor2::Value::Array(ref items) = outer
            && items.len() >= 2
            && let Some(cbor2::Value::Integer(ver)) = items.first()
            && let Ok(version) = u8::try_from(*ver)
            && version != P2P_WIRE_VERSION
        {
            return Err(P2pWireError::UnsupportedVersion(version));
        }
        let (_, msg): (u8, Self) = from_det_slice(bytes, MAX_P2P_WIRE_PAYLOAD_BYTES)?;
        msg.validate()?;
        Ok(msg)
    }
}

#[cfg(feature = "transport-protocol")]
mod legacy_json {
    use super::*;
    use crate::transport::{from_hex_32, to_hex};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::{Map, Value, json};

    fn check_json_nesting_depth(json_str: &str, max_depth: usize) -> Result<(), P2pWireError> {
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        for b in json_str.bytes() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
                continue;
            }
            match b {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > max_depth {
                        return Err(P2pWireError::JsonDepthExceeded { max: max_depth });
                    }
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn decode_hex_vec(s: &str, field: &str) -> Result<Vec<u8>, P2pWireError> {
        if !s.len().is_multiple_of(2) {
            return Err(P2pWireError::InvalidField(format!(
                "odd hex length in {field}"
            )));
        }
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        for pair in bytes.as_chunks::<2>().0 {
            let hi = hex_val(pair[0])
                .ok_or_else(|| P2pWireError::InvalidField(format!("invalid hex in {field}")))?;
            let lo = hex_val(pair[1])
                .ok_or_else(|| P2pWireError::InvalidField(format!("invalid hex in {field}")))?;
            out.push((hi << 4) | lo);
        }
        Ok(out)
    }

    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    fn req_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a str, P2pWireError> {
        obj.get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| P2pWireError::InvalidField(format!("missing or invalid string {key}")))
    }

    fn req_u64(obj: &Map<String, Value>, key: &str) -> Result<u64, P2pWireError> {
        obj.get(key)
            .and_then(Value::as_u64)
            .ok_or_else(|| P2pWireError::InvalidField(format!("missing or invalid u64 {key}")))
    }

    fn req_b64(obj: &Map<String, Value>, key: &str) -> Result<Vec<u8>, P2pWireError> {
        let s = req_str(obj, key)?;
        STANDARD
            .decode(s)
            .map_err(|_| P2pWireError::InvalidField(format!("invalid base64 in {key}")))
    }

    fn opt_b64(obj: &Map<String, Value>, key: &str) -> Result<Option<Vec<u8>>, P2pWireError> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => STANDARD
                .decode(s)
                .map(Some)
                .map_err(|_| P2pWireError::InvalidField(format!("invalid base64 in {key}"))),
            _ => Err(P2pWireError::InvalidField(format!(
                "invalid base64 field {key}"
            ))),
        }
    }

    fn opt_str(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, P2pWireError> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            _ => Err(P2pWireError::InvalidField(format!(
                "invalid string field {key}"
            ))),
        }
    }

    fn req_hex_32(obj: &Map<String, Value>, key: &str) -> Result<[u8; 32], P2pWireError> {
        let s = req_str(obj, key)?;
        let normalized = s.to_ascii_lowercase();
        from_hex_32(&normalized)
            .ok_or_else(|| P2pWireError::InvalidField(format!("{key} must be 64 hex chars")))
    }

    impl P2pWireMessage {
        /// Encode this message into the legacy `[1-byte tag][UTF-8 JSON]` wire format
        /// for compatibility with existing Dart `P2pWireMessage` peers.
        pub fn to_legacy_json_bytes(&self) -> Result<Vec<u8>, P2pWireError> {
            self.validate_with_string_limit(true)?;
            let obj = match self {
                Self::AuthChallenge {
                    nonce,
                    origin,
                    knock_token,
                } => {
                    let mut m = Map::new();
                    m.insert("nonce_b64".into(), json!(STANDARD.encode(nonce)));
                    if !origin.is_empty() {
                        m.insert("origin".into(), json!(origin));
                    }
                    if let Some(tok) = knock_token {
                        m.insert("knock_token_b64".into(), json!(STANDARD.encode(tok)));
                    }
                    Value::Object(m)
                }
                Self::AuthResponse {
                    auth_proof_cbor,
                    key_package_bytes,
                    contact_card_cbor,
                } => {
                    let mut m = Map::new();
                    m.insert(
                        "auth_proof_b64".into(),
                        json!(STANDARD.encode(auth_proof_cbor)),
                    );
                    m.insert(
                        "key_package_b64".into(),
                        json!(STANDARD.encode(key_package_bytes)),
                    );
                    if let Some(card) = contact_card_cbor {
                        m.insert("contact_card_b64".into(), json!(STANDARD.encode(card)));
                    }
                    Value::Object(m)
                }
                Self::Welcome {
                    group_id,
                    title,
                    is_one_to_one,
                    roster_persona_pks,
                    welcome_frame,
                    peer_routes,
                } => {
                    let mut m = Map::new();
                    m.insert("group_id_hex".into(), json!(to_hex(group_id)));
                    m.insert("title".into(), json!(title));
                    m.insert("is_one_to_one".into(), json!(is_one_to_one));
                    m.insert(
                        "roster_persona_pks_hex".into(),
                        json!(
                            roster_persona_pks
                                .iter()
                                .map(|k| to_hex(k))
                                .collect::<Vec<_>>()
                        ),
                    );
                    m.insert(
                        "welcome_frame_b64".into(),
                        json!(STANDARD.encode(welcome_frame)),
                    );
                    if !peer_routes.is_empty() {
                        let routes: Vec<Value> = peer_routes
                            .iter()
                            .map(|r| {
                                json!({
                                    "peer_id_hex": to_hex(&r.peer_id),
                                    "addr": r.addr,
                                })
                            })
                            .collect();
                        m.insert("peer_routes".into(), Value::Array(routes));
                    }
                    Value::Object(m)
                }
                Self::GroupFrame {
                    group_id,
                    wire_frame,
                } => json!({
                    "group_id_hex": to_hex(group_id),
                    "wire_frame_b64": STANDARD.encode(wire_frame),
                }),
                Self::AuthReject { reason } => json!({ "reason": reason }),
                Self::Presence {
                    group_id,
                    presence_cbor,
                } => json!({
                    "group_id_hex": to_hex(group_id),
                    "presence_cbor_b64": STANDARD.encode(presence_cbor),
                }),
                Self::BlobRangeRequest {
                    request_id,
                    group_id,
                    blob_hash,
                    start_chunk,
                    chunk_count,
                } => json!({
                    "request_id": request_id,
                    "group_id_hex": to_hex(group_id),
                    "blob_hash_hex": to_hex(blob_hash),
                    "start_chunk": start_chunk,
                    "chunk_count": chunk_count,
                }),
                Self::BlobRangeResponse {
                    request_id,
                    range_bytes,
                    error,
                } => {
                    let mut m = Map::new();
                    m.insert("request_id".into(), json!(request_id));
                    if let Some(b) = range_bytes {
                        m.insert("range_b64".into(), json!(STANDARD.encode(b)));
                    }
                    if let Some(e) = error {
                        m.insert("error".into(), json!(e));
                    }
                    Value::Object(m)
                }
                Self::BackfillRequest {
                    request_id,
                    group_id,
                    request_bytes,
                } => json!({
                    "request_id": request_id,
                    "group_id_hex": to_hex(group_id),
                    "request_b64": STANDARD.encode(request_bytes),
                }),
                Self::BackfillOffer {
                    request_id,
                    offer_bytes,
                    error,
                } => {
                    let mut m = Map::new();
                    m.insert("request_id".into(), json!(request_id));
                    if let Some(b) = offer_bytes {
                        m.insert("offer_b64".into(), json!(STANDARD.encode(b)));
                    }
                    if let Some(e) = error {
                        m.insert("error".into(), json!(e));
                    }
                    Value::Object(m)
                }
                Self::BackfillRangeRequest {
                    request_id,
                    group_id,
                    blob_hash,
                    start_chunk,
                    chunk_count,
                } => json!({
                    "request_id": request_id,
                    "group_id_hex": to_hex(group_id),
                    "blob_hash_hex": to_hex(blob_hash),
                    "start_chunk": start_chunk,
                    "chunk_count": chunk_count,
                }),
                Self::BackfillRangeResponse {
                    request_id,
                    range_bytes,
                    error,
                } => {
                    let mut m = Map::new();
                    m.insert("request_id".into(), json!(request_id));
                    if let Some(b) = range_bytes {
                        m.insert("range_b64".into(), json!(STANDARD.encode(b)));
                    }
                    if let Some(e) = error {
                        m.insert("error".into(), json!(e));
                    }
                    Value::Object(m)
                }
                Self::BackfillComplete {
                    group_id,
                    blob_hash,
                } => json!({
                    "group_id_hex": to_hex(group_id),
                    "blob_hash_hex": to_hex(blob_hash),
                }),
                Self::DeviceRoute {
                    group_id,
                    peer_id,
                    addr,
                    auth_proof_cbor,
                } => json!({
                    "group_id_hex": to_hex(group_id),
                    "peer_id_hex": to_hex(peer_id),
                    "addr": addr,
                    "auth_proof_b64": STANDARD.encode(auth_proof_cbor),
                }),
            };

            let json_bytes =
                serde_json::to_vec(&obj).map_err(|e| P2pWireError::Json(e.to_string()))?;
            let total = 1usize.saturating_add(json_bytes.len());
            if total > MAX_P2P_WIRE_PAYLOAD_BYTES {
                return Err(P2pWireError::PayloadTooLarge {
                    actual: total,
                    max: MAX_P2P_WIRE_PAYLOAD_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(self.tag());
            out.extend_from_slice(&json_bytes);
            Ok(out)
        }

        /// Decode and validate a legacy `[1-byte tag][UTF-8 JSON]` payload.
        pub fn from_legacy_json_bytes(bytes: &[u8]) -> Result<Self, P2pWireError> {
            if bytes.is_empty() {
                return Err(P2pWireError::Empty);
            }
            if bytes.len() > MAX_P2P_WIRE_PAYLOAD_BYTES {
                return Err(P2pWireError::PayloadTooLarge {
                    actual: bytes.len(),
                    max: MAX_P2P_WIRE_PAYLOAD_BYTES,
                });
            }
            let tag = bytes[0];
            let json_str = std::str::from_utf8(&bytes[1..])
                .map_err(|e| P2pWireError::Json(format!("invalid UTF-8: {e}")))?;
            check_json_nesting_depth(json_str, MAX_P2P_WIRE_JSON_DEPTH)?;
            let parsed: Value =
                serde_json::from_str(json_str).map_err(|e| P2pWireError::Json(e.to_string()))?;
            let obj = parsed.as_object().ok_or_else(|| {
                P2pWireError::Json("P2P wire payload must be a JSON object".into())
            })?;

            let msg = match tag {
                TAG_AUTH_CHALLENGE => {
                    let nonce: [u8; 32] = req_b64(obj, "nonce_b64")?.try_into().map_err(|_| {
                        P2pWireError::InvalidField("nonce_b64 must be 32 bytes".into())
                    })?;
                    let origin = opt_str(obj, "origin")?.unwrap_or_default();
                    let knock_token = match opt_b64(obj, "knock_token_b64")? {
                        Some(v) => Some(v.try_into().map_err(|_| {
                            P2pWireError::InvalidField("knock_token_b64 must be 16 bytes".into())
                        })?),
                        None => None,
                    };
                    Self::AuthChallenge {
                        nonce,
                        origin,
                        knock_token,
                    }
                }
                TAG_AUTH_RESPONSE => Self::AuthResponse {
                    auth_proof_cbor: req_b64(obj, "auth_proof_b64")?,
                    key_package_bytes: req_b64(obj, "key_package_b64")?,
                    contact_card_cbor: opt_b64(obj, "contact_card_b64")?,
                },
                TAG_WELCOME => {
                    let group_id = decode_hex_vec(req_str(obj, "group_id_hex")?, "group_id_hex")?;
                    let title = req_str(obj, "title")?.to_string();
                    let is_one_to_one = obj
                        .get("is_one_to_one")
                        .and_then(Value::as_bool)
                        .ok_or_else(|| {
                            P2pWireError::InvalidField(
                                "missing or invalid bool is_one_to_one".into(),
                            )
                        })?;
                    let roster_arr = obj
                        .get("roster_persona_pks_hex")
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            P2pWireError::InvalidField(
                                "missing roster_persona_pks_hex array".into(),
                            )
                        })?;
                    if roster_arr.len() > MAX_P2P_WIRE_ROSTER_ENTRIES {
                        return Err(P2pWireError::InvalidField(
                            "roster_persona_pks_hex exceeds ceiling".into(),
                        ));
                    }
                    let mut roster_persona_pks = Vec::with_capacity(roster_arr.len());
                    for entry in roster_arr {
                        let s = entry.as_str().ok_or_else(|| {
                            P2pWireError::InvalidField("roster entry must be string".into())
                        })?;
                        let pk = from_hex_32(&s.to_ascii_lowercase()).ok_or_else(|| {
                            P2pWireError::InvalidField("roster entry must be 64 hex chars".into())
                        })?;
                        roster_persona_pks.push(pk);
                    }
                    let mut peer_routes = Vec::new();
                    if let Some(routes_val) = obj.get("peer_routes")
                        && !routes_val.is_null()
                    {
                        let routes_arr = routes_val.as_array().ok_or_else(|| {
                            P2pWireError::InvalidField("peer_routes must be array".into())
                        })?;
                        if routes_arr.len() > MAX_P2P_WIRE_ROSTER_ENTRIES {
                            return Err(P2pWireError::InvalidField(
                                "peer_routes exceeds ceiling".into(),
                            ));
                        }
                        for r in routes_arr {
                            let r_obj = r.as_object().ok_or_else(|| {
                                P2pWireError::InvalidField(
                                    "peer_routes entry must be object".into(),
                                )
                            })?;
                            peer_routes.push(PeerRouteInfo {
                                peer_id: req_hex_32(r_obj, "peer_id_hex")?,
                                addr: req_str(r_obj, "addr")?.to_string(),
                            });
                        }
                    }
                    Self::Welcome {
                        group_id,
                        title,
                        is_one_to_one,
                        roster_persona_pks,
                        welcome_frame: req_b64(obj, "welcome_frame_b64")?,
                        peer_routes,
                    }
                }
                TAG_GROUP_FRAME => Self::GroupFrame {
                    group_id: decode_hex_vec(req_str(obj, "group_id_hex")?, "group_id_hex")?,
                    wire_frame: req_b64(obj, "wire_frame_b64")?,
                },
                TAG_AUTH_REJECT => Self::AuthReject {
                    reason: req_str(obj, "reason")?.to_string(),
                },
                TAG_PRESENCE => Self::Presence {
                    group_id: decode_hex_vec(req_str(obj, "group_id_hex")?, "group_id_hex")?,
                    presence_cbor: req_b64(obj, "presence_cbor_b64")?,
                },
                TAG_BLOB_RANGE_REQUEST => Self::BlobRangeRequest {
                    request_id: req_u64(obj, "request_id")?,
                    group_id: decode_hex_vec(req_str(obj, "group_id_hex")?, "group_id_hex")?,
                    blob_hash: req_hex_32(obj, "blob_hash_hex")?,
                    start_chunk: req_u64(obj, "start_chunk")?,
                    chunk_count: req_u64(obj, "chunk_count")?,
                },
                TAG_BLOB_RANGE_RESPONSE => Self::BlobRangeResponse {
                    request_id: req_u64(obj, "request_id")?,
                    range_bytes: opt_b64(obj, "range_b64")?,
                    error: opt_str(obj, "error")?,
                },
                TAG_BACKFILL_REQUEST => Self::BackfillRequest {
                    request_id: req_u64(obj, "request_id")?,
                    group_id: decode_hex_vec(req_str(obj, "group_id_hex")?, "group_id_hex")?,
                    request_bytes: req_b64(obj, "request_b64")?,
                },
                TAG_BACKFILL_OFFER => Self::BackfillOffer {
                    request_id: req_u64(obj, "request_id")?,
                    offer_bytes: opt_b64(obj, "offer_b64")?,
                    error: opt_str(obj, "error")?,
                },
                TAG_BACKFILL_RANGE_REQUEST => Self::BackfillRangeRequest {
                    request_id: req_u64(obj, "request_id")?,
                    group_id: decode_hex_vec(req_str(obj, "group_id_hex")?, "group_id_hex")?,
                    blob_hash: req_hex_32(obj, "blob_hash_hex")?,
                    start_chunk: req_u64(obj, "start_chunk")?,
                    chunk_count: req_u64(obj, "chunk_count")?,
                },
                TAG_BACKFILL_RANGE_RESPONSE => Self::BackfillRangeResponse {
                    request_id: req_u64(obj, "request_id")?,
                    range_bytes: opt_b64(obj, "range_b64")?,
                    error: opt_str(obj, "error")?,
                },
                TAG_BACKFILL_COMPLETE => Self::BackfillComplete {
                    group_id: decode_hex_vec(req_str(obj, "group_id_hex")?, "group_id_hex")?,
                    blob_hash: req_hex_32(obj, "blob_hash_hex")?,
                },
                TAG_DEVICE_ROUTE => Self::DeviceRoute {
                    group_id: decode_hex_vec(req_str(obj, "group_id_hex")?, "group_id_hex")?,
                    peer_id: req_hex_32(obj, "peer_id_hex")?,
                    addr: req_str(obj, "addr")?.to_string(),
                    auth_proof_cbor: req_b64(obj, "auth_proof_b64")?,
                },
                other => return Err(P2pWireError::UnknownTag(other)),
            };
            msg.validate_with_string_limit(true)?;
            Ok(msg)
        }
    }
}

/// Bounded sliding-window per-peer and global rate limiter for untrusted P2P requests.
///
/// When `max_tracked_peers` active peers are already tracked, requests from new peers fail
/// closed until older entries expire out of `window_ms`; callers should authenticate peers
/// before admitting them or size `max_tracked_peers` appropriately.
#[derive(Clone, Debug)]
pub struct PeerRateLimiter {
    window_ms: u64,
    max_per_peer: usize,
    max_global: Option<usize>,
    max_tracked_peers: usize,
    per_peer: BTreeMap<[u8; 32], VecDeque<u64>>,
    global: VecDeque<u64>,
}

impl PeerRateLimiter {
    /// Create a new [`PeerRateLimiter`] with explicit window and capacity bounds.
    pub fn new(
        window_ms: u64,
        max_per_peer: usize,
        max_global: Option<usize>,
        max_tracked_peers: usize,
    ) -> Self {
        Self {
            window_ms: window_ms.max(1),
            max_per_peer,
            max_global,
            max_tracked_peers: max_tracked_peers.clamp(1, MAX_P2P_RATE_LIMIT_PEERS),
            per_peer: BTreeMap::new(),
            global: VecDeque::new(),
        }
    }

    fn prune_window(q: &mut VecDeque<u64>, cutoff: u64) {
        while let Some(&ts) = q.front() {
            if ts < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
    }

    /// Record an inbound request from `peer` at `now_ms`, returning `true` if allowed.
    pub fn check_and_record(&mut self, peer: [u8; 32], now_ms: u64) -> bool {
        if self.max_per_peer == 0 || self.max_global == Some(0) {
            return false;
        }
        let cutoff = now_ms.saturating_sub(self.window_ms);

        // Prune stale peer entries before checking capacity.
        self.per_peer.retain(|_, q| {
            Self::prune_window(q, cutoff);
            !q.is_empty()
        });
        Self::prune_window(&mut self.global, cutoff);

        if let Some(max_g) = self.max_global
            && self.global.len() >= max_g
        {
            return false;
        }

        if !self.per_peer.contains_key(&peer) && self.per_peer.len() >= self.max_tracked_peers {
            return false;
        }

        let peer_q = self.per_peer.entry(peer).or_default();
        if peer_q.len() >= self.max_per_peer {
            return false;
        }

        peer_q.push_back(now_ms);
        if self.max_global.is_some() {
            self.global.push_back(now_ms);
        }
        true
    }
}

/// Bounded, TTL-enforced registry of issued reconnect knock tokens (single-use).
#[derive(Clone, Debug)]
pub struct KnockTokenRegistry {
    max_entries: usize,
    tokens: BTreeMap<[u8; 16], u64>,
    order: VecDeque<[u8; 16]>,
}

impl Default for KnockTokenRegistry {
    fn default() -> Self {
        Self::new(MAX_ISSUED_KNOCK_TOKENS)
    }
}

impl KnockTokenRegistry {
    /// Create a [`KnockTokenRegistry`] capped at `max_entries` (`1..=MAX_ISSUED_KNOCK_TOKENS`).
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, MAX_ISSUED_KNOCK_TOKENS),
            tokens: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Number of active (unpruned) knock tokens currently stored.
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// Return `true` if no knock tokens are stored.
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Remove all tokens whose expiration timestamp is `< now_secs`, returning the pruned count.
    pub fn prune_expired(&mut self, now_secs: u64) -> usize {
        let mut pruned = 0usize;
        self.tokens.retain(|_, &mut exp| {
            if exp < now_secs {
                pruned += 1;
                false
            } else {
                true
            }
        });
        if pruned > 0 {
            self.order.retain(|tok| self.tokens.contains_key(tok));
        }
        pruned
    }

    /// Register a knock `token` expiring at `expires_at_secs`, evicting the oldest if at capacity.
    pub fn issue(&mut self, token: [u8; 16], expires_at_secs: u64, now_secs: u64) {
        self.prune_expired(now_secs);
        if let std::collections::btree_map::Entry::Occupied(mut e) = self.tokens.entry(token) {
            e.insert(expires_at_secs);
            return;
        }
        while self.tokens.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.tokens.remove(&oldest);
            } else {
                break;
            }
        }
        self.tokens.insert(token, expires_at_secs);
        self.order.push_back(token);
    }

    /// Verify that `token` is present and unexpired at `now_secs`, consuming it on success.
    pub fn verify_and_consume(&mut self, token: &[u8; 16], now_secs: u64) -> bool {
        self.prune_expired(now_secs);
        if self.tokens.remove(token).is_some() {
            self.order.retain(|t| t != token);
            true
        } else {
            false
        }
    }
}

/// Redact local Unix, home-relative, and Windows filesystem paths from an error string while
/// preserving sanitized `http://` / `https://` URLs (without userinfo, query, or fragment) and
/// bounding output to [`MAX_SANITIZED_ERROR_BYTES`].
pub fn sanitize_transport_error(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SANITIZED_ERROR_BYTES));
    let bytes = raw.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let rest = &raw[i..];
        // Redact file:// URLs as local filesystem paths.
        if rest.starts_with("file://") && (i == 0 || is_path_boundary(bytes[i - 1])) {
            out.push_str("<path>");
            i = skip_path_token(raw, i, false);
            continue;
        }

        // Preserve http(s) URLs without userinfo, query strings, or fragments.
        if rest.starts_with("https://") || rest.starts_with("http://") {
            let end = scan_url_end(rest);
            out.push_str(&sanitize_url(&rest[..end]));
            i += end;
            continue;
        }

        // Redact Windows environment-variable paths (e.g., %APPDATA%\...).
        if rest.starts_with('%')
            && (i == 0 || is_path_boundary(bytes[i - 1]))
            && is_windows_env_path(rest)
        {
            out.push_str("<path>");
            i = skip_path_token(raw, i, true);
            continue;
        }

        // Redact Windows UNC paths (e.g., \\server\share\file).
        if rest.starts_with("\\\\") && rest.len() > 2 && (i == 0 || is_path_boundary(bytes[i - 1]))
        {
            out.push_str("<path>");
            i = skip_path_token(raw, i, true);
            continue;
        }

        // Redact Windows drive paths (e.g., C:\Users\... or D:/foo/...).
        if rest.len() >= 3
            && rest.as_bytes()[0].is_ascii_alphabetic()
            && rest.as_bytes()[1] == b':'
            && matches!(rest.as_bytes()[2], b'\\' | b'/')
            && (i == 0 || is_path_boundary(bytes[i - 1]))
        {
            out.push_str("<path>");
            i = skip_path_token(raw, i, true);
            continue;
        }

        // Redact home-relative paths (e.g., ~/.config/...).
        if rest.starts_with("~/") && (i == 0 || is_path_boundary(bytes[i - 1])) {
            out.push_str("<path>");
            i = skip_path_token(raw, i, false);
            continue;
        }

        // Redact arbitrary Unix absolute filesystem paths with 2+ components
        // (e.g., /Users/..., /Volumes/..., /storage/..., /var/...).
        if rest.starts_with('/')
            && rest.len() > 1
            && !rest[1..].starts_with('/')
            && (i == 0 || is_path_boundary(bytes[i - 1]))
        {
            let end = skip_path_token(raw, i, false);
            let token = &raw[i..end];
            if token[1..].split('/').filter(|s| !s.is_empty()).count() >= 2 {
                out.push_str("<path>");
                i = end;
                continue;
            }
        }

        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    if out.len() > MAX_SANITIZED_ERROR_BYTES {
        let mut cut = MAX_SANITIZED_ERROR_BYTES;
        while cut > 0 && !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

fn scan_url_end(rest: &str) -> usize {
    let mut in_brackets = false;
    for (idx, ch) in rest.char_indices() {
        if ch.is_whitespace() || matches!(ch, ')' | '"' | '\'') {
            return idx;
        }
        match ch {
            '[' => in_brackets = true,
            ']' => {
                if in_brackets {
                    in_brackets = false;
                } else {
                    return idx;
                }
            }
            _ => {}
        }
    }
    rest.len()
}

fn is_windows_env_path(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    if bytes.len() < 4 || bytes[0] != b'%' {
        return false;
    }
    let limit = bytes.len().min(34);
    for (idx, &b) in bytes.iter().enumerate().take(limit).skip(1) {
        if b == b'%' {
            return idx > 1
                && bytes
                    .get(idx + 1)
                    .is_some_and(|next| matches!(next, b'\\' | b'/'));
        }
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
    }
    false
}

fn sanitize_url(url: &str) -> String {
    let Some((scheme, after_scheme)) = url.split_once("://") else {
        return url.to_string();
    };
    let no_qf_end = after_scheme.find(['?', '#']).unwrap_or(after_scheme.len());
    let base = &after_scheme[..no_qf_end];
    let (authority, path_rest) = match base.find('/') {
        Some(idx) => (&base[..idx], &base[idx..]),
        None => (base, ""),
    };
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    format!("{scheme}://{host}{path_rest}")
}

fn is_path_boundary(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'(' | b'[' | b'"' | b'\'' | b'=' | b':')
}

fn is_prose_connector(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "and"
            | "or"
            | "in"
            | "at"
            | "to"
            | "of"
            | "on"
            | "by"
            | "for"
            | "from"
            | "with"
            | "see"
            | "via"
            | "is"
            | "was"
            | "are"
            | "the"
    )
}

fn has_file_extension(word: &str) -> bool {
    let Some((stem, ext)) = word.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && (1..=8).contains(&ext.len())
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn should_continue_path_across_space(after_space: &str, is_windows: bool) -> bool {
    let sep = if is_windows { '\\' } else { '/' };
    let segment_end = after_space
        .find([')', ']', '"', '\'', ',', ';', '\n', '\r'])
        .unwrap_or(after_space.len());
    let slice = &after_space[..segment_end];
    for (idx, word) in slice.split(' ').take(2).enumerate() {
        if word.is_empty() {
            return false;
        }
        if word.contains(sep) {
            return true;
        }
        if idx == 0 {
            if is_prose_connector(word) {
                return false;
            }
            if has_file_extension(word) {
                return true;
            }
        }
    }
    false
}

fn skip_path_token(raw: &str, start: usize, is_windows: bool) -> usize {
    let bytes = raw.as_bytes();
    let mut i = start;
    if start > 0 && matches!(bytes[start - 1], b'"' | b'\'') {
        let quote = bytes[start - 1];
        while i < bytes.len() && bytes[i] != quote && !matches!(bytes[i], b'\n' | b'\r') {
            i += 1;
        }
        return i;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b')' | b']' | b'"' | b'\'' | b',' | b';' | b'\n' | b'\r') {
            break;
        }
        if b == b' ' {
            if should_continue_path_across_space(&raw[i + 1..], is_windows) {
                i += 1;
                continue;
            }
            break;
        }
        i += 1;
    }
    i
}
