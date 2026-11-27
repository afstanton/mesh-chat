//! Group-bound application artifacts, message envelopes, and sync control payloads.

use crate::auth::serde_bytes_64;
use crate::cbor::{CborError, from_det_slice, to_det_vec};
use crate::limits::{
    MAX_ARTIFACT_PAYLOAD_BYTES, MAX_CAUSAL_PARENTS, MAX_ENVELOPE_BYTES, MAX_GROUP_ID_BYTES,
    MAX_MIME_BYTES,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Domain separation tag for [`AppArtifact`] signatures.
pub const APP_ARTIFACT_DOMAIN: &str = "mesh/chat/app-artifact/v1";

/// Domain separation tag for [`Envelope`] serialization.
pub const ENVELOPE_DOMAIN: &str = "mesh/chat/envelope/v1";

/// Domain separation tag for canonical [`Envelope::msg_id`] computation.
pub const MSG_ID_DOMAIN: &str = "mesh/chat/msg-id/v1";

/// Current wire version for [`Envelope`].
pub const ENVELOPE_VERSION: u8 = 1;

/// Errors returned while constructing or validating envelopes and artifacts.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EnvelopeError {
    /// CBOR encoding or decoding failed.
    #[error("cbor error: {0}")]
    Cbor(#[from] CborError),
    /// Unsupported envelope version.
    #[error("unsupported envelope version: {0}")]
    UnsupportedVersion(u8),
    /// Group ID is empty or exceeds [`MAX_GROUP_ID_BYTES`].
    #[error("invalid group id length: {0}")]
    InvalidGroupId(usize),
    /// Namespace or MIME label is empty or exceeds [`MAX_MIME_BYTES`].
    #[error("invalid namespace length: {0}")]
    InvalidNamespace(usize),
    /// Artifact payload exceeds [`MAX_ARTIFACT_PAYLOAD_BYTES`].
    #[error("artifact payload too large: {actual} > {max}")]
    ArtifactTooLarge {
        /// Actual payload length in bytes.
        actual: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Envelope exceeds [`MAX_ENVELOPE_BYTES`].
    #[error("envelope too large: {actual} > {max}")]
    EnvelopeTooLarge {
        /// Actual encoded byte length.
        actual: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Too many causal parents (`> MAX_CAUSAL_PARENTS`).
    #[error("too many causal parents: {actual} > {max}")]
    TooManyParents {
        /// Actual parent count.
        actual: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Causal parents are not strictly sorted and unique.
    #[error("causal parents must be strictly sorted and unique")]
    UnsortedOrDuplicateParents,
    /// Computed `msg_id` does not match the envelope's `msg_id` field.
    #[error("msg_id mismatch")]
    MsgIdMismatch,
    /// Ed25519 public key is invalid or weak.
    #[error("invalid or weak ed25519 public key")]
    InvalidPublicKey,
    /// Ed25519 signature verification failed.
    #[error("invalid signature")]
    InvalidSignature,
    /// Artifact `group_id` does not match the expected group.
    #[error("artifact group_id mismatch")]
    GroupMismatch,
    /// Envelope channel is not `Channel::AppState`.
    #[error("envelope channel is not AppState")]
    NotAppStateChannel,
    /// Artifact namespace or author does not match the enclosing envelope.
    #[error("artifact metadata does not match envelope")]
    EnvelopeMetadataMismatch,
}

/// Signed application-state artifact bound to a specific `group_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppArtifact {
    /// Group identifier to which this artifact is cryptographically bound.
    #[serde(with = "serde_bytes")]
    pub group_id: Vec<u8>,
    /// Application namespace (bounded by [`MAX_MIME_BYTES`]).
    pub namespace: String,
    /// Author persona Ed25519 verifying key.
    pub author_persona: [u8; 32],
    /// Opaque application payload (bounded by [`MAX_ARTIFACT_PAYLOAD_BYTES`]).
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
    /// Persona Ed25519 signature over [`APP_ARTIFACT_DOMAIN`] and fields.
    #[serde(with = "serde_bytes_64")]
    pub signature: [u8; 64],
}

impl AppArtifact {
    fn signing_bytes(
        group_id: &[u8],
        namespace: &str,
        author_persona: &[u8; 32],
        payload: &[u8],
    ) -> Result<Vec<u8>, CborError> {
        to_det_vec(&(
            APP_ARTIFACT_DOMAIN,
            serde_bytes::Bytes::new(group_id),
            namespace,
            author_persona.as_slice(),
            serde_bytes::Bytes::new(payload),
        ))
    }

    fn check_bounds(&self) -> Result<(), EnvelopeError> {
        if self.group_id.is_empty() || self.group_id.len() > MAX_GROUP_ID_BYTES {
            return Err(EnvelopeError::InvalidGroupId(self.group_id.len()));
        }
        if self.namespace.is_empty() || self.namespace.len() > MAX_MIME_BYTES {
            return Err(EnvelopeError::InvalidNamespace(self.namespace.len()));
        }
        if self.payload.len() > MAX_ARTIFACT_PAYLOAD_BYTES {
            return Err(EnvelopeError::ArtifactTooLarge {
                actual: self.payload.len(),
                max: MAX_ARTIFACT_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }

    /// Sign a new [`AppArtifact`] bound to `group_id`.
    pub fn sign(
        author_key: &SigningKey,
        group_id: Vec<u8>,
        namespace: String,
        payload: Vec<u8>,
    ) -> Result<Self, EnvelopeError> {
        let author_persona = author_key.verifying_key().to_bytes();
        let mut artifact = Self {
            group_id,
            namespace,
            author_persona,
            payload,
            signature: [0u8; 64],
        };
        artifact.check_bounds()?;
        let msg = Self::signing_bytes(
            &artifact.group_id,
            &artifact.namespace,
            &artifact.author_persona,
            &artifact.payload,
        )?;
        artifact.signature = author_key.sign(&msg).to_bytes();
        Ok(artifact)
    }

    /// Verify bounds, `expected_group_id` match, and strict Ed25519 signature.
    pub fn verify_for_group(&self, expected_group_id: &[u8]) -> Result<(), EnvelopeError> {
        self.check_bounds()?;
        if self.group_id.as_slice() != expected_group_id {
            return Err(EnvelopeError::GroupMismatch);
        }
        let vk = VerifyingKey::from_bytes(&self.author_persona)
            .map_err(|_| EnvelopeError::InvalidPublicKey)?;
        if vk.is_weak() {
            return Err(EnvelopeError::InvalidPublicKey);
        }
        let msg = Self::signing_bytes(
            &self.group_id,
            &self.namespace,
            &self.author_persona,
            &self.payload,
        )?;
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&msg, &sig)
            .map_err(|_| EnvelopeError::InvalidSignature)
    }
}

/// Logical channel carried by an [`Envelope`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Channel {
    /// Human chat message payload.
    Chat,
    /// Signed application-state artifact under the given namespace.
    AppState(String),
    /// Control-plane sync message (never stored in durable history).
    Control,
}

/// Canonical causal message envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Wire format version ([`ENVELOPE_VERSION`]).
    pub version: u8,
    /// Group identifier.
    #[serde(with = "serde_bytes")]
    pub group_id: Vec<u8>,
    /// Logical channel.
    pub channel: Channel,
    /// MLS epoch number in which the message was authored.
    pub epoch: u64,
    /// Author persona Ed25519 verifying key.
    pub author_persona: [u8; 32],
    /// Author device leaf Ed25519 verifying key.
    pub author_device_leaf_pk: [u8; 32],
    /// Strictly sorted, unique causal parent message IDs.
    pub parents: Vec<[u8; 32]>,
    /// Channel payload bytes.
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    /// Content-addressed deterministic message identifier.
    pub msg_id: [u8; 32],
}

/// Compute the deterministic [`Envelope::msg_id`] from envelope fields.
pub fn compute_msg_id(
    group_id: &[u8],
    channel: &Channel,
    epoch: u64,
    author_persona: &[u8; 32],
    author_device_leaf_pk: &[u8; 32],
    parents: &[[u8; 32]],
    body: &[u8],
) -> Result<[u8; 32], EnvelopeError> {
    let encoded = to_det_vec(&(
        MSG_ID_DOMAIN,
        ENVELOPE_DOMAIN,
        serde_bytes::Bytes::new(group_id),
        channel,
        epoch,
        author_persona.as_slice(),
        author_device_leaf_pk.as_slice(),
        parents,
        serde_bytes::Bytes::new(body),
    ))?;
    let digest = Sha256::digest(&encoded);
    Ok(digest.into())
}

impl Envelope {
    /// Construct and validate a new [`Envelope`], computing `msg_id`.
    pub fn new(
        group_id: Vec<u8>,
        channel: Channel,
        epoch: u64,
        author_persona: [u8; 32],
        author_device_leaf_pk: [u8; 32],
        parents: Vec<[u8; 32]>,
        body: Vec<u8>,
    ) -> Result<Self, EnvelopeError> {
        let msg_id = compute_msg_id(
            &group_id,
            &channel,
            epoch,
            &author_persona,
            &author_device_leaf_pk,
            &parents,
            &body,
        )?;
        let env = Self {
            version: ENVELOPE_VERSION,
            group_id,
            channel,
            epoch,
            author_persona,
            author_device_leaf_pk,
            parents,
            body,
            msg_id,
        };
        env.validate()?;
        Ok(env)
    }

    /// Validate structural invariants, bounds, parent ordering, and `msg_id`.
    pub fn validate(&self) -> Result<(), EnvelopeError> {
        if self.version != ENVELOPE_VERSION {
            return Err(EnvelopeError::UnsupportedVersion(self.version));
        }
        if self.group_id.is_empty() || self.group_id.len() > MAX_GROUP_ID_BYTES {
            return Err(EnvelopeError::InvalidGroupId(self.group_id.len()));
        }
        if let Channel::AppState(ns) = &self.channel
            && (ns.is_empty() || ns.len() > MAX_MIME_BYTES)
        {
            return Err(EnvelopeError::InvalidNamespace(ns.len()));
        }
        if self.parents.len() > MAX_CAUSAL_PARENTS {
            return Err(EnvelopeError::TooManyParents {
                actual: self.parents.len(),
                max: MAX_CAUSAL_PARENTS,
            });
        }
        for pair in self.parents.windows(2) {
            if pair[0] >= pair[1] {
                return Err(EnvelopeError::UnsortedOrDuplicateParents);
            }
        }
        let encoded = to_det_vec(self)?;
        if encoded.len() > MAX_ENVELOPE_BYTES {
            return Err(EnvelopeError::EnvelopeTooLarge {
                actual: encoded.len(),
                max: MAX_ENVELOPE_BYTES,
            });
        }
        let expected_id = compute_msg_id(
            &self.group_id,
            &self.channel,
            self.epoch,
            &self.author_persona,
            &self.author_device_leaf_pk,
            &self.parents,
            &self.body,
        )?;
        if expected_id != self.msg_id {
            return Err(EnvelopeError::MsgIdMismatch);
        }
        Ok(())
    }

    /// Decode and verify an [`AppArtifact`] from an `AppState` envelope.
    pub fn decode_app_artifact(
        &self,
        expected_group_id: &[u8],
    ) -> Result<AppArtifact, EnvelopeError> {
        let Channel::AppState(ns) = &self.channel else {
            return Err(EnvelopeError::NotAppStateChannel);
        };
        let artifact: AppArtifact = from_det_slice(&self.body, MAX_ENVELOPE_BYTES)?;
        if artifact.namespace != *ns || artifact.author_persona != self.author_persona {
            return Err(EnvelopeError::EnvelopeMetadataMismatch);
        }
        artifact.verify_for_group(expected_group_id)?;
        Ok(artifact)
    }

    /// Serialize this envelope to deterministic CBOR bytes.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        self.validate()?;
        Ok(to_det_vec(self)?)
    }

    /// Decode and validate an [`Envelope`] from untrusted CBOR bytes.
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        let env: Self = from_det_slice(bytes, MAX_ENVELOPE_BYTES)?;
        env.validate()?;
        Ok(env)
    }
}

/// Control-plane messages for causal DAG frontier synchronization and backfill.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncControl {
    /// Advertise the sender's current causal frontier heads.
    Frontier {
        /// Current tip message IDs.
        heads: Vec<[u8; 32]>,
    },
    /// Request missing message IDs from a peer.
    MissingIds {
        /// Requested message IDs.
        ids: Vec<[u8; 32]>,
    },
    /// Response carrying available records plus explicit pre-join and unavailable sets.
    ReplayBatch {
        /// Replayed historical envelopes.
        records: Vec<Envelope>,
        /// IDs that predate the responder's join frontier and were never held.
        pre_join_ids: Vec<[u8; 32]>,
        /// IDs within range that are currently unavailable.
        unavailable_ids: Vec<[u8; 32]>,
    },
}
