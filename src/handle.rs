//! Transactional `ChatDevice` and `ChatGroupHandle` binding OpenMLS 0.9.2 to `EncryptedRedbStorage`.

type MergedCommitLeaves = (Vec<[u8; 32]>, Vec<[u8; 32]>);

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use ed25519_dalek::SigningKey;
use openmls::prelude::{
    BasicCredential, Ciphersuite, Credential, CredentialType, CredentialWithKey, GroupId,
    KeyPackage, KeyPackageBundle, LeafNodeIndex, LeafNodeParameters, MergeCommitError, MlsGroup,
    MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut,
    OpenMlsProvider, PURE_PLAINTEXT_WIRE_FORMAT_POLICY, ProcessMessageError,
    ProcessedMessageContent, Proposal, ProtocolVersion, Sender, SenderRatchetConfiguration,
    StagedCommit, StagedWelcome, ValidationError,
    tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize},
};
use openmls_basic_credential::SignatureKeyPair;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::auth::{
    AuthError, CertifiedRoster, DeviceAuthorization, DeviceRevocation, RevocationRegistry,
};
use crate::cbor::{CborError, from_det_slice, to_det_vec};
use crate::dag::{
    CausalHistory, CiphertextCache, DagError, PersistedCausalHistory, RecordProvenance,
    VerifiedLiveEnvelope,
};
use crate::envelope::{AppArtifact, Channel, Envelope, EnvelopeError};
use crate::fork::{EpochRollbackSnapshot, ForkSnapshotRing};
use crate::limits::{
    MAX_DEVICES_PER_PERSONA, MAX_ENVELOPE_BYTES, MAX_FORK_ROLLBACK_EPOCHS, MAX_GROUP_LEAVES,
    MAX_STORAGE_KEY_BYTES, MAX_STORAGE_VALUE_BYTES, MAX_SYNC_BATCH_MESSAGES,
    MAX_WELCOME_FRAME_BYTES, MAX_WIRE_FRAME_BYTES, OPENMLS_MAX_FORWARD_DISTANCE,
    OPENMLS_MAX_PAST_EPOCHS, OPENMLS_OUT_OF_ORDER_TOLERANCE,
};
use crate::storage::{
    AnchorProvider, EncryptedOpenMlsProvider, EncryptedRedbStorage, MasterKey, StorageError,
    TrackedGroupHandle,
};

/// Default MLS ciphersuite used by [`ChatDevice`] and [`ChatGroupHandle`].
pub const CHAT_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// Errors returned by [`ChatDevice`] and [`ChatGroupHandle`].
#[derive(Debug, Error)]
pub enum HandleError {
    /// Underlying encrypted storage error.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    /// Wire frame exceeded configured size ceiling.
    #[error("wire frame exceeds ceiling: {len} bytes (max {max})")]
    FrameTooLarge {
        /// Actual frame byte length.
        len: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Group is archived/terminated and no longer accepts writes or incoming messages.
    #[error("group is archived/terminated; sending is disabled")]
    GroupArchived,
    /// Group leaf count exceeded [`MAX_GROUP_LEAVES`].
    #[error("group leaf limit exceeded: {count} (max {MAX_GROUP_LEAVES})")]
    GroupLeafLimitExceeded {
        /// Observed leaf count.
        count: usize,
    },
    /// Active devices for a single persona exceeded [`MAX_DEVICES_PER_PERSONA`].
    #[error("persona leaf limit exceeded: {count} (max {MAX_DEVICES_PER_PERSONA})")]
    PersonaLeafLimitExceeded {
        /// Observed leaf count for the persona.
        count: usize,
    },
    /// Device authorization or revocation error.
    #[error("authentication error: {0}")]
    Auth(#[from] AuthError),
    /// Deterministic CBOR encoding or decoding error.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),
    /// Envelope validation or artifact error.
    #[error("envelope error: {0}")]
    Envelope(#[from] EnvelopeError),
    /// Causal DAG insertion error.
    #[error("DAG error: {0}")]
    Dag(#[from] DagError),
    /// History backfill import or validation error.
    #[cfg(feature = "blobs")]
    #[error("backfill error: {0}")]
    Backfill(#[from] crate::blobs::BackfillError),
    /// Rollback reload from committed storage failed after an inbound frame error.
    #[error("inbound frame failed ({original}) and rollback reload failed ({reload})")]
    RollbackReloadFailed {
        /// Error that triggered rollback.
        original: String,
        /// Error while reloading committed state from storage.
        reload: String,
    },
    /// `AppArtifact` namespace did not match the enclosing `Channel::AppState`.
    #[error("AppState artifact namespace {artifact_ns} does not match channel {channel_ns}")]
    NamespaceMismatch {
        /// Namespace declared on the envelope channel.
        channel_ns: String,
        /// Namespace inside the signed artifact.
        artifact_ns: String,
    },
    /// MLS TLS codec serialization or deserialization error.
    #[error("TLS codec error: {0}")]
    TlsCodec(String),
    /// OpenMLS protocol error.
    #[error("OpenMLS error: {0}")]
    OpenMls(String),
    /// Commit failed pre-merge roster or credential validation.
    #[error("commit rejected by pre-merge validation: {0}")]
    CommitValidationFailed(String),
    /// Proposal failed pre-queue roster or credential validation.
    #[error("proposal rejected by validation: {0}")]
    ProposalValidationFailed(String),
    /// Welcome failed pre-join roster or group validation.
    #[error("welcome rejected by pre-join validation: {0}")]
    WelcomeValidationFailed(String),
    /// Message arrived from a previously removed or ejected leaf.
    #[error("message from removed/ejected leaf rejected (straggler cutoff)")]
    RemovedLeafStraggler,
    /// Message belongs to a future MLS epoch whose Commit has not yet been processed.
    #[error("message from future epoch {msg_epoch} (current epoch {current_epoch})")]
    FutureEpoch {
        /// Local group epoch.
        current_epoch: u64,
        /// Epoch carried by the inbound frame.
        msg_epoch: u64,
    },
    /// Quality-of-Life payload validation or encoding error.
    #[error("QoL error: {0}")]
    Qol(#[from] crate::qol::QolError),
    /// Unexpected MLS message or control payload variant.
    #[error("unexpected message type")]
    UnexpectedMessageType,
    /// Pending P2P delivery receipt obligation queue reached its capacity ceiling.
    #[error("pending receipt obligations full (limit {limit})")]
    PendingReceiptsFull {
        /// Configured capacity ceiling.
        limit: usize,
    },
    /// Relay mailbox sequence number skipped ahead of the expected next sequence.
    #[error("mailbox sequence gap: expected {expected}, got {got}")]
    SequenceGap {
        /// Next contiguous sequence number expected.
        expected: u64,
        /// Sequence number received from the relay.
        got: u64,
    },
}

impl HandleError {
    /// Return `true` if this error is transient/retryable (storage I/O, future epoch awaiting
    /// Commit, full causal pending buffer, or full pending receipt queue) rather than a permanent
    /// malformed/unauthorized frame.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Storage(_)
                | Self::FutureEpoch { .. }
                | Self::RollbackReloadFailed { .. }
                | Self::PendingReceiptsFull { .. }
                | Self::Dag(
                    DagError::SenderPendingFull { .. }
                        | DagError::GroupPendingFull { .. }
                        | DagError::GroupPendingBytesFull { .. }
                )
        )
    }
}

const GROUP_STATE_META_PREFIX: &[u8] = b"mesh/chat/group-state/v1/";

fn group_state_meta_key(group_id: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(GROUP_STATE_META_PREFIX.len() + group_id.len());
    key.extend_from_slice(GROUP_STATE_META_PREFIX);
    key.extend_from_slice(group_id);
    key
}

/// Canonical-CBOR wire envelope for [`ChatGroupHandle`] frames.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireFrame {
    /// Standard TLS-serialized MLS message bytes.
    Mls(#[serde(with = "serde_bytes")] Vec<u8>),
    /// MLS Commit paired with a signed [`DeviceRevocation`] statement.
    RevocationCommit {
        /// Signed revocation statement.
        revocation: DeviceRevocation,
        /// TLS-serialized MLS Commit bytes.
        #[serde(with = "serde_bytes")]
        commit: Vec<u8>,
    },
}

impl WireFrame {
    fn encode_bounded(&self) -> Result<Vec<u8>, HandleError> {
        let bytes = to_det_vec(self)?;
        if bytes.len() > MAX_WIRE_FRAME_BYTES {
            return Err(HandleError::FrameTooLarge {
                len: bytes.len(),
                max: MAX_WIRE_FRAME_BYTES,
            });
        }
        Ok(bytes)
    }

    pub(crate) fn decode_bounded(bytes: &[u8]) -> Result<Self, HandleError> {
        if bytes.len() > MAX_WIRE_FRAME_BYTES {
            return Err(HandleError::FrameTooLarge {
                len: bytes.len(),
                max: MAX_WIRE_FRAME_BYTES,
            });
        }
        Ok(from_det_slice(bytes, MAX_WIRE_FRAME_BYTES)?)
    }
}

/// Control-plane anti-entropy message carried inside `Channel::Control` envelopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMessage {
    /// Advertise local causal frontier tip IDs.
    FrontierSummary {
        /// Current frontier heads.
        tips: Vec<[u8; 32]>,
    },
    /// Request missing message IDs from a peer (bounded by [`MAX_SYNC_BATCH_MESSAGES`]).
    SyncRequest {
        /// Requested message IDs.
        want_ids: Vec<[u8; 32]>,
    },
    /// Classify requested IDs that could not be replayed as ciphertext.
    SyncResponse {
        /// IDs predating the requester's join epoch.
        pre_join_ids: Vec<[u8; 32]>,
        /// IDs within range that are currently unavailable.
        unavailable_ids: Vec<[u8; 32]>,
    },
    /// Authenticated delivery acknowledgement for a P2P frame (`Channel::Control`, no-loop).
    DeliveryReceipt {
        /// Frame-scoped P2P delivery identifier.
        #[serde(with = "serde_bytes")]
        delivery_id: [u8; 32],
        /// Recipient device MLS public key acknowledging receipt.
        #[serde(with = "serde_bytes")]
        recipient_device_pk: [u8; 32],
    },
}

impl ControlMessage {
    /// Construct a [`ControlMessage::DeliveryReceipt`].
    pub fn delivery_receipt(delivery_id: [u8; 32], recipient_device_pk: [u8; 32]) -> Self {
        Self::DeliveryReceipt {
            delivery_id,
            recipient_device_pk,
        }
    }

    /// Verify that `env` is a `Channel::Control` [`ControlMessage::DeliveryReceipt`] whose
    /// `recipient_device_pk` matches the MLS-authenticated `env.author_device_leaf_pk`.
    ///
    /// Returns `Ok((delivery_id, env.author_device_leaf_pk))` on success.
    pub fn verify_delivery_receipt_envelope(
        env: &Envelope,
    ) -> Result<([u8; 32], [u8; 32]), HandleError> {
        if !matches!(env.channel, Channel::Control) {
            return Err(HandleError::UnexpectedMessageType);
        }
        match Self::decode(&env.body)? {
            Self::DeliveryReceipt {
                delivery_id,
                recipient_device_pk,
            } => {
                if recipient_device_pk != env.author_device_leaf_pk {
                    return Err(HandleError::Auth(AuthError::InvalidPublicKey));
                }
                Ok((delivery_id, env.author_device_leaf_pk))
            }
            _ => Err(HandleError::UnexpectedMessageType),
        }
    }

    /// Construct a [`ControlMessage::FrontierSummary`].
    pub fn frontier_summary(tips: &[[u8; 32]]) -> Self {
        Self::FrontierSummary {
            tips: tips.to_vec(),
        }
    }

    /// Construct a bounded [`ControlMessage::SyncRequest`].
    pub fn sync_request(want_ids: &[[u8; 32]]) -> Result<Self, HandleError> {
        if want_ids.len() > MAX_SYNC_BATCH_MESSAGES {
            return Err(HandleError::FrameTooLarge {
                len: want_ids.len(),
                max: MAX_SYNC_BATCH_MESSAGES,
            });
        }
        Ok(Self::SyncRequest {
            want_ids: want_ids.to_vec(),
        })
    }

    /// Encode this control message to deterministic CBOR bytes.
    pub fn encode(&self) -> Result<Vec<u8>, HandleError> {
        Ok(to_det_vec(self)?)
    }

    /// Decode a [`ControlMessage`] from deterministic CBOR bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, HandleError> {
        Ok(from_det_slice(bytes, MAX_ENVELOPE_BYTES)?)
    }
}

/// Wire output of [`ChatGroupHandle::handle_sync_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncReplyWire {
    /// Verbatim MLS ciphertext frames for requested IDs in range.
    pub ciphertext_frames: Vec<Vec<u8>>,
    /// Authenticated `Channel::Control` [`ControlMessage::SyncResponse`] frame.
    pub control_frame: Vec<u8>,
}

/// Events emitted by [`ChatGroupHandle::receive_frame`] and [`ChatGroupHandle::drain_events`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChatEvent {
    /// Verified chat message released in causal order.
    ChatMessageReceived(Envelope),
    /// Verified `AppState` message and its group-bound [`AppArtifact`].
    AppStateReceived {
        /// Enclosing causal envelope.
        envelope: Envelope,
        /// Verified group-bound application artifact.
        artifact: AppArtifact,
    },
    /// Authenticated control-plane message.
    ControlReceived(Envelope),
    /// Message held in pending buffer awaiting missing causal parents.
    MessageBuffered {
        /// Buffered message ID.
        msg_id: [u8; 32],
        /// Missing parent IDs currently awaited.
        missing_parents: Vec<[u8; 32]>,
    },
    /// Duplicate message ignored idempotently.
    DuplicateIgnored([u8; 32]),
    /// Commit added one or more new members to the group.
    MemberJoined {
        /// New group epoch after commit.
        epoch: u64,
        /// Persona keys added by the commit.
        added_personas: Vec<[u8; 32]>,
    },
    /// Commit updated or removed leaves in the group.
    CommitMerged {
        /// New group epoch after commit.
        epoch: u64,
        /// Persona keys removed by the commit.
        removed_personas: Vec<[u8; 32]>,
        /// `true` if this device's own leaf was removed.
        self_removed: bool,
    },
    /// Group was archived (e.g. 1:1 departure).
    GroupArchived,
    /// MLS proposal was validated and queued.
    ProposalQueued,
}

/// Device installation holding an encrypted `redb` OpenMLS provider, leaf keypair, and [`DeviceAuthorization`].
pub struct ChatDevice {
    /// Encrypted OpenMLS provider backed by `EncryptedRedbStorage`.
    pub provider: EncryptedOpenMlsProvider,
    /// Ed25519 leaf signature keypair stored in the encrypted vault.
    pub signer: SignatureKeyPair,
    /// Persona-signed device authorization embedded in the MLS credential.
    pub auth: DeviceAuthorization,
    /// MLS `CredentialWithKey` bound to `signer`.
    pub credential_with_key: CredentialWithKey,
    /// Monotonic device revocation registry.
    pub revocations: RevocationRegistry,
}

const DEVICE_META_KEY: &[u8] = b"mesh/chat/device-meta/v1";
const PENDING_ENROLLMENT_META_KEY: &[u8] = b"mesh/chat/pending-enrollment/v1";
const REVOCATIONS_META_KEY: &[u8] = b"mesh/chat/revocations-meta/v1";
const P2P_DEDUP_META_PREFIX: &[u8] = b"mesh/chat/p2p-dedup/v1/";
const P2P_PENDING_RECEIPTS_META_KEY: &[u8] = b"mesh/chat/p2p-pending-receipts/v1";

/// Domain separation tag for frame-scoped P2P delivery IDs.
pub const P2P_DELIVERY_ID_DOMAIN: &[u8] = b"mesh/chat/p2p-delivery/v1";

/// Maximum number of P2P `delivery_id` entries retained per group.
pub const MAX_P2P_DEDUP_ENTRIES: usize = 8_192;

/// Maximum number of pending P2P delivery receipt obligations stored on a device.
pub const MAX_PENDING_RECEIPT_OBLIGATIONS: usize = 4_096;

/// Compute the deterministic, frame-scoped 32-byte P2P `delivery_id` for `(group_id, frame_bytes)`.
pub fn compute_p2p_delivery_id(group_id: &[u8], frame_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(P2P_DELIVERY_ID_DOMAIN);
    hasher.update(&(group_id.len() as u64).to_be_bytes());
    hasher.update(group_id);
    hasher.update(frame_bytes);
    *hasher.finalize().as_bytes()
}

/// Staged delegated device enrollment awaiting a D1-signed [`DeviceAuthorization`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDeviceEnrollment {
    /// Fresh Ed25519 MLS leaf verifying key generated on the secondary device.
    #[serde(with = "serde_bytes")]
    pub device_mls_pk: [u8; 32],
    /// Random 16-byte device nonce bound into the [`DeviceAuthorization`].
    #[serde(with = "serde_bytes")]
    pub device_nonce: [u8; 16],
}

/// Crash-safe pending P2P delivery receipt obligation persisted atomically with `receive_p2p_frame`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReceiptObligation {
    /// Target MLS group identifier.
    #[serde(with = "serde_bytes")]
    pub group_id: Vec<u8>,
    /// Frame-scoped P2P delivery identifier to acknowledge.
    #[serde(with = "serde_bytes")]
    pub delivery_id: [u8; 32],
    /// Local recipient device MLS public key that processed the frame.
    #[serde(with = "serde_bytes")]
    pub recipient_device_pk: [u8; 32],
}

/// Outcome returned by [`ChatGroupHandle::receive_p2p_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pReceiveOutcome {
    /// Frame was newly processed and committed.
    Processed {
        /// Decoded MLS/application event.
        event: Box<ChatEvent>,
        /// Frame-scoped P2P delivery identifier.
        delivery_id: [u8; 32],
        /// Whether a `DeliveryReceipt` should be sent (`send_receipts && !is_control`).
        receipt_needed: bool,
    },
    /// Frame was already committed earlier (multi-path duplicate).
    AlreadyProcessed {
        /// Frame-scoped P2P delivery identifier.
        delivery_id: [u8; 32],
        /// Whether a `DeliveryReceipt` should be regenerated (`send_receipts && !was_control`).
        receipt_needed: bool,
    },
}

impl ChatDevice {
    /// Open (or create) an encrypted vault at `path` and initialize or reload a [`ChatDevice`].
    pub fn open_or_create(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
        anchor: Option<Box<dyn AnchorProvider + Send + Sync>>,
        persona_key: &SigningKey,
        issued_seq: u64,
    ) -> Result<Self, HandleError> {
        let storage = EncryptedRedbStorage::open(path, master_key, anchor)?;
        Self::new_with_storage(storage, persona_key, issued_seq)
    }

    /// Open an already-initialized encrypted vault at `path` without requiring `persona_key`.
    ///
    /// Never creates a vault file or initializes a device identity on a missing path; anchor
    /// rollback semantics match [`Self::open_or_create`].
    pub fn open_existing(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
        anchor: Option<Box<dyn AnchorProvider + Send + Sync>>,
    ) -> Result<Self, HandleError> {
        let storage = EncryptedRedbStorage::open_existing(path, master_key, anchor)?;
        Self::load_from_storage(storage)
    }

    /// Prepare a secondary device (`D2`) for delegated enrollment without `persona_key`.
    ///
    /// Generates and persists a fresh MLS leaf keypair and random `device_nonce` in the vault
    /// (idempotent if already staged) and returns [`PendingDeviceEnrollment`] for `D1` to sign.
    pub fn prepare_delegated_enrollment(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
        anchor: Option<Box<dyn AnchorProvider + Send + Sync>>,
    ) -> Result<PendingDeviceEnrollment, HandleError> {
        let storage = EncryptedRedbStorage::open(path, master_key, anchor)?;
        let provider = EncryptedOpenMlsProvider::new(storage);
        if provider
            .storage()
            .get_group_meta(DEVICE_META_KEY)?
            .is_some()
        {
            return Err(HandleError::OpenMls(
                "device vault is already initialized".into(),
            ));
        }
        if let Some(bytes) = provider
            .storage()
            .get_group_meta(PENDING_ENROLLMENT_META_KEY)?
        {
            return Ok(from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?);
        }
        let signer = SignatureKeyPair::new(CHAT_CIPHERSUITE.signature_algorithm())
            .map_err(|e| HandleError::OpenMls(format!("SignatureKeyPair::new: {e:?}")))?;
        let device_mls_pk: [u8; 32] = signer
            .public()
            .try_into()
            .map_err(|_| HandleError::OpenMls("expected 32-byte Ed25519 leaf key".into()))?;
        let mut device_nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut device_nonce);
        let pending = PendingDeviceEnrollment {
            device_mls_pk,
            device_nonce,
        };
        let tx = provider.storage().begin_tx()?;
        signer
            .store(provider.storage())
            .map_err(|e| HandleError::OpenMls(format!("signer.store: {e:?}")))?;
        provider
            .storage()
            .put_group_meta(PENDING_ENROLLMENT_META_KEY, to_det_vec(&pending)?)?;
        tx.commit()?;
        Ok(pending)
    }

    /// Initialize or reload a delegated secondary device (`D2`) using a `D1`-signed
    /// [`DeviceAuthorization`], without ever holding `persona_key` on `D2`.
    pub fn open_with_device_authorization(
        path: impl AsRef<Path>,
        master_key: &MasterKey,
        anchor: Option<Box<dyn AnchorProvider + Send + Sync>>,
        auth: DeviceAuthorization,
    ) -> Result<Self, HandleError> {
        auth.verify()?;
        let storage = EncryptedRedbStorage::open(path, master_key, anchor)?;
        let provider = EncryptedOpenMlsProvider::new(storage);
        if let Some(bytes) = provider.storage().get_group_meta(DEVICE_META_KEY)? {
            let existing = DeviceAuthorization::from_credential_bytes(&bytes)?;
            if existing != auth {
                return Err(HandleError::Auth(AuthError::InvalidPublicKey));
            }
            let signer = SignatureKeyPair::read(
                provider.storage(),
                &existing.device_mls_pk,
                CHAT_CIPHERSUITE.signature_algorithm(),
            )
            .ok_or_else(|| {
                HandleError::OpenMls("persisted device signer missing from vault".into())
            })?;
            return Self::finalize_device(provider, signer, existing);
        }

        let pending_bytes = provider
            .storage()
            .get_group_meta(PENDING_ENROLLMENT_META_KEY)?
            .ok_or_else(|| {
                HandleError::OpenMls("no pending delegated enrollment found in vault".into())
            })?;
        let pending: PendingDeviceEnrollment =
            from_det_slice(&pending_bytes, MAX_STORAGE_VALUE_BYTES)?;
        if pending.device_mls_pk != auth.device_mls_pk || pending.device_nonce != auth.device_nonce
        {
            return Err(HandleError::Auth(AuthError::InvalidPublicKey));
        }
        let signer = SignatureKeyPair::read(
            provider.storage(),
            &auth.device_mls_pk,
            CHAT_CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| HandleError::OpenMls("staged device signer missing from vault".into()))?;

        let tx = provider.storage().begin_tx()?;
        provider
            .storage()
            .put_group_meta(DEVICE_META_KEY, auth.to_credential_bytes()?)?;
        provider
            .storage()
            .delete_group_meta(PENDING_ENROLLMENT_META_KEY)?;
        tx.commit()?;
        Self::finalize_device(provider, signer, auth)
    }

    /// Reload an already-initialized [`ChatDevice`] over `storage` without requiring `persona_key`.
    ///
    /// Fails if `storage` has not yet been initialized with a device identity.
    pub fn load_from_storage(storage: EncryptedRedbStorage) -> Result<Self, HandleError> {
        let provider = EncryptedOpenMlsProvider::new(storage);
        let bytes = provider
            .storage()
            .get_group_meta(DEVICE_META_KEY)?
            .ok_or_else(|| HandleError::OpenMls("device vault is not initialized".into()))?;
        let auth = DeviceAuthorization::from_credential_bytes(&bytes)?;
        let signer = SignatureKeyPair::read(
            provider.storage(),
            &auth.device_mls_pk,
            CHAT_CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| HandleError::OpenMls("persisted device signer missing from vault".into()))?;
        Self::finalize_device(provider, signer, auth)
    }

    /// Initialize or reload a [`ChatDevice`] over an already-opened [`EncryptedRedbStorage`].
    pub fn new_with_storage(
        storage: EncryptedRedbStorage,
        persona_key: &SigningKey,
        issued_seq: u64,
    ) -> Result<Self, HandleError> {
        let provider = EncryptedOpenMlsProvider::new(storage);
        let expected_persona = persona_key.verifying_key().to_bytes();

        let (signer, auth) = if let Some(bytes) =
            provider.storage().get_group_meta(DEVICE_META_KEY)?
        {
            let auth = DeviceAuthorization::from_credential_bytes(&bytes)?;
            if auth.persona_pk != expected_persona {
                return Err(HandleError::Auth(AuthError::InvalidPublicKey));
            }
            let signer = SignatureKeyPair::read(
                provider.storage(),
                &auth.device_mls_pk,
                CHAT_CIPHERSUITE.signature_algorithm(),
            )
            .ok_or_else(|| {
                HandleError::OpenMls("persisted device signer missing from vault".into())
            })?;
            (signer, auth)
        } else {
            let signer = SignatureKeyPair::new(CHAT_CIPHERSUITE.signature_algorithm())
                .map_err(|e| HandleError::OpenMls(format!("SignatureKeyPair::new: {e:?}")))?;
            let device_mls_pk: [u8; 32] = signer
                .public()
                .try_into()
                .map_err(|_| HandleError::OpenMls("expected 32-byte Ed25519 leaf key".into()))?;
            let mut device_nonce = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut device_nonce);
            let auth =
                DeviceAuthorization::sign(persona_key, device_mls_pk, device_nonce, issued_seq)?;
            let tx = provider.storage().begin_tx()?;
            signer
                .store(provider.storage())
                .map_err(|e| HandleError::OpenMls(format!("signer.store: {e:?}")))?;
            provider
                .storage()
                .put_group_meta(DEVICE_META_KEY, auth.to_credential_bytes()?)?;
            tx.commit()?;
            (signer, auth)
        };

        Self::finalize_device(provider, signer, auth)
    }

    fn finalize_device(
        provider: EncryptedOpenMlsProvider,
        signer: SignatureKeyPair,
        auth: DeviceAuthorization,
    ) -> Result<Self, HandleError> {
        let revocations =
            if let Some(bytes) = provider.storage().get_group_meta(REVOCATIONS_META_KEY)? {
                from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?
            } else {
                RevocationRegistry::new()
            };

        let cred_bytes = auth.to_credential_bytes()?;
        let credential = BasicCredential::new(cred_bytes);
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        };

        Ok(Self {
            provider,
            signer,
            auth,
            credential_with_key,
            revocations,
        })
    }

    /// Return all crash-safe pending P2P [`PendingReceiptObligation`]s persisted on this device.
    pub fn pending_receipt_obligations(
        &self,
    ) -> Result<Vec<PendingReceiptObligation>, HandleError> {
        let Some(bytes) = self
            .provider
            .storage()
            .get_group_meta(P2P_PENDING_RECEIPTS_META_KEY)?
        else {
            return Ok(Vec::new());
        };
        Ok(from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?)
    }

    /// Remove a satisfied [`PendingReceiptObligation`] matching `(group_id, delivery_id)`.
    ///
    /// Note: sending a receipt and calling `acknowledge_receipt_sent` are separate transactions,
    /// so a crash in between yields at-least-once receipt delivery (idempotent on the sender).
    /// Returns `true` if a matching obligation was found and removed.
    pub fn acknowledge_receipt_sent(
        &self,
        group_id: &[u8],
        delivery_id: &[u8; 32],
    ) -> Result<bool, HandleError> {
        let mut obligations = self.pending_receipt_obligations()?;
        let before = obligations.len();
        obligations.retain(|o| !(o.group_id == group_id && &o.delivery_id == delivery_id));
        if obligations.len() == before {
            return Ok(false);
        }
        let tx = self.provider.storage().begin_tx()?;
        if obligations.is_empty() {
            self.provider
                .storage()
                .delete_group_meta(P2P_PENDING_RECEIPTS_META_KEY)?;
        } else {
            self.provider
                .storage()
                .put_group_meta(P2P_PENDING_RECEIPTS_META_KEY, to_det_vec(&obligations)?)?;
        }
        tx.commit()?;
        Ok(true)
    }

    fn stage_revocation_in_tx(
        &self,
        rev: &DeviceRevocation,
        roster: &impl CertifiedRoster,
    ) -> Result<RevocationRegistry, HandleError> {
        let next = self.revocations.with_recorded_for_roster(rev, roster)?;
        let bytes = to_det_vec(&next)?;
        self.provider
            .storage()
            .put_group_meta(REVOCATIONS_META_KEY, bytes)?;
        Ok(next)
    }

    /// Borrow the underlying [`EncryptedRedbStorage`].
    pub fn storage(&self) -> &EncryptedRedbStorage {
        self.provider.storage()
    }

    /// Borrow the underlying [`EncryptedRedbStorage`] mutably.
    pub fn storage_mut(&mut self) -> &mut EncryptedRedbStorage {
        self.provider.storage_mut()
    }

    /// Return this device's persona Ed25519 verifying key.
    pub fn persona_pk(&self) -> [u8; 32] {
        self.auth.persona_pk
    }

    /// Return this device's MLS leaf Ed25519 verifying key.
    pub fn device_mls_pk(&self) -> [u8; 32] {
        self.auth.device_mls_pk
    }

    /// Sign `payload` with this device's vault-resident Ed25519 MLS leaf key.
    #[cfg(any(feature = "blobs", feature = "transport-protocol"))]
    pub(crate) fn sign_with_device_key(&self, payload: &[u8]) -> Result<[u8; 64], HandleError> {
        use openmls_traits::signatures::Signer as _;
        let sig = self
            .signer
            .sign(payload)
            .map_err(|e| HandleError::OpenMls(format!("device signer: {e:?}")))?;
        sig.as_slice()
            .try_into()
            .map_err(|_| HandleError::OpenMls("expected 64-byte Ed25519 signature".into()))
    }

    /// Sign a relay [`crate::transport::AuthProof`] using this device's vault-resident leaf key.
    #[cfg(feature = "transport-protocol")]
    pub fn sign_auth_proof(
        &self,
        nonce: [u8; 32],
        relay_origin: impl Into<String>,
        expires_at: u64,
    ) -> Result<crate::transport::AuthProof, HandleError> {
        crate::transport::AuthProof::sign_with_signer(
            self.device_mls_pk(),
            |msg| {
                self.sign_with_device_key(msg)
                    .map_err(|_| crate::transport::ProtocolError::InvalidSignature)
            },
            nonce,
            relay_origin,
            expires_at,
        )
        .map_err(|e| HandleError::OpenMls(format!("sign_auth_proof: {e}")))
    }

    /// Verify, persist, and record a [`DeviceRevocation`] gated by `roster`.
    pub fn record_revocation(
        &mut self,
        rev: &DeviceRevocation,
        roster: &impl CertifiedRoster,
    ) -> Result<(), HandleError> {
        let tx = self.provider.storage().begin_tx()?;
        let next = self.stage_revocation_in_tx(rev, roster)?;
        tx.commit()?;
        self.revocations = next;
        Ok(())
    }

    /// Build and persist a fresh MLS `KeyPackage` inside a storage transaction.
    pub fn create_key_package(&self) -> Result<Vec<u8>, HandleError> {
        let tx = self.provider.storage().begin_tx()?;
        let bundle: KeyPackageBundle = KeyPackage::builder()
            .build(
                CHAT_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .map_err(|e| HandleError::OpenMls(format!("KeyPackage::builder: {e:?}")))?;
        tx.commit()?;
        let kp_in = bundle.key_package();
        let msg = MlsMessageOut::from(kp_in.clone());
        let bytes = msg
            .tls_serialize_detached()
            .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
        if bytes.len() > MAX_WIRE_FRAME_BYTES {
            return Err(HandleError::FrameTooLarge {
                len: bytes.len(),
                max: MAX_WIRE_FRAME_BYTES,
            });
        }
        Ok(bytes)
    }
}

fn parse_credential_auth(
    cred: &Credential,
    actual_sig_key: &[u8],
    revocations: &RevocationRegistry,
    extra_revocation: Option<&DeviceRevocation>,
) -> Result<DeviceAuthorization, HandleError> {
    if cred.credential_type() != CredentialType::Basic {
        return Err(HandleError::CommitValidationFailed(
            "expected BasicCredential".into(),
        ));
    }
    let basic = BasicCredential::try_from(cred.clone())
        .map_err(|e| HandleError::CommitValidationFailed(format!("BasicCredential: {e:?}")))?;
    let auth = DeviceAuthorization::from_credential_bytes(basic.identity())?;
    if auth.device_mls_pk.as_slice() != actual_sig_key {
        return Err(HandleError::CommitValidationFailed(
            "DeviceAuthorization device_mls_pk does not match MLS leaf signature key".into(),
        ));
    }
    revocations.verify_unrevoked(&auth)?;
    if let Some(rev) = extra_revocation
        && rev.persona_pk == auth.persona_pk
        && rev.revoked_device_mls_pk == auth.device_mls_pk
        && auth.issued_seq <= rev.revoked_seq
    {
        return Err(HandleError::Auth(AuthError::Revoked {
            issued_seq: auth.issued_seq,
            revoked_seq: rev.revoked_seq,
        }));
    }
    Ok(auth)
}

fn mls_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(OPENMLS_MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(
            OPENMLS_OUT_OF_ORDER_TOLERANCE,
            OPENMLS_MAX_FORWARD_DISTANCE,
        ))
        .build()
}

fn mls_create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CHAT_CIPHERSUITE)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(OPENMLS_MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(
            OPENMLS_OUT_OF_ORDER_TOLERANCE,
            OPENMLS_MAX_FORWARD_DISTANCE,
        ))
        .build()
}

struct ValidatedCommitRoster {
    added_personas: Vec<[u8; 32]>,
    added_leaf_pks: Vec<[u8; 32]>,
    removed_personas: Vec<[u8; 32]>,
    removed_leaf_pks: Vec<[u8; 32]>,
    remaining_personas: BTreeSet<[u8; 32]>,
}

fn active_leaves_of(
    group: &MlsGroup,
) -> Result<Vec<(LeafNodeIndex, DeviceAuthorization)>, HandleError> {
    let mut out = Vec::new();
    for m in group.members() {
        let auth = parse_credential_auth(
            &m.credential,
            m.signature_key.as_slice(),
            &RevocationRegistry::new(),
            None,
        )?;
        out.push((m.index, auth));
    }
    Ok(out)
}

fn validate_staged_commit_on(
    group: &MlsGroup,
    staged: &StagedCommit,
    target_roster: &impl CertifiedRoster,
    revocations: &RevocationRegistry,
    extra_revocation: Option<&DeviceRevocation>,
) -> Result<ValidatedCommitRoster, HandleError> {
    let mut current_map: BTreeMap<LeafNodeIndex, DeviceAuthorization> =
        active_leaves_of(group)?.into_iter().collect();

    let mut added_entries = Vec::new();
    let mut added_personas_set = BTreeSet::new();
    for add in staged.add_proposals() {
        let leaf = add.add_proposal().key_package().leaf_node();
        let auth = parse_credential_auth(
            leaf.credential(),
            leaf.signature_key().as_slice(),
            revocations,
            extra_revocation,
        )?;
        if !target_roster.is_certified_member(&auth.persona_pk) {
            return Err(HandleError::CommitValidationFailed(
                "commit adds leaf for persona not in target roster".into(),
            ));
        }
        added_personas_set.insert(auth.persona_pk);
        added_entries.push(auth);
    }

    let mut removed_indices = BTreeSet::new();
    let mut removed_leaf_pks = Vec::new();
    let mut removed_personas_set = BTreeSet::new();

    for rem in staged.remove_proposals() {
        let idx = rem.remove_proposal().removed();
        let auth = current_map.get(&idx).ok_or_else(|| {
            HandleError::CommitValidationFailed("remove proposal targets unknown leaf".into())
        })?;
        let is_self_remove = match rem.sender() {
            Sender::Member(sender_idx) => *sender_idx == idx,
            _ => false,
        };
        let is_revoked = revocations.is_revoked(auth)
            || extra_revocation.is_some_and(|rev| {
                rev.persona_pk == auth.persona_pk
                    && rev.revoked_device_mls_pk == auth.device_mls_pk
                    && auth.issued_seq <= rev.revoked_seq
            });
        let is_re_add = added_personas_set.contains(&auth.persona_pk);
        let allowed = !target_roster.is_certified_member(&auth.persona_pk)
            || is_self_remove
            || is_revoked
            || is_re_add;
        if !allowed {
            return Err(HandleError::CommitValidationFailed(
                "unauthorized leaf removal".into(),
            ));
        }
        removed_indices.insert(idx);
        removed_leaf_pks.push(auth.device_mls_pk);
        removed_personas_set.insert(auth.persona_pk);
    }

    for qp in staged.queued_proposals() {
        if matches!(qp.proposal(), Proposal::SelfRemove) {
            let idx = match qp.sender() {
                Sender::Member(sender_idx) => *sender_idx,
                _ => {
                    return Err(HandleError::CommitValidationFailed(
                        "SelfRemove from non-member sender".into(),
                    ));
                }
            };
            let auth = current_map.get(&idx).ok_or_else(|| {
                HandleError::CommitValidationFailed("SelfRemove targets unknown leaf".into())
            })?;
            if removed_indices.insert(idx) {
                removed_leaf_pks.push(auth.device_mls_pk);
                removed_personas_set.insert(auth.persona_pk);
            }
        }
    }

    for idx in &removed_indices {
        current_map.remove(idx);
    }

    for auth in current_map.values() {
        if !target_roster.is_certified_member(&auth.persona_pk) {
            return Err(HandleError::CommitValidationFailed(
                "partial persona removal rejected: inactive persona still has active leaves".into(),
            ));
        }
    }

    let mut persona_counts: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut remaining_personas: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut total_leaves = 0usize;
    for auth in current_map.values() {
        *persona_counts.entry(auth.persona_pk).or_insert(0) += 1;
        remaining_personas.insert(auth.persona_pk);
        total_leaves += 1;
    }

    let mut added_personas = Vec::new();
    let mut added_leaf_pks = Vec::new();
    for auth in added_entries {
        let cnt = persona_counts.entry(auth.persona_pk).or_insert(0);
        *cnt += 1;
        if *cnt > MAX_DEVICES_PER_PERSONA {
            return Err(HandleError::PersonaLeafLimitExceeded { count: *cnt });
        }
        remaining_personas.insert(auth.persona_pk);
        total_leaves += 1;
        if total_leaves > MAX_GROUP_LEAVES {
            return Err(HandleError::GroupLeafLimitExceeded {
                count: total_leaves,
            });
        }
        added_personas.push(auth.persona_pk);
        added_leaf_pks.push(auth.device_mls_pk);
    }

    for upd in staged.update_proposals() {
        let leaf = upd.update_proposal().leaf_node();
        let auth = parse_credential_auth(
            leaf.credential(),
            leaf.signature_key().as_slice(),
            revocations,
            extra_revocation,
        )?;
        if !target_roster.is_certified_member(&auth.persona_pk) {
            return Err(HandleError::CommitValidationFailed(
                "commit update proposal for persona not in target roster".into(),
            ));
        }
        if let Sender::Member(idx) = upd.sender()
            && let Some(existing) = current_map.get(idx)
            && existing.persona_pk != auth.persona_pk
        {
            return Err(HandleError::CommitValidationFailed(
                "update proposal cannot swap persona_pk".into(),
            ));
        }
    }
    if let Some(leaf) = staged.update_path_leaf_node() {
        let auth = parse_credential_auth(
            leaf.credential(),
            leaf.signature_key().as_slice(),
            revocations,
            extra_revocation,
        )?;
        if !target_roster.is_certified_member(&auth.persona_pk) {
            return Err(HandleError::CommitValidationFailed(
                "commit update path for persona not in target roster".into(),
            ));
        }
    }

    Ok(ValidatedCommitRoster {
        added_personas,
        added_leaf_pks,
        removed_personas: removed_personas_set.into_iter().collect(),
        removed_leaf_pks,
        remaining_personas,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedGroupState {
    is_one_to_one: bool,
    archived: bool,
    join_epoch: u64,
    removed_leaves: BTreeMap<[u8; 32], u64>,
    #[serde(default)]
    admitted_leaves: BTreeMap<[u8; 32], u64>,
    join_frontier: Vec<[u8; 32]>,
    pruned_parents: Vec<[u8; 32]>,
    released_count: u64,
    next_pending_seq: u64,
    pending_seqs: BTreeMap<[u8; 32], u64>,
}

type LoadedHistoryState = (
    CausalHistory,
    Vec<RecordProvenance>,
    BTreeMap<[u8; 32], (u64, RecordProvenance)>,
    u64,
);

struct StagedHistoryDelta {
    released_provenance: Vec<RecordProvenance>,
    pending_persisted: BTreeMap<[u8; 32], (u64, RecordProvenance)>,
    next_pending_seq: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ParkedFutureFrame {
    msg_epoch: u64,
    #[serde(with = "serde_bytes")]
    frame_bytes: Vec<u8>,
}

/// Outcome of processing a single ordered relay mailbox frame via
/// [`ChatGroupHandle::process_mailbox_frame`].
#[derive(Clone, Debug)]
pub enum MailboxFrameResult {
    /// Frame was newly processed and committed alongside any drained/replayed events.
    Processed(Vec<ChatEvent>),
    /// Frame `(boot_id, seq)` was already durably committed.
    AlreadyProcessed,
    /// Future-epoch frame was parked for replay after the epoch commit arrives,
    /// and the relay cursor was advanced so the mailbox is not wedged.
    Parked {
        /// Relay mailbox sequence number of the parked frame.
        seq: u64,
        /// Future epoch declared on the parked frame.
        msg_epoch: u64,
    },
    /// Frame failed permanent validation; cursor advanced so subsequent frames are not stalled.
    RejectedPermanent {
        /// Relay mailbox sequence number of the rejected frame.
        seq: u64,
        /// Human-readable rejection reason.
        reason: String,
    },
}

/// Transactional encrypted group handle backed by [`EncryptedRedbStorage`].
pub struct ChatGroupHandle {
    group: MlsGroup,
    tracked: TrackedGroupHandle,
    is_one_to_one: bool,
    archived: bool,
    join_epoch: u64,
    chat_archive: Vec<Envelope>,
    app_artifacts: Vec<AppArtifact>,
    removed_leaves: BTreeMap<[u8; 32], u64>,
    admitted_leaves: BTreeMap<[u8; 32], u64>,
    join_frontier: BTreeSet<[u8; 32]>,
    pending_sync_requests: BTreeSet<[u8; 32]>,
    history: CausalHistory,
    persisted_released_provenance: Vec<RecordProvenance>,
    persisted_pending: BTreeMap<[u8; 32], (u64, RecordProvenance)>,
    next_pending_seq: u64,
    ciphertext_cache: CiphertextCache,
    rollback_snapshots: ForkSnapshotRing<EpochRollbackSnapshot>,
    local_branch_envelopes: BTreeMap<u64, Vec<Envelope>>,
    pending_events: VecDeque<ChatEvent>,
}

impl ChatGroupHandle {
    #[allow(clippy::too_many_arguments)]
    fn stage_persisted_state_for(
        &self,
        storage: &EncryptedRedbStorage,
        history: &CausalHistory,
        is_one_to_one: bool,
        archived: bool,
        join_epoch: u64,
        removed_leaves: &BTreeMap<[u8; 32], u64>,
        admitted_leaves: &BTreeMap<[u8; 32], u64>,
        join_frontier: &BTreeSet<[u8; 32]>,
    ) -> Result<StagedHistoryDelta, HandleError> {
        let group_id = history.group_id();
        let released_ids = history.released_order();
        let mut next_released_prov = Vec::with_capacity(released_ids.len());
        for (idx, msg_id) in released_ids.iter().enumerate() {
            let stored = history.get(msg_id).ok_or_else(|| {
                HandleError::OpenMls("released record missing from history".into())
            })?;
            let needs_write = match self.persisted_released_provenance.get(idx) {
                Some(&prev_prov) => prev_prov != stored.provenance,
                None => true,
            };
            if needs_write {
                let val = to_det_vec(&(stored.envelope.clone(), stored.provenance))?;
                storage.append_message(group_id, 0, idx as u64 + 1, val)?;
            }
            next_released_prov.push(stored.provenance);
        }

        let current_pending = history.pending_entries();
        let current_pending_ids: BTreeSet<[u8; 32]> =
            current_pending.iter().map(|(e, _)| e.msg_id).collect();
        for (msg_id, (seq, _)) in &self.persisted_pending {
            if !current_pending_ids.contains(msg_id) {
                storage.delete_message(group_id, u64::MAX, *seq)?;
            }
        }
        let mut next_pending = BTreeMap::new();
        let mut next_pending_seq = self.next_pending_seq.max(1);
        for (env, prov) in current_pending {
            let (seq, needs_write) = match self.persisted_pending.get(&env.msg_id) {
                Some(&(existing_seq, existing_prov)) => (existing_seq, existing_prov != prov),
                None => {
                    let s = next_pending_seq;
                    next_pending_seq += 1;
                    (s, true)
                }
            };
            if needs_write {
                let val = to_det_vec(&(env.clone(), prov))?;
                storage.append_message(group_id, u64::MAX, seq, val)?;
            }
            next_pending.insert(env.msg_id, (seq, prov));
        }

        let state = PersistedGroupState {
            is_one_to_one,
            archived,
            join_epoch,
            removed_leaves: removed_leaves.clone(),
            admitted_leaves: admitted_leaves.clone(),
            join_frontier: join_frontier.iter().copied().collect(),
            pruned_parents: history.pruned_parents().iter().copied().collect(),
            released_count: released_ids.len() as u64,
            next_pending_seq,
            pending_seqs: next_pending.iter().map(|(k, (s, _))| (*k, *s)).collect(),
        };
        let bytes = to_det_vec(&state)?;
        storage.put_group_meta(&group_state_meta_key(group_id), bytes)?;

        Ok(StagedHistoryDelta {
            released_provenance: next_released_prov,
            pending_persisted: next_pending,
            next_pending_seq,
        })
    }

    fn stage_persisted_state(
        &self,
        storage: &EncryptedRedbStorage,
    ) -> Result<StagedHistoryDelta, HandleError> {
        self.stage_persisted_state_for(
            storage,
            &self.history,
            self.is_one_to_one,
            self.archived,
            self.join_epoch,
            &self.removed_leaves,
            &self.admitted_leaves,
            &self.join_frontier,
        )
    }

    fn apply_staged_delta(&mut self, delta: StagedHistoryDelta) {
        self.persisted_released_provenance = delta.released_provenance;
        self.persisted_pending = delta.pending_persisted;
        self.next_pending_seq = delta.next_pending_seq;
    }

    fn load_history_from_storage(
        storage: &EncryptedRedbStorage,
        group_id: &[u8],
        state: &PersistedGroupState,
    ) -> Result<LoadedHistoryState, HandleError> {
        let mut released = Vec::new();
        let mut released_prov = Vec::new();
        let mut next_seq = 1u64;
        loop {
            let rows = storage.list_messages_paginated(group_id, 0, next_seq, 256)?;
            if rows.is_empty() {
                break;
            }
            let mut saw_released = false;
            for (epoch, seq, val) in rows {
                if epoch != 0 {
                    break;
                }
                saw_released = true;
                let (env, prov): (Envelope, RecordProvenance) =
                    from_det_slice(&val, MAX_STORAGE_VALUE_BYTES)?;
                released.push((env, prov));
                released_prov.push(prov);
                next_seq = seq + 1;
            }
            if !saw_released {
                break;
            }
        }

        let mut pending = Vec::new();
        let mut pending_persisted = BTreeMap::new();
        let mut next_p_seq = 1u64;
        loop {
            let rows = storage.list_messages_paginated(group_id, u64::MAX, next_p_seq, 256)?;
            if rows.is_empty() {
                break;
            }
            for (_epoch, seq, val) in rows {
                let (env, prov): (Envelope, RecordProvenance) =
                    from_det_slice(&val, MAX_STORAGE_VALUE_BYTES)?;
                pending_persisted.insert(env.msg_id, (seq, prov));
                pending.push((env, prov));
                next_p_seq = seq + 1;
            }
        }

        let history = CausalHistory::from_persisted(
            group_id.to_vec(),
            PersistedCausalHistory {
                pruned_parents: state.pruned_parents.clone(),
                released,
                pending,
            },
        )?;
        Ok((
            history,
            released_prov,
            pending_persisted,
            state.next_pending_seq.max(1),
        ))
    }

    fn record_commit_leaves(
        &mut self,
        merged_epoch: u64,
        removed_leaf_pks: Vec<[u8; 32]>,
        added_leaf_pks: Vec<[u8; 32]>,
    ) {
        for pk in removed_leaf_pks {
            self.removed_leaves.insert(pk, merged_epoch);
            self.admitted_leaves.remove(&pk);
        }
        for pk in added_leaf_pks {
            self.removed_leaves.remove(&pk);
            self.admitted_leaves.insert(pk, merged_epoch);
        }
    }

    fn rebuild_archives_from_history(
        group_id: &[u8],
        history: &CausalHistory,
    ) -> Result<(Vec<Envelope>, Vec<AppArtifact>), HandleError> {
        let mut chat_archive = Vec::new();
        let mut app_artifacts = Vec::new();
        for id in history.released_order() {
            if let Some(stored) = history.get(id) {
                match &stored.envelope.channel {
                    Channel::Chat => chat_archive.push(stored.envelope.clone()),
                    Channel::AppState(_) => {
                        let art = stored.envelope.decode_app_artifact(group_id)?;
                        app_artifacts.push(art);
                    }
                    Channel::Control => {}
                }
            }
        }
        Ok((chat_archive, app_artifacts))
    }

    fn reload_from_committed_storage(&mut self, device: &ChatDevice) -> Result<(), HandleError> {
        let gid = GroupId::from_slice(self.group_id());
        let group = MlsGroup::load(device.storage(), &gid)
            .map_err(|e| HandleError::OpenMls(format!("MlsGroup::load: {e:?}")))?
            .ok_or_else(|| HandleError::OpenMls("group missing from committed storage".into()))?;
        if let Some(bytes) = device
            .storage()
            .get_group_meta(&group_state_meta_key(self.group_id()))?
        {
            let state: PersistedGroupState = from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?;
            let (history, released_prov, pending_persisted, next_pending_seq) =
                Self::load_history_from_storage(device.storage(), self.group_id(), &state)?;
            let (chat_archive, app_artifacts) =
                Self::rebuild_archives_from_history(self.group_id(), &history)?;
            self.is_one_to_one = state.is_one_to_one;
            self.archived = state.archived;
            self.join_epoch = state.join_epoch;
            self.removed_leaves = state.removed_leaves;
            self.admitted_leaves = state.admitted_leaves;
            self.join_frontier = state.join_frontier.into_iter().collect();
            self.history = history;
            self.persisted_released_provenance = released_prov;
            self.persisted_pending = pending_persisted;
            self.next_pending_seq = next_pending_seq;
            self.chat_archive = chat_archive;
            self.app_artifacts = app_artifacts;
        }
        self.group = group;
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        Ok(())
    }

    /// Create and persist a new MLS group for `group_id_bytes`.
    pub fn create_group(
        device: &ChatDevice,
        group_id_bytes: &[u8],
        is_one_to_one: bool,
        roster: &impl CertifiedRoster,
    ) -> Result<Self, HandleError> {
        if !roster.is_certified_member(&device.persona_pk()) {
            return Err(HandleError::CommitValidationFailed(
                "creator persona not in initial roster".into(),
            ));
        }
        let group_id = GroupId::from_slice(group_id_bytes);
        let tx = device.storage().begin_tx()?;
        let group = MlsGroup::new_with_group_id(
            &device.provider,
            &device.signer,
            &mls_create_config(),
            group_id,
            device.credential_with_key.clone(),
        )
        .map_err(|e| HandleError::OpenMls(format!("MlsGroup::new_with_group_id: {e:?}")))?;
        let tracked = device.storage().bind_group_handle(group_id_bytes.to_vec());
        let mut admitted_leaves = BTreeMap::new();
        admitted_leaves.insert(device.device_mls_pk(), 0);
        let mut handle = Self {
            group,
            tracked,
            is_one_to_one,
            archived: false,
            join_epoch: 0,
            chat_archive: Vec::new(),
            app_artifacts: Vec::new(),
            removed_leaves: BTreeMap::new(),
            admitted_leaves,
            join_frontier: BTreeSet::new(),
            pending_sync_requests: BTreeSet::new(),
            history: CausalHistory::new(group_id_bytes.to_vec(), BTreeSet::new()),
            persisted_released_provenance: Vec::new(),
            persisted_pending: BTreeMap::new(),
            next_pending_seq: 1,
            ciphertext_cache: CiphertextCache::new(),
            rollback_snapshots: ForkSnapshotRing::with_capacity(MAX_FORK_ROLLBACK_EPOCHS),
            local_branch_envelopes: BTreeMap::new(),
            pending_events: VecDeque::new(),
        };
        let delta = handle.stage_persisted_state(device.storage())?;
        tx.commit()?;
        handle.apply_staged_delta(delta);
        handle.tracked = device.storage().bind_group_handle(group_id_bytes.to_vec());
        Ok(handle)
    }

    /// Join an existing MLS group from a `Welcome` frame and persist state transactionally.
    pub fn join_from_welcome(
        device: &ChatDevice,
        welcome_bytes: &[u8],
        expected_group_id: Option<&[u8]>,
        is_one_to_one: bool,
        roster: &impl CertifiedRoster,
    ) -> Result<Self, HandleError> {
        Self::join_from_welcome_inner(
            device,
            welcome_bytes,
            expected_group_id,
            is_one_to_one,
            roster,
            false,
        )
    }

    /// Rejoin a group from a `Welcome` (e.g., after `re-add` fork recovery), replacing any
    /// stale local group state for the same `group_id` in provider storage.
    pub fn rejoin_from_welcome(
        device: &ChatDevice,
        welcome_bytes: &[u8],
        expected_group_id: Option<&[u8]>,
        is_one_to_one: bool,
        roster: &impl CertifiedRoster,
    ) -> Result<Self, HandleError> {
        Self::join_from_welcome_inner(
            device,
            welcome_bytes,
            expected_group_id,
            is_one_to_one,
            roster,
            true,
        )
    }

    /// Reload a persisted [`ChatGroupHandle`] from `device`'s encrypted storage after restart.
    pub fn load_from_storage(
        device: &ChatDevice,
        group_id_bytes: &[u8],
        is_one_to_one: bool,
    ) -> Result<Option<Self>, HandleError> {
        let gid = GroupId::from_slice(group_id_bytes);
        let Some(group) = MlsGroup::load(device.storage(), &gid)
            .map_err(|e| HandleError::OpenMls(format!("MlsGroup::load: {e:?}")))?
        else {
            return Ok(None);
        };
        let tracked = device.storage().bind_group_handle(group_id_bytes.to_vec());
        if let Some(bytes) = device
            .storage()
            .get_group_meta(&group_state_meta_key(group_id_bytes))?
        {
            let state: PersistedGroupState = from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?;
            let (history, released_prov, pending_persisted, next_pending_seq) =
                Self::load_history_from_storage(device.storage(), group_id_bytes, &state)?;
            let (chat_archive, app_artifacts) =
                Self::rebuild_archives_from_history(group_id_bytes, &history)?;
            Ok(Some(Self {
                group,
                tracked,
                is_one_to_one: state.is_one_to_one,
                archived: state.archived,
                join_epoch: state.join_epoch,
                chat_archive,
                app_artifacts,
                removed_leaves: state.removed_leaves,
                admitted_leaves: state.admitted_leaves,
                join_frontier: state.join_frontier.into_iter().collect(),
                pending_sync_requests: BTreeSet::new(),
                history,
                persisted_released_provenance: released_prov,
                persisted_pending: pending_persisted,
                next_pending_seq,
                ciphertext_cache: CiphertextCache::new(),
                rollback_snapshots: ForkSnapshotRing::with_capacity(MAX_FORK_ROLLBACK_EPOCHS),
                local_branch_envelopes: BTreeMap::new(),
                pending_events: VecDeque::new(),
            }))
        } else {
            let join_epoch = group.epoch().as_u64();
            Ok(Some(Self {
                group,
                tracked,
                is_one_to_one,
                archived: false,
                join_epoch,
                chat_archive: Vec::new(),
                app_artifacts: Vec::new(),
                removed_leaves: BTreeMap::new(),
                admitted_leaves: BTreeMap::new(),
                join_frontier: BTreeSet::new(),
                pending_sync_requests: BTreeSet::new(),
                history: CausalHistory::new(group_id_bytes.to_vec(), BTreeSet::new()),
                persisted_released_provenance: Vec::new(),
                persisted_pending: BTreeMap::new(),
                next_pending_seq: 1,
                ciphertext_cache: CiphertextCache::new(),
                rollback_snapshots: ForkSnapshotRing::with_capacity(MAX_FORK_ROLLBACK_EPOCHS),
                local_branch_envelopes: BTreeMap::new(),
                pending_events: VecDeque::new(),
            }))
        }
    }

    fn join_from_welcome_inner(
        device: &ChatDevice,
        welcome_bytes: &[u8],
        expected_group_id: Option<&[u8]>,
        is_one_to_one: bool,
        roster: &impl CertifiedRoster,
        replace_old: bool,
    ) -> Result<Self, HandleError> {
        if welcome_bytes.len() > MAX_WELCOME_FRAME_BYTES {
            return Err(HandleError::FrameTooLarge {
                len: welcome_bytes.len(),
                max: MAX_WELCOME_FRAME_BYTES,
            });
        }
        let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
        let welcome = match msg_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(HandleError::UnexpectedMessageType),
        };
        let tx = device.storage().begin_tx()?;
        let mut builder =
            StagedWelcome::build_from_welcome(&device.provider, &mls_join_config(), welcome)
                .map_err(|e| {
                    HandleError::OpenMls(format!("StagedWelcome::build_from_welcome: {e:?}"))
                })?;
        if replace_old {
            builder = builder.replace_old_group();
        }
        let staged = builder
            .build()
            .map_err(|e| HandleError::OpenMls(format!("StagedWelcome::build: {e:?}")))?;

        if let Some(expected) = expected_group_id
            && staged.group_context().group_id().as_slice() != expected
        {
            return Err(HandleError::WelcomeValidationFailed(
                "welcome group_id does not match expected group_id".into(),
            ));
        }

        let mut persona_counts: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        let mut welcome_leaves = Vec::new();
        let mut total_leaves = 0usize;
        for member in staged.members() {
            let auth = parse_credential_auth(
                &member.credential,
                member.signature_key.as_slice(),
                &device.revocations,
                None,
            )
            .map_err(|e| HandleError::WelcomeValidationFailed(e.to_string()))?;
            if !roster.is_certified_member(&auth.persona_pk) {
                return Err(HandleError::WelcomeValidationFailed(
                    "welcome includes persona not in roster".into(),
                ));
            }
            welcome_leaves.push(auth.device_mls_pk);
            let cnt = persona_counts.entry(auth.persona_pk).or_insert(0);
            *cnt += 1;
            if *cnt > MAX_DEVICES_PER_PERSONA {
                return Err(HandleError::PersonaLeafLimitExceeded { count: *cnt });
            }
            total_leaves += 1;
            if total_leaves > MAX_GROUP_LEAVES {
                return Err(HandleError::GroupLeafLimitExceeded {
                    count: total_leaves,
                });
            }
        }

        let group = staged
            .into_group(&device.provider)
            .map_err(|e| HandleError::OpenMls(format!("into_group: {e:?}")))?;
        let join_epoch = group.epoch().as_u64();
        let gid_bytes = group.group_id().as_slice().to_vec();
        let tracked = device.storage().bind_group_handle(gid_bytes.clone());
        let admitted_leaves = welcome_leaves
            .into_iter()
            .map(|pk| (pk, join_epoch))
            .collect();

        let mut handle = Self {
            group,
            tracked,
            is_one_to_one,
            archived: false,
            join_epoch,
            chat_archive: Vec::new(),
            app_artifacts: Vec::new(),
            removed_leaves: BTreeMap::new(),
            admitted_leaves,
            join_frontier: BTreeSet::new(),
            pending_sync_requests: BTreeSet::new(),
            history: CausalHistory::new(gid_bytes.clone(), BTreeSet::new()),
            persisted_released_provenance: Vec::new(),
            persisted_pending: BTreeMap::new(),
            next_pending_seq: 1,
            ciphertext_cache: CiphertextCache::new(),
            rollback_snapshots: ForkSnapshotRing::with_capacity(MAX_FORK_ROLLBACK_EPOCHS),
            local_branch_envelopes: BTreeMap::new(),
            pending_events: VecDeque::new(),
        };
        let delta = handle.stage_persisted_state(device.storage())?;
        tx.commit()?;
        handle.apply_staged_delta(delta);
        handle.tracked = device.storage().bind_group_handle(gid_bytes);
        Ok(handle)
    }

    /// Return the current MLS epoch.
    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// Return `true` if the group is archived/terminated.
    pub fn is_archived(&self) -> bool {
        self.archived
    }

    /// Return the group identifier bytes.
    pub fn group_id(&self) -> &[u8] {
        self.group.group_id().as_slice()
    }

    /// Return all delivered `Channel::Chat` envelopes.
    pub fn chat_archive(&self) -> &[Envelope] {
        &self.chat_archive
    }

    /// Return all delivered verified [`AppArtifact`] values.
    pub fn app_artifacts(&self) -> &[AppArtifact] {
        &self.app_artifacts
    }

    /// Borrow the group's [`CausalHistory`].
    pub fn history(&self) -> &CausalHistory {
        &self.history
    }

    /// Borrow the group's [`CiphertextCache`].
    pub fn ciphertext_cache(&self) -> &CiphertextCache {
        &self.ciphertext_cache
    }

    /// Return this device's MLS leaf index in the group.
    pub fn own_leaf_index(&self) -> LeafNodeIndex {
        self.group.own_leaf_index()
    }

    /// Drain any additional [`ChatEvent`]s released by causal DAG cascades.
    pub fn drain_events(&mut self) -> Vec<ChatEvent> {
        self.pending_events.drain(..).collect()
    }

    fn future_epoch_park_key(group_id: &[u8]) -> Vec<u8> {
        const PREFIX: &[u8] = b"mesh/chat/future_epoch_park/v1/";
        let mut key = Vec::with_capacity(PREFIX.len() + group_id.len());
        key.extend_from_slice(PREFIX);
        key.extend_from_slice(group_id);
        key
    }

    /// Park a `FutureEpoch` wire frame in a bounded per-group buffer and atomically
    /// commit optional caller metadata (e.g. a [`crate::transport::RelayCursor`]).
    ///
    /// Returns `Ok(false)` without mutating storage if `msg_epoch` is not within
    /// `1..=MAX_PARKED_EPOCH_AHEAD` ahead of `self.epoch()` or `frame_bytes` exceeds
    /// [`crate::limits::MAX_PARKED_FUTURE_BYTES`].
    pub fn park_future_epoch_frame_with_meta(
        &self,
        device: &ChatDevice,
        msg_epoch: u64,
        frame_bytes: &[u8],
        extra_meta: Option<(&[u8], Vec<u8>)>,
    ) -> Result<bool, HandleError> {
        let cur = self.epoch();
        if msg_epoch <= cur
            || msg_epoch > cur.saturating_add(crate::limits::MAX_PARKED_EPOCH_AHEAD)
            || frame_bytes.len() > crate::limits::MAX_PARKED_FUTURE_BYTES
        {
            return Ok(false);
        }
        let park_key = Self::future_epoch_park_key(self.group_id());
        let mut parked: Vec<ParkedFutureFrame> =
            if let Some(bytes) = device.storage().get_group_meta(&park_key)? {
                from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?
            } else {
                Vec::new()
            };

        if !parked.iter().any(|p| p.frame_bytes == frame_bytes) {
            let mut total_bytes: usize = parked.iter().map(|p| p.frame_bytes.len()).sum();
            while parked.len() >= crate::limits::MAX_PARKED_FUTURE_FRAMES
                || total_bytes.saturating_add(frame_bytes.len())
                    > crate::limits::MAX_PARKED_FUTURE_BYTES
            {
                if parked.is_empty() {
                    break;
                }
                let removed = parked.remove(0);
                total_bytes = total_bytes.saturating_sub(removed.frame_bytes.len());
            }
            parked.push(ParkedFutureFrame {
                msg_epoch,
                frame_bytes: frame_bytes.to_vec(),
            });
        }

        let tx = device.storage().begin_tx()?;
        device
            .storage()
            .put_group_meta(&park_key, to_det_vec(&parked)?)?;
        if let Some((k, v)) = extra_meta {
            device.storage().put_group_meta(k, v)?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Replay any parked future-epoch frames that now match `self.epoch()`.
    ///
    /// Invalid or stale (`msg_epoch < self.epoch()`) frames are dropped; frames
    /// still in a future epoch remain parked.
    pub fn replay_parked_future_frames(
        &mut self,
        device: &mut ChatDevice,
        target_roster: &impl CertifiedRoster,
    ) -> Result<Vec<ChatEvent>, HandleError> {
        let park_key = Self::future_epoch_park_key(self.group_id());
        let Some(bytes) = device.storage().get_group_meta(&park_key)? else {
            return Ok(Vec::new());
        };
        let mut parked: Vec<ParkedFutureFrame> = from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?;
        if parked.is_empty() {
            return Ok(Vec::new());
        }

        let initial_len = parked.len();
        let mut replayed = Vec::new();
        loop {
            let cur_epoch = self.epoch();
            let mut next_parked = Vec::with_capacity(parked.len());
            let mut progressed = false;
            for entry in parked {
                if entry.msg_epoch < cur_epoch {
                    progressed = true;
                    continue;
                }
                if entry.msg_epoch > cur_epoch {
                    next_parked.push(entry);
                    continue;
                }
                match self.receive_frame(device, &entry.frame_bytes, target_roster) {
                    Ok(ev) => {
                        replayed.push(ev);
                        replayed.extend(self.drain_events());
                        progressed = true;
                    }
                    Err(err) if err.is_retryable() => {
                        next_parked.push(entry);
                    }
                    Err(_) => {
                        progressed = true;
                    }
                }
            }
            parked = next_parked;
            if !progressed || parked.is_empty() {
                break;
            }
        }

        if parked.len() != initial_len {
            let tx = device.storage().begin_tx()?;
            if parked.is_empty() {
                device.storage().delete_group_meta(&park_key)?;
            } else {
                device
                    .storage()
                    .put_group_meta(&park_key, to_det_vec(&parked)?)?;
            }
            tx.commit()?;
        }
        Ok(replayed)
    }

    /// Replay any parked future-epoch frames that now match `self.epoch()` through the
    /// durable P2P receive path (`receive_p2p_frame`), preserving P2P deduplication and
    /// receipt obligation persistence.
    pub fn replay_parked_p2p_frames(
        &mut self,
        device: &mut ChatDevice,
        target_roster: &impl CertifiedRoster,
        send_receipts: bool,
    ) -> Result<Vec<P2pReceiveOutcome>, HandleError> {
        let park_key = Self::future_epoch_park_key(self.group_id());
        let Some(bytes) = device.storage().get_group_meta(&park_key)? else {
            return Ok(Vec::new());
        };
        let mut parked: Vec<ParkedFutureFrame> = from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?;
        if parked.is_empty() {
            return Ok(Vec::new());
        }

        let initial_len = parked.len();
        let mut replayed = Vec::new();
        loop {
            let cur_epoch = self.epoch();
            let mut next_parked = Vec::with_capacity(parked.len());
            let mut progressed = false;
            for entry in parked {
                if entry.msg_epoch < cur_epoch {
                    progressed = true;
                    continue;
                }
                if entry.msg_epoch > cur_epoch {
                    next_parked.push(entry);
                    continue;
                }
                match self.receive_p2p_frame(
                    device,
                    &entry.frame_bytes,
                    target_roster,
                    send_receipts,
                ) {
                    Ok(outcome) => {
                        replayed.push(outcome);
                        progressed = true;
                    }
                    Err(err) if err.is_retryable() => {
                        next_parked.push(entry);
                    }
                    Err(_) => {
                        progressed = true;
                    }
                }
            }
            parked = next_parked;
            if !progressed || parked.is_empty() {
                break;
            }
        }

        if parked.len() != initial_len {
            let tx = device.storage().begin_tx()?;
            if parked.is_empty() {
                device.storage().delete_group_meta(&park_key)?;
            } else {
                device
                    .storage()
                    .put_group_meta(&park_key, to_det_vec(&parked)?)?;
            }
            tx.commit()?;
        }
        Ok(replayed)
    }

    /// Return the sorted epochs of any currently parked future-epoch frames for this group.
    pub fn parked_future_frame_epochs(&self, device: &ChatDevice) -> Result<Vec<u64>, HandleError> {
        let park_key = Self::future_epoch_park_key(self.group_id());
        let Some(bytes) = device.storage().get_group_meta(&park_key)? else {
            return Ok(Vec::new());
        };
        let parked: Vec<ParkedFutureFrame> = from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?;
        let mut epochs: Vec<u64> = parked.into_iter().map(|p| p.msg_epoch).collect();
        epochs.sort_unstable();
        Ok(epochs)
    }

    /// Shared mailbox frame processor for both Rust `ChatTransportDriver` and FFI bindings.
    #[cfg(feature = "transport-protocol")]
    #[allow(clippy::too_many_arguments)]
    pub fn process_mailbox_frame(
        &mut self,
        device: &mut ChatDevice,
        mailbox_id: &[u8; 32],
        boot_id: [u8; 16],
        expected_next_seq: u64,
        seq: u64,
        frame_bytes: &[u8],
        roster: &impl CertifiedRoster,
    ) -> Result<MailboxFrameResult, HandleError> {
        let cursor_key = crate::transport::relay_cursor_meta_key(mailbox_id);
        if let Some(bytes) = device.storage().get_group_meta(&cursor_key)? {
            let existing: crate::transport::RelayCursor =
                from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?;
            if existing.boot_id == boot_id {
                if seq <= existing.last_seq {
                    if let Ok(replayed) = self.replay_parked_future_frames(device, roster)
                        && !replayed.is_empty()
                    {
                        return Ok(MailboxFrameResult::Processed(replayed));
                    }
                    return Ok(MailboxFrameResult::AlreadyProcessed);
                }
                let expected = existing.last_seq.saturating_add(1);
                if seq > expected {
                    return Err(HandleError::SequenceGap { expected, got: seq });
                }
            } else if seq > expected_next_seq {
                return Err(HandleError::SequenceGap {
                    expected: expected_next_seq,
                    got: seq,
                });
            }
        } else if seq > expected_next_seq {
            return Err(HandleError::SequenceGap {
                expected: expected_next_seq,
                got: seq,
            });
        }

        let mut pre_replayed = self
            .replay_parked_future_frames(device, roster)
            .unwrap_or_default();
        let next_cursor = crate::transport::RelayCursor {
            boot_id,
            last_seq: seq,
        };
        let cursor_bytes = to_det_vec(&next_cursor)?;
        match self.receive_frame_with_relay_cursor(
            device,
            frame_bytes,
            roster,
            mailbox_id,
            &next_cursor,
        ) {
            Ok(primary) => {
                let mut events = std::mem::take(&mut pre_replayed);
                events.push(primary.clone());
                events.extend(self.drain_events());
                if matches!(
                    primary,
                    ChatEvent::CommitMerged { .. } | ChatEvent::MemberJoined { .. }
                ) && let Ok(replayed) = self.replay_parked_future_frames(device, roster)
                {
                    events.extend(replayed);
                }
                Ok(MailboxFrameResult::Processed(events))
            }
            Err(HandleError::FutureEpoch { msg_epoch, .. }) => {
                if self.park_future_epoch_frame_with_meta(
                    device,
                    msg_epoch,
                    frame_bytes,
                    Some((&cursor_key, cursor_bytes.clone())),
                )? {
                    Ok(MailboxFrameResult::Parked { seq, msg_epoch })
                } else {
                    let tx = device.storage().begin_tx()?;
                    device.storage().put_group_meta(&cursor_key, cursor_bytes)?;
                    tx.commit()?;
                    Ok(MailboxFrameResult::RejectedPermanent {
                        seq,
                        reason: format!(
                            "future epoch {msg_epoch} outside park window from {}",
                            self.epoch()
                        ),
                    })
                }
            }
            Err(err) if err.is_retryable() => Err(err),
            Err(perm_err) => {
                let tx = device.storage().begin_tx()?;
                device.storage().put_group_meta(&cursor_key, cursor_bytes)?;
                tx.commit()?;
                Ok(MailboxFrameResult::RejectedPermanent {
                    seq,
                    reason: perm_err.to_string(),
                })
            }
        }
    }

    /// Return all active MLS leaf indices paired with their verified [`DeviceAuthorization`].
    pub fn active_leaves(&self) -> Result<Vec<(LeafNodeIndex, DeviceAuthorization)>, HandleError> {
        active_leaves_of(&self.group)
    }

    /// Derive an epoch-bound MLS exporter secret (RFC 9420 §8.5) of `key_length`
    /// bytes using `label` and `context`.
    pub fn export_secret(
        &self,
        device: &ChatDevice,
        label: &str,
        context: &[u8],
        key_length: usize,
    ) -> Result<Vec<u8>, HandleError> {
        if label.is_empty() || label.len() > 256 || context.len() > 1024 {
            return Err(HandleError::OpenMls(
                "invalid export_secret label or context length".to_owned(),
            ));
        }
        if key_length == 0 || key_length > 256 {
            return Err(HandleError::OpenMls(
                "export_secret key_length must be in 1..=256".to_owned(),
            ));
        }
        self.group
            .export_secret(device.provider.crypto(), label, context, key_length)
            .map_err(|e| HandleError::OpenMls(e.to_string()))
    }

    /// Look up the admitted join epoch for `(persona_pk, device_pk)` in this group.
    ///
    /// Returns `None` unless `group_id` matches, `persona_pk` is currently certified in `roster`,
    /// `device_pk` is an active leaf belonging to `persona_pk`, and its join epoch was recorded.
    pub fn admitted_device_join_epoch(
        &self,
        group_id: &[u8],
        persona_pk: &[u8; 32],
        device_pk: &[u8; 32],
        roster: &impl CertifiedRoster,
    ) -> Option<u64> {
        if group_id != self.group_id() || !roster.is_certified_member(persona_pk) {
            return None;
        }
        let is_active = self.group.members().any(|member| {
            let Ok(basic) = BasicCredential::try_from(member.credential.clone()) else {
                return false;
            };
            let Ok(auth) = DeviceAuthorization::from_credential_bytes(basic.identity()) else {
                return false;
            };
            auth.persona_pk == *persona_pk
                && auth.device_mls_pk == *device_pk
                && auth.device_mls_pk.as_slice() == member.signature_key.as_slice()
        });
        if !is_active {
            return None;
        }
        self.admitted_leaves.get(device_pk).copied()
    }

    fn capture_rollback_snapshot(&mut self, device: &ChatDevice) -> Result<(), HandleError> {
        let snap = EpochRollbackSnapshot::capture(device.storage(), self.group_id(), self.epoch())?;
        self.rollback_snapshots.push(snap.epoch, snap);
        Ok(())
    }

    fn validate_and_merge_pending_commit(
        &mut self,
        device: &ChatDevice,
        target_roster: &impl CertifiedRoster,
        extra_revocation: Option<&DeviceRevocation>,
    ) -> Result<MergedCommitLeaves, HandleError> {
        let mut removed_leaf_pks = Vec::new();
        let mut added_leaf_pks = Vec::new();
        if let Some(pending) = self.group.pending_commit() {
            match validate_staged_commit_on(
                &self.group,
                pending,
                target_roster,
                &device.revocations,
                extra_revocation,
            ) {
                Ok(v) => {
                    removed_leaf_pks = v.removed_leaf_pks;
                    added_leaf_pks = v.added_leaf_pks;
                }
                Err(e) => {
                    let _ = self.group.clear_pending_commit(device.provider.storage());
                    return Err(e);
                }
            }
        }
        self.capture_rollback_snapshot(device)?;
        self.group
            .merge_pending_commit(&device.provider)
            .map_err(|e| HandleError::OpenMls(format!("merge_pending_commit: {e:?}")))?;
        Ok((removed_leaf_pks, added_leaf_pks))
    }

    /// Add one or more `KeyPackage`s, validate the resulting commit & frame sizes, persist, then merge.
    pub fn add_leaves(
        &mut self,
        device: &ChatDevice,
        key_package_bytes: &[&[u8]],
        target_roster: &impl CertifiedRoster,
    ) -> Result<(Vec<u8>, Vec<u8>), HandleError> {
        if self.archived {
            return Err(HandleError::GroupArchived);
        }
        device.storage().ensure_fresh_handle(&self.tracked)?;
        let mut key_packages = Vec::with_capacity(key_package_bytes.len());
        for raw in key_package_bytes {
            if raw.len() > MAX_WIRE_FRAME_BYTES {
                return Err(HandleError::FrameTooLarge {
                    len: raw.len(),
                    max: MAX_WIRE_FRAME_BYTES,
                });
            }
            let msg_in = MlsMessageIn::tls_deserialize_exact(raw)
                .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
            let kp_in = match msg_in.extract() {
                MlsMessageBodyIn::KeyPackage(kp) => kp,
                _ => return Err(HandleError::UnexpectedMessageType),
            };
            let kp = kp_in
                .validate(device.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|e| HandleError::OpenMls(format!("KeyPackage::validate: {e:?}")))?;
            let auth = parse_credential_auth(
                kp.leaf_node().credential(),
                kp.leaf_node().signature_key().as_slice(),
                &device.revocations,
                None,
            )?;
            if !target_roster.is_certified_member(&auth.persona_pk) {
                return Err(HandleError::CommitValidationFailed(
                    "cannot add leaf for persona not in target roster".into(),
                ));
            }
            key_packages.push(kp);
        }

        let tx = device.storage().begin_tx()?;
        let (commit_out, welcome_out, _group_info) = self
            .group
            .add_members(&device.provider, &device.signer, &key_packages)
            .map_err(|e| HandleError::OpenMls(format!("add_members: {e:?}")))?;

        let commit_res = (|| -> Result<(Vec<u8>, Vec<u8>), HandleError> {
            let mls_commit = commit_out
                .tls_serialize_detached()
                .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
            let wire_commit = WireFrame::Mls(mls_commit).encode_bounded()?;
            let welcome_bytes = welcome_out
                .tls_serialize_detached()
                .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
            if welcome_bytes.len() > MAX_WELCOME_FRAME_BYTES {
                return Err(HandleError::FrameTooLarge {
                    len: welcome_bytes.len(),
                    max: MAX_WELCOME_FRAME_BYTES,
                });
            }
            Ok((wire_commit, welcome_bytes))
        })();

        let (wire_commit, welcome_bytes) = match commit_res {
            Ok(pair) => pair,
            Err(e) => {
                let _ = self.group.clear_pending_commit(device.provider.storage());
                return Err(e);
            }
        };

        let (removed_leaf_pks, added_leaf_pks) =
            self.validate_and_merge_pending_commit(device, target_roster, None)?;
        self.record_commit_leaves(self.epoch(), removed_leaf_pks, added_leaf_pks);
        let delta = self.stage_persisted_state(device.storage())?;
        device.storage().stage_outbox_frame(wire_commit.clone())?;
        device.storage().stage_outbox_frame(welcome_bytes.clone())?;
        tx.commit()?;
        self.apply_staged_delta(delta);
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        Ok((wire_commit, welcome_bytes))
    }

    /// Remove a single revoked device leaf while keeping the persona's other active leaves.
    pub fn revoke_device(
        &mut self,
        device: &mut ChatDevice,
        revocation: &DeviceRevocation,
        target_roster: &impl CertifiedRoster,
    ) -> Result<Vec<u8>, HandleError> {
        if self.archived {
            return Err(HandleError::GroupArchived);
        }
        device.storage().ensure_fresh_handle(&self.tracked)?;
        revocation.verify()?;

        let (target_idx, target_auth) = self
            .active_leaves()?
            .into_iter()
            .find(|(_, auth)| {
                auth.persona_pk == revocation.persona_pk
                    && auth.device_mls_pk == revocation.revoked_device_mls_pk
            })
            .ok_or_else(|| {
                HandleError::CommitValidationFailed("revoked device leaf not found in group".into())
            })?;

        if target_auth.issued_seq > revocation.revoked_seq {
            return Err(HandleError::CommitValidationFailed(
                "stale revocation: revoked_seq < leaf issued_seq".into(),
            ));
        }

        let tx = device.storage().begin_tx()?;
        let (commit_out, _welcome, _gi) = self
            .group
            .remove_members(&device.provider, &device.signer, &[target_idx])
            .map_err(|e| HandleError::OpenMls(format!("remove_members: {e:?}")))?;

        let wire_res = (|| -> Result<Vec<u8>, HandleError> {
            let mls_commit = commit_out
                .tls_serialize_detached()
                .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
            WireFrame::RevocationCommit {
                revocation: revocation.clone(),
                commit: mls_commit,
            }
            .encode_bounded()
        })();

        let wire_bytes = match wire_res {
            Ok(b) => b,
            Err(e) => {
                let _ = self.group.clear_pending_commit(device.provider.storage());
                return Err(e);
            }
        };

        let (removed_leaf_pks, added_leaf_pks) =
            self.validate_and_merge_pending_commit(device, target_roster, Some(revocation))?;
        self.record_commit_leaves(self.epoch(), removed_leaf_pks, added_leaf_pks);
        let next_revocations = device.stage_revocation_in_tx(revocation, target_roster)?;
        let delta = self.stage_persisted_state(device.storage())?;
        device.storage().stage_outbox_frame(wire_bytes.clone())?;
        tx.commit()?;
        self.apply_staged_delta(delta);
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        device.revocations = next_revocations;
        Ok(wire_bytes)
    }

    /// Remove all MLS leaves belonging to `target_persona_pk` in a single Commit.
    pub fn remove_persona(
        &mut self,
        device: &ChatDevice,
        target_persona_pk: [u8; 32],
        target_roster: &impl CertifiedRoster,
    ) -> Result<Vec<u8>, HandleError> {
        if self.archived {
            return Err(HandleError::GroupArchived);
        }
        device.storage().ensure_fresh_handle(&self.tracked)?;
        if target_roster.is_certified_member(&target_persona_pk) {
            return Err(HandleError::CommitValidationFailed(
                "cannot remove persona that is still active in target_roster".into(),
            ));
        }

        let mut indices = Vec::new();
        for (idx, auth) in self.active_leaves()? {
            if auth.persona_pk == target_persona_pk {
                indices.push(idx);
            }
        }
        if indices.is_empty() {
            return Err(HandleError::CommitValidationFailed(
                "target persona has no active leaves".into(),
            ));
        }

        let tx = device.storage().begin_tx()?;
        let (commit_out, _welcome, _gi) = self
            .group
            .remove_members(&device.provider, &device.signer, &indices)
            .map_err(|e| HandleError::OpenMls(format!("remove_members: {e:?}")))?;

        let wire_res = (|| -> Result<Vec<u8>, HandleError> {
            let mls_commit = commit_out
                .tls_serialize_detached()
                .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
            WireFrame::Mls(mls_commit).encode_bounded()
        })();

        let wire_bytes = match wire_res {
            Ok(b) => b,
            Err(e) => {
                let _ = self.group.clear_pending_commit(device.provider.storage());
                return Err(e);
            }
        };

        let (removed_leaf_pks, added_leaf_pks) =
            self.validate_and_merge_pending_commit(device, target_roster, None)?;
        self.record_commit_leaves(self.epoch(), removed_leaf_pks, added_leaf_pks);
        let delta = self.stage_persisted_state(device.storage())?;
        device.storage().stage_outbox_frame(wire_bytes.clone())?;
        tx.commit()?;
        self.apply_staged_delta(delta);
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        Ok(wire_bytes)
    }

    /// Commit queued pending proposals (e.g. `Remove` in groups of size >= 3).
    pub fn commit_pending_proposals(
        &mut self,
        device: &ChatDevice,
        target_roster: &impl CertifiedRoster,
    ) -> Result<Vec<u8>, HandleError> {
        if self.archived {
            return Err(HandleError::GroupArchived);
        }
        device.storage().ensure_fresh_handle(&self.tracked)?;

        let tx = device.storage().begin_tx()?;
        let (commit_out, _welcome, _gi) = self
            .group
            .commit_to_pending_proposals(&device.provider, &device.signer)
            .map_err(|e| HandleError::OpenMls(format!("commit_to_pending_proposals: {e:?}")))?;

        let wire_res = (|| -> Result<Vec<u8>, HandleError> {
            let mls_commit = commit_out
                .tls_serialize_detached()
                .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
            WireFrame::Mls(mls_commit).encode_bounded()
        })();

        let wire_bytes = match wire_res {
            Ok(b) => b,
            Err(e) => {
                let _ = self.group.clear_pending_commit(device.provider.storage());
                return Err(e);
            }
        };

        let (removed_leaf_pks, added_leaf_pks) =
            self.validate_and_merge_pending_commit(device, target_roster, None)?;
        self.record_commit_leaves(self.epoch(), removed_leaf_pks, added_leaf_pks);
        let delta = self.stage_persisted_state(device.storage())?;
        device.storage().stage_outbox_frame(wire_bytes.clone())?;
        tx.commit()?;
        self.apply_staged_delta(delta);
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        Ok(wire_bytes)
    }

    /// Construct a Commit removing arbitrary leaf indices without checking full-persona removal.
    #[cfg(any(test, feature = "test-support"))]
    pub fn build_unchecked_remove_commit_for_test(
        &mut self,
        device: &ChatDevice,
        indices: &[LeafNodeIndex],
    ) -> Result<Vec<u8>, HandleError> {
        device.storage().ensure_fresh_handle(&self.tracked)?;
        let tx = device.storage().begin_tx()?;
        let (commit_out, _welcome, _gi) = self
            .group
            .remove_members(&device.provider, &device.signer, indices)
            .map_err(|e| HandleError::OpenMls(format!("remove_members: {e:?}")))?;
        self.group
            .merge_pending_commit(&device.provider)
            .map_err(|e| HandleError::OpenMls(format!("merge_pending_commit: {e:?}")))?;
        let mls_commit = commit_out
            .tls_serialize_detached()
            .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
        let wire = WireFrame::Mls(mls_commit).encode_bounded()?;
        tx.commit()?;
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        Ok(wire)
    }

    /// Leave the group: archives locally immediately and returns a signed MLS Remove proposal.
    pub fn leave_group(&mut self, device: &ChatDevice) -> Result<Vec<u8>, HandleError> {
        if self.archived {
            return Err(HandleError::GroupArchived);
        }
        device.storage().ensure_fresh_handle(&self.tracked)?;
        let tx = device.storage().begin_tx()?;
        let msg_out = self
            .group
            .leave_group(&device.provider, &device.signer)
            .map_err(|e| HandleError::OpenMls(format!("leave_group: {e:?}")))?;
        let mls_bytes = msg_out
            .tls_serialize_detached()
            .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
        let wire_bytes = WireFrame::Mls(mls_bytes).encode_bounded()?;
        self.archived = true;
        let delta = self.stage_persisted_state(device.storage())?;
        device.storage().stage_outbox_frame(wire_bytes.clone())?;
        tx.commit()?;
        self.apply_staged_delta(delta);
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        Ok(wire_bytes)
    }

    /// Encrypt and persist a `Channel::Chat` message.
    pub fn send_chat(
        &mut self,
        device: &ChatDevice,
        text: &str,
        parents: Vec<[u8; 32]>,
    ) -> Result<(Envelope, Vec<u8>), HandleError> {
        self.send_envelope(device, Channel::Chat, text.as_bytes().to_vec(), parents)
    }

    /// Validate, encode, encrypt, and persist a typed [`crate::qol::ChatContent`] message
    /// (such as `Reply`, `Reaction`, `Edit`, `Delete`, or `Blob`) on `Channel::Chat`.
    pub fn send_chat_content(
        &mut self,
        device: &ChatDevice,
        content: &crate::qol::ChatContent,
        parents: Vec<[u8; 32]>,
    ) -> Result<(Envelope, Vec<u8>), HandleError> {
        let bytes = content.to_bytes()?;
        self.send_envelope(device, Channel::Chat, bytes, parents)
    }

    /// Encrypt and persist a `Channel::AppState` message carrying a group-bound [`AppArtifact`].
    pub fn send_app_state(
        &mut self,
        device: &ChatDevice,
        artifact: &AppArtifact,
        parents: Vec<[u8; 32]>,
    ) -> Result<(Envelope, Vec<u8>), HandleError> {
        artifact.verify_for_group(self.group_id())?;
        let body = to_det_vec(artifact)?;
        self.send_envelope(
            device,
            Channel::AppState(artifact.namespace.clone()),
            body,
            parents,
        )
    }

    fn send_envelope(
        &mut self,
        device: &ChatDevice,
        channel: Channel,
        body: Vec<u8>,
        parents: Vec<[u8; 32]>,
    ) -> Result<(Envelope, Vec<u8>), HandleError> {
        if self.archived {
            return Err(HandleError::GroupArchived);
        }
        device.storage().ensure_fresh_handle(&self.tracked)?;
        let epoch = self.epoch();
        let env = Envelope::new(
            self.group_id().to_vec(),
            channel,
            epoch,
            device.persona_pk(),
            device.device_mls_pk(),
            parents,
            body,
        )?;
        let payload_bytes = env.to_cbor_bytes()?;

        let tx = device.storage().begin_tx()?;
        let msg_out = self
            .group
            .create_message(&device.provider, &device.signer, &payload_bytes)
            .map_err(|e| HandleError::OpenMls(format!("create_message: {e:?}")))?;
        let mls_bytes = msg_out
            .tls_serialize_detached()
            .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
        let wire_bytes = WireFrame::Mls(mls_bytes).encode_bounded()?;
        let delta = if !matches!(env.channel, Channel::Control) {
            self.ciphertext_cache
                .insert(env.msg_id, epoch, wire_bytes.clone());
            let _ = self
                .history
                .insert_live(VerifiedLiveEnvelope::from_authenticated_mls(env.clone()));
            self.local_branch_envelopes
                .entry(epoch)
                .or_default()
                .push(env.clone());
            Some(self.stage_persisted_state(device.storage())?)
        } else {
            None
        };
        device.storage().stage_outbox_frame(wire_bytes.clone())?;
        tx.commit()?;
        if let Some(delta) = delta {
            self.apply_staged_delta(delta);
        }
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        Ok((env, wire_bytes))
    }

    /// Issue a self-update Commit (useful for PCS rotation or concurrent commit handling).
    pub fn self_update_commit(
        &mut self,
        device: &ChatDevice,
        target_roster: &impl CertifiedRoster,
    ) -> Result<Vec<u8>, HandleError> {
        if self.archived {
            return Err(HandleError::GroupArchived);
        }
        device.storage().ensure_fresh_handle(&self.tracked)?;

        let tx = device.storage().begin_tx()?;
        let bundle = self
            .group
            .self_update(
                &device.provider,
                &device.signer,
                LeafNodeParameters::default(),
            )
            .map_err(|e| HandleError::OpenMls(format!("self_update: {e:?}")))?;
        let (commit_out, _welcome, _gi) = bundle.into_contents();
        let mls_commit = match commit_out.tls_serialize_detached() {
            Ok(b) => b,
            Err(e) => {
                let _ = self.group.clear_pending_commit(device.provider.storage());
                return Err(HandleError::TlsCodec(e.to_string()));
            }
        };
        let wire_bytes = match WireFrame::Mls(mls_commit).encode_bounded() {
            Ok(b) => b,
            Err(e) => {
                let _ = self.group.clear_pending_commit(device.provider.storage());
                return Err(e);
            }
        };
        let (removed_leaf_pks, added_leaf_pks) =
            self.validate_and_merge_pending_commit(device, target_roster, None)?;
        self.record_commit_leaves(self.epoch(), removed_leaf_pks, added_leaf_pks);
        let delta = self.stage_persisted_state(device.storage())?;
        device.storage().stage_outbox_frame(wire_bytes.clone())?;
        tx.commit()?;
        self.apply_staged_delta(delta);
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        Ok(wire_bytes)
    }

    /// Transactional, group-scoped fast-path fork recovery within [`MAX_FORK_ROLLBACK_EPOCHS`].
    ///
    /// Restores and validates `winning_commit_bytes` inside a staged [`EncryptedRedbStorage`]
    /// transaction; if validation or merge fails, the transaction rolls back automatically so
    /// live group state, other groups on `device`, and the rollback snapshot remain untouched.
    pub fn recover_from_fork(
        &mut self,
        device: &mut ChatDevice,
        winning_commit_bytes: &[u8],
        target_roster: &impl CertifiedRoster,
    ) -> Result<Vec<Vec<u8>>, HandleError> {
        device.storage().ensure_fresh_handle(&self.tracked)?;
        let losing_epoch = self.epoch();
        let snap = self
            .rollback_snapshots
            .latest()
            .map(|(_, s)| s.clone())
            .ok_or_else(|| {
                HandleError::OpenMls(
                    "no rollback snapshot available within MAX_FORK_ROLLBACK_EPOCHS".into(),
                )
            })?;
        if snap.epoch + 1 != losing_epoch {
            return Err(HandleError::OpenMls(
                "rollback snapshot epoch does not match parent of current epoch".into(),
            ));
        }

        let wire = WireFrame::decode_bounded(winning_commit_bytes)?;
        let (mls_bytes, pending_revocation) = match wire {
            WireFrame::Mls(b) => (b, None),
            WireFrame::RevocationCommit { revocation, commit } => {
                revocation.verify()?;
                (commit, Some(revocation))
            }
        };
        let msg_in = MlsMessageIn::tls_deserialize_exact(mls_bytes)
            .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
        let proto_msg = msg_in
            .try_into_protocol_message()
            .map_err(|e| HandleError::OpenMls(format!("try_into_protocol_message: {e:?}")))?;

        let tx = device.storage().begin_tx()?;
        let pre_merge_res: Result<
            (
                MlsGroup,
                ValidatedCommitRoster,
                bool,
                Option<RevocationRegistry>,
            ),
            HandleError,
        > = (|| {
            snap.restore_into(device.storage())?;
            let gid = GroupId::from_slice(self.group_id());
            let mut temp_group = MlsGroup::load(device.storage(), &gid)
                .map_err(|e| HandleError::OpenMls(format!("MlsGroup::load: {e:?}")))?
                .ok_or_else(|| {
                    HandleError::OpenMls("group missing from restored snapshot".into())
                })?;
            let processed = temp_group
                .process_message(&device.provider, proto_msg)
                .map_err(|e| HandleError::OpenMls(format!("process_message: {e:?}")))?;
            match processed.into_content() {
                ProcessedMessageContent::StagedCommitMessage(staged) => {
                    let v = validate_staged_commit_on(
                        &temp_group,
                        &staged,
                        target_roster,
                        &device.revocations,
                        pending_revocation.as_ref(),
                    )?;
                    let self_removed = staged.self_removed();
                    temp_group
                        .merge_staged_commit(&device.provider, *staged)
                        .map_err(|e| HandleError::OpenMls(format!("merge_staged_commit: {e:?}")))?;
                    let next_revocations = if let Some(ref rev) = pending_revocation {
                        Some(device.stage_revocation_in_tx(rev, target_roster)?)
                    } else {
                        None
                    };
                    Ok((temp_group, v, self_removed, next_revocations))
                }
                _ => Err(HandleError::UnexpectedMessageType),
            }
        })();

        let (temp_group, v, self_removed, next_revocations) = match pre_merge_res {
            Ok(ok) => ok,
            Err(err) => {
                tx.rollback();
                // Clean pre-commit rollback leaves persisted state unchanged for this group.
                self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
                return Err(err);
            }
        };

        tx.commit()?;
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());

        if let Some(next) = next_revocations {
            device.revocations = next;
        }
        self.group = temp_group;
        let _ = self.rollback_snapshots.take(snap.epoch);
        if self_removed || (self.is_one_to_one && v.remaining_personas.len() <= 1) {
            self.archived = true;
        }
        self.record_commit_leaves(self.epoch(), v.removed_leaf_pks, v.added_leaf_pks);
        {
            let tx_state = device.storage().begin_tx()?;
            let delta = self.stage_persisted_state(device.storage())?;
            tx_state.commit()?;
            self.apply_staged_delta(delta);
            self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        }

        let mut resent_frames = Vec::new();
        if let Some(local_envs) = self.local_branch_envelopes.remove(&losing_epoch) {
            let losing_ids: BTreeSet<[u8; 32]> = local_envs.iter().map(|e| e.msg_id).collect();
            let canonical_frontier: Vec<[u8; 32]> = self
                .history
                .frontier()
                .into_iter()
                .filter(|id| !losing_ids.contains(id))
                .collect();
            for env in local_envs {
                if matches!(env.channel, Channel::Control) {
                    continue;
                }
                let had_losing_parent = env.parents.iter().any(|p| losing_ids.contains(p));
                let mut parents: Vec<[u8; 32]> = env
                    .parents
                    .into_iter()
                    .filter(|p| !losing_ids.contains(p))
                    .collect();
                if had_losing_parent {
                    parents.extend(canonical_frontier.iter().copied());
                }
                let (_, wire_bytes) = self.send_envelope(device, env.channel, env.body, parents)?;
                resent_frames.push(wire_bytes);
            }
        }
        Ok(resent_frames)
    }

    /// Fallback fork recovery: atomically remove a forked leaf and re-add it with a fresh `KeyPackage`.
    pub fn re_add_forked_leaf(
        &mut self,
        device: &ChatDevice,
        forked_leaf_idx: LeafNodeIndex,
        fresh_kp_bytes: &[u8],
        target_roster: &impl CertifiedRoster,
    ) -> Result<(Vec<u8>, Vec<u8>), HandleError> {
        if self.archived {
            return Err(HandleError::GroupArchived);
        }
        device.storage().ensure_fresh_handle(&self.tracked)?;
        if fresh_kp_bytes.len() > MAX_WIRE_FRAME_BYTES {
            return Err(HandleError::FrameTooLarge {
                len: fresh_kp_bytes.len(),
                max: MAX_WIRE_FRAME_BYTES,
            });
        }
        let msg_in = MlsMessageIn::tls_deserialize_exact(fresh_kp_bytes)
            .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
        let kp_in = match msg_in.extract() {
            MlsMessageBodyIn::KeyPackage(kp) => kp,
            _ => return Err(HandleError::UnexpectedMessageType),
        };
        let kp = kp_in
            .validate(device.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| HandleError::OpenMls(format!("KeyPackage::validate: {e:?}")))?;
        let auth = parse_credential_auth(
            kp.leaf_node().credential(),
            kp.leaf_node().signature_key().as_slice(),
            &device.revocations,
            None,
        )?;
        if !target_roster.is_certified_member(&auth.persona_pk) {
            return Err(HandleError::CommitValidationFailed(
                "re-add persona not in target roster".into(),
            ));
        }

        let tx = device.storage().begin_tx()?;
        let staged = self
            .group
            .commit_builder()
            .propose_removals([forked_leaf_idx])
            .propose_adds([kp])
            .load_psks(device.provider.storage())
            .map_err(|e| HandleError::OpenMls(format!("load_psks: {e:?}")))?
            .build(
                device.provider.rand(),
                device.provider.crypto(),
                &device.signer,
                |_| true,
            )
            .map_err(|e| HandleError::OpenMls(format!("commit_builder build: {e:?}")))?
            .stage_commit(&device.provider)
            .map_err(|e| HandleError::OpenMls(format!("stage_commit: {e:?}")))?;

        let welcome_out = staged
            .to_welcome_msg()
            .ok_or_else(|| HandleError::OpenMls("expected Welcome from re-add commit".into()))?;
        let (commit_out, _welcome_opt, _gi) = staged.into_contents();

        let wire_res = (|| -> Result<(Vec<u8>, Vec<u8>), HandleError> {
            let mls_commit = commit_out
                .tls_serialize_detached()
                .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
            let wire_commit = WireFrame::Mls(mls_commit).encode_bounded()?;
            let welcome_bytes = welcome_out
                .tls_serialize_detached()
                .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
            if welcome_bytes.len() > MAX_WELCOME_FRAME_BYTES {
                return Err(HandleError::FrameTooLarge {
                    len: welcome_bytes.len(),
                    max: MAX_WELCOME_FRAME_BYTES,
                });
            }
            Ok((wire_commit, welcome_bytes))
        })();

        let (wire_commit, welcome_bytes) = match wire_res {
            Ok(pair) => pair,
            Err(e) => {
                let _ = self.group.clear_pending_commit(device.provider.storage());
                return Err(e);
            }
        };

        let (removed_leaf_pks, added_leaf_pks) =
            self.validate_and_merge_pending_commit(device, target_roster, None)?;
        self.record_commit_leaves(self.epoch(), removed_leaf_pks, added_leaf_pks);
        let delta = self.stage_persisted_state(device.storage())?;
        device.storage().stage_outbox_frame(wire_commit.clone())?;
        device.storage().stage_outbox_frame(welcome_bytes.clone())?;
        tx.commit()?;
        self.apply_staged_delta(delta);
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        Ok((wire_commit, welcome_bytes))
    }

    /// Send a [`ControlMessage::FrontierSummary`] over `Channel::Control`.
    pub fn send_frontier_summary(&mut self, device: &ChatDevice) -> Result<Vec<u8>, HandleError> {
        let tips = self.history.frontier();
        let ctrl = ControlMessage::frontier_summary(&tips);
        let body = ctrl.encode()?;
        let (_, wire) = self.send_envelope(device, Channel::Control, body, vec![])?;
        Ok(wire)
    }

    /// Record the authenticated pre-join frontier for this group (e.g. from Welcome/group metadata).
    pub fn set_authenticated_join_frontier(
        &mut self,
        device: &ChatDevice,
        frontier: BTreeSet<[u8; 32]>,
    ) -> Result<(), HandleError> {
        device.storage().ensure_fresh_handle(&self.tracked)?;
        self.join_frontier = frontier;
        let tx = device.storage().begin_tx()?;
        let delta = self.stage_persisted_state(device.storage())?;
        tx.commit()?;
        self.apply_staged_delta(delta);
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        Ok(())
    }

    /// Import a verified [`HistoryBundle`](crate::blobs::HistoryBundle) page transactionally
    /// into this group handle, updating [`CausalHistory`], archives, and persisted vault state.
    #[cfg(feature = "blobs")]
    pub fn import_history_bundle(
        &mut self,
        device: &ChatDevice,
        persona_join_epoch: u64,
        bundle_bytes: &[u8],
    ) -> Result<crate::blobs::HistoryBackfillApplied, HandleError> {
        if self.archived {
            return Err(HandleError::GroupArchived);
        }
        device.storage().ensure_fresh_handle(&self.tracked)?;
        let mut next_history = self.history.clone();
        let applied = crate::blobs::import_history_bundle(
            &mut next_history,
            &device.persona_pk(),
            persona_join_epoch,
            self.join_epoch,
            bundle_bytes,
        )?;
        let (next_chat_archive, next_app_artifacts) =
            Self::rebuild_archives_from_history(self.group_id(), &next_history)?;

        let tx = device.storage().begin_tx()?;
        let delta = self.stage_persisted_state_for(
            device.storage(),
            &next_history,
            self.is_one_to_one,
            self.archived,
            self.join_epoch,
            &self.removed_leaves,
            &self.admitted_leaves,
            &self.join_frontier,
        )?;
        tx.commit()?;

        self.apply_staged_delta(delta);
        self.history = next_history;
        self.chat_archive = next_chat_archive;
        self.app_artifacts = next_app_artifacts;
        self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
        Ok(applied)
    }

    /// Send a [`ControlMessage::SyncRequest`] for `want_ids` over `Channel::Control`.
    pub fn send_sync_request(
        &mut self,
        device: &ChatDevice,
        want_ids: &[[u8; 32]],
    ) -> Result<Vec<u8>, HandleError> {
        let ctrl = ControlMessage::sync_request(want_ids)?;
        let body = ctrl.encode()?;
        self.pending_sync_requests.extend(want_ids.iter().copied());
        let (_, wire) = self.send_envelope(device, Channel::Control, body, vec![])?;
        Ok(wire)
    }

    /// Build verbatim MLS ciphertext frames and a [`ControlMessage::SyncResponse`] separating
    /// `pre_join_ids` from `unavailable_ids`.
    pub fn handle_sync_request(
        &mut self,
        device: &ChatDevice,
        want_ids: &[[u8; 32]],
        requester_join_epoch: u64,
    ) -> Result<SyncReplyWire, HandleError> {
        let mut ciphertext_frames = Vec::new();
        let mut pre_join_ids = Vec::new();
        let mut unavailable_ids = Vec::new();

        for id in want_ids.iter().take(MAX_SYNC_BATCH_MESSAGES) {
            if let Some(stored) = self.history.get(id)
                && stored.provenance == RecordProvenance::LiveMlsVerified
                && stored.envelope.epoch < requester_join_epoch
            {
                pre_join_ids.push(*id);
                continue;
            }
            if let Some((epoch, ct_bytes)) = self.ciphertext_cache.get(id) {
                if epoch < requester_join_epoch {
                    pre_join_ids.push(*id);
                } else {
                    ciphertext_frames.push(ct_bytes.to_vec());
                }
            } else {
                unavailable_ids.push(*id);
            }
        }

        let ctrl = ControlMessage::SyncResponse {
            pre_join_ids,
            unavailable_ids,
        };
        let body = ctrl.encode()?;
        let (_, control_frame) = self.send_envelope(device, Channel::Control, body, vec![])?;
        Ok(SyncReplyWire {
            ciphertext_frames,
            control_frame,
        })
    }

    /// Apply a [`ControlMessage::SyncResponse`], pruning `pre_join_ids` only when `join_epoch > 0`,
    /// the ID was actively requested via `send_sync_request`, is absent from local history, and is
    /// verified against the authenticated `join_frontier`.
    pub fn apply_sync_response(
        &mut self,
        device: &ChatDevice,
        ctrl: &ControlMessage,
    ) -> Result<usize, HandleError> {
        device.storage().ensure_fresh_handle(&self.tracked)?;
        let ControlMessage::SyncResponse {
            pre_join_ids,
            unavailable_ids: _,
        } = ctrl
        else {
            return Err(HandleError::UnexpectedMessageType);
        };
        let mut delivered_count = 0usize;
        if self.join_epoch > 0 {
            for id in pre_join_ids {
                if !self.pending_sync_requests.remove(id)
                    || self.history.get(id).is_some()
                    || !self.join_frontier.contains(id)
                {
                    continue;
                }
                let unblocked = self.history.prune_pre_join_parent(*id);
                for env in unblocked {
                    let ev = self.record_delivered_and_event(&env)?;
                    self.pending_events.push_back(ev);
                    delivered_count += 1;
                }
            }
            if delivered_count > 0 {
                let tx = device.storage().begin_tx()?;
                let delta = self.stage_persisted_state(device.storage())?;
                tx.commit()?;
                self.apply_staged_delta(delta);
                self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
            }
        }
        Ok(delivered_count)
    }

    fn record_delivered_and_event(&mut self, env: &Envelope) -> Result<ChatEvent, HandleError> {
        match &env.channel {
            Channel::Chat => {
                self.chat_archive.push(env.clone());
                Ok(ChatEvent::ChatMessageReceived(env.clone()))
            }
            Channel::AppState(ns) => {
                let art = env.decode_app_artifact(self.group_id())?;
                if &art.namespace != ns {
                    return Err(HandleError::NamespaceMismatch {
                        channel_ns: ns.clone(),
                        artifact_ns: art.namespace,
                    });
                }
                self.app_artifacts.push(art.clone());
                Ok(ChatEvent::AppStateReceived {
                    envelope: env.clone(),
                    artifact: art,
                })
            }
            Channel::Control => Ok(ChatEvent::ControlReceived(env.clone())),
        }
    }

    fn validate_proposal_before_queue(
        &self,
        qp: &openmls::prelude::QueuedProposal,
        target_roster: &impl CertifiedRoster,
        revocations: &RevocationRegistry,
    ) -> Result<bool, HandleError> {
        let current_map: BTreeMap<LeafNodeIndex, DeviceAuthorization> =
            self.active_leaves()?.into_iter().collect();

        match qp.proposal() {
            Proposal::Add(add) => {
                let leaf = add.key_package().leaf_node();
                let auth = parse_credential_auth(
                    leaf.credential(),
                    leaf.signature_key().as_slice(),
                    revocations,
                    None,
                )
                .map_err(|e| HandleError::ProposalValidationFailed(e.to_string()))?;
                if !target_roster.is_certified_member(&auth.persona_pk) {
                    return Err(HandleError::ProposalValidationFailed(
                        "Add proposal for persona not in target roster".into(),
                    ));
                }
                Ok(false)
            }
            Proposal::Update(upd) => {
                let leaf = upd.leaf_node();
                let auth = parse_credential_auth(
                    leaf.credential(),
                    leaf.signature_key().as_slice(),
                    revocations,
                    None,
                )
                .map_err(|e| HandleError::ProposalValidationFailed(e.to_string()))?;
                if !target_roster.is_certified_member(&auth.persona_pk) {
                    return Err(HandleError::ProposalValidationFailed(
                        "Update proposal for persona not in target roster".into(),
                    ));
                }
                if let Sender::Member(idx) = qp.sender()
                    && let Some(existing) = current_map.get(idx)
                    && existing.persona_pk != auth.persona_pk
                {
                    return Err(HandleError::ProposalValidationFailed(
                        "Update proposal cannot swap persona_pk".into(),
                    ));
                }
                Ok(false)
            }
            Proposal::Remove(rem) => {
                let idx = rem.removed();
                let auth = current_map.get(&idx).ok_or_else(|| {
                    HandleError::ProposalValidationFailed("Remove targets unknown leaf".into())
                })?;
                let is_self_remove = match qp.sender() {
                    Sender::Member(sender_idx) => *sender_idx == idx,
                    _ => false,
                };
                let is_revoked = revocations.is_revoked(auth);
                if !target_roster.is_certified_member(&auth.persona_pk)
                    || is_self_remove
                    || is_revoked
                {
                    Ok(is_self_remove
                        && *qp.sender() != Sender::Member(self.group.own_leaf_index()))
                } else {
                    Err(HandleError::ProposalValidationFailed(
                        "unauthorized Remove proposal".into(),
                    ))
                }
            }
            Proposal::SelfRemove => match qp.sender() {
                Sender::Member(idx) if current_map.contains_key(idx) => {
                    Ok(*idx != self.group.own_leaf_index())
                }
                _ => Err(HandleError::ProposalValidationFailed(
                    "SelfRemove from unknown or non-member sender".into(),
                )),
            },
            _ => Ok(false),
        }
    }

    /// Process an inbound [`WireFrame`] transactionally, verifying MLS authenticity and sender credentials.
    pub fn receive_frame(
        &mut self,
        device: &mut ChatDevice,
        frame_bytes: &[u8],
        target_roster: &impl CertifiedRoster,
    ) -> Result<ChatEvent, HandleError> {
        self.receive_frame_with_metas_internal(device, frame_bytes, target_roster, &[])
    }

    /// Encrypt and persist a [`ControlMessage::DeliveryReceipt`] on `Channel::Control` (no-loop).
    ///
    /// Callers should follow with [`ChatDevice::acknowledge_receipt_sent`]; if a crash occurs
    /// between sending and acknowledging, startup recovery re-emits the receipt (at-least-once).
    pub fn send_delivery_receipt(
        &mut self,
        device: &ChatDevice,
        delivery_id: [u8; 32],
    ) -> Result<(Envelope, Vec<u8>), HandleError> {
        let msg = ControlMessage::delivery_receipt(delivery_id, device.device_mls_pk());
        let bytes = msg.encode()?;
        self.send_envelope(device, Channel::Control, bytes, Vec::new())
    }

    fn p2p_dedup_key(group_id: &[u8]) -> Vec<u8> {
        let mut key = Vec::with_capacity(P2P_DEDUP_META_PREFIX.len() + group_id.len());
        key.extend_from_slice(P2P_DEDUP_META_PREFIX);
        key.extend_from_slice(group_id);
        key
    }

    fn p2p_dedup_ring_key(group_id: &[u8]) -> Vec<u8> {
        const PREFIX: &[u8] = b"mesh/chat/p2p_dedup_ring/v2/";
        let mut key = Vec::with_capacity(PREFIX.len() + group_id.len());
        key.extend_from_slice(PREFIX);
        key.extend_from_slice(group_id);
        key
    }

    fn p2p_dedup_entry_key(group_id: &[u8], delivery_id: &[u8; 32]) -> Vec<u8> {
        const PREFIX: &[u8] = b"mesh/chat/p2p_dedup_id/v2/";
        let mut key = Vec::with_capacity(PREFIX.len() + group_id.len() + delivery_id.len());
        key.extend_from_slice(PREFIX);
        key.extend_from_slice(group_id);
        key.extend_from_slice(delivery_id);
        key
    }

    fn p2p_dedup_slot_key(group_id: &[u8], slot: u64) -> Vec<u8> {
        const PREFIX: &[u8] = b"mesh/chat/p2p_dedup_slot/v2/";
        let mut key = Vec::with_capacity(PREFIX.len() + group_id.len() + 8);
        key.extend_from_slice(PREFIX);
        key.extend_from_slice(group_id);
        key.extend_from_slice(&slot.to_be_bytes());
        key
    }

    /// Process an inbound P2P [`WireFrame`] with frame-scoped `delivery_id` deduplication and
    /// crash-safe receipt obligation persistence committed in the same `redb` transaction.
    ///
    /// - Enforces the No-Loop Rule: only `ChatMessageReceived` and `AppStateReceived` frames
    ///   trigger a receipt obligation (`Control` frames and MLS commits/proposals never do).
    /// - When `send_receipts` is `true` and the frame is receipt-eligible, a
    ///   [`PendingReceiptObligation`] is committed atomically alongside the MLS state.
    /// - Returns [`HandleError::PendingReceiptsFull`] (retryable) instead of silently evicting
    ///   unacknowledged obligations when [`MAX_PENDING_RECEIPT_OBLIGATIONS`] is reached.
    pub fn receive_p2p_frame(
        &mut self,
        device: &mut ChatDevice,
        frame_bytes: &[u8],
        target_roster: &impl CertifiedRoster,
        send_receipts: bool,
    ) -> Result<P2pReceiveOutcome, HandleError> {
        #[derive(Serialize, Deserialize)]
        struct P2pDedupEntry {
            #[serde(with = "serde_bytes")]
            delivery_id: [u8; 32],
            receipt_eligible: bool,
        }

        #[derive(Default, Serialize, Deserialize)]
        struct P2pDedupRing {
            next_slot: u64,
            count: u64,
        }

        let group_id = self.group_id().to_vec();
        let delivery_id = compute_p2p_delivery_id(&group_id, frame_bytes);
        let entry_key = Self::p2p_dedup_entry_key(&group_id, &delivery_id);
        if let Some(flag) = device.storage().get_group_meta(&entry_key)?
            && !flag.is_empty()
        {
            return Ok(P2pReceiveOutcome::AlreadyProcessed {
                delivery_id,
                receipt_needed: send_receipts && flag[0] != 0,
            });
        }

        let ring_key = Self::p2p_dedup_ring_key(&group_id);
        let ring: P2pDedupRing = if let Some(bytes) = device.storage().get_group_meta(&ring_key)? {
            from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?
        } else {
            P2pDedupRing::default()
        };

        let legacy_key = Self::p2p_dedup_key(&group_id);
        let mut has_legacy = false;
        if ring.count < MAX_P2P_DEDUP_ENTRIES as u64
            && let Some(bytes) = device.storage().get_group_meta(&legacy_key)?
        {
            has_legacy = true;
            let legacy: Vec<P2pDedupEntry> = from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?;
            if let Some(existing) = legacy.iter().find(|e| e.delivery_id == delivery_id) {
                return Ok(P2pReceiveOutcome::AlreadyProcessed {
                    delivery_id,
                    receipt_needed: send_receipts && existing.receipt_eligible,
                });
            }
        }

        let slot = ring.next_slot % (MAX_P2P_DEDUP_ENTRIES as u64);
        let slot_key = Self::p2p_dedup_slot_key(&group_id, slot);
        let evicted_id = if ring.count >= MAX_P2P_DEDUP_ENTRIES as u64 {
            device.storage().get_group_meta(&slot_key)?
        } else {
            None
        };

        let wire = WireFrame::decode_bounded(frame_bytes)?;
        let (mls_bytes, pending_revocation) = match wire {
            WireFrame::Mls(b) => (b, None),
            WireFrame::RevocationCommit { revocation, commit } => {
                revocation.verify()?;
                (commit, Some(revocation))
            }
        };

        let own_device_pk = device.device_mls_pk();
        let mut obligations = device.pending_receipt_obligations()?;
        let event = self.receive_frame_tx_core(
            device,
            frame_bytes,
            &mls_bytes,
            pending_revocation,
            target_roster,
            |ev| {
                let mut tx_metas = Vec::new();
                let receipt_eligible = matches!(
                    ev,
                    ChatEvent::ChatMessageReceived(_) | ChatEvent::AppStateReceived { .. }
                );
                let receipt_needed = send_receipts && receipt_eligible;
                if receipt_needed
                    && !obligations
                        .iter()
                        .any(|o| o.group_id == group_id && o.delivery_id == delivery_id)
                {
                    if obligations.len() >= MAX_PENDING_RECEIPT_OBLIGATIONS {
                        return Err(HandleError::PendingReceiptsFull {
                            limit: MAX_PENDING_RECEIPT_OBLIGATIONS,
                        });
                    }
                    obligations.push(PendingReceiptObligation {
                        group_id: group_id.clone(),
                        delivery_id,
                        recipient_device_pk: own_device_pk,
                    });
                    tx_metas.push((
                        P2P_PENDING_RECEIPTS_META_KEY.to_vec(),
                        Some(to_det_vec(&obligations)?),
                    ));
                }
                if let Some(old_bytes) = evicted_id.as_ref()
                    && old_bytes.len() == 32
                    && old_bytes.as_slice() != delivery_id.as_slice()
                {
                    let mut old_arr = [0u8; 32];
                    old_arr.copy_from_slice(old_bytes);
                    tx_metas.push((Self::p2p_dedup_entry_key(&group_id, &old_arr), None));
                }
                tx_metas.push((entry_key.clone(), Some(vec![u8::from(receipt_eligible)])));
                tx_metas.push((slot_key.clone(), Some(delivery_id.to_vec())));
                let next_ring = P2pDedupRing {
                    next_slot: ring.next_slot.wrapping_add(1),
                    count: (ring.count + 1).min(MAX_P2P_DEDUP_ENTRIES as u64),
                };
                if has_legacy && next_ring.count >= MAX_P2P_DEDUP_ENTRIES as u64 {
                    tx_metas.push((legacy_key.clone(), None));
                }
                tx_metas.push((ring_key.clone(), Some(to_det_vec(&next_ring)?)));
                Ok(tx_metas)
            },
        )?;
        let receipt_eligible = matches!(
            event,
            ChatEvent::ChatMessageReceived(_) | ChatEvent::AppStateReceived { .. }
        );
        Ok(P2pReceiveOutcome::Processed {
            event: Box::new(event),
            delivery_id,
            receipt_needed: send_receipts && receipt_eligible,
        })
    }

    /// Process an inbound MLS wire frame and atomically commit optional caller metadata
    /// (`extra_meta`) in the same encrypted storage transaction.
    ///
    /// Rejects empty keys, keys in the reserved internal `mesh/chat/` namespace, keys exceeding
    /// [`MAX_STORAGE_KEY_BYTES`], and values exceeding [`MAX_STORAGE_VALUE_BYTES`].
    pub fn receive_frame_with_meta(
        &mut self,
        device: &mut ChatDevice,
        frame_bytes: &[u8],
        target_roster: &impl CertifiedRoster,
        extra_meta: Option<(&[u8], Vec<u8>)>,
    ) -> Result<ChatEvent, HandleError> {
        if let Some((key, value)) = &extra_meta {
            if key.is_empty() || key.starts_with(b"mesh/chat/") {
                return Err(HandleError::OpenMls(
                    "extra_meta key cannot be empty or in reserved mesh/chat/ namespace".into(),
                ));
            }
            if key.len() > MAX_STORAGE_KEY_BYTES {
                return Err(HandleError::Storage(StorageError::KeyTooLarge(key.len())));
            }
            if value.len() > MAX_STORAGE_VALUE_BYTES {
                return Err(HandleError::Storage(StorageError::ValueTooLarge(
                    value.len(),
                )));
            }
        }
        let owned = extra_meta
            .map(|(k, v)| vec![(k.to_vec(), v)])
            .unwrap_or_default();
        self.receive_frame_with_metas_internal(device, frame_bytes, target_roster, &owned)
    }

    /// Process an inbound MLS wire frame and atomically commit the [`crate::transport::RelayCursor`]
    /// for `mailbox_id` in the same encrypted storage transaction.
    #[cfg(feature = "transport-protocol")]
    pub fn receive_frame_with_relay_cursor(
        &mut self,
        device: &mut ChatDevice,
        frame_bytes: &[u8],
        target_roster: &impl CertifiedRoster,
        mailbox_id: &[u8; 32],
        cursor: &crate::transport::RelayCursor,
    ) -> Result<ChatEvent, HandleError> {
        let key = crate::transport::relay_cursor_meta_key(mailbox_id);
        let value = to_det_vec(cursor)?;
        self.receive_frame_with_metas_internal(
            device,
            frame_bytes,
            target_roster,
            &[(key.to_vec(), value)],
        )
    }

    pub(crate) fn receive_frame_with_metas_internal(
        &mut self,
        device: &mut ChatDevice,
        frame_bytes: &[u8],
        target_roster: &impl CertifiedRoster,
        extra_metas: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<ChatEvent, HandleError> {
        let wire = WireFrame::decode_bounded(frame_bytes)?;
        let (mls_bytes, pending_revocation) = match wire {
            WireFrame::Mls(b) => (b, None),
            WireFrame::RevocationCommit { revocation, commit } => {
                revocation.verify()?;
                (commit, Some(revocation))
            }
        };
        self.receive_frame_tx_core(
            device,
            frame_bytes,
            &mls_bytes,
            pending_revocation,
            target_roster,
            |_| {
                Ok(extra_metas
                    .iter()
                    .map(|(k, v)| (k.clone(), Some(v.clone())))
                    .collect())
            },
        )
    }

    fn receive_frame_tx_core<F>(
        &mut self,
        device: &mut ChatDevice,
        frame_bytes: &[u8],
        mls_bytes: &[u8],
        pending_revocation: Option<DeviceRevocation>,
        target_roster: &impl CertifiedRoster,
        build_metas: F,
    ) -> Result<ChatEvent, HandleError>
    where
        F: FnOnce(&ChatEvent) -> Result<Vec<(Vec<u8>, Option<Vec<u8>>)>, HandleError>,
    {
        device.storage().ensure_fresh_handle(&self.tracked)?;

        let msg_in = MlsMessageIn::tls_deserialize_exact(mls_bytes)
            .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
        let proto_msg = msg_in
            .try_into_protocol_message()
            .map_err(|e| HandleError::OpenMls(format!("try_into_protocol_message: {e:?}")))?;

        if proto_msg.group_id().as_slice() != self.group_id() {
            return Err(HandleError::OpenMls(
                "protocol message group_id does not match group handle".into(),
            ));
        }

        let msg_epoch = proto_msg.epoch().as_u64();
        let tx = device.storage().begin_tx()?;
        let res = (|| -> Result<ChatEvent, HandleError> {
            let current_epoch = self.group.epoch().as_u64();
            let processed = self
                .group
                .process_message(&device.provider, proto_msg)
                .map_err(|e| match e {
                    ProcessMessageError::StorageError(se) => HandleError::Storage(se),
                    ProcessMessageError::ValidationError(ValidationError::WrongEpoch)
                        if msg_epoch > current_epoch =>
                    {
                        HandleError::FutureEpoch {
                            current_epoch,
                            msg_epoch,
                        }
                    }
                    other => HandleError::OpenMls(format!("process_message: {other:?}")),
                })?;

            let sender_cred = processed.credential().clone();
            let sender_leaf_sig_key = match processed.sender() {
                Sender::Member(idx) => self
                    .group
                    .members()
                    .find(|m| m.index == *idx)
                    .map(|m| m.signature_key.to_vec()),
                _ => None,
            };

            match processed.into_content() {
                ProcessedMessageContent::ApplicationMessage(app_msg) => {
                    if pending_revocation.is_some() {
                        return Err(HandleError::UnexpectedMessageType);
                    }
                    if self.archived {
                        return Err(HandleError::GroupArchived);
                    }
                    let actual_sig_key = sender_leaf_sig_key.ok_or_else(|| {
                        HandleError::CommitValidationFailed(
                            "application message sender leaf not found in group".into(),
                        )
                    })?;
                    let sender_auth = parse_credential_auth(
                        &sender_cred,
                        &actual_sig_key,
                        &device.revocations,
                        None,
                    )?;
                    if self
                        .removed_leaves
                        .get(&sender_auth.device_mls_pk)
                        .is_some_and(|&rem_epoch| msg_epoch <= rem_epoch)
                    {
                        return Err(HandleError::RemovedLeafStraggler);
                    }
                    let env = Envelope::from_cbor_bytes(&app_msg.into_bytes())?;
                    if env.group_id != self.group_id()
                        || env.epoch != msg_epoch
                        || env.author_persona != sender_auth.persona_pk
                        || env.author_device_leaf_pk != sender_auth.device_mls_pk
                    {
                        return Err(HandleError::CommitValidationFailed(
                            "envelope metadata does not match authenticated MLS sender/epoch"
                                .into(),
                        ));
                    }

                    if matches!(env.channel, Channel::Control) {
                        return Ok(ChatEvent::ControlReceived(env));
                    }

                    if let Channel::AppState(ns) = &env.channel {
                        let art = env.decode_app_artifact(self.group_id())?;
                        if &art.namespace != ns {
                            return Err(HandleError::NamespaceMismatch {
                                channel_ns: ns.clone(),
                                artifact_ns: art.namespace,
                            });
                        }
                    }

                    let already_seen = self
                        .history
                        .get(&env.msg_id)
                        .is_some_and(|s| s.provenance == RecordProvenance::LiveMlsVerified);
                    self.history
                        .evict_older_than_epoch(current_epoch.saturating_sub(8));
                    let released_ids = loop {
                        match self
                            .history
                            .insert_live(VerifiedLiveEnvelope::from_authenticated_mls(env.clone()))
                        {
                            Ok(ids) => break ids,
                            Err(DagError::SenderPendingFull { .. }) => {
                                if !self.history.evict_oldest_for_sender(&env.author_persona) {
                                    return Err(HandleError::Dag(DagError::SenderPendingFull {
                                        limit: crate::limits::MAX_PENDING_PER_SENDER,
                                    }));
                                }
                            }
                            Err(DagError::GroupPendingFull { limit }) => {
                                if !self.history.evict_oldest_from_heaviest_sender() {
                                    return Err(HandleError::Dag(DagError::GroupPendingFull {
                                        limit,
                                    }));
                                }
                            }
                            Err(DagError::GroupPendingBytesFull { limit }) => {
                                if !self.history.evict_oldest_from_heaviest_sender() {
                                    return Err(HandleError::Dag(
                                        DagError::GroupPendingBytesFull { limit },
                                    ));
                                }
                            }
                            Err(other) => return Err(HandleError::Dag(other)),
                        }
                    };

                    if already_seen && released_ids.is_empty() {
                        return Ok(ChatEvent::DuplicateIgnored(env.msg_id));
                    }
                    self.ciphertext_cache
                        .insert(env.msg_id, msg_epoch, frame_bytes.to_vec());

                    if released_ids.is_empty() {
                        let missing_parents = self.history.missing_parents();
                        return Ok(ChatEvent::MessageBuffered {
                            msg_id: env.msg_id,
                            missing_parents,
                        });
                    }

                    let mut first_ev = None;
                    for rid in released_ids {
                        if let Some(env_cloned) = self.history.get(&rid).map(|s| s.envelope.clone())
                        {
                            let ev = self.record_delivered_and_event(&env_cloned)?;
                            if first_ev.is_none() {
                                first_ev = Some(ev);
                            } else {
                                self.pending_events.push_back(ev);
                            }
                        }
                    }
                    Ok(first_ev.expect("released_ids is non-empty"))
                }
                ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
                    if let Some(rev) = pending_revocation.as_ref()
                        && !target_roster.is_certified_member(&rev.persona_pk)
                    {
                        return Err(HandleError::Auth(AuthError::NotCertifiedMember));
                    }
                    let ValidatedCommitRoster {
                        added_personas,
                        added_leaf_pks,
                        removed_personas,
                        removed_leaf_pks,
                        remaining_personas,
                    } = validate_staged_commit_on(
                        &self.group,
                        &staged_commit,
                        target_roster,
                        &device.revocations,
                        pending_revocation.as_ref(),
                    )?;
                    let self_removed = staged_commit.self_removed();
                    self.capture_rollback_snapshot(device)?;
                    self.group
                        .merge_staged_commit(&device.provider, *staged_commit)
                        .map_err(|e| match e {
                            MergeCommitError::StorageError(se) => HandleError::Storage(se),
                            other => {
                                HandleError::OpenMls(format!("merge_staged_commit: {other:?}"))
                            }
                        })?;
                    self.record_commit_leaves(self.epoch(), removed_leaf_pks, added_leaf_pks);
                    if self_removed || (self.is_one_to_one && remaining_personas.len() <= 1) {
                        self.archived = true;
                    }
                    let epoch = self.epoch();
                    if !added_personas.is_empty() {
                        Ok(ChatEvent::MemberJoined {
                            epoch,
                            added_personas,
                        })
                    } else {
                        Ok(ChatEvent::CommitMerged {
                            epoch,
                            removed_personas,
                            self_removed,
                        })
                    }
                }
                ProcessedMessageContent::ProposalMessage(queued_proposal) => {
                    if pending_revocation.is_some() {
                        return Err(HandleError::UnexpectedMessageType);
                    }
                    let is_validated_departure = self.validate_proposal_before_queue(
                        &queued_proposal,
                        target_roster,
                        &device.revocations,
                    )?;
                    if self.is_one_to_one && is_validated_departure {
                        self.archived = true;
                        return Ok(ChatEvent::GroupArchived);
                    }
                    self.group
                        .store_pending_proposal(device.provider.storage(), *queued_proposal)
                        .map_err(|e| {
                            HandleError::OpenMls(format!("store_pending_proposal: {e:?}"))
                        })?;
                    Ok(ChatEvent::ProposalQueued)
                }
                ProcessedMessageContent::ExternalJoinProposalMessage(_)
                | ProcessedMessageContent::OwnPendingCommit
                | ProcessedMessageContent::OwnPrivateMessage => {
                    Err(HandleError::UnexpectedMessageType)
                }
            }
        })();

        match res {
            Ok(ev) => {
                let next_revocations = if let Some(ref rev) = pending_revocation {
                    Some(device.stage_revocation_in_tx(rev, target_roster)?)
                } else {
                    None
                };
                let delta = if !matches!(ev, ChatEvent::ControlReceived(_)) {
                    Some(self.stage_persisted_state(device.storage())?)
                } else {
                    None
                };
                let extra_metas = build_metas(&ev)?;
                for (meta_key, meta_val) in extra_metas {
                    if let Some(val) = meta_val {
                        device.storage().put_group_meta(&meta_key, val)?;
                    } else {
                        device.storage().delete_group_meta(&meta_key)?;
                    }
                }
                tx.commit()?;
                if let Some(delta) = delta {
                    self.apply_staged_delta(delta);
                }
                if let Some(next) = next_revocations {
                    device.revocations = next;
                }
                self.tracked = device.storage().bind_group_handle(self.group_id().to_vec());
                Ok(ev)
            }
            Err(err) => {
                tx.rollback();
                // Reload MlsGroup and persisted app state from committed storage so in-memory
                // ratchets and epochs never diverge from disk after a rejected inbound frame.
                if let Err(reload_err) = self.reload_from_committed_storage(device) {
                    return Err(HandleError::RollbackReloadFailed {
                        original: err.to_string(),
                        reload: reload_err.to_string(),
                    });
                }
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StaticRoster;
    use tempfile::TempDir;

    #[test]
    fn receive_p2p_frame_returns_pending_receipts_full_without_eviction() {
        let dir = TempDir::new().unwrap();
        let alice_key = SigningKey::generate(&mut rand::rngs::OsRng);
        let bob_key = SigningKey::generate(&mut rand::rngs::OsRng);
        let alice = ChatDevice::open_or_create(
            dir.path().join("alice_cap.redb"),
            &MasterKey([1u8; 32]),
            None,
            &alice_key,
            1,
        )
        .unwrap();
        let mut bob = ChatDevice::open_or_create(
            dir.path().join("bob_cap.redb"),
            &MasterKey([2u8; 32]),
            None,
            &bob_key,
            1,
        )
        .unwrap();

        let roster = StaticRoster::from_members([alice.persona_pk(), bob.persona_pk()]);
        let group_id = b"cap-group".to_vec();
        let mut alice_grp =
            ChatGroupHandle::create_group(&alice, &group_id, true, &roster).unwrap();
        let bob_kp = bob.create_key_package().unwrap();
        let (_, welcome) = alice_grp.add_leaves(&alice, &[&bob_kp], &roster).unwrap();
        let mut bob_grp =
            ChatGroupHandle::join_from_welcome(&bob, &welcome, Some(&group_id), true, &roster)
                .unwrap();

        // Pre-fill Bob's pending receipt obligations to MAX_PENDING_RECEIPT_OBLIGATIONS.
        let seeded: Vec<PendingReceiptObligation> = (0..MAX_PENDING_RECEIPT_OBLIGATIONS)
            .map(|i| {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                PendingReceiptObligation {
                    group_id: group_id.clone(),
                    delivery_id: id,
                    recipient_device_pk: bob.device_mls_pk(),
                }
            })
            .collect();
        let tx = bob.storage().begin_tx().unwrap();
        bob.storage()
            .put_group_meta(P2P_PENDING_RECEIPTS_META_KEY, to_det_vec(&seeded).unwrap())
            .unwrap();
        tx.commit().unwrap();

        let (_, msg_frame) = alice_grp.send_chat(&alice, "overflow", Vec::new()).unwrap();
        let err = bob_grp
            .receive_p2p_frame(&mut bob, &msg_frame, &roster, true)
            .unwrap_err();
        assert!(matches!(
            err,
            HandleError::PendingReceiptsFull {
                limit: MAX_PENDING_RECEIPT_OBLIGATIONS
            }
        ));
        assert!(err.is_retryable());
        // Existing obligations are intact and none were evicted.
        assert_eq!(
            bob.pending_receipt_obligations().unwrap().len(),
            MAX_PENDING_RECEIPT_OBLIGATIONS
        );
    }

    #[test]
    fn legacy_dedup_entries_survive_new_v2_ring_commits() {
        #[derive(Serialize)]
        struct LegacyDedupEntry {
            #[serde(with = "serde_bytes")]
            delivery_id: [u8; 32],
            receipt_eligible: bool,
        }

        let dir = TempDir::new().unwrap();
        let alice_key = SigningKey::generate(&mut rand::rngs::OsRng);
        let bob_key = SigningKey::generate(&mut rand::rngs::OsRng);
        let alice = ChatDevice::open_or_create(
            dir.path().join("alice_leg.redb"),
            &MasterKey([1u8; 32]),
            None,
            &alice_key,
            1,
        )
        .unwrap();
        let mut bob = ChatDevice::open_or_create(
            dir.path().join("bob_leg.redb"),
            &MasterKey([2u8; 32]),
            None,
            &bob_key,
            1,
        )
        .unwrap();

        let roster = StaticRoster::from_members([alice.persona_pk(), bob.persona_pk()]);
        let group_id = b"legacy-dedup-grp".to_vec();
        let mut alice_grp =
            ChatGroupHandle::create_group(&alice, &group_id, true, &roster).unwrap();
        let bob_kp = bob.create_key_package().unwrap();
        let (_, welcome) = alice_grp.add_leaves(&alice, &[&bob_kp], &roster).unwrap();
        let mut bob_grp =
            ChatGroupHandle::join_from_welcome(&bob, &welcome, Some(&group_id), true, &roster)
                .unwrap();

        // Seed a legacy dedup entry for frame1 without populating the v2 ring.
        let (_, frame1) = alice_grp
            .send_chat(&alice, "legacy msg", Vec::new())
            .unwrap();
        let legacy_id = compute_p2p_delivery_id(&group_id, &frame1);
        let legacy_key = ChatGroupHandle::p2p_dedup_key(&group_id);
        let tx = bob.storage().begin_tx().unwrap();
        bob.storage()
            .put_group_meta(
                &legacy_key,
                to_det_vec(&vec![LegacyDedupEntry {
                    delivery_id: legacy_id,
                    receipt_eligible: true,
                }])
                .unwrap(),
            )
            .unwrap();
        tx.commit().unwrap();

        // Receive a brand-new frame2 so ring.count advances to 1.
        let (_, frame2) = alice_grp.send_chat(&alice, "new msg", Vec::new()).unwrap();
        assert!(matches!(
            bob_grp
                .receive_p2p_frame(&mut bob, &frame2, &roster, true)
                .unwrap(),
            P2pReceiveOutcome::Processed { .. }
        ));

        // Redelivering legacy frame1 must still return AlreadyProcessed.
        let outcome = bob_grp
            .receive_p2p_frame(&mut bob, &frame1, &roster, true)
            .unwrap();
        assert!(matches!(
            outcome,
            P2pReceiveOutcome::AlreadyProcessed {
                receipt_needed: true,
                ..
            }
        ));
    }

    #[cfg(feature = "transport-protocol")]
    #[test]
    fn parked_frames_recover_after_restart_before_next_epoch_commit() {
        let dir = TempDir::new().unwrap();
        let alice_key = SigningKey::generate(&mut rand::rngs::OsRng);
        let bob_key = SigningKey::generate(&mut rand::rngs::OsRng);
        let alice = ChatDevice::open_or_create(
            dir.path().join("alice_rec.redb"),
            &MasterKey([1u8; 32]),
            None,
            &alice_key,
            1,
        )
        .unwrap();
        let mut bob = ChatDevice::open_or_create(
            dir.path().join("bob_rec.redb"),
            &MasterKey([2u8; 32]),
            None,
            &bob_key,
            1,
        )
        .unwrap();

        let roster = StaticRoster::from_members([alice.persona_pk(), bob.persona_pk()]);
        let group_id = b"park-recover-grp".to_vec();
        let mut alice_grp =
            ChatGroupHandle::create_group(&alice, &group_id, true, &roster).unwrap();
        let bob_kp = bob.create_key_package().unwrap();
        let (_, welcome) = alice_grp.add_leaves(&alice, &[&bob_kp], &roster).unwrap();
        let mut bob_grp =
            ChatGroupHandle::join_from_welcome(&bob, &welcome, Some(&group_id), true, &roster)
                .unwrap();

        // Advance Alice to epoch 2 and send msg_e2, then advance Alice to epoch 3.
        let commit_2 = alice_grp.self_update_commit(&alice, &roster).unwrap();
        let (env_e2, msg_e2) = alice_grp
            .send_chat(&alice, "parked before restart", Vec::new())
            .unwrap();
        let commit_3 = alice_grp.self_update_commit(&alice, &roster).unwrap();

        // Park msg_e2 while Bob is at epoch 1.
        let mbox = [0x42u8; 32];
        let boot_id = [0x11u8; 16];
        assert!(matches!(
            bob_grp
                .process_mailbox_frame(&mut bob, &mbox, boot_id, 1, 1, &msg_e2, &roster)
                .unwrap(),
            MailboxFrameResult::Parked {
                seq: 1,
                msg_epoch: 2
            }
        ));

        // Simulate commit_2 committing to epoch 2 followed by a crash before replay runs.
        bob_grp.receive_frame(&mut bob, &commit_2, &roster).unwrap();
        assert_eq!(bob_grp.epoch(), 2);
        drop(bob_grp);
        drop(bob);

        // Reopen Bob and process commit_3 (epoch 2 -> 3); parked msg_e2 must recover first.
        let mut bob_reopened = ChatDevice::open_or_create(
            dir.path().join("bob_rec.redb"),
            &MasterKey([2u8; 32]),
            None,
            &bob_key,
            1,
        )
        .unwrap();
        let mut bob_grp_reopened =
            ChatGroupHandle::load_from_storage(&bob_reopened, &group_id, true)
                .unwrap()
                .expect("persisted group");
        let res = bob_grp_reopened
            .process_mailbox_frame(&mut bob_reopened, &mbox, boot_id, 1, 2, &commit_3, &roster)
            .unwrap();
        match res {
            MailboxFrameResult::Processed(events) => {
                assert!(events.iter().any(|ev| matches!(
                    ev,
                    ChatEvent::ChatMessageReceived(e) if e.msg_id == env_e2.msg_id
                )));
            }
            other => panic!("expected Processed with recovered event, got {other:?}"),
        }
        assert!(
            bob_grp_reopened
                .chat_archive()
                .iter()
                .any(|e| e.msg_id == env_e2.msg_id)
        );
    }
}
