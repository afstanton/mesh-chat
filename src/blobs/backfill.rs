//! Multi-device background history backfill (`D2`-initiated, RFC 9180 HPKE-sealed)
//! wired to [`CertifiedRoster`], [`ChatGroupHandle`], and [`CausalHistory`].

use std::collections::{BTreeMap, BTreeSet};

use cbor2::Value;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke::aead::ChaCha20Poly1305 as HpkeChaCha;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, single_shot_open,
    single_shot_seal,
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

use crate::auth::{AuthError, CertifiedRoster, DeviceAuthorization, RevocationRegistry};
use crate::blobs::puller::{BlobEncoder, BlobError, BlobPointer, InMemoryChunkSource};
use crate::cbor::{CborError, from_det_slice, to_det_vec};
use crate::dag::{CausalHistory, DagError};
use crate::envelope::{Channel, Envelope, EnvelopeError};
use crate::handle::{CHAT_CIPHERSUITE, ChatDevice, ChatGroupHandle};
use crate::limits::{
    MAX_BACKFILL_REQUEST_BYTES, MAX_BACKFILL_REQUEST_TTL_SECS, MAX_HISTORY_BUNDLE_BYTES,
    MAX_HISTORY_OFFER_BYTES, MAX_HISTORY_RECORDS, MAX_SEEN_REQUESTS,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer as _;

const DOMAIN_BACKFILL_REQ: &str = "mesh/chat/backfill-req/v1";
const DOMAIN_HISTORY_BUNDLE: &str = "mesh/chat/history-bundle/v1";
const DOMAIN_HISTORY_OFFER: &str = "mesh/chat/history-offer/v1";
const DOMAIN_HISTORY_OFFER_HPKE: &str = "mesh/chat/history-offer-hpke/v1";

type HpkeKem = X25519HkdfSha256;
type HpkeKdf = HkdfSha256;

/// Encrypted vault metadata key storing persisted [`BackfillExporter`] opt-ins and replay state.
pub const BACKFILL_EXPORTER_META_KEY: &[u8] = b"mesh/chat/backfill-exporter/v1";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedBackfillExporterState {
    opt_in_groups: Vec<serde_bytes::ByteBuf>,
    history_from_epoch: Vec<(serde_bytes::ByteBuf, u64)>,
    seen_requests: Vec<(serde_bytes::ByteBuf, u64)>,
}

/// Errors returned during multi-device history backfill export, HPKE sealing, or import.
#[derive(Debug, Error)]
pub enum BackfillError {
    /// Deterministic CBOR encoding or decoding failed.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),
    /// Device authorization, revocation, or roster check failed.
    #[error("auth error: {0}")]
    Auth(#[from] AuthError),
    /// Chunked blob encoding or verification failed.
    #[error("blob error: {0}")]
    Blob(#[from] BlobError),
    /// Envelope or group-bound artifact validation failed.
    #[error("envelope error: {0}")]
    Envelope(#[from] EnvelopeError),
    /// Causal DAG import failed.
    #[error("DAG error: {0}")]
    Dag(#[from] DagError),
    /// Domain separation tag did not match.
    #[error("invalid domain")]
    InvalidDomain,
    /// Ed25519 public key was invalid or weak.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// Ed25519 signature verification failed.
    #[error("invalid signature")]
    InvalidSignature,
    /// HPKE seal or open operation failed.
    #[error("HPKE error: {0}")]
    Hpke(String),
    /// Per-group backfill opt-in is disabled on the exporter.
    #[error("per-group backfill opt-in is disabled")]
    OptInDisabled,
    /// Requesting device is not admitted to the group.
    #[error("device is not admitted to group")]
    DeviceNotAdmitted,
    /// Request or bundle persona key did not match expected persona.
    #[error("persona mismatch")]
    PersonaMismatch,
    /// Request or offer device key did not match expected device.
    #[error("device key mismatch")]
    DeviceMismatch,
    /// Request, offer, or bundle `group_id` did not match expected group.
    #[error("group_id mismatch")]
    GroupMismatch,
    /// Offer `request_id` did not match the pending request.
    #[error("request_id mismatch")]
    RequestIdMismatch,
    /// Request `request_id` was already seen.
    #[error("replayed request_id")]
    ReplayedRequest,
    /// Seen-request replay cache reached [`MAX_SEEN_REQUESTS`].
    #[error("replay cache full (max {MAX_SEEN_REQUESTS})")]
    ReplayCacheFull,
    /// Backfill request TTL has expired.
    #[error("backfill request expired")]
    RequestExpired,
    /// Backfill request TTL exceeded [`MAX_BACKFILL_REQUEST_TTL_SECS`].
    #[error("backfill request TTL exceeds max ({MAX_BACKFILL_REQUEST_TTL_SECS}s)")]
    RequestTtlExceeded,
    /// Pending backfill request was already consumed by a successful [`PendingBackfillRequest::unseal_offer`].
    #[error("pending backfill request already consumed")]
    RequestAlreadyConsumed,
    /// History offer TTL has expired.
    #[error("offer expired")]
    OfferExpired,
    /// Requested or bundled epoch window violated admission/history bounds.
    #[error("epoch out of bounds")]
    EpochOutOfBounds,
    /// Pagination cursor `msg_id` was not found in the export range.
    #[error("cursor msg_id not found in export range")]
    CursorNotFound,
    /// A single record exceeded the configured `max_bundle_bytes` budget.
    #[error("single history record exceeds bundle byte budget")]
    RecordTooLargeForBundle,
    /// `Channel::Control` records are prohibited in historical bundles.
    #[error("Control channel records cannot enter history")]
    ControlRecordNotAllowed,
    /// Record count exceeded [`MAX_HISTORY_RECORDS`].
    #[error("too many history records: {0} (max {MAX_HISTORY_RECORDS})")]
    TooManyRecords(usize),
    /// History bundle exceeded [`MAX_HISTORY_BUNDLE_BYTES`].
    #[error("history bundle exceeds {MAX_HISTORY_BUNDLE_BYTES} bytes: {0}")]
    BundleTooLarge(usize),
    /// Backfill request exceeded [`MAX_BACKFILL_REQUEST_BYTES`].
    #[error("backfill request exceeds {MAX_BACKFILL_REQUEST_BYTES} bytes: {0}")]
    RequestTooLarge(usize),
    /// History offer exceeded [`MAX_HISTORY_OFFER_BYTES`].
    #[error("history offer exceeds {MAX_HISTORY_OFFER_BYTES} bytes: {0}")]
    OfferTooLarge(usize),
    /// Cursor or `msg_id` field had an invalid byte length.
    #[error("msg_id digest mismatch")]
    MsgIdMismatch,
    /// Encrypted vault storage error.
    #[error("storage error: {0}")]
    Storage(#[from] crate::storage::StorageError),
}

/// Trusted host-provided group admission lookup so `D1` never trusts `D2`'s self-asserted `d2_join_epoch`.
pub trait GroupAdmissionProvider {
    /// Return the epoch at which `(persona_pk, device_pk)` was admitted to `group_id`, if active.
    fn admitted_join_epoch(
        &self,
        group_id: &[u8],
        persona_pk: &[u8; 32],
        device_pk: &[u8; 32],
    ) -> Option<u64>;
}

type AdmissionKey = (Vec<u8>, [u8; 32], [u8; 32]);

/// In-memory [`GroupAdmissionProvider`] for standalone tests and callers.
#[derive(Clone, Debug, Default)]
pub struct InMemoryAdmissionProvider {
    admissions: BTreeMap<AdmissionKey, u64>,
}

impl InMemoryAdmissionProvider {
    /// Record that `(persona_pk, device_pk)` was admitted to `group_id` at `join_epoch`.
    pub fn admit(
        &mut self,
        group_id: Vec<u8>,
        persona_pk: [u8; 32],
        device_pk: [u8; 32],
        join_epoch: u64,
    ) {
        self.admissions
            .insert((group_id, persona_pk, device_pk), join_epoch);
    }
}

impl GroupAdmissionProvider for InMemoryAdmissionProvider {
    fn admitted_join_epoch(
        &self,
        group_id: &[u8],
        persona_pk: &[u8; 32],
        device_pk: &[u8; 32],
    ) -> Option<u64> {
        self.admissions
            .get(&(group_id.to_vec(), *persona_pk, *device_pk))
            .copied()
    }
}

/// [`GroupAdmissionProvider`] backed by a live [`ChatGroupHandle`] and [`CertifiedRoster`].
pub struct HandleAdmissionProvider<'a, R: CertifiedRoster> {
    handle: &'a ChatGroupHandle,
    roster: &'a R,
}

impl<'a, R: CertifiedRoster> HandleAdmissionProvider<'a, R> {
    /// Construct a [`HandleAdmissionProvider`] from `handle` and `roster`.
    pub fn new(handle: &'a ChatGroupHandle, roster: &'a R) -> Self {
        Self { handle, roster }
    }
}

impl<R: CertifiedRoster> GroupAdmissionProvider for HandleAdmissionProvider<'_, R> {
    fn admitted_join_epoch(
        &self,
        group_id: &[u8],
        persona_pk: &[u8; 32],
        device_pk: &[u8; 32],
    ) -> Option<u64> {
        self.handle
            .admitted_device_join_epoch(group_id, persona_pk, device_pk, self.roster)
    }
}

/// Signed backfill request initiated by `D2` carrying a single-use X25519 ephemeral key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfillRequest {
    /// Domain separation tag (`"mesh/chat/backfill-req/v1"`).
    pub domain: String,
    /// Unique random request identifier for replay protection.
    #[serde(with = "serde_bytes")]
    pub request_id: [u8; 16],
    /// Target MLS group identifier.
    #[serde(with = "serde_bytes")]
    pub group_id: Vec<u8>,
    /// Persona Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub persona_pk: [u8; 32],
    /// Requesting device Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub d2_device_pk: [u8; 32],
    /// Single-use X25519 ephemeral public key for HPKE sealing.
    #[serde(with = "serde_bytes")]
    pub d2_eph_pk: [u8; 32],
    /// Claimed join epoch upper bound (checked against trusted admission).
    pub d2_join_epoch: u64,
    /// Unix timestamp after which this request expires.
    pub expires_at: u64,
    /// Optional pagination cursor (`msg_id`) to resume after.
    pub cursor: Option<serde_bytes::ByteBuf>,
    /// Persona-signed [`DeviceAuthorization`] for `d2_device_pk`.
    pub d2_device_auth: DeviceAuthorization,
    /// `D2` Ed25519 signature over all request fields.
    #[serde(with = "serde_bytes")]
    pub signature: [u8; 64],
}

impl BackfillRequest {
    #[allow(clippy::too_many_arguments)]
    fn signing_bytes(
        request_id: &[u8; 16],
        group_id: &[u8],
        persona_pk: &[u8; 32],
        d2_device_pk: &[u8; 32],
        d2_eph_pk: &[u8; 32],
        d2_join_epoch: u64,
        expires_at: u64,
        cursor: Option<&[u8; 32]>,
        d2_device_auth: &DeviceAuthorization,
    ) -> Result<Vec<u8>, BackfillError> {
        let cursor_val = match cursor {
            Some(c) => Value::Bytes(c.to_vec()),
            None => Value::Null,
        };
        let auth_bytes = d2_device_auth.to_credential_bytes()?;
        let arr = Value::Array(vec![
            Value::Text(DOMAIN_BACKFILL_REQ.to_string()),
            Value::Bytes(request_id.to_vec()),
            Value::Bytes(group_id.to_vec()),
            Value::Bytes(persona_pk.to_vec()),
            Value::Bytes(d2_device_pk.to_vec()),
            Value::Bytes(d2_eph_pk.to_vec()),
            Value::Integer(d2_join_epoch.into()),
            Value::Integer(expires_at.into()),
            cursor_val,
            Value::Bytes(auth_bytes),
        ]);
        Ok(to_det_vec(&arr)?)
    }

    /// Decode the optional 32-byte pagination cursor.
    pub fn cursor_id(&self) -> Result<Option<[u8; 32]>, BackfillError> {
        match &self.cursor {
            Some(b) => {
                let arr: [u8; 32] = b
                    .as_slice()
                    .try_into()
                    .map_err(|_| BackfillError::MsgIdMismatch)?;
                Ok(Some(arr))
            }
            None => Ok(None),
        }
    }

    /// Verify domain tag, `d2_device_auth`, key bindings, and strict Ed25519 signature.
    pub fn verify(&self) -> Result<(), BackfillError> {
        if self.domain != DOMAIN_BACKFILL_REQ {
            return Err(BackfillError::InvalidDomain);
        }
        self.d2_device_auth.verify()?;
        if self.d2_device_auth.persona_pk != self.persona_pk {
            return Err(BackfillError::PersonaMismatch);
        }
        if self.d2_device_auth.device_mls_pk != self.d2_device_pk {
            return Err(BackfillError::DeviceMismatch);
        }
        let vk = VerifyingKey::from_bytes(&self.d2_device_pk)
            .map_err(|_| BackfillError::InvalidPublicKey)?;
        if vk.is_weak() {
            return Err(BackfillError::InvalidPublicKey);
        }
        let cursor = self.cursor_id()?;
        let msg = Self::signing_bytes(
            &self.request_id,
            &self.group_id,
            &self.persona_pk,
            &self.d2_device_pk,
            &self.d2_eph_pk,
            self.d2_join_epoch,
            self.expires_at,
            cursor.as_ref(),
            &self.d2_device_auth,
        )?;
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&msg, &sig)
            .map_err(|_| BackfillError::InvalidSignature)
    }

    /// Encode this request to canonical CBOR (`<= MAX_BACKFILL_REQUEST_BYTES`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, BackfillError> {
        let bytes = to_det_vec(self)?;
        if bytes.len() > MAX_BACKFILL_REQUEST_BYTES {
            return Err(BackfillError::RequestTooLarge(bytes.len()));
        }
        Ok(bytes)
    }

    /// Decode and verify a [`BackfillRequest`] from untrusted canonical CBOR bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BackfillError> {
        let req: Self = from_det_slice(bytes, MAX_BACKFILL_REQUEST_BYTES)?;
        req.verify()?;
        Ok(req)
    }
}

/// Paginated historical bundle of [`Envelope`] records exported as an encrypted lazy blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryBundle {
    /// Domain separation tag (`"mesh/chat/history-bundle/v1"`).
    pub domain: String,
    /// Target MLS group identifier.
    #[serde(with = "serde_bytes")]
    pub group_id: Vec<u8>,
    /// Persona Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub persona_pk: [u8; 32],
    /// Earliest epoch exported by `D1`.
    pub history_available_from_epoch: u64,
    /// Upper-bound join epoch for `D2`.
    pub d2_join_epoch: u64,
    /// Optional pagination cursor (`msg_id`) for the next page.
    pub next_cursor: Option<serde_bytes::ByteBuf>,
    /// Historical [`Envelope`] records in deterministic `(epoch, msg_id)` order.
    pub records: Vec<Envelope>,
}

impl HistoryBundle {
    /// Encode this bundle to canonical CBOR (`<= MAX_HISTORY_BUNDLE_BYTES`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, BackfillError> {
        if self.records.len() > MAX_HISTORY_RECORDS {
            return Err(BackfillError::TooManyRecords(self.records.len()));
        }
        let bytes = to_det_vec(self)?;
        if bytes.len() > MAX_HISTORY_BUNDLE_BYTES {
            return Err(BackfillError::BundleTooLarge(bytes.len()));
        }
        Ok(bytes)
    }

    /// Decode and structurally validate a [`HistoryBundle`] from untrusted canonical CBOR bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BackfillError> {
        let bundle: Self = from_det_slice(bytes, MAX_HISTORY_BUNDLE_BYTES)?;
        if bundle.domain != DOMAIN_HISTORY_BUNDLE {
            return Err(BackfillError::InvalidDomain);
        }
        if bundle.records.len() > MAX_HISTORY_RECORDS {
            return Err(BackfillError::TooManyRecords(bundle.records.len()));
        }
        Ok(bundle)
    }

    /// Decode the optional 32-byte `next_cursor` message ID.
    pub fn next_cursor_id(&self) -> Result<Option<[u8; 32]>, BackfillError> {
        match &self.next_cursor {
            Some(b) => {
                let arr: [u8; 32] = b
                    .as_slice()
                    .try_into()
                    .map_err(|_| BackfillError::MsgIdMismatch)?;
                Ok(Some(arr))
            }
            None => Ok(None),
        }
    }
}

/// Signed `D1` offer carrying an RFC 9180 HPKE-sealed [`BlobPointer`] to a [`HistoryBundle`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryOffer {
    /// Domain separation tag (`"mesh/chat/history-offer/v1"`).
    pub domain: String,
    /// Matching [`BackfillRequest::request_id`].
    #[serde(with = "serde_bytes")]
    pub request_id: [u8; 16],
    /// Target MLS group identifier.
    #[serde(with = "serde_bytes")]
    pub group_id: Vec<u8>,
    /// Persona Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub persona_pk: [u8; 32],
    /// Exporting device `D1` Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub d1_device_pk: [u8; 32],
    /// Receiving device `D2` Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub d2_device_pk: [u8; 32],
    /// Unix timestamp after which this offer expires.
    pub expires_at: u64,
    /// HPKE encapsulated X25519 key.
    #[serde(with = "serde_bytes")]
    pub hpke_enc: Vec<u8>,
    /// HPKE-sealed canonical CBOR [`BlobPointer`].
    #[serde(with = "serde_bytes")]
    pub hpke_ciphertext: Vec<u8>,
    /// Persona-signed [`DeviceAuthorization`] for `d1_device_pk`.
    pub d1_device_auth: DeviceAuthorization,
    /// `D1` Ed25519 signature over all offer fields.
    #[serde(with = "serde_bytes")]
    pub signature: [u8; 64],
}

fn hpke_info(
    request_id: &[u8; 16],
    group_id: &[u8],
    persona_pk: &[u8; 32],
    d1_device_pk: &[u8; 32],
    d2_device_pk: &[u8; 32],
) -> Vec<u8> {
    let arr = Value::Array(vec![
        Value::Text(DOMAIN_HISTORY_OFFER_HPKE.to_string()),
        Value::Bytes(request_id.to_vec()),
        Value::Bytes(group_id.to_vec()),
        Value::Bytes(persona_pk.to_vec()),
        Value::Bytes(d1_device_pk.to_vec()),
        Value::Bytes(d2_device_pk.to_vec()),
    ]);
    cbor2::to_vec(&arr).expect("canonical CBOR array")
}

impl HistoryOffer {
    #[allow(clippy::too_many_arguments)]
    fn signing_bytes(
        request_id: &[u8; 16],
        group_id: &[u8],
        persona_pk: &[u8; 32],
        d1_device_pk: &[u8; 32],
        d2_device_pk: &[u8; 32],
        expires_at: u64,
        hpke_enc: &[u8],
        hpke_ciphertext: &[u8],
        d1_device_auth: &DeviceAuthorization,
    ) -> Result<Vec<u8>, BackfillError> {
        let auth_bytes = d1_device_auth.to_credential_bytes()?;
        let arr = Value::Array(vec![
            Value::Text(DOMAIN_HISTORY_OFFER.to_string()),
            Value::Bytes(request_id.to_vec()),
            Value::Bytes(group_id.to_vec()),
            Value::Bytes(persona_pk.to_vec()),
            Value::Bytes(d1_device_pk.to_vec()),
            Value::Bytes(d2_device_pk.to_vec()),
            Value::Integer(expires_at.into()),
            Value::Bytes(hpke_enc.to_vec()),
            Value::Bytes(hpke_ciphertext.to_vec()),
            Value::Bytes(auth_bytes),
        ]);
        Ok(to_det_vec(&arr)?)
    }

    /// Verify domain tag, `d1_device_auth`, key bindings, and strict Ed25519 signature.
    pub fn verify(&self) -> Result<(), BackfillError> {
        if self.domain != DOMAIN_HISTORY_OFFER {
            return Err(BackfillError::InvalidDomain);
        }
        self.d1_device_auth.verify()?;
        if self.d1_device_auth.persona_pk != self.persona_pk {
            return Err(BackfillError::PersonaMismatch);
        }
        if self.d1_device_auth.device_mls_pk != self.d1_device_pk {
            return Err(BackfillError::DeviceMismatch);
        }
        let vk = VerifyingKey::from_bytes(&self.d1_device_pk)
            .map_err(|_| BackfillError::InvalidPublicKey)?;
        if vk.is_weak() {
            return Err(BackfillError::InvalidPublicKey);
        }
        let msg = Self::signing_bytes(
            &self.request_id,
            &self.group_id,
            &self.persona_pk,
            &self.d1_device_pk,
            &self.d2_device_pk,
            self.expires_at,
            &self.hpke_enc,
            &self.hpke_ciphertext,
            &self.d1_device_auth,
        )?;
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&msg, &sig)
            .map_err(|_| BackfillError::InvalidSignature)
    }

    /// Encode this offer to canonical CBOR (`<= MAX_HISTORY_OFFER_BYTES`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, BackfillError> {
        let bytes = to_det_vec(self)?;
        if bytes.len() > MAX_HISTORY_OFFER_BYTES {
            return Err(BackfillError::OfferTooLarge(bytes.len()));
        }
        Ok(bytes)
    }

    /// Decode and verify a [`HistoryOffer`] from untrusted canonical CBOR bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BackfillError> {
        let offer: Self = from_det_slice(bytes, MAX_HISTORY_OFFER_BYTES)?;
        offer.verify()?;
        Ok(offer)
    }
}

enum DeviceSigner {
    Ed25519(SigningKey),
    MlsLeaf {
        signer: SignatureKeyPair,
        public_key: [u8; 32],
    },
}

impl DeviceSigner {
    fn verifying_key_bytes(&self) -> [u8; 32] {
        match self {
            Self::Ed25519(k) => k.verifying_key().to_bytes(),
            Self::MlsLeaf { public_key, .. } => *public_key,
        }
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], BackfillError> {
        match self {
            Self::Ed25519(k) => Ok(k.sign(msg).to_bytes()),
            Self::MlsLeaf { signer, .. } => {
                let sig = signer
                    .sign(msg)
                    .map_err(|_| BackfillError::InvalidSignature)?;
                sig.as_slice()
                    .try_into()
                    .map_err(|_| BackfillError::InvalidSignature)
            }
        }
    }
}

/// `D1` exporter: authorizes `D2` against [`CertifiedRoster`] and trusted group admission
/// BEFORE exporting or HPKE-sealing `blob_key`.
pub struct BackfillExporter {
    persona_pk: [u8; 32],
    d1_device_signer: DeviceSigner,
    d1_device_auth: DeviceAuthorization,
    opt_in_groups: BTreeSet<Vec<u8>>,
    seen_requests: BTreeMap<[u8; 16], u64>,
    active_offers: BTreeMap<[u8; 32], u64>,
    history_from_epoch: BTreeMap<Vec<u8>, u64>,
    records: BTreeMap<Vec<u8>, Vec<Envelope>>,
    max_records_per_page: usize,
    max_bundle_bytes: usize,
}

impl BackfillExporter {
    /// Construct a new [`BackfillExporter`] for `D1` after verifying `d1_device_auth`.
    pub fn new(
        d1_device_key: SigningKey,
        d1_device_auth: DeviceAuthorization,
    ) -> Result<Self, BackfillError> {
        d1_device_auth.verify()?;
        if d1_device_auth.device_mls_pk != d1_device_key.verifying_key().to_bytes() {
            return Err(BackfillError::DeviceMismatch);
        }
        Ok(Self {
            persona_pk: d1_device_auth.persona_pk,
            d1_device_signer: DeviceSigner::Ed25519(d1_device_key),
            d1_device_auth,
            opt_in_groups: BTreeSet::new(),
            seen_requests: BTreeMap::new(),
            active_offers: BTreeMap::new(),
            history_from_epoch: BTreeMap::new(),
            records: BTreeMap::new(),
            max_records_per_page: MAX_HISTORY_RECORDS,
            max_bundle_bytes: MAX_HISTORY_BUNDLE_BYTES,
        })
    }

    /// Construct a [`BackfillExporter`] directly from a vault-backed [`ChatDevice`],
    /// restoring any persisted opt-ins, `seen_requests`, and `active_offers`.
    pub fn from_device(device: &ChatDevice) -> Result<Self, BackfillError> {
        device.auth.verify()?;
        let public_key = device.device_mls_pk();
        let signer = SignatureKeyPair::read(
            device.storage(),
            &public_key,
            CHAT_CIPHERSUITE.signature_algorithm(),
        )
        .ok_or(BackfillError::DeviceMismatch)?;
        if signer.public() != public_key {
            return Err(BackfillError::DeviceMismatch);
        }
        let mut exporter = Self {
            persona_pk: device.persona_pk(),
            d1_device_signer: DeviceSigner::MlsLeaf { signer, public_key },
            d1_device_auth: device.auth.clone(),
            opt_in_groups: BTreeSet::new(),
            seen_requests: BTreeMap::new(),
            active_offers: BTreeMap::new(),
            history_from_epoch: BTreeMap::new(),
            records: BTreeMap::new(),
            max_records_per_page: MAX_HISTORY_RECORDS,
            max_bundle_bytes: MAX_HISTORY_BUNDLE_BYTES,
        };
        if let Some(bytes) = device
            .storage()
            .get_group_meta(BACKFILL_EXPORTER_META_KEY)?
        {
            let persisted: PersistedBackfillExporterState =
                from_det_slice(&bytes, crate::limits::MAX_STORAGE_VALUE_BYTES)?;
            for g in persisted.opt_in_groups {
                exporter.opt_in_groups.insert(g.into_vec());
            }
            for (g, epoch) in persisted.history_from_epoch {
                exporter.history_from_epoch.insert(g.into_vec(), epoch);
            }
            for (req_id, exp) in persisted.seen_requests {
                let arr = <[u8; 16]>::try_from(req_id.into_vec())
                    .map_err(|_| BackfillError::RequestIdMismatch)?;
                exporter.seen_requests.insert(arr, exp);
            }
        }
        Ok(exporter)
    }

    /// Persist opt-ins, `history_from_epoch`, and `seen_requests` to `device` storage.
    pub fn persist_to_device(&self, device: &ChatDevice) -> Result<(), BackfillError> {
        let state = PersistedBackfillExporterState {
            opt_in_groups: self
                .opt_in_groups
                .iter()
                .map(|g| serde_bytes::ByteBuf::from(g.clone()))
                .collect(),
            history_from_epoch: self
                .history_from_epoch
                .iter()
                .map(|(g, e)| (serde_bytes::ByteBuf::from(g.clone()), *e))
                .collect(),
            seen_requests: self
                .seen_requests
                .iter()
                .map(|(id, exp)| (serde_bytes::ByteBuf::from(id.to_vec()), *exp))
                .collect(),
        };
        let bytes = to_det_vec(&state)?;
        let tx = device.storage().begin_tx()?;
        device
            .storage()
            .put_group_meta(BACKFILL_EXPORTER_META_KEY, bytes)?;
        tx.commit()?;
        Ok(())
    }

    /// Update per-group backfill opt-in and persist the updated exporter state to `device` storage.
    pub fn set_group_opt_in_persisted(
        &mut self,
        device: &ChatDevice,
        group_id: Vec<u8>,
        enabled: bool,
        history_available_from_epoch: u64,
    ) -> Result<(), BackfillError> {
        self.set_group_opt_in(group_id, enabled, history_available_from_epoch);
        self.persist_to_device(device)
    }

    /// Validate `request_bytes`, serve a paginated [`HistoryOffer`], and persist the updated
    /// `seen_requests` replay table to `device` storage (rolling back in-memory mutations on error).
    #[allow(clippy::too_many_arguments)]
    pub fn serve_request_persisted(
        &mut self,
        device: &ChatDevice,
        request_bytes: &[u8],
        roster: &dyn CertifiedRoster,
        admission: &dyn GroupAdmissionProvider,
        revocations: &RevocationRegistry,
        now: u64,
        offer_ttl_secs: u64,
        chunk_source: &mut InMemoryChunkSource,
    ) -> Result<Vec<u8>, BackfillError> {
        let prev_seen = self.seen_requests.clone();
        let prev_offers = self.active_offers.clone();
        let offer_bytes = self.serve_request(
            request_bytes,
            roster,
            admission,
            revocations,
            now,
            offer_ttl_secs,
            chunk_source,
        )?;
        if let Err(err) = self.persist_to_device(device) {
            let new_hashes: Vec<[u8; 32]> = self
                .active_offers
                .keys()
                .filter(|h| !prev_offers.contains_key(*h))
                .copied()
                .collect();
            for h in new_hashes {
                chunk_source.remove(&h);
            }
            self.seen_requests = prev_seen;
            self.active_offers = prev_offers;
            return Err(err);
        }
        Ok(offer_bytes)
    }

    /// Prune expired offers/replay entries and persist the updated state to `device` storage.
    pub fn prune_expired_offers_persisted(
        &mut self,
        device: &ChatDevice,
        now: u64,
        chunk_source: &mut InMemoryChunkSource,
    ) -> Result<usize, BackfillError> {
        self.seen_requests.retain(|_, exp| *exp >= now);
        let pruned = self.prune_expired_offers(now, chunk_source);
        self.persist_to_device(device)?;
        Ok(pruned)
    }

    /// Configure the maximum number of records per exported [`HistoryBundle`] page.
    pub fn set_max_records_per_page(&mut self, limit: usize) {
        self.max_records_per_page = limit.clamp(1, MAX_HISTORY_RECORDS);
    }

    /// Configure the maximum canonical CBOR byte budget per exported [`HistoryBundle`] page.
    pub fn set_max_bundle_bytes(&mut self, limit: usize) {
        self.max_bundle_bytes = limit.clamp(256, MAX_HISTORY_BUNDLE_BYTES);
    }

    /// Enable or disable backfill export for `group_id` starting at `history_available_from_epoch`.
    pub fn set_group_opt_in(
        &mut self,
        group_id: Vec<u8>,
        enabled: bool,
        history_available_from_epoch: u64,
    ) {
        if enabled {
            self.opt_in_groups.insert(group_id.clone());
            self.history_from_epoch
                .insert(group_id, history_available_from_epoch);
        } else {
            self.opt_in_groups.remove(&group_id);
        }
    }

    /// Validate and stage a historical [`Envelope`] for export under `group_id`.
    pub fn push_record(
        &mut self,
        group_id: Vec<u8>,
        record: Envelope,
    ) -> Result<(), BackfillError> {
        if record.group_id != group_id {
            return Err(BackfillError::GroupMismatch);
        }
        if matches!(record.channel, Channel::Control) {
            return Err(BackfillError::ControlRecordNotAllowed);
        }
        record.validate()?;
        if matches!(record.channel, Channel::AppState(_)) {
            record.decode_app_artifact(&group_id)?;
        }
        self.records.entry(group_id).or_default().push(record);
        Ok(())
    }

    /// Remove expired offers and their blobs from `chunk_source`, returning the count pruned.
    pub fn prune_expired_offers(
        &mut self,
        now: u64,
        chunk_source: &mut InMemoryChunkSource,
    ) -> usize {
        let expired: Vec<[u8; 32]> = self
            .active_offers
            .iter()
            .filter(|(_, exp)| **exp < now)
            .map(|(h, _)| *h)
            .collect();
        let count = expired.len();
        for hash in expired {
            self.active_offers.remove(&hash);
            chunk_source.remove(&hash);
        }
        count
    }

    /// Mark an offer completed and remove its blob from `chunk_source`.
    pub fn complete_offer(&mut self, blob_hash: &[u8; 32], chunk_source: &mut InMemoryChunkSource) {
        self.active_offers.remove(blob_hash);
        chunk_source.remove(blob_hash);
    }

    /// Validate `request_bytes`, enforce roster/revocation/admission checks, encode a paginated
    /// [`HistoryBundle`] into `chunk_source`, and return a signed HPKE [`HistoryOffer`].
    #[allow(clippy::too_many_arguments)]
    pub fn serve_request(
        &mut self,
        request_bytes: &[u8],
        roster: &dyn CertifiedRoster,
        admission: &dyn GroupAdmissionProvider,
        revocations: &RevocationRegistry,
        now: u64,
        offer_ttl_secs: u64,
        chunk_source: &mut InMemoryChunkSource,
    ) -> Result<Vec<u8>, BackfillError> {
        let req = BackfillRequest::from_bytes(request_bytes)?;
        if req.expires_at < now {
            return Err(BackfillError::RequestExpired);
        }
        let max_expires_at = now.saturating_add(MAX_BACKFILL_REQUEST_TTL_SECS);
        if req.expires_at > max_expires_at {
            return Err(BackfillError::RequestTtlExceeded);
        }
        if !self.opt_in_groups.contains(&req.group_id) {
            return Err(BackfillError::OptInDisabled);
        }
        if req.persona_pk != self.persona_pk {
            return Err(BackfillError::PersonaMismatch);
        }
        if !roster.is_certified_member(&req.persona_pk) {
            return Err(BackfillError::Auth(AuthError::NotCertifiedMember));
        }
        revocations.verify_unrevoked(&req.d2_device_auth)?;

        // Resolve D2's trusted admission and join-epoch cutoff from group state.
        let admitted_epoch = admission
            .admitted_join_epoch(&req.group_id, &req.persona_pk, &req.d2_device_pk)
            .ok_or(BackfillError::DeviceNotAdmitted)?;
        if req.d2_join_epoch > admitted_epoch {
            return Err(BackfillError::EpochOutOfBounds);
        }

        // Prune expired entries in seen_requests, enforce ceiling, and reject replays.
        self.seen_requests.retain(|_, exp| *exp >= now);
        if self.seen_requests.contains_key(&req.request_id) {
            return Err(BackfillError::ReplayedRequest);
        }
        if self.seen_requests.len() >= MAX_SEEN_REQUESTS {
            return Err(BackfillError::ReplayCacheFull);
        }

        let from_epoch = *self.history_from_epoch.get(&req.group_id).unwrap_or(&0);
        if req.d2_join_epoch < from_epoch {
            return Err(BackfillError::EpochOutOfBounds);
        }

        let mut matching: Vec<&Envelope> = self
            .records
            .get(&req.group_id)
            .into_iter()
            .flatten()
            .filter(|r| r.epoch >= from_epoch && r.epoch <= req.d2_join_epoch)
            .collect();
        matching.sort_by_key(|r| (r.epoch, r.msg_id));

        let start_idx = if let Some(cursor) = req.cursor_id()? {
            let pos = matching
                .iter()
                .position(|r| r.msg_id == cursor)
                .ok_or(BackfillError::CursorNotFound)?;
            pos + 1
        } else {
            0
        };

        let remaining = &matching[start_idx..];
        let header_probe = HistoryBundle {
            domain: DOMAIN_HISTORY_BUNDLE.to_string(),
            group_id: req.group_id.clone(),
            persona_pk: self.persona_pk,
            history_available_from_epoch: from_epoch,
            d2_join_epoch: req.d2_join_epoch,
            next_cursor: Some(serde_bytes::ByteBuf::from(vec![0u8; 32])),
            records: Vec::new(),
        };
        // Reserve 3 bytes for CBOR array length header growth up to MAX_HISTORY_RECORDS.
        let header_overhead = to_det_vec(&header_probe)?.len() + 3;
        let mut running_bytes = header_overhead;
        let mut page: Vec<Envelope> = Vec::new();

        for rec in remaining.iter().take(self.max_records_per_page) {
            let rec_len = to_det_vec(rec)?.len();
            if running_bytes.saturating_add(rec_len) > self.max_bundle_bytes {
                if page.is_empty() {
                    return Err(BackfillError::RecordTooLargeForBundle);
                }
                break;
            }
            running_bytes += rec_len;
            page.push((*rec).clone());
        }

        let mut bundle = loop {
            let has_more = page.len() < remaining.len();
            let next_cursor = if has_more {
                page.last()
                    .map(|r| serde_bytes::ByteBuf::from(r.msg_id.to_vec()))
            } else {
                None
            };
            let candidate = HistoryBundle {
                domain: DOMAIN_HISTORY_BUNDLE.to_string(),
                group_id: req.group_id.clone(),
                persona_pk: self.persona_pk,
                history_available_from_epoch: from_epoch,
                d2_join_epoch: req.d2_join_epoch,
                next_cursor,
                records: page.clone(),
            };
            let encoded_len = to_det_vec(&candidate)?.len();
            if encoded_len <= self.max_bundle_bytes {
                break candidate;
            }
            if page.len() <= 1 {
                return Err(BackfillError::RecordTooLargeForBundle);
            }
            page.pop();
        };

        let bundle_bytes = bundle.to_bytes()?;
        bundle.records.clear();

        // Record request_id only after all validation and page construction succeed.
        self.seen_requests
            .insert(req.request_id, req.expires_at.min(max_expires_at));
        let mut encoded = BlobEncoder::encode_bytes(&bundle_bytes, "application/cbor")?;
        chunk_source.insert(&encoded);

        let expires_at = now.saturating_add(offer_ttl_secs);
        self.active_offers
            .insert(encoded.pointer.blob_hash, expires_at);

        let mut ptr_bytes = encoded.pointer.to_bytes()?;
        let d2_eph_pk = <HpkeKem as KemTrait>::PublicKey::from_bytes(&req.d2_eph_pk)
            .map_err(|e| BackfillError::Hpke(e.to_string()))?;
        let d1_device_pk = self.d1_device_signer.verifying_key_bytes();
        let info = hpke_info(
            &req.request_id,
            &req.group_id,
            &self.persona_pk,
            &d1_device_pk,
            &req.d2_device_pk,
        );
        let seal_res = single_shot_seal::<HpkeChaCha, HpkeKdf, HpkeKem>(
            &OpModeS::Base,
            &d2_eph_pk,
            &info,
            &ptr_bytes,
            b"",
        );
        ptr_bytes.zeroize();
        encoded.pointer.zeroize_key();
        let (enc, hpke_ciphertext) = seal_res.map_err(|e| BackfillError::Hpke(e.to_string()))?;

        let hpke_enc = enc.to_bytes().to_vec();
        let msg = HistoryOffer::signing_bytes(
            &req.request_id,
            &req.group_id,
            &self.persona_pk,
            &d1_device_pk,
            &req.d2_device_pk,
            expires_at,
            &hpke_enc,
            &hpke_ciphertext,
            &self.d1_device_auth,
        )?;
        let signature = self.d1_device_signer.sign(&msg)?;

        let offer = HistoryOffer {
            domain: DOMAIN_HISTORY_OFFER.to_string(),
            request_id: req.request_id,
            group_id: req.group_id,
            persona_pk: self.persona_pk,
            d1_device_pk,
            d2_device_pk: req.d2_device_pk,
            expires_at,
            hpke_enc,
            hpke_ciphertext,
            d1_device_auth: self.d1_device_auth.clone(),
            signature,
        };
        offer.to_bytes()
    }
}

/// `D2` pending backfill request holding its single-use ephemeral X25519 secret key.
pub struct PendingBackfillRequest {
    /// Random request identifier.
    pub request_id: [u8; 16],
    /// Target group identifier.
    pub group_id: Vec<u8>,
    /// Persona verifying key.
    pub persona_pk: [u8; 32],
    /// Requesting `D2` device verifying key.
    pub d2_device_pk: [u8; 32],
    /// Upper-bound join epoch requested.
    pub d2_join_epoch: u64,
    /// Expiration timestamp of the request.
    pub expires_at: u64,
    eph_sk_bytes: [u8; 32],
    consumed: bool,
}

impl Drop for PendingBackfillRequest {
    fn drop(&mut self) {
        self.eph_sk_bytes.zeroize();
    }
}

impl PendingBackfillRequest {
    /// Construct and sign a new [`BackfillRequest`] with a single-use X25519 keypair.
    pub fn create(
        d2_device_key: &SigningKey,
        d2_device_auth: &DeviceAuthorization,
        group_id: Vec<u8>,
        d2_join_epoch: u64,
        expires_at: u64,
        cursor: Option<[u8; 32]>,
    ) -> Result<(Self, Vec<u8>), BackfillError> {
        d2_device_auth.verify()?;
        let d2_device_pk = d2_device_key.verifying_key().to_bytes();
        if d2_device_auth.device_mls_pk != d2_device_pk {
            return Err(BackfillError::DeviceMismatch);
        }
        Self::create_with_signer(
            d2_device_auth,
            |msg| Ok(d2_device_key.sign(msg).to_bytes()),
            group_id,
            d2_join_epoch,
            expires_at,
            cursor,
        )
    }

    /// Construct and sign a new [`BackfillRequest`] directly from a vault-backed [`ChatDevice`].
    pub fn create_for_device(
        device: &ChatDevice,
        group_id: Vec<u8>,
        d2_join_epoch: u64,
        expires_at: u64,
        cursor: Option<[u8; 32]>,
    ) -> Result<(Self, Vec<u8>), BackfillError> {
        device.auth.verify()?;
        Self::create_with_signer(
            &device.auth,
            |msg| {
                device
                    .sign_with_device_key(msg)
                    .map_err(|_| BackfillError::InvalidSignature)
            },
            group_id,
            d2_join_epoch,
            expires_at,
            cursor,
        )
    }

    fn create_with_signer(
        d2_device_auth: &DeviceAuthorization,
        sign_fn: impl FnOnce(&[u8]) -> Result<[u8; 64], BackfillError>,
        group_id: Vec<u8>,
        d2_join_epoch: u64,
        expires_at: u64,
        cursor: Option<[u8; 32]>,
    ) -> Result<(Self, Vec<u8>), BackfillError> {
        let d2_device_pk = d2_device_auth.device_mls_pk;
        let mut request_id = [0u8; 16];
        OsRng.fill_bytes(&mut request_id);

        let (eph_sk, eph_pk) = HpkeKem::gen_keypair();
        let mut eph_sk_bytes = [0u8; 32];
        eph_sk_bytes.copy_from_slice(&eph_sk.to_bytes());
        let mut d2_eph_pk = [0u8; 32];
        d2_eph_pk.copy_from_slice(&eph_pk.to_bytes());

        let msg = BackfillRequest::signing_bytes(
            &request_id,
            &group_id,
            &d2_device_auth.persona_pk,
            &d2_device_pk,
            &d2_eph_pk,
            d2_join_epoch,
            expires_at,
            cursor.as_ref(),
            d2_device_auth,
        )?;
        let signature = sign_fn(&msg)?;

        let req = BackfillRequest {
            domain: DOMAIN_BACKFILL_REQ.to_string(),
            request_id,
            group_id: group_id.clone(),
            persona_pk: d2_device_auth.persona_pk,
            d2_device_pk,
            d2_eph_pk,
            d2_join_epoch,
            expires_at,
            cursor: cursor.map(|c| serde_bytes::ByteBuf::from(c.to_vec())),
            d2_device_auth: d2_device_auth.clone(),
            signature,
        };
        let req_bytes = req.to_bytes()?;

        Ok((
            Self {
                request_id,
                group_id,
                persona_pk: d2_device_auth.persona_pk,
                d2_device_pk,
                d2_join_epoch,
                expires_at,
                eph_sk_bytes,
                consumed: false,
            },
            req_bytes,
        ))
    }

    /// Unseal the HPKE [`BlobPointer`] after verifying signature, revocation, and TTL.
    ///
    /// Keeps the ephemeral X25519 key intact if an invalid/forged offer is rejected so a hostile
    /// relay cannot burn `D2`'s single-use key; consumes and zeroizes the key only on success.
    ///
    /// Bounds `plaintext_bytes <= MAX_HISTORY_BUNDLE_BYTES` before returning `BlobPointer`.
    pub fn unseal_offer(
        &mut self,
        offer_bytes: &[u8],
        revocations: &RevocationRegistry,
        now: u64,
    ) -> Result<BlobPointer, BackfillError> {
        if self.consumed {
            return Err(BackfillError::RequestAlreadyConsumed);
        }
        let offer = HistoryOffer::from_bytes(offer_bytes)?;
        revocations.verify_unrevoked(&offer.d1_device_auth)?;
        if offer.request_id != self.request_id {
            return Err(BackfillError::RequestIdMismatch);
        }
        if offer.group_id != self.group_id {
            return Err(BackfillError::GroupMismatch);
        }
        if offer.persona_pk != self.persona_pk {
            return Err(BackfillError::PersonaMismatch);
        }
        if offer.d2_device_pk != self.d2_device_pk {
            return Err(BackfillError::DeviceMismatch);
        }
        if now > offer.expires_at {
            return Err(BackfillError::OfferExpired);
        }

        let eph_sk = <HpkeKem as KemTrait>::PrivateKey::from_bytes(&self.eph_sk_bytes)
            .map_err(|e| BackfillError::Hpke(e.to_string()))?;
        let enc = <HpkeKem as KemTrait>::EncappedKey::from_bytes(&offer.hpke_enc)
            .map_err(|e| BackfillError::Hpke(e.to_string()))?;
        let info = hpke_info(
            &offer.request_id,
            &offer.group_id,
            &offer.persona_pk,
            &offer.d1_device_pk,
            &offer.d2_device_pk,
        );
        let mut ptr_bytes = single_shot_open::<HpkeChaCha, HpkeKdf, HpkeKem>(
            &OpModeR::Base,
            &eph_sk,
            &enc,
            &info,
            &offer.hpke_ciphertext,
            b"",
        )
        .map_err(|e| BackfillError::Hpke(e.to_string()))?;
        let ptr_res = BlobPointer::from_bytes(&ptr_bytes);
        ptr_bytes.zeroize();
        let ptr = ptr_res?;
        if ptr.plaintext_bytes > MAX_HISTORY_BUNDLE_BYTES as u64 {
            return Err(BackfillError::BundleTooLarge(ptr.plaintext_bytes as usize));
        }
        self.consumed = true;
        self.eph_sk_bytes.zeroize();
        Ok(ptr)
    }
}

/// Summary returned by [`import_history_bundle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryBackfillApplied {
    /// Group identifier of the imported bundle.
    pub group_id: Vec<u8>,
    /// Newly imported backfilled records.
    pub imported_count: usize,
    /// Records skipped because they were already present in [`CausalHistory`].
    pub deduplicated_count: usize,
    /// Late-arriving parent records that satisfied pruned or waiting links.
    pub attached_late_parents: usize,
    /// Optional pagination cursor for the next page.
    pub next_cursor: Option<[u8; 32]>,
}

/// Separate import trust path for pulled [`HistoryBundle`]s into [`CausalHistory`].
///
/// Marks imported records [`crate::dag::RecordProvenance::BackfilledUnverified`], deduplicates
/// without overwriting [`crate::dag::RecordProvenance::LiveMlsVerified`], rejects
/// [`Channel::Control`] records, verifies `group_id`-bound [`crate::envelope::AppArtifact`]s,
/// and applies late-parent attachment.
pub fn import_history_bundle(
    history: &mut CausalHistory,
    expected_persona_pk: &[u8; 32],
    persona_join_epoch: u64,
    d2_join_epoch: u64,
    bundle_bytes: &[u8],
) -> Result<HistoryBackfillApplied, BackfillError> {
    let bundle = HistoryBundle::from_bytes(bundle_bytes)?;
    if bundle.group_id.as_slice() != history.group_id() {
        return Err(BackfillError::GroupMismatch);
    }
    if bundle.persona_pk != *expected_persona_pk {
        return Err(BackfillError::PersonaMismatch);
    }
    if bundle.history_available_from_epoch < persona_join_epoch
        || bundle.d2_join_epoch > d2_join_epoch
        || bundle.history_available_from_epoch > bundle.d2_join_epoch
    {
        return Err(BackfillError::EpochOutOfBounds);
    }

    for rec in &bundle.records {
        if rec.epoch < bundle.history_available_from_epoch || rec.epoch > bundle.d2_join_epoch {
            return Err(BackfillError::EpochOutOfBounds);
        }
        if matches!(rec.channel, Channel::Control) {
            return Err(BackfillError::ControlRecordNotAllowed);
        }
        rec.validate()?;
        if matches!(rec.channel, Channel::AppState(_)) {
            rec.decode_app_artifact(history.group_id())?;
        }
    }

    let next_cursor = bundle.next_cursor_id()?;
    let summary = history.import_history_page(bundle.records)?;
    Ok(HistoryBackfillApplied {
        group_id: history.group_id().to_vec(),
        imported_count: summary.accepted,
        deduplicated_count: summary.deduplicated,
        attached_late_parents: summary.attached_late_parents,
        next_cursor,
    })
}
