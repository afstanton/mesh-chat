//! Device authorization, revocation, and certified group roster checks.

use crate::cbor::{CborError, from_det_slice, to_det_vec};
use crate::limits::{MAX_ENVELOPE_BYTES, MAX_REVOCATION_ENTRIES, MAX_REVOCATIONS_PER_PERSONA};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use mesh_identity::groups::evidence::VouchedGroup;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Domain separation tag for [`DeviceAuthorization`] signatures.
pub const DEVICE_AUTH_DOMAIN: &str = "mesh/chat/device-auth/v1";

/// Domain separation tag for [`DeviceRevocation`] signatures.
pub const DEVICE_REVOKE_DOMAIN: &str = "mesh/chat/device-revoke/v1";

/// Domain separation tag for [`ChatPersonaBinding`] signatures.
pub const CHAT_PERSONA_BINDING_DOMAIN: &[u8] = b"mesh/chat/persona-binding/v1";

/// Maximum serialized CBOR byte length accepted for [`ChatPersonaBinding`].
pub const MAX_CHAT_PERSONA_BINDING_BYTES: usize = 512;

/// Errors returned during device authorization or revocation verification.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    /// CBOR serialization error while building signing bytes.
    #[error("cbor error: {0}")]
    Cbor(#[from] CborError),
    /// Ed25519 public key bytes are invalid or weak.
    #[error("invalid or weak ed25519 public key")]
    InvalidPublicKey,
    /// Ed25519 signature verification failed.
    #[error("invalid signature")]
    InvalidSignature,
    /// The device authorization has been superseded by a revocation.
    #[error("device authorization revoked at seq {revoked_seq} (issued {issued_seq})")]
    Revoked {
        /// Sequence number on the authorization.
        issued_seq: u64,
        /// Highest recorded revocation sequence number.
        revoked_seq: u64,
    },
    /// The revocation registry has reached its capacity ceiling.
    #[error("revocation registry full (limit {limit})")]
    RegistryFull {
        /// Configured ceiling.
        limit: usize,
    },
    /// The persona is not a certified member of the group roster.
    #[error("persona is not a certified group member")]
    NotCertifiedMember,
    /// Signed payload exceeded [`MAX_ENVELOPE_BYTES`].
    #[error("payload exceeds maximum size")]
    PayloadTooLarge,
    /// Binding has expired relative to caller-supplied timestamp.
    #[error("persona binding expired")]
    Expired,
    /// Binding's `contact_card_hash` does not match the provided `ContactCard` bytes.
    #[error("contact card hash mismatch")]
    ContactCardHashMismatch,
}

pub(crate) mod serde_bytes_64 {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let slice: serde_bytes::ByteBuf = serde_bytes::ByteBuf::deserialize(d)?;
        slice
            .into_vec()
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 64-byte signature"))
    }
}

/// Signed binding between a persona identity key and a device MLS key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAuthorization {
    /// Persona Ed25519 verifying key.
    pub persona_pk: [u8; 32],
    /// Device Ed25519 verifying key.
    pub device_mls_pk: [u8; 32],
    /// Random per-device nonce.
    pub device_nonce: [u8; 16],
    /// Monotonic issuance sequence number.
    pub issued_seq: u64,
    /// Persona Ed25519 signature over [`DEVICE_AUTH_DOMAIN`] and fields.
    #[serde(with = "serde_bytes_64")]
    pub signature: [u8; 64],
}

impl DeviceAuthorization {
    fn signing_bytes(
        persona_pk: &[u8; 32],
        device_mls_pk: &[u8; 32],
        device_nonce: &[u8; 16],
        issued_seq: u64,
    ) -> Result<Vec<u8>, CborError> {
        to_det_vec(&(
            DEVICE_AUTH_DOMAIN,
            persona_pk.as_slice(),
            device_mls_pk.as_slice(),
            device_nonce.as_slice(),
            issued_seq,
        ))
    }

    /// Sign a new [`DeviceAuthorization`] using `persona_key`.
    pub fn sign(
        persona_key: &SigningKey,
        device_mls_pk: [u8; 32],
        device_nonce: [u8; 16],
        issued_seq: u64,
    ) -> Result<Self, AuthError> {
        let device_vk =
            VerifyingKey::from_bytes(&device_mls_pk).map_err(|_| AuthError::InvalidPublicKey)?;
        if device_vk.is_weak() {
            return Err(AuthError::InvalidPublicKey);
        }
        let persona_pk = persona_key.verifying_key().to_bytes();
        let msg = Self::signing_bytes(&persona_pk, &device_mls_pk, &device_nonce, issued_seq)?;
        let signature = persona_key.sign(&msg).to_bytes();
        Ok(Self {
            persona_pk,
            device_mls_pk,
            device_nonce,
            issued_seq,
            signature,
        })
    }

    /// Verify key validity and strict Ed25519 signature.
    pub fn verify(&self) -> Result<(), AuthError> {
        let persona_vk =
            VerifyingKey::from_bytes(&self.persona_pk).map_err(|_| AuthError::InvalidPublicKey)?;
        if persona_vk.is_weak() {
            return Err(AuthError::InvalidPublicKey);
        }
        let device_vk = VerifyingKey::from_bytes(&self.device_mls_pk)
            .map_err(|_| AuthError::InvalidPublicKey)?;
        if device_vk.is_weak() {
            return Err(AuthError::InvalidPublicKey);
        }
        let msg = Self::signing_bytes(
            &self.persona_pk,
            &self.device_mls_pk,
            &self.device_nonce,
            self.issued_seq,
        )?;
        let sig = Signature::from_bytes(&self.signature);
        persona_vk
            .verify_strict(&msg, &sig)
            .map_err(|_| AuthError::InvalidSignature)
    }

    /// Encode this [`DeviceAuthorization`] into deterministic CBOR credential bytes.
    pub fn to_credential_bytes(&self) -> Result<Vec<u8>, AuthError> {
        Ok(to_det_vec(self)?)
    }

    /// Decode and verify a [`DeviceAuthorization`] from untrusted CBOR credential bytes.
    pub fn from_credential_bytes(bytes: &[u8]) -> Result<Self, AuthError> {
        let auth: Self = from_det_slice(bytes, MAX_ENVELOPE_BYTES)?;
        auth.verify()?;
        Ok(auth)
    }
}

/// Signed revocation of a device authorization up to `revoked_seq`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRevocation {
    /// Persona Ed25519 verifying key.
    pub persona_pk: [u8; 32],
    /// Revoked device Ed25519 verifying key.
    pub revoked_device_mls_pk: [u8; 32],
    /// Sequence ceiling revoked by this statement (`issued_seq <= revoked_seq`).
    pub revoked_seq: u64,
    /// Persona Ed25519 signature over [`DEVICE_REVOKE_DOMAIN`] and fields.
    #[serde(with = "serde_bytes_64")]
    pub signature: [u8; 64],
}

impl DeviceRevocation {
    fn signing_bytes(
        persona_pk: &[u8; 32],
        revoked_device_mls_pk: &[u8; 32],
        revoked_seq: u64,
    ) -> Result<Vec<u8>, CborError> {
        to_det_vec(&(
            DEVICE_REVOKE_DOMAIN,
            persona_pk.as_slice(),
            revoked_device_mls_pk.as_slice(),
            revoked_seq,
        ))
    }

    /// Sign a new [`DeviceRevocation`] using `persona_key`.
    pub fn sign(
        persona_key: &SigningKey,
        revoked_device_mls_pk: [u8; 32],
        revoked_seq: u64,
    ) -> Result<Self, AuthError> {
        let persona_pk = persona_key.verifying_key().to_bytes();
        let msg = Self::signing_bytes(&persona_pk, &revoked_device_mls_pk, revoked_seq)?;
        let signature = persona_key.sign(&msg).to_bytes();
        Ok(Self {
            persona_pk,
            revoked_device_mls_pk,
            revoked_seq,
            signature,
        })
    }

    /// Verify key validity and strict Ed25519 signature.
    pub fn verify(&self) -> Result<(), AuthError> {
        let persona_vk =
            VerifyingKey::from_bytes(&self.persona_pk).map_err(|_| AuthError::InvalidPublicKey)?;
        if persona_vk.is_weak() {
            return Err(AuthError::InvalidPublicKey);
        }
        let msg = Self::signing_bytes(
            &self.persona_pk,
            &self.revoked_device_mls_pk,
            self.revoked_seq,
        )?;
        let sig = Signature::from_bytes(&self.signature);
        persona_vk
            .verify_strict(&msg, &sig)
            .map_err(|_| AuthError::InvalidSignature)
    }

    /// Encode this [`DeviceAuthorization`] into deterministic CBOR credential bytes.
    pub fn to_credential_bytes(&self) -> Result<Vec<u8>, AuthError> {
        Ok(to_det_vec(self)?)
    }

    /// Decode and verify a [`DeviceAuthorization`] from untrusted CBOR credential bytes.
    pub fn from_credential_bytes(bytes: &[u8]) -> Result<Self, AuthError> {
        let auth: Self = from_det_slice(bytes, MAX_ENVELOPE_BYTES)?;
        auth.verify()?;
        Ok(auth)
    }
}

type RevokedKeyMap = BTreeMap<([u8; 32], [u8; 32]), u64>;

mod serde_revoked_map {
    use super::*;

    pub(super) fn serialize<S: Serializer>(map: &RevokedKeyMap, s: S) -> Result<S::Ok, S::Error> {
        let entries: Vec<(serde_bytes::ByteBuf, serde_bytes::ByteBuf, u64)> = map
            .iter()
            .map(|((p, d), seq)| {
                (
                    serde_bytes::ByteBuf::from(p.as_slice()),
                    serde_bytes::ByteBuf::from(d.as_slice()),
                    *seq,
                )
            })
            .collect();
        entries.serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<RevokedKeyMap, D::Error> {
        let entries: Vec<(serde_bytes::ByteBuf, serde_bytes::ByteBuf, u64)> = Vec::deserialize(d)?;
        let mut out = BTreeMap::new();
        for (p, d_pk, seq) in entries {
            let p_arr: [u8; 32] = p
                .into_vec()
                .try_into()
                .map_err(|_| serde::de::Error::custom("expected 32-byte persona_pk"))?;
            let d_arr: [u8; 32] = d_pk
                .into_vec()
                .try_into()
                .map_err(|_| serde::de::Error::custom("expected 32-byte device_mls_pk"))?;
            out.insert((p_arr, d_arr), seq);
        }
        Ok(out)
    }
}

/// Monotonic registry of verified device revocations.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRegistry {
    #[serde(with = "serde_revoked_map")]
    revoked: RevokedKeyMap,
}

impl RevocationRegistry {
    /// Create an empty [`RevocationRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify and record a [`DeviceRevocation`], keeping the highest `revoked_seq`.
    pub(crate) fn record_revocation(&mut self, rev: &DeviceRevocation) -> Result<(), AuthError> {
        rev.verify()?;
        let key = (rev.persona_pk, rev.revoked_device_mls_pk);
        if let Some(seq) = self.revoked.get_mut(&key) {
            if rev.revoked_seq > *seq {
                *seq = rev.revoked_seq;
            }
            return Ok(());
        }
        let persona_count = self
            .revoked
            .keys()
            .filter(|(p, _)| *p == rev.persona_pk)
            .count();
        if persona_count >= MAX_REVOCATIONS_PER_PERSONA {
            return Err(AuthError::RegistryFull {
                limit: MAX_REVOCATIONS_PER_PERSONA,
            });
        }
        if self.revoked.len() >= MAX_REVOCATION_ENTRIES {
            return Err(AuthError::RegistryFull {
                limit: MAX_REVOCATION_ENTRIES,
            });
        }
        self.revoked.insert(key, rev.revoked_seq);
        Ok(())
    }

    /// Verify that `rev.persona_pk` is in `roster`, verify `rev`, and record it.
    pub fn record_revocation_for_roster<R: CertifiedRoster>(
        &mut self,
        rev: &DeviceRevocation,
        roster: &R,
    ) -> Result<(), AuthError> {
        if !roster.is_certified_member(&rev.persona_pk) {
            return Err(AuthError::NotCertifiedMember);
        }
        self.record_revocation(rev)
    }

    /// Validate `rev` against `roster` and capacity limits, returning an updated clone without
    /// mutating `self`.
    pub fn with_recorded_for_roster<R: CertifiedRoster>(
        &self,
        rev: &DeviceRevocation,
        roster: &R,
    ) -> Result<Self, AuthError> {
        let mut next = self.clone();
        next.record_revocation_for_roster(rev, roster)?;
        Ok(next)
    }

    /// Return `true` if `auth` is covered by a recorded revocation (`issued_seq <= revoked_seq`).
    pub fn is_revoked(&self, auth: &DeviceAuthorization) -> bool {
        self.revoked
            .get(&(auth.persona_pk, auth.device_mls_pk))
            .is_some_and(|&rev_seq| auth.issued_seq <= rev_seq)
    }

    /// Verify `auth`'s signature and ensure it has not been revoked.
    pub fn verify_unrevoked(&self, auth: &DeviceAuthorization) -> Result<(), AuthError> {
        auth.verify()?;
        if let Some(&rev_seq) = self.revoked.get(&(auth.persona_pk, auth.device_mls_pk))
            && auth.issued_seq <= rev_seq
        {
            return Err(AuthError::Revoked {
                issued_seq: auth.issued_seq,
                revoked_seq: rev_seq,
            });
        }
        Ok(())
    }
}

/// Shared certified roster abstraction consumed by admission and backfill checks.
pub trait CertifiedRoster {
    /// Return `true` if `persona_pk` is currently a certified member of the group.
    fn is_certified_member(&self, persona_pk: &[u8; 32]) -> bool;
}

/// In-memory [`CertifiedRoster`] backed by a set of persona public keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StaticRoster {
    members: BTreeSet<[u8; 32]>,
}

impl StaticRoster {
    /// Construct a [`StaticRoster`] from an iterator of persona public keys.
    pub fn from_members<I: IntoIterator<Item = [u8; 32]>>(members: I) -> Self {
        Self {
            members: members.into_iter().collect(),
        }
    }

    /// Add a member key to the roster.
    pub fn insert(&mut self, persona_pk: [u8; 32]) -> bool {
        self.members.insert(persona_pk)
    }

    /// Remove a member key from the roster.
    pub fn remove(&mut self, persona_pk: &[u8; 32]) -> bool {
        self.members.remove(persona_pk)
    }
}

impl CertifiedRoster for StaticRoster {
    fn is_certified_member(&self, persona_pk: &[u8; 32]) -> bool {
        self.members.contains(persona_pk)
    }
}

/// [`CertifiedRoster`] adapter backed by a `mesh_identity` [`VouchedGroup`].
pub struct MeshIdentityRoster<'a>(pub &'a VouchedGroup);

impl CertifiedRoster for MeshIdentityRoster<'_> {
    fn is_certified_member(&self, persona_pk: &[u8; 32]) -> bool {
        self.0.membership(*persona_pk).is_some()
    }
}

/// Dual-signed cryptographic binding linking a `mesh_identity` Encounter key to a `mesh-chat`
/// persona root key and `ContactCard` hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatPersonaBinding {
    /// Encounter `mesh_identity` Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub encounter_identity_pk: [u8; 32],
    /// `mesh-chat` persona root Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub chat_persona_pk: [u8; 32],
    /// BLAKE3 hash of the canonical CBOR `ContactCard`.
    #[serde(with = "serde_bytes")]
    pub contact_card_hash: [u8; 32],
    /// Unix expiration timestamp (seconds).
    pub expires_at: u64,
    /// Signature by `encounter_identity_pk` over the canonical binding payload.
    #[serde(with = "serde_bytes")]
    pub encounter_signature: [u8; 64],
    /// Signature by `chat_persona_pk` over the canonical binding payload.
    #[serde(with = "serde_bytes")]
    pub chat_persona_signature: [u8; 64],
}

impl ChatPersonaBinding {
    fn signing_payload(
        encounter_identity_pk: &[u8; 32],
        chat_persona_pk: &[u8; 32],
        contact_card_hash: &[u8; 32],
        expires_at: u64,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            CHAT_PERSONA_BINDING_DOMAIN.len() + 32 + 32 + 32 + std::mem::size_of::<u64>(),
        );
        out.extend_from_slice(CHAT_PERSONA_BINDING_DOMAIN);
        out.extend_from_slice(encounter_identity_pk);
        out.extend_from_slice(chat_persona_pk);
        out.extend_from_slice(contact_card_hash);
        out.extend_from_slice(&expires_at.to_be_bytes());
        out
    }

    /// Sign a [`ChatPersonaBinding`] with both the Encounter identity key and chat persona key.
    pub fn sign(
        encounter_key: &SigningKey,
        chat_persona_key: &SigningKey,
        contact_card_cbor: &[u8],
        expires_at: u64,
    ) -> Result<Self, AuthError> {
        if contact_card_cbor.is_empty() || contact_card_cbor.len() > MAX_ENVELOPE_BYTES {
            return Err(AuthError::PayloadTooLarge);
        }
        let encounter_identity_pk = encounter_key.verifying_key().to_bytes();
        let chat_persona_pk = chat_persona_key.verifying_key().to_bytes();
        let contact_card_hash = *blake3::hash(contact_card_cbor).as_bytes();
        let payload = Self::signing_payload(
            &encounter_identity_pk,
            &chat_persona_pk,
            &contact_card_hash,
            expires_at,
        );
        let encounter_signature = encounter_key.sign(&payload).to_bytes();
        let chat_persona_signature = chat_persona_key.sign(&payload).to_bytes();
        Ok(Self {
            encounter_identity_pk,
            chat_persona_pk,
            contact_card_hash,
            expires_at,
            encounter_signature,
            chat_persona_signature,
        })
    }

    /// Verify expiration, `expected_encounter_pk`, `contact_card_cbor` hash, and both signatures.
    pub fn verify(
        &self,
        expected_encounter_pk: &[u8; 32],
        contact_card_cbor: &[u8],
        now: u64,
    ) -> Result<(), AuthError> {
        if now > self.expires_at {
            return Err(AuthError::Expired);
        }
        if self.encounter_identity_pk != *expected_encounter_pk {
            return Err(AuthError::InvalidPublicKey);
        }
        if contact_card_cbor.is_empty() || contact_card_cbor.len() > MAX_ENVELOPE_BYTES {
            return Err(AuthError::PayloadTooLarge);
        }
        let expected_hash = *blake3::hash(contact_card_cbor).as_bytes();
        if self.contact_card_hash != expected_hash {
            return Err(AuthError::ContactCardHashMismatch);
        }
        let enc_vk = VerifyingKey::from_bytes(&self.encounter_identity_pk)
            .map_err(|_| AuthError::InvalidPublicKey)?;
        let chat_vk = VerifyingKey::from_bytes(&self.chat_persona_pk)
            .map_err(|_| AuthError::InvalidPublicKey)?;
        if enc_vk.is_weak() || chat_vk.is_weak() {
            return Err(AuthError::InvalidPublicKey);
        }
        let payload = Self::signing_payload(
            &self.encounter_identity_pk,
            &self.chat_persona_pk,
            &self.contact_card_hash,
            self.expires_at,
        );
        let enc_sig = Signature::from_bytes(&self.encounter_signature);
        let chat_sig = Signature::from_bytes(&self.chat_persona_signature);
        enc_vk
            .verify_strict(&payload, &enc_sig)
            .map_err(|_| AuthError::InvalidSignature)?;
        chat_vk
            .verify_strict(&payload, &chat_sig)
            .map_err(|_| AuthError::InvalidSignature)?;
        Ok(())
    }

    /// Verify this binding and require `self.chat_persona_pk == *expected_chat_persona_pk`.
    pub fn verify_for_persona(
        &self,
        expected_encounter_pk: &[u8; 32],
        expected_chat_persona_pk: &[u8; 32],
        contact_card_cbor: &[u8],
        now: u64,
    ) -> Result<(), AuthError> {
        if self.chat_persona_pk != *expected_chat_persona_pk {
            return Err(AuthError::InvalidPublicKey);
        }
        self.verify(expected_encounter_pk, contact_card_cbor, now)
    }

    /// Verify this binding and decode/verify `contact_card_cbor`, enforcing that
    /// `card.persona_pk == self.chat_persona_pk`.
    #[cfg(feature = "transport-protocol")]
    pub fn verify_with_contact_card(
        &self,
        expected_encounter_pk: &[u8; 32],
        contact_card_cbor: &[u8],
        now: u64,
    ) -> Result<crate::transport::ContactCard, AuthError> {
        self.verify(expected_encounter_pk, contact_card_cbor, now)?;
        let card = crate::transport::ContactCard::from_bytes(contact_card_cbor, now).map_err(
            |e| match e {
                crate::transport::ProtocolError::Expired => AuthError::Expired,
                _ => AuthError::InvalidSignature,
            },
        )?;
        if card.persona_pk != self.chat_persona_pk {
            return Err(AuthError::InvalidPublicKey);
        }
        Ok(card)
    }

    /// Encode this binding to deterministic CBOR bytes.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, AuthError> {
        let bytes = to_det_vec(self)?;
        if bytes.len() > MAX_CHAT_PERSONA_BINDING_BYTES {
            return Err(AuthError::PayloadTooLarge);
        }
        Ok(bytes)
    }

    /// Decode a [`ChatPersonaBinding`] from deterministic CBOR bytes (capped at [`MAX_CHAT_PERSONA_BINDING_BYTES`]).
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, AuthError> {
        if bytes.is_empty() || bytes.len() > MAX_CHAT_PERSONA_BINDING_BYTES {
            return Err(AuthError::PayloadTooLarge);
        }
        Ok(from_det_slice(bytes, MAX_CHAT_PERSONA_BINDING_BYTES)?)
    }
}
