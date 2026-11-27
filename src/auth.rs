//! Device authorization, revocation, and certified group roster checks.

use crate::cbor::{CborError, from_det_slice, to_det_vec};
use crate::limits::{MAX_ENVELOPE_BYTES, MAX_REVOCATION_ENTRIES};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use mesh_identity::groups::evidence::VouchedGroup;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Domain separation tag for [`DeviceAuthorization`] signatures.
pub const DEVICE_AUTH_DOMAIN: &str = "mesh/chat/device-auth/v1";

/// Domain separation tag for [`DeviceRevocation`] signatures.
pub const DEVICE_REVOKE_DOMAIN: &str = "mesh/chat/device-revoke/v1";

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
