//! `mesh-chat`: Offline-first causal messaging, group authorization, and sync primitives.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
pub mod cbor;
pub mod dag;
pub mod envelope;
pub mod fork;
pub mod limits;

pub use auth::{
    AuthError, CertifiedRoster, DEVICE_AUTH_DOMAIN, DEVICE_REVOKE_DOMAIN, DeviceAuthorization,
    DeviceRevocation, MeshIdentityRoster, RevocationRegistry, StaticRoster,
};
pub use cbor::{CborError, from_det_slice, to_det_vec};
pub use dag::{
    CausalHistory, DagError, HistoryBackfillSummary, RecordProvenance, StoredEnvelope,
    VerifiedLiveEnvelope,
};
pub use envelope::{
    APP_ARTIFACT_DOMAIN, AppArtifact, Channel, ENVELOPE_DOMAIN, ENVELOPE_VERSION, Envelope,
    EnvelopeError, MSG_ID_DOMAIN, SyncControl, compute_msg_id,
};
pub use fork::{ForkComparison, ForkSnapshotRing, compare_frontier_heads};
pub use limits::*;
