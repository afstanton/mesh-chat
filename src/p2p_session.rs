//! Sans-I/O P2P session orchestration, proof verification, epoch parking/replay, bounded outbox,
//! and catch-up status tracking.
//!
//! [`P2pSessionEngine`] is transport-agnostic and has zero dependency on `mesh-chat-p2p` or async
//! runtimes: callers feed inbound [`P2pWireMessage`]s, connection lifecycle events, fetched commits,
//! and monotonic `tick(now_ms)` calls, and execute the returned [`P2pSessionAction`]s over any
//! underlying transport.
//!
//! **Monotonic clock requirement:** Callers must pass non-decreasing `now_ms` millisecond
//! timestamps (all deadline and TTL arithmetic uses saturating operations).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::auth::CertifiedRoster;
use crate::handle::{
    ChatDevice, ChatEvent, ChatGroupHandle, ControlMessage, HandleError, P2pReceiveOutcome,
};
use crate::limits::MAX_SYNC_BATCH_MESSAGES;
use crate::p2p_wire::{
    KnockTokenRegistry, MAX_ISSUED_KNOCK_TOKENS, MAX_P2P_RATE_LIMIT_PEERS,
    MAX_P2P_WIRE_ROSTER_ENTRIES, P2pWireError, P2pWireMessage, PeerRateLimiter, PeerRouteInfo,
};

/// Maximum number of distinct peers tracked concurrently by [`P2pSessionEngine`].
pub const MAX_P2P_SESSION_PEERS: usize = 256;

/// Maximum number of queued outbound messages retained per peer.
pub const MAX_OUTBOX_PER_PEER: usize = 256;

/// Maximum number of groups tracked concurrently by [`P2pSessionEngine`].
pub const MAX_P2P_SESSION_GROUPS: usize = 256;

/// Default maximum commit-fetch retry attempts before pausing in [`SyncStatus::Incomplete`].
pub const DEFAULT_MAX_COMMIT_FETCH_RETRIES: u32 = 3;

/// Default base exponential backoff (in milliseconds) between commit-fetch retries.
pub const DEFAULT_BASE_RETRY_BACKOFF_MS: u64 = 1_000;

/// Default timeout (in milliseconds) for an in-flight `FetchCommits` request.
pub const DEFAULT_FETCH_TIMEOUT_MS: u64 = 10_000;

/// Default retry interval (in milliseconds) for unacknowledged outbox messages.
pub const DEFAULT_OUTBOX_RETRY_MS: u64 = 5_000;

/// Default lifetime (in milliseconds) for an outbound `AuthChallenge`.
pub const DEFAULT_CHALLENGE_TTL_MS: u64 = 30_000;

/// Default lifetime (in milliseconds) for learned `DeviceRoute` entries.
pub const DEFAULT_ROUTE_TTL_MS: u64 = 300_000;

/// Default maximum total ciphertext bytes emitted in response to a single `SyncRequest`.
pub const DEFAULT_MAX_SYNC_REPLY_BYTES: usize = 512 * 1024;

/// Verified identity and validity metadata extracted from a peer's `AuthProof`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthProof {
    /// Device Ed25519 verifying key that signed the proof.
    pub device_pk: [u8; 32],
    /// Challenge nonce bound inside the proof.
    pub nonce: [u8; 32],
    /// Expiration timestamp (Unix seconds) declared by the proof.
    pub expires_at_secs: u64,
}

/// Cryptographic verifier for `AuthProof` payloads carried in `AuthResponse` and `DeviceRoute`.
pub trait AuthProofVerifier {
    /// Verify `auth_proof_cbor` against `expected_origin`, `expected_nonce`, and `now_secs`.
    fn verify(
        &self,
        auth_proof_cbor: &[u8],
        expected_origin: &str,
        expected_nonce: &[u8; 32],
        now_secs: u64,
    ) -> Result<VerifiedAuthProof, P2pSessionError>;
}

/// Default [`AuthProofVerifier`] backed by `crate::transport::AuthProof` Ed25519 verification.
#[cfg(feature = "transport-protocol")]
#[derive(Clone, Copy, Debug, Default)]
pub struct TransportAuthProofVerifier;

#[cfg(feature = "transport-protocol")]
impl AuthProofVerifier for TransportAuthProofVerifier {
    fn verify(
        &self,
        auth_proof_cbor: &[u8],
        expected_origin: &str,
        expected_nonce: &[u8; 32],
        now_secs: u64,
    ) -> Result<VerifiedAuthProof, P2pSessionError> {
        let proof = crate::transport::AuthProof::from_bytes(auth_proof_cbor)
            .map_err(|_| P2pSessionError::InvalidAuthProof)?;
        proof
            .verify(expected_origin)
            .map_err(|_| P2pSessionError::InvalidAuthProof)?;
        if !ct_eq_32(&proof.nonce, expected_nonce) || proof.expires_at < now_secs {
            return Err(P2pSessionError::InvalidAuthProof);
        }
        Ok(VerifiedAuthProof {
            device_pk: proof.device_pk,
            nonce: proof.nonce,
            expires_at_secs: proof.expires_at,
        })
    }
}

/// Derive the canonical `AuthProof` origin string for a [`P2pWireMessage::DeviceRoute`].
pub fn route_proof_origin(group_id: &[u8], peer_id: &[u8; 32]) -> String {
    let mut out = String::with_capacity(14 + group_id.len() * 2 + 1 + 64);
    out.push_str("device-route:");
    for b in group_id {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out.push(':');
    for b in peer_id {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Derive the deterministic 32-byte `AuthProof` nonce for a [`P2pWireMessage::DeviceRoute`].
pub fn route_proof_nonce(group_id: &[u8], peer_id: &[u8; 32], addr: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"mesh/chat/device-route/v1");
    hasher.update((group_id.len() as u64).to_le_bytes());
    hasher.update(group_id);
    hasher.update(peer_id);
    hasher.update((addr.len() as u64).to_le_bytes());
    hasher.update(addr.as_bytes());
    hasher.finalize().into()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Errors returned by [`P2pSessionEngine`].
#[derive(Debug, Error)]
pub enum P2pSessionError {
    /// Underlying group/device handle error.
    #[error("handle error: {0}")]
    Handle(#[from] HandleError),
    /// Wire validation or codec error.
    #[error("wire error: {0}")]
    Wire(#[from] P2pWireError),
    /// Inbound request exceeded per-peer or global rate limit.
    #[error("peer rate limit exceeded")]
    RateLimited,
    /// Peer attempted to send application frames before completing authentication.
    #[error("peer is not authenticated")]
    UnauthenticatedPeer,
    /// `AuthProof` signature, domain, origin, nonce, or expiration check failed.
    #[error("invalid or expired AuthProof")]
    InvalidAuthProof,
    /// `DeviceRoute` signer is not an active member leaf of the target group.
    #[error("DeviceRoute signer is not an active group leaf")]
    UntrustedRoute,
    /// Inbound message `group_id` did not match the supplied [`ChatGroupHandle`].
    #[error("wire message group_id does not match target ChatGroupHandle")]
    GroupIdMismatch,
    /// Session peer table reached its configured capacity ceiling.
    #[error("session peer table is full")]
    PeerTableFull,
    /// Per-peer outbox queue reached its configured capacity ceiling.
    #[error("peer outbox queue is full")]
    OutboxFull,
    /// Session group table reached its configured capacity ceiling.
    #[error("session group table is full")]
    GroupTableFull,
    /// Caller omitted the target group/device/roster context required for the message.
    #[error("missing group/device/roster context")]
    MissingGroupContext,
    /// `AuthResponse` arrived without a matching, unexpired `AuthChallenge`.
    #[error("no active AuthChallenge for peer")]
    InvalidChallenge,
}

/// Synchronisation / catch-up state for a group managed by [`P2pSessionEngine`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SyncStatus {
    /// No parked future-epoch frames or missing causal parents remain.
    #[default]
    CaughtUp,
    /// Parked future-epoch frames exist and a commit fetch is actively in flight.
    CatchingUp {
        /// Local group epoch.
        current_epoch: u64,
        /// Highest parked future epoch observed.
        target_epoch: u64,
        /// Number of fetch attempts started so far.
        attempts: u32,
        /// Monotonic timestamp (ms) when the in-flight fetch times out.
        deadline_ms: u64,
    },
    /// Commit fetch did not finish; retrying with bounded backoff (`None` once retries are exhausted).
    Incomplete {
        /// Local group epoch.
        current_epoch: u64,
        /// Earliest epoch requested from peers.
        missing_from_epoch: u64,
        /// Number of failed/timed-out/no-progress fetch attempts so far.
        attempts: u32,
        /// Monotonic timestamp (ms) when the next retry should fire, or `None` if exhausted.
        next_retry_at_ms: Option<u64>,
    },
    /// Required commits or parent messages were confirmed unavailable (peer cache exhausted or `SyncResponse`).
    ConfirmedUnavailable {
        /// Local group epoch.
        current_epoch: u64,
        /// Earliest missing epoch (or current epoch if only parent IDs are unavailable).
        missing_from_epoch: u64,
        /// Causal parent message IDs explicitly reported unavailable by peers.
        unavailable_msg_ids: Vec<[u8; 32]>,
    },
}

/// Configuration parameters for [`P2pSessionEngine`].
#[derive(Clone, Debug)]
pub struct P2pSessionConfig {
    /// Maximum number of tracked peers (`1..=MAX_P2P_SESSION_PEERS`).
    pub max_peers: usize,
    /// Maximum queued outbound messages per peer (`1..=MAX_OUTBOX_PER_PEER`).
    pub max_outbox_per_peer: usize,
    /// Maximum tracked groups (`1..=MAX_P2P_SESSION_GROUPS`).
    pub max_groups: usize,
    /// Maximum commit-fetch retries before pausing in [`SyncStatus::Incomplete`] (`next_retry_at_ms: None`).
    pub max_commit_fetch_retries: u32,
    /// Base backoff (ms) for exponential commit-fetch retries.
    pub base_retry_backoff_ms: u64,
    /// Timeout (ms) for an in-flight `FetchCommits` request.
    pub fetch_timeout_ms: u64,
    /// Retry interval (ms) for unacknowledged outbox messages.
    pub outbox_retry_ms: u64,
    /// Pending `AuthChallenge` expiration window (ms).
    pub challenge_ttl_ms: u64,
    /// Learned `DeviceRoute` expiration window (ms).
    pub route_ttl_ms: u64,
    /// Maximum total ciphertext bytes emitted in response to a single `SyncRequest`.
    pub max_sync_reply_bytes: usize,
    /// Whether `GroupFrame` processing should emit delivery receipts.
    pub send_receipts: bool,
    /// Rate-limiter sliding window (ms).
    pub rate_limit_window_ms: u64,
    /// Maximum inbound messages allowed per peer per window.
    pub rate_limit_per_peer: usize,
    /// Optional global inbound message cap per window.
    pub rate_limit_global: Option<usize>,
    /// Maximum distinct peers tracked in the rate limiter.
    pub rate_limit_tracked_peers: usize,
    /// Maximum active knock tokens retained.
    pub max_knock_tokens: usize,
}

impl Default for P2pSessionConfig {
    fn default() -> Self {
        Self {
            max_peers: MAX_P2P_SESSION_PEERS,
            max_outbox_per_peer: MAX_OUTBOX_PER_PEER,
            max_groups: MAX_P2P_SESSION_GROUPS,
            max_commit_fetch_retries: DEFAULT_MAX_COMMIT_FETCH_RETRIES,
            base_retry_backoff_ms: DEFAULT_BASE_RETRY_BACKOFF_MS,
            fetch_timeout_ms: DEFAULT_FETCH_TIMEOUT_MS,
            outbox_retry_ms: DEFAULT_OUTBOX_RETRY_MS,
            challenge_ttl_ms: DEFAULT_CHALLENGE_TTL_MS,
            route_ttl_ms: DEFAULT_ROUTE_TTL_MS,
            max_sync_reply_bytes: DEFAULT_MAX_SYNC_REPLY_BYTES,
            send_receipts: true,
            rate_limit_window_ms: 10_000,
            rate_limit_per_peer: 128,
            rate_limit_global: Some(2_048),
            rate_limit_tracked_peers: MAX_P2P_RATE_LIMIT_PEERS,
            max_knock_tokens: MAX_ISSUED_KNOCK_TOKENS,
        }
    }
}

/// Outbound effects emitted by [`P2pSessionEngine`] for the caller's transport driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pSessionAction {
    /// Send a [`P2pWireMessage`] to `peer_id`.
    SendWireMessage {
        /// Destination peer verifying key.
        peer_id: [u8; 32],
        /// Validated wire message to transmit.
        message: P2pWireMessage,
    },
    /// Responder verified a knock token on an inbound `AuthChallenge` and needs the host to sign an `AuthResponse`.
    RespondAuthChallenge {
        /// Challenging peer verifying key.
        peer_id: [u8; 32],
        /// 32-byte challenge nonce to sign.
        nonce: [u8; 32],
        /// Challenge origin string.
        origin: String,
    },
    /// Fetch missing MLS commits starting at `from_epoch` from `peer_id`.
    FetchCommits {
        /// Peer to query.
        peer_id: [u8; 32],
        /// Target group ID.
        group_id: Vec<u8>,
        /// First epoch to request (`local_epoch + 1`).
        from_epoch: u64,
    },
    /// Deliver a verified [`ChatEvent`] to the application layer.
    DeliverEvent {
        /// Target group ID.
        group_id: Vec<u8>,
        /// Decoded MLS or application event.
        event: Box<ChatEvent>,
    },
    /// Send a delivery receipt for `delivery_id` back to `peer_id`.
    SendDeliveryReceipt {
        /// Peer that sent the frame.
        peer_id: [u8; 32],
        /// Target group ID.
        group_id: Vec<u8>,
        /// Frame-scoped P2P delivery identifier.
        delivery_id: [u8; 32],
    },
    /// Notify the application that `peer_id` acknowledged `delivery_id`.
    DeliveryConfirmed {
        /// Peer that acknowledged delivery.
        peer_id: [u8; 32],
        /// Target group ID.
        group_id: Vec<u8>,
        /// Acknowledged P2P delivery identifier.
        delivery_id: [u8; 32],
    },
    /// Notify the application that a group's [`SyncStatus`] changed.
    SyncStatusChanged {
        /// Target group ID.
        group_id: Vec<u8>,
        /// Updated sync status.
        status: SyncStatus,
    },
    /// Notify the application that `peer_id` completed cryptographic mutual authentication.
    PeerAuthenticated {
        /// Authenticated peer verifying key.
        peer_id: [u8; 32],
        /// Verified `device_pk` from the peer's `AuthProof`.
        device_pk: [u8; 32],
        /// Peer's MLS `KeyPackage` bytes.
        key_package_bytes: Vec<u8>,
        /// Optional canonical CBOR `ContactCard`.
        contact_card_cbor: Option<Vec<u8>>,
    },
    /// Notify the application that `peer_id` rejected authentication.
    PeerRejected {
        /// Rejecting peer verifying key.
        peer_id: [u8; 32],
        /// Rejection reason string.
        reason: String,
    },
    /// Notify the application that a verified `DeviceRoute` was learned for `peer_id`.
    RouteLearned {
        /// Target group ID.
        group_id: Vec<u8>,
        /// Routable peer verifying key.
        peer_id: [u8; 32],
        /// Reachable endpoint address string.
        addr: String,
    },
    /// Forward an inbound `Welcome` message to the host/FFI group join handler.
    ForwardWelcome {
        /// Sending peer verifying key.
        peer_id: [u8; 32],
        /// Validated [`P2pWireMessage::Welcome`].
        message: P2pWireMessage,
    },
    /// Forward an inbound `Presence` payload to the application layer.
    ForwardPresence {
        /// Sending peer verifying key.
        peer_id: [u8; 32],
        /// Target group ID.
        group_id: Vec<u8>,
        /// Canonical CBOR presence payload.
        presence_cbor: Vec<u8>,
    },
    /// Forward an inbound `BlobRangeRequest` / `BlobRangeResponse` to the host/FFI blob store.
    HandleBlobRange {
        /// Sending peer verifying key.
        peer_id: [u8; 32],
        /// Validated blob-range wire message.
        message: P2pWireMessage,
    },
    /// Forward an inbound `Backfill*` message to the host/FFI backfill driver.
    HandleBackfill {
        /// Sending peer verifying key.
        peer_id: [u8; 32],
        /// Validated backfill wire message.
        message: P2pWireMessage,
    },
}

#[derive(Clone, Debug)]
struct OutboxEntry {
    group_id: Vec<u8>,
    delivery_id: [u8; 32],
    message: P2pWireMessage,
    next_retry_at_ms: u64,
}

#[derive(Clone, Debug)]
struct PendingChallenge {
    nonce: [u8; 32],
    expected_origin: String,
    expected_device_pk: Option<[u8; 32]>,
    expires_at_ms: u64,
}

#[derive(Clone, Debug, Default)]
struct PeerSession {
    authenticated: bool,
    connected: bool,
    pending_challenge: Option<PendingChallenge>,
    outbox: VecDeque<OutboxEntry>,
}

#[derive(Clone, Debug)]
struct RouteEntry {
    addr: String,
    expires_at_ms: u64,
}

#[derive(Clone, Debug, Default)]
struct GroupSyncTracker {
    status: SyncStatus,
    last_peer: Option<[u8; 32]>,
    unavailable_msg_ids: BTreeSet<[u8; 32]>,
}

/// Sans-I/O P2P session state machine coordinating proof-verified auth, outbox, epoch parking,
/// and catch-up status.
#[derive(Clone, Debug)]
pub struct P2pSessionEngine {
    config: P2pSessionConfig,
    rate_limiter: PeerRateLimiter,
    knock_tokens: KnockTokenRegistry,
    peers: BTreeMap<[u8; 32], PeerSession>,
    routes: BTreeMap<Vec<u8>, BTreeMap<[u8; 32], RouteEntry>>,
    sync_trackers: BTreeMap<Vec<u8>, GroupSyncTracker>,
}

impl Default for P2pSessionEngine {
    fn default() -> Self {
        Self::new(P2pSessionConfig::default())
    }
}

impl P2pSessionEngine {
    /// Create a new [`P2pSessionEngine`] with bounded capacities from `config`.
    pub fn new(mut config: P2pSessionConfig) -> Self {
        config.max_peers = config.max_peers.clamp(1, MAX_P2P_SESSION_PEERS);
        config.max_outbox_per_peer = config.max_outbox_per_peer.clamp(1, MAX_OUTBOX_PER_PEER);
        config.max_groups = config.max_groups.clamp(1, MAX_P2P_SESSION_GROUPS);
        config.base_retry_backoff_ms = config.base_retry_backoff_ms.max(1);
        config.fetch_timeout_ms = config.fetch_timeout_ms.max(1);
        config.outbox_retry_ms = config.outbox_retry_ms.max(1);
        config.challenge_ttl_ms = config.challenge_ttl_ms.max(1);
        config.route_ttl_ms = config.route_ttl_ms.max(1);

        let rate_limiter = PeerRateLimiter::new(
            config.rate_limit_window_ms,
            config.rate_limit_per_peer,
            config.rate_limit_global,
            config.rate_limit_tracked_peers,
        );
        let knock_tokens = KnockTokenRegistry::new(config.max_knock_tokens);
        Self {
            config,
            rate_limiter,
            knock_tokens,
            peers: BTreeMap::new(),
            routes: BTreeMap::new(),
            sync_trackers: BTreeMap::new(),
        }
    }

    /// Return the engine configuration.
    pub fn config(&self) -> &P2pSessionConfig {
        &self.config
    }

    /// Register a single-use reconnect knock token expiring at `expires_at_secs`.
    pub fn issue_knock_token(&mut self, token: [u8; 16], expires_at_secs: u64, now_secs: u64) {
        self.knock_tokens.issue(token, expires_at_secs, now_secs);
    }

    /// Return `true` if `peer_id` has completed authentication on the current connection.
    pub fn is_peer_authenticated(&self, peer_id: &[u8; 32]) -> bool {
        self.peers
            .get(peer_id)
            .is_some_and(|session| session.authenticated)
    }

    /// Explicitly mark `peer_id` as authenticated (e.g. after external transport-level auth).
    pub fn mark_peer_authenticated(
        &mut self,
        peer_id: [u8; 32],
        _now_ms: u64,
    ) -> Result<(), P2pSessionError> {
        let session = self.ensure_peer_slot(peer_id)?;
        session.authenticated = true;
        session.pending_challenge = None;
        Ok(())
    }

    /// Begin an outbound `AuthChallenge` to `peer_id`, recording the expected `nonce`, `origin`,
    /// optional `expected_device_pk`, and challenge deadline.
    pub fn begin_auth_challenge(
        &mut self,
        peer_id: [u8; 32],
        nonce: [u8; 32],
        origin: String,
        knock_token: Option<[u8; 16]>,
        expected_device_pk: Option<[u8; 32]>,
        now_ms: u64,
    ) -> Result<Vec<P2pSessionAction>, P2pSessionError> {
        let msg = P2pWireMessage::AuthChallenge {
            nonce,
            origin: origin.clone(),
            knock_token,
        };
        msg.validate()?;
        let challenge_ttl = self.config.challenge_ttl_ms;
        let session = self.ensure_peer_slot(peer_id)?;
        session.pending_challenge = Some(PendingChallenge {
            nonce,
            expected_origin: origin,
            expected_device_pk,
            expires_at_ms: now_ms.saturating_add(challenge_ttl),
        });
        Ok(vec![P2pSessionAction::SendWireMessage {
            peer_id,
            message: msg,
        }])
    }

    /// Record that `peer_id` connected, flush queued outbox messages, and trigger commit catch-up.
    pub fn on_peer_connected(
        &mut self,
        peer_id: [u8; 32],
        group_epochs: &[(Vec<u8>, u64)],
        now_ms: u64,
    ) -> Result<Vec<P2pSessionAction>, P2pSessionError> {
        let outbox_retry_ms = self.config.outbox_retry_ms;
        let session = self.ensure_peer_slot(peer_id)?;
        session.connected = true;

        let mut actions = Vec::new();
        for entry in &mut session.outbox {
            entry.next_retry_at_ms = now_ms.saturating_add(outbox_retry_ms);
            actions.push(P2pSessionAction::SendWireMessage {
                peer_id,
                message: entry.message.clone(),
            });
        }

        for (group_id, epoch) in group_epochs {
            if let Ok(tracker) = self.ensure_group_tracker(group_id) {
                tracker.last_peer = Some(peer_id);
            }
            actions.push(P2pSessionAction::FetchCommits {
                peer_id,
                group_id: group_id.clone(),
                from_epoch: epoch.saturating_add(1),
            });
        }
        Ok(actions)
    }

    /// Mark `peer_id` as disconnected and reset authentication state so reconnects re-authenticate.
    pub fn on_peer_disconnected(&mut self, peer_id: [u8; 32]) {
        if let Some(session) = self.peers.get_mut(&peer_id) {
            session.connected = false;
            session.authenticated = false;
            session.pending_challenge = None;
        }
    }

    /// Queue an outbound [`P2pWireMessage`] for `peer_id` and emit an immediate send if connected.
    pub fn enqueue_outbound(
        &mut self,
        peer_id: [u8; 32],
        group_id: Vec<u8>,
        delivery_id: [u8; 32],
        message: P2pWireMessage,
        now_ms: u64,
    ) -> Result<Vec<P2pSessionAction>, P2pSessionError> {
        message.validate()?;
        let max_outbox = self.config.max_outbox_per_peer;
        let outbox_retry_ms = self.config.outbox_retry_ms;
        let session = self.ensure_peer_slot(peer_id)?;
        if session
            .outbox
            .iter()
            .any(|e| e.group_id == group_id && e.delivery_id == delivery_id)
        {
            return Ok(Vec::new());
        }
        if session.outbox.len() >= max_outbox {
            return Err(P2pSessionError::OutboxFull);
        }
        let connected = session.connected;
        session.outbox.push_back(OutboxEntry {
            group_id,
            delivery_id,
            message: message.clone(),
            next_retry_at_ms: now_ms.saturating_add(outbox_retry_ms),
        });

        if connected {
            Ok(vec![P2pSessionAction::SendWireMessage { peer_id, message }])
        } else {
            Ok(Vec::new())
        }
    }

    /// Acknowledge delivery of `delivery_id` from `peer_id`, removing it from the peer's outbox.
    pub fn on_delivery_receipt(
        &mut self,
        peer_id: [u8; 32],
        group_id: &[u8],
        delivery_id: [u8; 32],
    ) -> Vec<P2pSessionAction> {
        let Some(session) = self.peers.get_mut(&peer_id) else {
            return Vec::new();
        };
        let before = session.outbox.len();
        session
            .outbox
            .retain(|e| !(e.group_id == group_id && e.delivery_id == delivery_id));
        if session.outbox.len() < before {
            vec![P2pSessionAction::DeliveryConfirmed {
                peer_id,
                group_id: group_id.to_vec(),
                delivery_id,
            }]
        } else {
            Vec::new()
        }
    }

    /// Process an inbound [`P2pWireMessage`] from `peer_id`, verifying proofs via `verifier` and
    /// returning outbound [`P2pSessionAction`]s.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_wire_message<R: CertifiedRoster, V: AuthProofVerifier>(
        &mut self,
        peer_id: [u8; 32],
        message: P2pWireMessage,
        verifier: &V,
        group: Option<&mut ChatGroupHandle>,
        device: Option<&mut ChatDevice>,
        roster: Option<&R>,
        now_ms: u64,
    ) -> Result<Vec<P2pSessionAction>, P2pSessionError> {
        if !self.rate_limiter.check_and_record(peer_id, now_ms) {
            return Err(P2pSessionError::RateLimited);
        }
        message.validate()?;

        match message {
            P2pWireMessage::AuthChallenge {
                nonce,
                origin,
                knock_token,
            } => {
                let Some(tok) = knock_token else {
                    return Ok(vec![P2pSessionAction::SendWireMessage {
                        peer_id,
                        message: P2pWireMessage::AuthReject {
                            reason: "missing knock token".to_string(),
                        },
                    }]);
                };
                if !self.knock_tokens.verify_and_consume(&tok, now_ms / 1000) {
                    return Ok(vec![P2pSessionAction::SendWireMessage {
                        peer_id,
                        message: P2pWireMessage::AuthReject {
                            reason: "invalid or expired knock token".to_string(),
                        },
                    }]);
                }
                #[cfg(feature = "transport-protocol")]
                if let Some(dev) = device {
                    let proof = dev.sign_auth_proof(nonce, &origin, now_ms / 1000 + 300)?;
                    let auth_proof_cbor = proof
                        .to_bytes()
                        .map_err(|_| P2pSessionError::InvalidAuthProof)?;
                    let key_package_bytes = dev.create_key_package()?;
                    return Ok(vec![P2pSessionAction::SendWireMessage {
                        peer_id,
                        message: P2pWireMessage::AuthResponse {
                            auth_proof_cbor,
                            key_package_bytes,
                            contact_card_cbor: None,
                        },
                    }]);
                }
                Ok(vec![P2pSessionAction::RespondAuthChallenge {
                    peer_id,
                    nonce,
                    origin,
                }])
            }
            P2pWireMessage::AuthResponse {
                auth_proof_cbor,
                key_package_bytes,
                contact_card_cbor,
            } => {
                let pending = {
                    let Some(session) = self.peers.get_mut(&peer_id) else {
                        return Err(P2pSessionError::InvalidChallenge);
                    };
                    let Some(pending) = session.pending_challenge.take() else {
                        return Err(P2pSessionError::InvalidChallenge);
                    };
                    if now_ms > pending.expires_at_ms {
                        return Err(P2pSessionError::InvalidChallenge);
                    }
                    pending
                };

                let verified = verifier.verify(
                    &auth_proof_cbor,
                    &pending.expected_origin,
                    &pending.nonce,
                    now_ms / 1000,
                )?;
                if let Some(expected_pk) = pending.expected_device_pk
                    && !ct_eq_32(&verified.device_pk, &expected_pk)
                {
                    return Err(P2pSessionError::InvalidAuthProof);
                }

                let session = self.ensure_peer_slot(peer_id)?;
                session.authenticated = true;
                Ok(vec![P2pSessionAction::PeerAuthenticated {
                    peer_id,
                    device_pk: verified.device_pk,
                    key_package_bytes,
                    contact_card_cbor,
                }])
            }
            P2pWireMessage::AuthReject { reason } => {
                if let Some(session) = self.peers.get_mut(&peer_id) {
                    session.pending_challenge = None;
                }
                Ok(vec![P2pSessionAction::PeerRejected { peer_id, reason }])
            }
            other => {
                if !self.is_peer_authenticated(&peer_id) {
                    return Err(P2pSessionError::UnauthenticatedPeer);
                }
                self.handle_authenticated_message(
                    peer_id, other, verifier, group, device, roster, now_ms,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_authenticated_message<R: CertifiedRoster, V: AuthProofVerifier>(
        &mut self,
        peer_id: [u8; 32],
        message: P2pWireMessage,
        verifier: &V,
        group: Option<&mut ChatGroupHandle>,
        device: Option<&mut ChatDevice>,
        roster: Option<&R>,
        now_ms: u64,
    ) -> Result<Vec<P2pSessionAction>, P2pSessionError> {
        match message {
            msg @ P2pWireMessage::Welcome { .. } => Ok(vec![P2pSessionAction::ForwardWelcome {
                peer_id,
                message: msg,
            }]),
            P2pWireMessage::Presence {
                group_id,
                presence_cbor,
            } => Ok(vec![P2pSessionAction::ForwardPresence {
                peer_id,
                group_id,
                presence_cbor,
            }]),
            msg @ (P2pWireMessage::BlobRangeRequest { .. }
            | P2pWireMessage::BlobRangeResponse { .. }) => {
                Ok(vec![P2pSessionAction::HandleBlobRange {
                    peer_id,
                    message: msg,
                }])
            }
            msg @ (P2pWireMessage::BackfillRequest { .. }
            | P2pWireMessage::BackfillOffer { .. }
            | P2pWireMessage::BackfillRangeRequest { .. }
            | P2pWireMessage::BackfillRangeResponse { .. }
            | P2pWireMessage::BackfillComplete { .. }) => {
                Ok(vec![P2pSessionAction::HandleBackfill {
                    peer_id,
                    message: msg,
                }])
            }
            P2pWireMessage::DeviceRoute {
                group_id,
                peer_id: route_peer,
                addr,
                auth_proof_cbor,
            } => {
                let Some(group) = group else {
                    return Err(P2pSessionError::MissingGroupContext);
                };
                if group.group_id() != group_id.as_slice() {
                    return Err(P2pSessionError::GroupIdMismatch);
                }
                let expected_origin = route_proof_origin(&group_id, &route_peer);
                let expected_nonce = route_proof_nonce(&group_id, &route_peer, &addr);
                let verified = verifier.verify(
                    &auth_proof_cbor,
                    &expected_origin,
                    &expected_nonce,
                    now_ms / 1000,
                )?;
                let active_leaves = group.active_leaves()?;
                if !active_leaves
                    .iter()
                    .any(|(_, auth)| ct_eq_32(&auth.device_mls_pk, &verified.device_pk))
                {
                    return Err(P2pSessionError::UntrustedRoute);
                }
                let proof_expires_ms = verified.expires_at_secs.saturating_mul(1_000);
                let expires_at = now_ms
                    .saturating_add(self.config.route_ttl_ms)
                    .min(proof_expires_ms);
                self.record_route(&group_id, route_peer, addr.clone(), expires_at)?;
                Ok(vec![P2pSessionAction::RouteLearned {
                    group_id,
                    peer_id: route_peer,
                    addr,
                }])
            }
            P2pWireMessage::GroupFrame {
                group_id,
                wire_frame,
            } => {
                let (Some(group), Some(device), Some(roster)) = (group, device, roster) else {
                    return Err(P2pSessionError::MissingGroupContext);
                };
                if group.group_id() != group_id.as_slice() {
                    return Err(P2pSessionError::GroupIdMismatch);
                }
                self.handle_group_frame(
                    peer_id, group_id, wire_frame, group, device, roster, now_ms,
                )
            }
            P2pWireMessage::AuthChallenge { .. }
            | P2pWireMessage::AuthResponse { .. }
            | P2pWireMessage::AuthReject { .. } => Ok(Vec::new()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_group_frame<R: CertifiedRoster>(
        &mut self,
        peer_id: [u8; 32],
        group_id: Vec<u8>,
        wire_frame: Vec<u8>,
        group: &mut ChatGroupHandle,
        device: &mut ChatDevice,
        roster: &R,
        now_ms: u64,
    ) -> Result<Vec<P2pSessionAction>, P2pSessionError> {
        let mut actions = Vec::new();
        {
            let tracker = self.ensure_group_tracker(&group_id)?;
            tracker.last_peer = Some(peer_id);
        }

        match group.receive_p2p_frame(device, &wire_frame, roster, self.config.send_receipts) {
            Ok(P2pReceiveOutcome::Processed {
                event,
                delivery_id,
                receipt_needed,
            }) => {
                let mut saw_unavailable_response = false;
                self.process_delivered_event(
                    peer_id,
                    &group_id,
                    event,
                    receipt_needed.then_some(delivery_id),
                    group,
                    device,
                    roster,
                    &mut saw_unavailable_response,
                    &mut actions,
                )?;

                for outcome in
                    group.replay_parked_p2p_frames(device, roster, self.config.send_receipts)?
                {
                    match outcome {
                        P2pReceiveOutcome::Processed {
                            event,
                            delivery_id,
                            receipt_needed,
                        } => {
                            self.process_delivered_event(
                                peer_id,
                                &group_id,
                                event,
                                receipt_needed.then_some(delivery_id),
                                group,
                                device,
                                roster,
                                &mut saw_unavailable_response,
                                &mut actions,
                            )?;
                        }
                        P2pReceiveOutcome::AlreadyProcessed {
                            delivery_id,
                            receipt_needed,
                        } => {
                            if receipt_needed {
                                actions.push(P2pSessionAction::SendDeliveryReceipt {
                                    peer_id,
                                    group_id: group_id.clone(),
                                    delivery_id,
                                });
                            }
                        }
                    }
                }

                let missing = group.history().missing_parents();
                let sync_batch: Vec<[u8; 32]> = {
                    let unavail = self
                        .sync_trackers
                        .get(&group_id)
                        .map(|t| &t.unavailable_msg_ids);
                    missing
                        .iter()
                        .copied()
                        .filter(|id| !unavail.is_some_and(|set| set.contains(id)))
                        .take(MAX_SYNC_BATCH_MESSAGES)
                        .collect()
                };
                if !sync_batch.is_empty() && !saw_unavailable_response {
                    let req_wire = group.send_sync_request(device, &sync_batch)?;
                    actions.push(P2pSessionAction::SendWireMessage {
                        peer_id,
                        message: P2pWireMessage::GroupFrame {
                            group_id: group_id.clone(),
                            wire_frame: req_wire,
                        },
                    });
                }

                let parked = group.parked_future_frame_epochs(device)?;
                let cur_epoch = group.epoch();
                let next_status = if saw_unavailable_response && !missing.is_empty() {
                    let unavailable_ids: Vec<[u8; 32]> = self
                        .sync_trackers
                        .get(&group_id)
                        .map(|t| t.unavailable_msg_ids.iter().copied().collect())
                        .unwrap_or_default();
                    Some(SyncStatus::ConfirmedUnavailable {
                        current_epoch: cur_epoch,
                        missing_from_epoch: cur_epoch,
                        unavailable_msg_ids: unavailable_ids,
                    })
                } else if parked.is_empty() && missing.is_empty() {
                    Some(SyncStatus::CaughtUp)
                } else if !parked.is_empty()
                    && matches!(self.sync_status(&group_id), SyncStatus::CaughtUp)
                {
                    let target_epoch = parked.last().copied().unwrap_or(cur_epoch + 1);
                    Some(SyncStatus::CatchingUp {
                        current_epoch: cur_epoch,
                        target_epoch,
                        attempts: 1,
                        deadline_ms: now_ms.saturating_add(self.config.fetch_timeout_ms),
                    })
                } else {
                    None
                };

                if let Some(status) = next_status
                    && self.set_sync_status(&group_id, status.clone())?
                {
                    actions.push(P2pSessionAction::SyncStatusChanged { group_id, status });
                }
                Ok(actions)
            }
            Ok(P2pReceiveOutcome::AlreadyProcessed {
                delivery_id,
                receipt_needed,
            }) => {
                if receipt_needed {
                    actions.push(P2pSessionAction::SendDeliveryReceipt {
                        peer_id,
                        group_id,
                        delivery_id,
                    });
                }
                Ok(actions)
            }
            Err(HandleError::FutureEpoch {
                current_epoch,
                msg_epoch,
            }) => {
                let _ = group.park_future_epoch_frame_with_meta(
                    device,
                    msg_epoch,
                    &wire_frame,
                    None,
                )?;
                let cur_status = self.sync_status(&group_id);
                let in_flight_unexpired = matches!(
                    cur_status,
                    SyncStatus::CatchingUp { deadline_ms, .. } if now_ms < deadline_ms
                );
                let existing_attempts = match cur_status {
                    SyncStatus::CatchingUp { attempts, .. }
                    | SyncStatus::Incomplete { attempts, .. } => attempts,
                    _ => 0,
                };
                if !in_flight_unexpired {
                    let deadline_ms = now_ms.saturating_add(self.config.fetch_timeout_ms);
                    let new_status = SyncStatus::CatchingUp {
                        current_epoch,
                        target_epoch: msg_epoch,
                        attempts: existing_attempts.max(1),
                        deadline_ms,
                    };
                    if self.set_sync_status(&group_id, new_status.clone())? {
                        actions.push(P2pSessionAction::SyncStatusChanged {
                            group_id: group_id.clone(),
                            status: new_status,
                        });
                    }
                    actions.push(P2pSessionAction::FetchCommits {
                        peer_id,
                        group_id,
                        from_epoch: current_epoch.saturating_add(1),
                    });
                } else if let SyncStatus::CatchingUp {
                    current_epoch: c,
                    target_epoch,
                    attempts,
                    deadline_ms,
                } = cur_status
                    && msg_epoch > target_epoch
                {
                    let updated = SyncStatus::CatchingUp {
                        current_epoch: c,
                        target_epoch: msg_epoch,
                        attempts,
                        deadline_ms,
                    };
                    if self.set_sync_status(&group_id, updated.clone())? {
                        actions.push(P2pSessionAction::SyncStatusChanged {
                            group_id,
                            status: updated,
                        });
                    }
                }
                Ok(actions)
            }
            Err(err) => Err(P2pSessionError::Handle(err)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_delivered_event<R: CertifiedRoster>(
        &mut self,
        peer_id: [u8; 32],
        group_id: &[u8],
        event: Box<ChatEvent>,
        receipt_delivery_id: Option<[u8; 32]>,
        group: &mut ChatGroupHandle,
        device: &mut ChatDevice,
        roster: &R,
        saw_unavailable_response: &mut bool,
        actions: &mut Vec<P2pSessionAction>,
    ) -> Result<(), P2pSessionError> {
        let control_env = if let ChatEvent::ControlReceived(ref env) = *event {
            Some(env.clone())
        } else {
            None
        };
        actions.push(P2pSessionAction::DeliverEvent {
            group_id: group_id.to_vec(),
            event,
        });
        if let Some(delivery_id) = receipt_delivery_id {
            actions.push(P2pSessionAction::SendDeliveryReceipt {
                peer_id,
                group_id: group_id.to_vec(),
                delivery_id,
            });
        }

        if let Some(env) = control_env {
            if let Ok((ack_delivery_id, _)) = ControlMessage::verify_delivery_receipt_envelope(&env)
            {
                actions.extend(self.on_delivery_receipt(peer_id, group_id, ack_delivery_id));
                return Ok(());
            }
            if let Ok(ctrl) = ControlMessage::decode(&env.body) {
                match &ctrl {
                    ControlMessage::SyncRequest { want_ids } => {
                        if let Some(join_epoch) = group.admitted_device_join_epoch(
                            group_id,
                            &env.author_persona,
                            &env.author_device_leaf_pk,
                            roster,
                        ) {
                            let reply = group.handle_sync_request(device, want_ids, join_epoch)?;
                            let mut sent_bytes = 0usize;
                            for ct_frame in reply.ciphertext_frames {
                                if sent_bytes.saturating_add(ct_frame.len())
                                    > self.config.max_sync_reply_bytes
                                {
                                    break;
                                }
                                sent_bytes = sent_bytes.saturating_add(ct_frame.len());
                                actions.push(P2pSessionAction::SendWireMessage {
                                    peer_id,
                                    message: P2pWireMessage::GroupFrame {
                                        group_id: group_id.to_vec(),
                                        wire_frame: ct_frame,
                                    },
                                });
                            }
                            actions.push(P2pSessionAction::SendWireMessage {
                                peer_id,
                                message: P2pWireMessage::GroupFrame {
                                    group_id: group_id.to_vec(),
                                    wire_frame: reply.control_frame,
                                },
                            });
                        }
                    }
                    ControlMessage::SyncResponse {
                        unavailable_ids, ..
                    } => {
                        let _ = group.apply_sync_response(device, &ctrl)?;
                        if !unavailable_ids.is_empty() {
                            *saw_unavailable_response = true;
                            let tracker = self.ensure_group_tracker(group_id)?;
                            for id in unavailable_ids {
                                tracker.unavailable_msg_ids.insert(*id);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Apply fetched MLS commits for `group_id`, durably replay parked future P2P frames, and
    /// update [`SyncStatus`].
    #[allow(clippy::too_many_arguments)]
    pub fn on_commits_fetched<R: CertifiedRoster>(
        &mut self,
        peer_id: [u8; 32],
        group_id: &[u8],
        from_epoch: u64,
        commits: &[Vec<u8>],
        cache_exhausted: bool,
        group: &mut ChatGroupHandle,
        device: &mut ChatDevice,
        roster: &R,
        now_ms: u64,
    ) -> Result<Vec<P2pSessionAction>, P2pSessionError> {
        if group.group_id() != group_id {
            return Err(P2pSessionError::GroupIdMismatch);
        }
        let mut actions = Vec::new();
        {
            let tracker = self.ensure_group_tracker(group_id)?;
            tracker.last_peer = Some(peer_id);
        }

        let epoch_before = group.epoch();
        for commit_bytes in commits {
            match group.receive_p2p_frame(device, commit_bytes, roster, false) {
                Ok(P2pReceiveOutcome::Processed { event, .. }) => {
                    let mut saw_unavail = false;
                    self.process_delivered_event(
                        peer_id,
                        group_id,
                        event,
                        None,
                        group,
                        device,
                        roster,
                        &mut saw_unavail,
                        &mut actions,
                    )?;
                }
                Ok(P2pReceiveOutcome::AlreadyProcessed { .. }) | Err(_) => {}
            }
        }

        for outcome in group.replay_parked_p2p_frames(device, roster, self.config.send_receipts)? {
            match outcome {
                P2pReceiveOutcome::Processed {
                    event,
                    delivery_id,
                    receipt_needed,
                } => {
                    let mut saw_unavail = false;
                    self.process_delivered_event(
                        peer_id,
                        group_id,
                        event,
                        receipt_needed.then_some(delivery_id),
                        group,
                        device,
                        roster,
                        &mut saw_unavail,
                        &mut actions,
                    )?;
                }
                P2pReceiveOutcome::AlreadyProcessed {
                    delivery_id,
                    receipt_needed,
                } => {
                    if receipt_needed {
                        actions.push(P2pSessionAction::SendDeliveryReceipt {
                            peer_id,
                            group_id: group_id.to_vec(),
                            delivery_id,
                        });
                    }
                }
            }
        }

        let parked = group.parked_future_frame_epochs(device)?;
        let missing = group.history().missing_parents();
        let cur_epoch = group.epoch();

        if parked.is_empty() && missing.is_empty() {
            if self.set_sync_status(group_id, SyncStatus::CaughtUp)? {
                actions.push(P2pSessionAction::SyncStatusChanged {
                    group_id: group_id.to_vec(),
                    status: SyncStatus::CaughtUp,
                });
            }
            return Ok(actions);
        }

        if cache_exhausted {
            let unavailable_ids: Vec<[u8; 32]> = self
                .sync_trackers
                .get(group_id)
                .map(|t| t.unavailable_msg_ids.iter().copied().collect())
                .unwrap_or_default();
            let status = SyncStatus::ConfirmedUnavailable {
                current_epoch: cur_epoch,
                missing_from_epoch: from_epoch,
                unavailable_msg_ids: unavailable_ids,
            };
            if self.set_sync_status(group_id, status.clone())? {
                actions.push(P2pSessionAction::SyncStatusChanged {
                    group_id: group_id.to_vec(),
                    status,
                });
            }
            return Ok(actions);
        }

        let made_epoch_progress = cur_epoch > epoch_before;
        if commits.is_empty() || !made_epoch_progress {
            let prev_attempts = match self.sync_status(group_id) {
                SyncStatus::CatchingUp { attempts, .. }
                | SyncStatus::Incomplete { attempts, .. } => attempts,
                _ => 0,
            };
            let next_attempts = prev_attempts.saturating_add(1);
            let next_retry_at_ms = if next_attempts >= self.config.max_commit_fetch_retries {
                None
            } else {
                Some(now_ms.saturating_add(self.backoff_ms(next_attempts)))
            };
            let status = SyncStatus::Incomplete {
                current_epoch: cur_epoch,
                missing_from_epoch: from_epoch,
                attempts: next_attempts,
                next_retry_at_ms,
            };
            if self.set_sync_status(group_id, status.clone())? {
                actions.push(P2pSessionAction::SyncStatusChanged {
                    group_id: group_id.to_vec(),
                    status,
                });
            }
            return Ok(actions);
        }

        if !parked.is_empty() {
            let prev_attempts = match self.sync_status(group_id) {
                SyncStatus::CatchingUp { attempts, .. }
                | SyncStatus::Incomplete { attempts, .. } => attempts,
                _ => 1,
            };
            let target_epoch = parked.last().copied().unwrap_or(cur_epoch + 1);
            let status = SyncStatus::CatchingUp {
                current_epoch: cur_epoch,
                target_epoch,
                attempts: prev_attempts.max(1),
                deadline_ms: now_ms.saturating_add(self.config.fetch_timeout_ms),
            };
            if self.set_sync_status(group_id, status.clone())? {
                actions.push(P2pSessionAction::SyncStatusChanged {
                    group_id: group_id.to_vec(),
                    status,
                });
            }
            actions.push(P2pSessionAction::FetchCommits {
                peer_id,
                group_id: group_id.to_vec(),
                from_epoch: cur_epoch.saturating_add(1),
            });
        }
        Ok(actions)
    }

    /// Advance monotonic timers (`now_ms`): prune expired state, handle timed-out `CatchingUp`
    /// fetches, retry `Incomplete` fetches with backoff, and retry unacknowledged outbox entries.
    pub fn tick(&mut self, now_ms: u64) -> Vec<P2pSessionAction> {
        let mut actions = Vec::new();
        self.knock_tokens.prune_expired(now_ms / 1000);

        for session in self.peers.values_mut() {
            if let Some(ref ch) = session.pending_challenge
                && now_ms > ch.expires_at_ms
            {
                session.pending_challenge = None;
            }
        }

        self.routes.retain(|_, group_routes| {
            group_routes.retain(|_, entry| entry.expires_at_ms > now_ms);
            !group_routes.is_empty()
        });

        let fallback_peer = self
            .peers
            .iter()
            .find(|(_, s)| s.connected)
            .map(|(id, _)| *id);

        let max_retries = self.config.max_commit_fetch_retries;
        let base_backoff = self.config.base_retry_backoff_ms;
        for (group_id, tracker) in &mut self.sync_trackers {
            match tracker.status {
                SyncStatus::CatchingUp {
                    current_epoch,
                    attempts,
                    deadline_ms,
                    ..
                } if now_ms >= deadline_ms => {
                    let next_attempts = attempts.saturating_add(1);
                    let next_retry_at_ms = if next_attempts >= max_retries {
                        None
                    } else {
                        let shift = next_attempts.saturating_sub(1).min(10);
                        let backoff = base_backoff.saturating_mul(1u64 << shift);
                        Some(now_ms.saturating_add(backoff))
                    };
                    let status = SyncStatus::Incomplete {
                        current_epoch,
                        missing_from_epoch: current_epoch.saturating_add(1),
                        attempts: next_attempts,
                        next_retry_at_ms,
                    };
                    tracker.status = status.clone();
                    actions.push(P2pSessionAction::SyncStatusChanged {
                        group_id: group_id.clone(),
                        status,
                    });
                }
                SyncStatus::Incomplete {
                    current_epoch,
                    missing_from_epoch,
                    attempts,
                    next_retry_at_ms: Some(retry_at),
                } if now_ms >= retry_at => {
                    if attempts >= max_retries {
                        let status = SyncStatus::Incomplete {
                            current_epoch,
                            missing_from_epoch,
                            attempts,
                            next_retry_at_ms: None,
                        };
                        tracker.status = status.clone();
                        actions.push(P2pSessionAction::SyncStatusChanged {
                            group_id: group_id.clone(),
                            status,
                        });
                        continue;
                    }

                    let target_peer = tracker
                        .last_peer
                        .filter(|p| self.peers.get(p).is_some_and(|s| s.connected))
                        .or(fallback_peer);
                    if let Some(peer_id) = target_peer {
                        let next_attempts = attempts.saturating_add(1);
                        let next_retry_at_ms = if next_attempts >= max_retries {
                            None
                        } else {
                            let shift = next_attempts.saturating_sub(1).min(10);
                            let backoff = base_backoff.saturating_mul(1u64 << shift);
                            Some(now_ms.saturating_add(backoff))
                        };
                        let status = SyncStatus::Incomplete {
                            current_epoch,
                            missing_from_epoch,
                            attempts: next_attempts,
                            next_retry_at_ms,
                        };
                        tracker.status = status.clone();
                        actions.push(P2pSessionAction::SyncStatusChanged {
                            group_id: group_id.clone(),
                            status,
                        });
                        actions.push(P2pSessionAction::FetchCommits {
                            peer_id,
                            group_id: group_id.clone(),
                            from_epoch: missing_from_epoch,
                        });
                    }
                }
                _ => {}
            }
        }

        let outbox_retry_ms = self.config.outbox_retry_ms;
        for (peer_id, session) in &mut self.peers {
            if !session.connected {
                continue;
            }
            for entry in &mut session.outbox {
                if now_ms >= entry.next_retry_at_ms {
                    entry.next_retry_at_ms = now_ms.saturating_add(outbox_retry_ms);
                    actions.push(P2pSessionAction::SendWireMessage {
                        peer_id: *peer_id,
                        message: entry.message.clone(),
                    });
                }
            }
        }

        actions
    }

    /// Return the current [`SyncStatus`] for `group_id` (defaults to [`SyncStatus::CaughtUp`]).
    pub fn sync_status(&self, group_id: &[u8]) -> SyncStatus {
        self.sync_trackers
            .get(group_id)
            .map(|t| t.status.clone())
            .unwrap_or(SyncStatus::CaughtUp)
    }

    /// Return all non-expired learned [`PeerRouteInfo`] entries for `group_id`.
    pub fn routes_for_group(&self, group_id: &[u8]) -> Vec<PeerRouteInfo> {
        self.routes
            .get(group_id)
            .map(|m| {
                m.iter()
                    .map(|(peer_id, entry)| PeerRouteInfo {
                        peer_id: *peer_id,
                        addr: entry.addr.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn backoff_ms(&self, attempt: u32) -> u64 {
        let shift = attempt.saturating_sub(1).min(10);
        self.config
            .base_retry_backoff_ms
            .saturating_mul(1u64 << shift)
    }

    fn ensure_peer_slot(&mut self, peer_id: [u8; 32]) -> Result<&mut PeerSession, P2pSessionError> {
        if !self.peers.contains_key(&peer_id) && self.peers.len() >= self.config.max_peers {
            return Err(P2pSessionError::PeerTableFull);
        }
        Ok(self.peers.entry(peer_id).or_default())
    }

    fn ensure_group_tracker(
        &mut self,
        group_id: &[u8],
    ) -> Result<&mut GroupSyncTracker, P2pSessionError> {
        if !self.sync_trackers.contains_key(group_id)
            && self.sync_trackers.len() >= self.config.max_groups
        {
            return Err(P2pSessionError::GroupTableFull);
        }
        Ok(self.sync_trackers.entry(group_id.to_vec()).or_default())
    }

    fn set_sync_status(
        &mut self,
        group_id: &[u8],
        status: SyncStatus,
    ) -> Result<bool, P2pSessionError> {
        let tracker = self.ensure_group_tracker(group_id)?;
        if tracker.status == status {
            return Ok(false);
        }
        tracker.status = status;
        Ok(true)
    }

    fn record_route(
        &mut self,
        group_id: &[u8],
        peer_id: [u8; 32],
        addr: String,
        expires_at_ms: u64,
    ) -> Result<(), P2pSessionError> {
        if !self.routes.contains_key(group_id) && self.routes.len() >= self.config.max_groups {
            return Err(P2pSessionError::GroupTableFull);
        }
        let group_routes = self.routes.entry(group_id.to_vec()).or_default();
        if !group_routes.contains_key(&peer_id) && group_routes.len() >= MAX_P2P_WIRE_ROSTER_ENTRIES
        {
            return Ok(());
        }
        group_routes.insert(
            peer_id,
            RouteEntry {
                addr,
                expires_at_ms,
            },
        );
        Ok(())
    }
}
