//! Relay transport wire protocol and async client driver.

#[cfg(feature = "transport-client")]
pub mod client;
pub mod protocol;

#[cfg(feature = "transport-client")]
pub use client::{
    ChatTransportDriver, ClientError, PendingDispatch, RelayClient, WsMailboxSession,
};
pub use protocol::{
    AuthProof, ChallengeResponse, ClaimKeyPackageReq, ClaimKeyPackageResp, ContactCard,
    EnqueuedResp, FrameKind, OUTBOX_ROUTES_META_KEY, OutboxDeliveryState, OutboxDestination,
    OutboxFrameClass, OutboxObligation, OutboxTracker, PendingOutboxDestination, PostFrameReq,
    ProtocolError, RegisterTokenReq, RevokeTokenReq, TokenKind, UploadKeyPackagesReq, WsClientMsg,
    WsServerMsg, from_hex_32, mailbox_id, to_hex, token_hash, verify_claimed_key_package,
};
