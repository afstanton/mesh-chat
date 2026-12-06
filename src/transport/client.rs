//! Async [`RelayClient`], [`WsMailboxSession`], and [`ChatTransportDriver`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
};

use crate::auth::CertifiedRoster;
use crate::cbor::{CborError, from_det_slice, to_det_vec};
use crate::handle::{ChatDevice, ChatEvent, ChatGroupHandle, HandleError};
use crate::limits::{
    DEFAULT_WS_HANDSHAKE_TIMEOUT_MS, DEFAULT_WS_SEND_TIMEOUT_MS, MAX_HTTP_JSON_BYTES,
    MAX_KEY_PACKAGE_BYTES, MAX_RANGE_RESPONSE_BYTES, MAX_STORAGE_VALUE_BYTES,
    MAX_WELCOME_FRAME_BYTES,
};
use crate::storage::StorageError;
use crate::transport::protocol::{
    AuthProof, ChallengeResponse, ClaimKeyPackageReq, ClaimKeyPackageResp, EnqueuedResp, FrameKind,
    OUTBOX_ROUTES_META_KEY, OutboxFrameClass, OutboxTracker, PostFrameReq, ProtocolError,
    RegisterTokenReq, RelayCursor, RevokeTokenReq, TokenKind, UploadKeyPackagesReq, WsClientMsg,
    WsServerMsg, relay_cursor_meta_key, to_hex,
};

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
const DEFAULT_HTTP_CONNECT_TIMEOUT_SECS: u64 = 10;
const MAX_CLAIM_RESPONSE_BYTES: usize = MAX_KEY_PACKAGE_BYTES * 4 + MAX_HTTP_JSON_BYTES;

/// Errors returned by [`RelayClient`], [`WsMailboxSession`], and [`ChatTransportDriver`].
#[derive(Debug, Error)]
pub enum ClientError {
    /// HTTP transport failure.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    /// WebSocket transport failure.
    #[error("WebSocket error: {0}")]
    Ws(#[from] tokio_tungstenite::tungstenite::Error),
    /// Wire protocol encoding, decoding, or validation failure.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    /// Canonical CBOR encoding or decoding failure.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),
    /// JSON response deserialization failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// MLS group handle operation failed.
    #[error("handle error: {0}")]
    Handle(#[from] HandleError),
    /// Encrypted storage operation failed.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    /// Relay returned an unsuccessful HTTP status code.
    #[error("relay status {0}")]
    Status(StatusCode),
    /// Relay endpoint scheme was plaintext when TLS is required.
    #[error("insecure relay endpoint (https:// and wss:// required): {0}")]
    InsecureEndpoint(String),
    /// `Commit` or `Welcome` dispatch attempted without a prior registered destination obligation.
    #[error("outbox sequence {0} has no registered obligation for target mailbox")]
    UnregisteredObligation(u64),
    /// Inbound mailbox frame arrived out of sequence order across an unacknowledged gap.
    #[error("mailbox sequence gap: expected {expected}, got {got}")]
    SequenceGap {
        /// Next contiguous expected sequence number.
        expected: u64,
        /// Sequence number carried by the inbound frame.
        got: u64,
    },
    /// Relay HTTP response exceeded the endpoint ceiling.
    #[error("relay response exceeded {max} bytes")]
    ResponseTooLarge {
        /// Configured byte ceiling for the endpoint.
        max: usize,
    },
    /// Network operation exceeded its configured deadline.
    #[error("transport operation timed out")]
    Timeout,
    /// Relay returned an unexpected message or malformed response.
    #[error("unexpected relay message: {0}")]
    Unexpected(String),
    /// Blocking task panicked or was cancelled.
    #[error("blocking task join error: {0}")]
    Join(String),
    /// Internal mutex was poisoned by a panic.
    #[error("internal lock poisoned")]
    LockPoisoned,
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ClientError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(ClientError::ResponseTooLarge { max: max_bytes });
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ClientError::ResponseTooLarge { max: max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn default_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS))
        .connect_timeout(Duration::from_secs(DEFAULT_HTTP_CONNECT_TIMEOUT_SECS))
        .build()
        .expect("default reqwest client")
}

/// Async HTTP + WebSocket client for an untrusted mesh relay.
#[derive(Clone)]
pub struct RelayClient {
    http: reqwest::Client,
    ws_connector: Option<Connector>,
    /// Relay HTTP origin (e.g. `"https://127.0.0.1:8080"`).
    pub origin: String,
    /// Relay WebSocket URL (e.g. `"wss://127.0.0.1:8080/ws"`).
    pub ws_url: String,
}

impl RelayClient {
    /// Construct a new [`RelayClient`] targeting `origin` (`https://`) and `ws_url` (`wss://`)
    /// with redirects disabled, default timeouts, and standard WebPKI TLS roots.
    pub fn new(origin: impl Into<String>, ws_url: impl Into<String>) -> Result<Self, ClientError> {
        let origin = origin.into();
        let ws_url = ws_url.into();
        if !origin.starts_with("https://") {
            return Err(ClientError::InsecureEndpoint(origin));
        }
        if !ws_url.starts_with("wss://") {
            return Err(ClientError::InsecureEndpoint(ws_url));
        }
        Ok(Self {
            http: default_http_client(),
            ws_connector: None,
            origin,
            ws_url,
        })
    }

    /// Construct a [`RelayClient`] that explicitly opts into plaintext `http://`/`ws://` endpoints
    /// for local loopback test harnesses, while still disabling HTTP redirects and enforcing
    /// timeouts.
    pub fn new_insecure_loopback(origin: impl Into<String>, ws_url: impl Into<String>) -> Self {
        Self {
            http: default_http_client(),
            ws_connector: None,
            origin: origin.into(),
            ws_url: ws_url.into(),
        }
    }

    /// Construct a [`RelayClient`] with a custom `reqwest::Client` and optional WebSocket TLS
    /// [`Connector`].
    ///
    /// Callers must configure `http` with `reqwest::redirect::Policy::none()` so `x-mesh-auth`
    /// headers and capability tokens are never forwarded to third-party origins.
    pub fn with_clients(
        origin: impl Into<String>,
        ws_url: impl Into<String>,
        http: reqwest::Client,
        ws_connector: Option<Connector>,
    ) -> Self {
        Self {
            http,
            ws_connector,
            origin: origin.into(),
            ws_url: ws_url.into(),
        }
    }

    /// Fetch a fresh authentication challenge from `POST /auth/challenge`.
    pub async fn get_challenge(&self) -> Result<ChallengeResponse, ClientError> {
        let resp = self
            .http
            .post(format!("{}/auth/challenge", self.origin))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ClientError::Status(resp.status()));
        }
        let body = read_bounded_body(resp, MAX_HTTP_JSON_BYTES).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    async fn auth_header(&self, device_key: &SigningKey) -> Result<String, ClientError> {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let chal = self.get_challenge().await?;
        let proof = AuthProof::sign(device_key, chal.nonce, &self.origin, chal.expires_at);
        Ok(URL_SAFE_NO_PAD.encode(proof.to_bytes()?))
    }

    /// Register a capability token on the authenticated device's mailbox.
    pub async fn register_token(
        &self,
        device_key: &SigningKey,
        token_hash: [u8; 32],
        kind: TokenKind,
    ) -> Result<(), ClientError> {
        let auth = self.auth_header(device_key).await?;
        let resp = self
            .http
            .post(format!("{}/tokens/register", self.origin))
            .header("x-mesh-auth", auth)
            .json(&RegisterTokenReq { token_hash, kind })
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ClientError::Status(resp.status()));
        }
        Ok(())
    }

    /// Revoke a previously registered capability token.
    pub async fn revoke_token(
        &self,
        device_key: &SigningKey,
        token_hash: [u8; 32],
    ) -> Result<(), ClientError> {
        let auth = self.auth_header(device_key).await?;
        let resp = self
            .http
            .post(format!("{}/tokens/revoke", self.origin))
            .header("x-mesh-auth", auth)
            .json(&RevokeTokenReq { token_hash })
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ClientError::Status(resp.status()));
        }
        Ok(())
    }

    /// Upload serialized MLS `KeyPackage`s to the authenticated device's mailbox.
    pub async fn upload_keypackages(
        &self,
        device_key: &SigningKey,
        packages: Vec<Vec<u8>>,
    ) -> Result<(), ClientError> {
        let auth = self.auth_header(device_key).await?;
        let resp = self
            .http
            .put(format!("{}/keypackages", self.origin))
            .header("x-mesh-auth", auth)
            .json(&UploadKeyPackagesReq {
                packages: packages
                    .into_iter()
                    .map(serde_bytes::ByteBuf::from)
                    .collect(),
            })
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ClientError::Status(resp.status()));
        }
        Ok(())
    }

    /// Claim one `KeyPackage` and single-use `welcome_ticket` using a `ContactCard` knock token.
    pub async fn claim_keypackage(
        &self,
        mailbox_id: [u8; 32],
        knock_token: &[u8],
    ) -> Result<ClaimKeyPackageResp, ClientError> {
        let resp = self
            .http
            .post(format!("{}/keypackages/claim", self.origin))
            .json(&ClaimKeyPackageReq {
                mailbox_id,
                knock_token: knock_token.to_vec(),
            })
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ClientError::Status(resp.status()));
        }
        let body = read_bounded_body(resp, MAX_CLAIM_RESPONSE_BYTES).await?;
        let parsed: ClaimKeyPackageResp = serde_json::from_slice(&body)?;
        if parsed.key_package.len() > MAX_KEY_PACKAGE_BYTES {
            return Err(ClientError::Unexpected("oversized KeyPackage".to_string()));
        }
        Ok(parsed)
    }

    /// Post a canonical binary CBOR frame to `mailbox_id`.
    pub async fn post_frame(
        &self,
        mailbox_id: [u8; 32],
        frame_id: [u8; 32],
        kind: FrameKind,
        capability: &[u8],
        frame_bytes: Vec<u8>,
    ) -> Result<EnqueuedResp, ClientError> {
        let req = PostFrameReq {
            frame_id,
            kind,
            capability: capability.to_vec(),
            frame_bytes,
        };
        let body = req.to_bytes()?;
        let resp = self
            .http
            .post(format!(
                "{}/mailboxes/{}/frames",
                self.origin,
                to_hex(&mailbox_id)
            ))
            .header("content-type", "application/cbor")
            .body(body)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ClientError::Status(resp.status()));
        }
        let resp_body = read_bounded_body(resp, MAX_HTTP_JSON_BYTES).await?;
        Ok(serde_json::from_slice(&resp_body)?)
    }

    /// Upload encrypted blob ciphertext verified by BLAKE3 root hash on the relay.
    pub async fn put_blob(
        &self,
        device_key: &SigningKey,
        blob_hash: &[u8; 32],
        ciphertext: Vec<u8>,
    ) -> Result<(), ClientError> {
        let auth = self.auth_header(device_key).await?;
        let resp = self
            .http
            .put(format!("{}/blobs/{}", self.origin, to_hex(blob_hash)))
            .header("x-mesh-auth", auth)
            .body(ciphertext)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ClientError::Status(resp.status()));
        }
        Ok(())
    }

    /// Fetch a Bao-encoded ciphertext chunk range from `GET /blobs/{hash}/range`.
    pub async fn get_blob_range(
        &self,
        blob_hash: &[u8; 32],
        chunk_start: u64,
        chunk_count: u64,
    ) -> Result<Vec<u8>, ClientError> {
        let resp = self
            .http
            .get(format!(
                "{}/blobs/{}/range?chunk_start={chunk_start}&chunk_count={chunk_count}",
                self.origin,
                to_hex(blob_hash)
            ))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ClientError::Status(resp.status()));
        }
        read_bounded_body(resp, MAX_RANGE_RESPONSE_BYTES).await
    }

    /// Connect and authenticate a WebSocket mailbox session, subscribing from `since_seq`.
    pub async fn connect_ws(
        &self,
        device_key: &SigningKey,
        since_seq: u64,
        client_boot_id: Option<[u8; 16]>,
    ) -> Result<(WsMailboxSession, WsServerMsg), ClientError> {
        let ws_config = WebSocketConfig::default()
            .max_message_size(Some(MAX_WELCOME_FRAME_BYTES + 4_096))
            .max_frame_size(Some(MAX_WELCOME_FRAME_BYTES + 4_096));
        let handshake = async {
            let (mut ws, _) = connect_async_tls_with_config(
                &self.ws_url,
                Some(ws_config),
                false,
                self.ws_connector.clone(),
            )
            .await?;
            let chal_msg = read_ws_server_msg(&mut ws).await?;
            let (nonce, expires_at, _chal_boot_id) = match chal_msg {
                WsServerMsg::Challenge {
                    nonce,
                    expires_at,
                    boot_id,
                } => (nonce, expires_at, boot_id),
                other => return Err(ClientError::Unexpected(format!("{other:?}"))),
            };

            let proof = AuthProof::sign(device_key, nonce, &self.origin, expires_at);
            ws.send(Message::Binary(WsClientMsg::Auth(proof).to_bytes()?.into()))
                .await?;
            let mailbox_id = match read_ws_server_msg(&mut ws).await? {
                WsServerMsg::Authenticated { mailbox_id } => mailbox_id,
                other => return Err(ClientError::Unexpected(format!("{other:?}"))),
            };
            let expected_mbox =
                crate::transport::protocol::mailbox_id(&device_key.verifying_key().to_bytes());
            if mailbox_id != expected_mbox {
                return Err(ClientError::Unexpected(
                    "authenticated mailbox_id mismatch".to_string(),
                ));
            }

            ws.send(Message::Binary(
                WsClientMsg::Subscribe {
                    since_seq,
                    client_boot_id,
                }
                .to_bytes()?
                .into(),
            ))
            .await?;
            let sub_resp = read_ws_server_msg(&mut ws).await?;
            let (boot_id, expected_next_seq) = match &sub_resp {
                WsServerMsg::Subscribed { boot_id, .. } => (*boot_id, since_seq.saturating_add(1)),
                WsServerMsg::CursorExpired {
                    boot_id,
                    oldest_seq,
                    ..
                } => (*boot_id, (*oldest_seq).max(1)),
                other => return Err(ClientError::Unexpected(format!("{other:?}"))),
            };
            Ok((
                WsMailboxSession {
                    ws,
                    mailbox_id,
                    boot_id,
                    expected_next_seq,
                },
                sub_resp,
            ))
        };
        tokio::time::timeout(
            Duration::from_millis(DEFAULT_WS_HANDSHAKE_TIMEOUT_MS),
            handshake,
        )
        .await
        .map_err(|_| ClientError::Timeout)?
    }
}

/// Authenticated WebSocket mailbox stream.
pub struct WsMailboxSession {
    /// Underlying WebSocket stream.
    pub ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    mailbox_id: [u8; 32],
    boot_id: [u8; 16],
    expected_next_seq: u64,
}

impl WsMailboxSession {
    /// Authenticated mailbox identifier for this session.
    pub fn mailbox_id(&self) -> [u8; 32] {
        self.mailbox_id
    }

    /// Relay boot identifier reported for this session.
    pub fn boot_id(&self) -> [u8; 16] {
        self.boot_id
    }

    /// Next contiguous mailbox sequence number expected on this session.
    pub fn expected_next_seq(&self) -> u64 {
        self.expected_next_seq
    }

    /// Read the next binary [`WsServerMsg`] from the relay, returning `None` on close.
    pub async fn next_msg(&mut self) -> Result<Option<WsServerMsg>, ClientError> {
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Binary(bytes))) => {
                    return Ok(Some(WsServerMsg::from_bytes(&bytes)?));
                }
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(ClientError::Ws(e)),
            }
        }
    }

    /// Send a contiguous delivery acknowledgement up to `up_to_seq`.
    pub async fn ack(&mut self, up_to_seq: u64) -> Result<(), ClientError> {
        let bytes = WsClientMsg::Ack { up_to_seq }.to_bytes()?;
        tokio::time::timeout(
            Duration::from_millis(DEFAULT_WS_SEND_TIMEOUT_MS),
            self.ws.send(Message::Binary(bytes.into())),
        )
        .await
        .map_err(|_| ClientError::Timeout)??;
        self.expected_next_seq = self.expected_next_seq.max(up_to_seq.saturating_add(1));
        Ok(())
    }
}

async fn read_ws_server_msg(
    ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
) -> Result<WsServerMsg, ClientError> {
    loop {
        match ws.next().await {
            Some(Ok(Message::Binary(bytes))) => return Ok(WsServerMsg::from_bytes(&bytes)?),
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Err(ClientError::Ws(e)),
            None => return Err(ClientError::Unexpected("eof".to_string())),
        }
    }
}

/// Outcome of [`ChatTransportDriver::process_ws_frame`].
#[derive(Clone, Debug)]
pub enum WsFrameOutcome {
    /// Frame was newly processed and committed alongside the updated relay cursor.
    Processed(Box<ChatEvent>),
    /// Frame `(boot_id, seq)` was already durably committed; acknowledged idempotently.
    AlreadyProcessed,
    /// Frame failed permanent MLS or protocol validation; cursor advanced and frame acknowledged
    /// so subsequent frames on the mailbox are not stalled.
    RejectedPermanent {
        /// Relay mailbox sequence number of the rejected frame.
        seq: u64,
        /// Human-readable rejection reason.
        reason: String,
    },
    /// Future-epoch frame was parked for replay after the epoch commit arrives; cursor
    /// advanced and frame acknowledged so subsequent frames on the mailbox are not stalled.
    Parked {
        /// Relay mailbox sequence number of the parked frame.
        seq: u64,
        /// Future epoch declared on the parked frame.
        msg_epoch: u64,
    },
}

/// Pending outbox frame dispatch obligation reconstructed from durable storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingDispatch {
    /// Vault outbox sequence number.
    pub outbox_seq: u64,
    /// Delivery classification (`PrivateMessage`, `Commit`, or `Welcome`).
    pub frame_class: OutboxFrameClass,
    /// Client-supplied idempotency frame identifier.
    pub frame_id: [u8; 32],
    /// Destination mailbox identifier.
    pub mailbox_id: [u8; 32],
    /// Capability token or `welcome_ticket` for `mailbox_id`.
    pub capability: Vec<u8>,
    /// Opaque MLS wire frame bytes from the vault outbox.
    pub frame_bytes: Vec<u8>,
}

fn load_tracker(dev: &ChatDevice) -> Result<OutboxTracker, ClientError> {
    match dev.storage().get_group_meta(OUTBOX_ROUTES_META_KEY)? {
        Some(bytes) => Ok(from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?),
        None => Ok(OutboxTracker::new()),
    }
}

fn persist_tracker(
    dev: &ChatDevice,
    tracker: &OutboxTracker,
    retire_outbox_seq: Option<u64>,
) -> Result<(), ClientError> {
    let encoded = to_det_vec(tracker)?;
    let tx = dev.storage().begin_tx()?;
    dev.storage()
        .put_group_meta(OUTBOX_ROUTES_META_KEY, encoded)?;
    if let Some(seq) = retire_outbox_seq {
        dev.storage().ack_outbox_frame(seq)?;
    }
    tx.commit()?;
    Ok(())
}

/// Async transport driver bridging [`RelayClient`] with synchronous [`ChatDevice`] and
/// [`ChatGroupHandle`] via `tokio::task::spawn_blocking`, streaming [`ChatEvent`]s.
pub struct ChatTransportDriver {
    client: RelayClient,
    device: Arc<Mutex<ChatDevice>>,
    group: Arc<Mutex<ChatGroupHandle>>,
    outbox: Arc<Mutex<OutboxTracker>>,
    event_tx: mpsc::Sender<ChatEvent>,
}

impl ChatTransportDriver {
    /// Construct a [`ChatTransportDriver`] and its [`mpsc::Receiver<ChatEvent>`] stream,
    /// reloading any persisted [`OutboxTracker`] delivery obligations from the device vault.
    pub fn new(
        client: RelayClient,
        device: Arc<Mutex<ChatDevice>>,
        group: Arc<Mutex<ChatGroupHandle>>,
        event_buffer: usize,
    ) -> Result<(Self, mpsc::Receiver<ChatEvent>), ClientError> {
        let tracker = {
            let dev = device.lock().map_err(|_| ClientError::LockPoisoned)?;
            load_tracker(&dev)?
        };
        let (event_tx, event_rx) = mpsc::channel(event_buffer.max(1));
        let driver = Self {
            client,
            device,
            group,
            outbox: Arc::new(Mutex::new(tracker)),
            event_tx,
        };
        Ok((driver, event_rx))
    }

    /// Borrow the underlying [`RelayClient`].
    pub fn client(&self) -> &RelayClient {
        &self.client
    }

    /// Borrow the [`OutboxTracker`].
    pub fn outbox(&self) -> &Arc<Mutex<OutboxTracker>> {
        &self.outbox
    }

    async fn mutate_outbox_in_vault<F, T>(&self, f: F) -> Result<T, ClientError>
    where
        F: FnOnce(&mut OutboxTracker) -> (T, Option<u64>, bool) + Send + 'static,
        T: Send + 'static,
    {
        let device = Arc::clone(&self.device);
        let outbox = Arc::clone(&self.outbox);
        tokio::task::spawn_blocking(move || -> Result<T, ClientError> {
            let dev = device.lock().map_err(|_| ClientError::LockPoisoned)?;
            let mut tracker = load_tracker(&dev)?;
            let (res, retire_seq, changed) = f(&mut tracker);
            if changed || retire_seq.is_some() {
                persist_tracker(&dev, &tracker, retire_seq)?;
            }
            *outbox.lock().map_err(|_| ClientError::LockPoisoned)? = tracker;
            Ok(res)
        })
        .await
        .map_err(|e| ClientError::Join(e.to_string()))?
    }

    /// Durably register per-destination delivery obligations for `outbox_seq`.
    pub async fn register_outbox_obligation(
        &self,
        outbox_seq: u64,
        frame_class: OutboxFrameClass,
        frame_id: [u8; 32],
        destinations: Vec<([u8; 32], Vec<u8>)>,
    ) -> Result<(), ClientError> {
        self.mutate_outbox_in_vault(move |tracker| {
            tracker.register_obligation(outbox_seq, frame_class, frame_id, destinations);
            ((), None, true)
        })
        .await
    }

    /// Dispatch a persisted outbox frame to `mailbox_id`.
    ///
    /// [`OutboxFrameClass::Commit`] and [`OutboxFrameClass::Welcome`] frames require a prior
    /// [`Self::register_outbox_obligation`] call covering `mailbox_id` so multi-destination group
    /// frames cannot retire the shared vault row after a single recipient.
    pub async fn dispatch_frame(
        &self,
        mailbox_id: [u8; 32],
        outbox_seq: u64,
        frame_class: OutboxFrameClass,
        frame_id: [u8; 32],
        capability: &[u8],
        frame_bytes: Vec<u8>,
    ) -> Result<EnqueuedResp, ClientError> {
        let cap_owned = capability.to_vec();
        self.mutate_outbox_in_vault(move |tracker| {
            if tracker.state_of(outbox_seq, &mailbox_id).is_none() {
                match frame_class {
                    OutboxFrameClass::Commit | OutboxFrameClass::Welcome => {
                        return (
                            Err(ClientError::UnregisteredObligation(outbox_seq)),
                            None,
                            false,
                        );
                    }
                    OutboxFrameClass::PrivateMessage => {
                        tracker.register_obligation(
                            outbox_seq,
                            frame_class,
                            frame_id,
                            vec![(mailbox_id, cap_owned)],
                        );
                        return (Ok(()), None, true);
                    }
                }
            }
            (Ok(()), None, false)
        })
        .await??;

        let kind = match frame_class {
            OutboxFrameClass::PrivateMessage | OutboxFrameClass::Commit => FrameKind::Standard,
            OutboxFrameClass::Welcome => FrameKind::Welcome,
        };
        let enqueued = self
            .client
            .post_frame(mailbox_id, frame_id, kind, capability, frame_bytes)
            .await?;

        let boot_id = enqueued.boot_id;
        let relay_seq = enqueued.seq;
        self.mutate_outbox_in_vault(move |tracker| {
            let all_satisfied = tracker.on_enqueued(outbox_seq, &mailbox_id, boot_id, relay_seq);
            let retire = if all_satisfied {
                Some(outbox_seq)
            } else {
                None
            };
            ((), retire, true)
        })
        .await?;

        Ok(enqueued)
    }

    /// Confirm delivery of an `InFlight` `Commit` or `Welcome` destination and retire the shared
    /// vault outbox row once all destinations for `outbox_seq` are confirmed.
    ///
    /// Returns `true` if `outbox_seq` was retired from the vault outbox.
    pub async fn confirm_in_flight(
        &self,
        outbox_seq: u64,
        mailbox_id: &[u8; 32],
    ) -> Result<bool, ClientError> {
        let mbox = *mailbox_id;
        self.mutate_outbox_in_vault(move |tracker| {
            let all_satisfied = tracker.confirm_delivered(outbox_seq, &mbox);
            let retire = if all_satisfied {
                Some(outbox_seq)
            } else {
                None
            };
            (all_satisfied, retire, true)
        })
        .await
    }

    /// Transition `InFlight` `Commit`/`Welcome` entries for `mailbox_id` affected by a relay
    /// restart or same-boot `CursorExpired { boot_id, oldest_seq }` back to `Pending`.
    pub async fn on_cursor_expired(
        &self,
        mailbox_id: &[u8; 32],
        new_boot_id: [u8; 16],
        oldest_seq: u64,
    ) -> Result<Vec<u64>, ClientError> {
        let mbox = *mailbox_id;
        self.mutate_outbox_in_vault(move |tracker| {
            let affected = tracker.on_cursor_expired(&mbox, new_boot_id, oldest_seq);
            let changed = !affected.is_empty();
            (affected, None, changed)
        })
        .await
    }

    /// Reconstruct all `Pending` per-destination dispatches by joining persisted obligations with
    /// the vault's `pending_outbox_frames()`.
    pub async fn resume_outbox(&self) -> Result<Vec<PendingDispatch>, ClientError> {
        let device = Arc::clone(&self.device);
        let outbox = Arc::clone(&self.outbox);
        tokio::task::spawn_blocking(move || -> Result<Vec<PendingDispatch>, ClientError> {
            let dev = device.lock().map_err(|_| ClientError::LockPoisoned)?;
            let tracker = load_tracker(&dev)?;
            let frames: BTreeMap<u64, Vec<u8>> =
                dev.storage().pending_outbox_frames()?.into_iter().collect();
            *outbox.lock().map_err(|_| ClientError::LockPoisoned)? = tracker.clone();

            let mut out = Vec::new();
            for pending in tracker.pending_destinations() {
                if let Some(frame_bytes) = frames.get(&pending.outbox_seq) {
                    out.push(PendingDispatch {
                        outbox_seq: pending.outbox_seq,
                        frame_class: pending.frame_class,
                        frame_id: pending.frame_id,
                        mailbox_id: pending.mailbox_id,
                        capability: pending.capability,
                        frame_bytes: frame_bytes.clone(),
                    });
                }
            }
            Ok(out)
        })
        .await
        .map_err(|e| ClientError::Join(e.to_string()))?
    }

    /// Return all durable vault outbox rows that do not yet have any registered route obligation
    /// in [`OutboxTracker`], enabling recovery after a crash between MLS commit and route
    /// registration.
    pub async fn unrouted_outbox_frames(&self) -> Result<Vec<(u64, Vec<u8>)>, ClientError> {
        let device = Arc::clone(&self.device);
        tokio::task::spawn_blocking(move || -> Result<Vec<(u64, Vec<u8>)>, ClientError> {
            let dev = device.lock().map_err(|_| ClientError::LockPoisoned)?;
            let tracker = load_tracker(&dev)?;
            let rows = dev.storage().pending_outbox_frames()?;
            Ok(rows
                .into_iter()
                .filter(|(seq, _)| tracker.obligation(*seq).is_none())
                .collect())
        })
        .await
        .map_err(|e| ClientError::Join(e.to_string()))?
    }

    /// Read the persisted [`RelayCursor`] for `mailbox_id` from the device vault, if any.
    pub async fn relay_cursor(
        &self,
        mailbox_id: [u8; 32],
    ) -> Result<Option<RelayCursor>, ClientError> {
        let device = Arc::clone(&self.device);
        tokio::task::spawn_blocking(move || -> Result<Option<RelayCursor>, ClientError> {
            let dev = device.lock().map_err(|_| ClientError::LockPoisoned)?;
            let key = relay_cursor_meta_key(&mailbox_id);
            match dev.storage().get_group_meta(&key)? {
                Some(bytes) => Ok(Some(from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?)),
                None => Ok(None),
            }
        })
        .await
        .map_err(|e| ClientError::Join(e.to_string()))?
    }

    /// Explicitly advance the persisted [`RelayCursor`] after a relay `CursorExpired`
    /// notification so contiguous sequence checks resume cleanly from `oldest_seq`.
    pub async fn advance_cursor_for_expiry(
        &self,
        mailbox_id: [u8; 32],
        boot_id: [u8; 16],
        oldest_seq: u64,
    ) -> Result<(), ClientError> {
        let device = Arc::clone(&self.device);
        tokio::task::spawn_blocking(move || -> Result<(), ClientError> {
            let dev = device.lock().map_err(|_| ClientError::LockPoisoned)?;
            let cursor_key = relay_cursor_meta_key(&mailbox_id);
            let next_cursor = RelayCursor {
                boot_id,
                last_seq: oldest_seq.saturating_sub(1),
            };
            let encoded = to_det_vec(&next_cursor)?;
            let tx = dev.storage().begin_tx()?;
            dev.storage().put_group_meta(&cursor_key, encoded)?;
            tx.commit()?;
            Ok(())
        })
        .await
        .map_err(|e| ClientError::Join(e.to_string()))?
    }

    /// Process an inbound MLS frame on `spawn_blocking` and forward resulting [`ChatEvent`]s.
    /// Replay any parked future-epoch frames that are now ready after a restart/commit.
    pub async fn recover_parked_frames<R: CertifiedRoster + Send + 'static>(
        &self,
        roster: R,
    ) -> Result<Vec<ChatEvent>, ClientError> {
        let device = Arc::clone(&self.device);
        let group = Arc::clone(&self.group);
        let replayed =
            tokio::task::spawn_blocking(move || -> Result<Vec<ChatEvent>, ClientError> {
                let mut dev = device.lock().map_err(|_| ClientError::LockPoisoned)?;
                let mut grp = group.lock().map_err(|_| ClientError::LockPoisoned)?;
                Ok(grp.replay_parked_future_frames(&mut dev, &roster)?)
            })
            .await
            .map_err(|e| ClientError::Join(e.to_string()))??;
        for ev in &replayed {
            let _ = self.event_tx.send(ev.clone()).await;
        }
        Ok(replayed)
    }

    /// Process an inbound MLS wire frame directly against the group handle and emit events.
    pub async fn handle_inbound_frame<R: CertifiedRoster + Send + 'static>(
        &self,
        frame_bytes: Vec<u8>,
        roster: R,
    ) -> Result<ChatEvent, ClientError> {
        let device = Arc::clone(&self.device);
        let group = Arc::clone(&self.group);
        let (ev, drained) = tokio::task::spawn_blocking(
            move || -> Result<(ChatEvent, Vec<ChatEvent>), ClientError> {
                let mut dev = device.lock().map_err(|_| ClientError::LockPoisoned)?;
                let mut grp = group.lock().map_err(|_| ClientError::LockPoisoned)?;
                let mut drained = grp
                    .replay_parked_future_frames(&mut dev, &roster)
                    .unwrap_or_default();
                let ev = grp.receive_frame(&mut dev, &frame_bytes, &roster)?;
                drained.extend(grp.drain_events());
                if matches!(
                    ev,
                    ChatEvent::CommitMerged { .. } | ChatEvent::MemberJoined { .. }
                ) && let Ok(replayed) = grp.replay_parked_future_frames(&mut dev, &roster)
                {
                    drained.extend(replayed);
                }
                Ok((ev, drained))
            },
        )
        .await
        .map_err(|e| ClientError::Join(e.to_string()))??;

        let _ = self.event_tx.send(ev.clone()).await;
        for extra in drained {
            let _ = self.event_tx.send(extra).await;
        }
        Ok(ev)
    }

    /// Durably process a WebSocket-delivered MLS frame alongside the mailbox [`RelayCursor`] and
    /// acknowledge `seq` on the relay.
    ///
    /// - Enforces contiguous sequence progression; gaps return [`ClientError::SequenceGap`] without
    ///   advancing the cursor or acknowledging.
    /// - Already-committed redeliveries `(boot_id, seq <= last_seq)` return
    ///   [`WsFrameOutcome::AlreadyProcessed`] and acknowledge without reprocessing MLS state.
    /// - Retryable failures (storage I/O, future epoch awaiting Commit, full pending buffer) return
    ///   `Err` without advancing the cursor or acknowledging.
    /// - Permanent MLS/protocol rejections advance the persisted cursor past `seq`, acknowledge on
    ///   the relay, and return [`WsFrameOutcome::RejectedPermanent`].
    pub async fn process_ws_frame<R: CertifiedRoster + Send + 'static>(
        &self,
        session: &mut WsMailboxSession,
        seq: u64,
        frame_bytes: Vec<u8>,
        roster: R,
    ) -> Result<WsFrameOutcome, ClientError> {
        let device = Arc::clone(&self.device);
        let group = Arc::clone(&self.group);
        let mailbox_id = session.mailbox_id();
        let boot_id = session.boot_id();
        let expected_next_seq = session.expected_next_seq();

        let (outcome, events) = tokio::task::spawn_blocking(
            move || -> Result<(WsFrameOutcome, Vec<ChatEvent>), ClientError> {
                let mut dev = device.lock().map_err(|_| ClientError::LockPoisoned)?;
                let mut grp = group.lock().map_err(|_| ClientError::LockPoisoned)?;
                match grp.process_mailbox_frame(
                    &mut dev,
                    &mailbox_id,
                    boot_id,
                    expected_next_seq,
                    seq,
                    &frame_bytes,
                    &roster,
                ) {
                    Ok(crate::handle::MailboxFrameResult::Processed(mut evs)) => {
                        let primary = evs.remove(0);
                        Ok((WsFrameOutcome::Processed(Box::new(primary)), evs))
                    }
                    Ok(crate::handle::MailboxFrameResult::AlreadyProcessed) => {
                        Ok((WsFrameOutcome::AlreadyProcessed, Vec::new()))
                    }
                    Ok(crate::handle::MailboxFrameResult::Parked { seq, msg_epoch }) => {
                        Ok((WsFrameOutcome::Parked { seq, msg_epoch }, Vec::new()))
                    }
                    Ok(crate::handle::MailboxFrameResult::RejectedPermanent { seq, reason }) => {
                        Ok((
                            WsFrameOutcome::RejectedPermanent { seq, reason },
                            Vec::new(),
                        ))
                    }
                    Err(HandleError::SequenceGap { expected, got }) => {
                        Err(ClientError::SequenceGap { expected, got })
                    }
                    Err(err) => Err(ClientError::Handle(err)),
                }
            },
        )
        .await
        .map_err(|e| ClientError::Join(e.to_string()))??;

        if let WsFrameOutcome::Processed(ref ev) = outcome {
            let _ = self.event_tx.send((**ev).clone()).await;
            for extra in events {
                let _ = self.event_tx.send(extra).await;
            }
        }
        session.ack(seq).await?;
        session.expected_next_seq = session.expected_next_seq.max(seq.saturating_add(1));
        Ok(outcome)
    }
}
