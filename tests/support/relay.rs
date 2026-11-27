//! Ephemeral untrusted `axum` HTTP/WebSocket loopback relay for integration tests.

use std::collections::{HashMap, VecDeque};
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::encode_ranges_validated;
use bao_tree::{BlockSize, ChunkNum, ChunkRanges};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use mesh_chat::limits::{
    CHALLENGE_TTL_SECS, CIPHERTEXT_CHUNK_BYTES, DEFAULT_BLOB_TTL_SECS, DEFAULT_MAILBOX_TTL_SECS,
    DEFAULT_WS_HANDSHAKE_TIMEOUT_MS, DEFAULT_WS_SEND_TIMEOUT_MS, MAX_ACTIVE_WS_CONNECTIONS,
    MAX_BLOBS_BYTES, MAX_CLOCK_SKEW_SECS, MAX_DEDUP_ENTRIES_PER_MAILBOX, MAX_HTTP_JSON_BYTES,
    MAX_KEY_PACKAGE_BYTES, MAX_KEY_PACKAGES_PER_DEVICE, MAX_MAILBOX_BYTES, MAX_MAILBOX_FRAMES,
    MAX_PENDING_CHALLENGES_PER_IP, MAX_PER_DEVICE_BLOBS_BYTES, MAX_RANGE_CHUNKS,
    MAX_SINGLE_BLOB_BYTES, MAX_STD_FRAME_BYTES, MAX_TOKENS_PER_MAILBOX, MAX_TOTAL_MAILBOXES,
    MAX_TOTAL_RELAY_BYTES, MAX_WELCOME_FRAME_BYTES, MAX_WS_CONTROL_BYTES, MAX_WS_OUTBOUND_BYTES,
    MAX_WS_OUTBOUND_QUEUE,
};
use mesh_chat::transport::protocol::{
    AuthProof, ChallengeResponse, ClaimKeyPackageReq, ClaimKeyPackageResp, EnqueuedResp, FrameKind,
    PostFrameReq, RegisterTokenReq, RevokeTokenReq, TokenKind, UploadKeyPackagesReq, WsClientMsg,
    WsServerMsg, from_hex_32, mailbox_id, token_hash,
};

const BAO_BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(4);
const BLAKE3_CHUNKS_PER_GROUP: u64 = 16;

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Debug)]
pub struct RelayConfig {
    pub max_mailbox_frames: usize,
    pub max_mailbox_bytes: usize,
    pub max_total_mailboxes: usize,
    pub max_total_relay_bytes: usize,
    pub max_ws_outbound_queue: usize,
    pub max_ws_outbound_bytes: usize,
    pub max_blobs_bytes: usize,
    pub max_per_device_blobs_bytes: usize,
    pub frame_ttl_secs: u64,
    pub blob_ttl_secs: u64,
    pub ws_handshake_timeout: Duration,
    pub ws_send_timeout: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_mailbox_frames: MAX_MAILBOX_FRAMES,
            max_mailbox_bytes: MAX_MAILBOX_BYTES,
            max_total_mailboxes: MAX_TOTAL_MAILBOXES,
            max_total_relay_bytes: MAX_TOTAL_RELAY_BYTES,
            max_ws_outbound_queue: MAX_WS_OUTBOUND_QUEUE,
            max_ws_outbound_bytes: MAX_WS_OUTBOUND_BYTES,
            max_blobs_bytes: MAX_BLOBS_BYTES,
            max_per_device_blobs_bytes: MAX_PER_DEVICE_BLOBS_BYTES,
            frame_ttl_secs: DEFAULT_MAILBOX_TTL_SECS,
            blob_ttl_secs: DEFAULT_BLOB_TTL_SECS,
            ws_handshake_timeout: Duration::from_millis(DEFAULT_WS_HANDSHAKE_TIMEOUT_MS),
            ws_send_timeout: Duration::from_millis(DEFAULT_WS_SEND_TIMEOUT_MS),
        }
    }
}

struct ChallengeEntry {
    ip: String,
    expires_at: u64,
}

#[derive(Clone)]
struct RegisteredToken {
    kind: TokenKind,
    claims_used: u32,
}

struct WelcomeTicket {
    expires_at: u64,
    used_for_frame: Option<([u8; 32], u64)>,
}

#[derive(Clone)]
struct BufferedFrame {
    seq: u64,
    frame_id: [u8; 32],
    kind: FrameKind,
    frame_bytes: Vec<u8>,
    expires_at: u64,
}

enum LiveMsg {
    Frame(BufferedFrame),
    SlowConsumer,
}

struct LiveSubscriber {
    tx: mpsc::Sender<LiveMsg>,
    queued_bytes: Arc<AtomicUsize>,
    min_seq_exclusive: u64,
}

struct Mailbox {
    next_seq: u64,
    expired_before_seq: u64,
    frames: VecDeque<BufferedFrame>,
    frame_bytes_total: usize,
    seen_frame_ids: HashMap<[u8; 32], (u64, u64)>,
    seen_order: VecDeque<[u8; 32]>,
    tokens: HashMap<[u8; 32], RegisteredToken>,
    welcome_tickets: HashMap<[u8; 32], WelcomeTicket>,
    key_packages: VecDeque<Vec<u8>>,
    subscribers: Vec<LiveSubscriber>,
}

impl Mailbox {
    fn new() -> Self {
        Self {
            next_seq: 1,
            expired_before_seq: 1,
            frames: VecDeque::new(),
            frame_bytes_total: 0,
            seen_frame_ids: HashMap::new(),
            seen_order: VecDeque::new(),
            tokens: HashMap::new(),
            welcome_tickets: HashMap::new(),
            key_packages: VecDeque::new(),
            subscribers: Vec::new(),
        }
    }

    fn sweep_expired(&mut self, now: u64) -> usize {
        let mut freed = 0usize;
        while let Some(front) = self.frames.front() {
            if front.expires_at < now {
                let removed = self.frames.pop_front().unwrap();
                self.frame_bytes_total -= removed.frame_bytes.len();
                freed += removed.frame_bytes.len();
                if removed.seq >= self.expired_before_seq {
                    self.expired_before_seq = removed.seq + 1;
                }
            } else {
                break;
            }
        }
        self.seen_frame_ids.retain(|_, (_, exp)| *exp >= now);
        while self.seen_frame_ids.len() > MAX_DEDUP_ENTRIES_PER_MAILBOX {
            if let Some(oldest_id) = self.seen_order.pop_front() {
                self.seen_frame_ids.remove(&oldest_id);
            } else {
                break;
            }
        }
        self.tokens.retain(|_, t| match t.kind {
            TokenKind::ContactKnock { expires_at, .. }
            | TokenKind::GroupPost { expires_at, .. } => expires_at >= now,
        });
        self.welcome_tickets.retain(|_, w| w.expires_at >= now);
        freed
    }
}

#[derive(Default)]
struct MailboxDirectory {
    mailboxes: HashMap<[u8; 32], Mailbox>,
    total_bytes: usize,
}

struct StoredBlob {
    owner_device_pk: [u8; 32],
    ciphertext: Vec<u8>,
    outboard: PostOrderMemOutboard,
    expires_at: u64,
}

#[derive(Default)]
struct BlobCache {
    blobs: HashMap<[u8; 32], StoredBlob>,
    per_device_bytes: HashMap<[u8; 32], usize>,
    total_bytes: usize,
}

impl BlobCache {
    fn sweep_expired(&mut self, now: u64) {
        let expired: Vec<[u8; 32]> = self
            .blobs
            .iter()
            .filter(|(_, b)| b.expires_at < now)
            .map(|(h, _)| *h)
            .collect();
        for hash in expired {
            if let Some(removed) = self.blobs.remove(&hash) {
                let len = removed.ciphertext.len();
                self.total_bytes = self.total_bytes.saturating_sub(len);
                if let Some(dev) = self.per_device_bytes.get_mut(&removed.owner_device_pk) {
                    *dev = dev.saturating_sub(len);
                }
            }
        }
    }
}

pub struct RelayState {
    pub boot_id: [u8; 16],
    pub relay_origin: String,
    pub config: RelayConfig,
    challenges: Mutex<HashMap<[u8; 32], ChallengeEntry>>,
    directory: Mutex<MailboxDirectory>,
    blobs: Mutex<BlobCache>,
    active_ws: AtomicUsize,
}

impl RelayState {
    pub fn new(relay_origin: String, config: RelayConfig) -> Self {
        let mut boot_id = [0u8; 16];
        OsRng.fill_bytes(&mut boot_id);
        Self {
            boot_id,
            relay_origin,
            config,
            challenges: Mutex::new(HashMap::new()),
            directory: Mutex::new(MailboxDirectory::default()),
            blobs: Mutex::new(BlobCache::default()),
            active_ws: AtomicUsize::new(0),
        }
    }

    fn issue_challenge(&self, ip: String) -> Result<ChallengeResponse, StatusCode> {
        let now = unix_now();
        let mut map = self.challenges.lock().expect("challenges lock");
        map.retain(|_, v| v.expires_at >= now);
        let ip_count = map.values().filter(|v| v.ip == ip).count();
        if ip_count >= MAX_PENDING_CHALLENGES_PER_IP {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);
        let expires_at = now.saturating_add(CHALLENGE_TTL_SECS);
        map.insert(nonce, ChallengeEntry { ip, expires_at });
        Ok(ChallengeResponse { nonce, expires_at })
    }

    fn verify_and_consume_auth(&self, proof: &AuthProof) -> Result<[u8; 32], StatusCode> {
        let now = unix_now();
        if proof.expires_at.saturating_add(MAX_CLOCK_SKEW_SECS) < now {
            return Err(StatusCode::UNAUTHORIZED);
        }
        {
            let mut map = self.challenges.lock().expect("challenges lock");
            map.retain(|_, v| v.expires_at.saturating_add(MAX_CLOCK_SKEW_SECS) >= now);
            let Some(entry) = map.remove(&proof.nonce) else {
                return Err(StatusCode::UNAUTHORIZED);
            };
            if entry.expires_at.saturating_add(MAX_CLOCK_SKEW_SECS) < now {
                return Err(StatusCode::UNAUTHORIZED);
            }
        }
        proof
            .verify(&self.relay_origin)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        Ok(proof.device_pk)
    }

    fn verify_http_auth(&self, headers: &HeaderMap) -> Result<[u8; 32], StatusCode> {
        let raw = headers
            .get("x-mesh-auth")
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let proof = AuthProof::from_bytes(&bytes).map_err(|_| StatusCode::UNAUTHORIZED)?;
        self.verify_and_consume_auth(&proof)
    }

    fn get_or_create_mailbox<'a>(
        &self,
        dir: &'a mut MailboxDirectory,
        id: [u8; 32],
    ) -> Result<&'a mut Mailbox, StatusCode> {
        if !dir.mailboxes.contains_key(&id) {
            if dir.mailboxes.len() >= self.config.max_total_mailboxes {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            dir.mailboxes.insert(id, Mailbox::new());
        }
        Ok(dir.mailboxes.get_mut(&id).expect("mailbox present"))
    }
}

pub struct RelayHandle {
    pub origin: String,
    pub ws_url: String,
    pub boot_id: [u8; 16],
    task: tokio::task::JoinHandle<()>,
}

impl Drop for RelayHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn build_router(state: Arc<RelayState>) -> Router {
    let kp_limit = MAX_KEY_PACKAGES_PER_DEVICE * MAX_KEY_PACKAGE_BYTES + 8_192;
    let frame_limit = MAX_WELCOME_FRAME_BYTES + 4_096;

    Router::new()
        .route(
            "/auth/challenge",
            post(http_challenge).layer(DefaultBodyLimit::max(MAX_HTTP_JSON_BYTES)),
        )
        .route(
            "/tokens/register",
            post(http_register_token).layer(DefaultBodyLimit::max(MAX_HTTP_JSON_BYTES)),
        )
        .route(
            "/tokens/revoke",
            post(http_revoke_token).layer(DefaultBodyLimit::max(MAX_HTTP_JSON_BYTES)),
        )
        .route(
            "/keypackages",
            put(http_upload_keypackages).layer(DefaultBodyLimit::max(kp_limit)),
        )
        .route(
            "/keypackages/claim",
            post(http_claim_keypackage).layer(DefaultBodyLimit::max(MAX_HTTP_JSON_BYTES)),
        )
        .route(
            "/mailboxes/{id}/frames",
            post(http_post_frame).layer(DefaultBodyLimit::max(frame_limit)),
        )
        .route(
            "/blobs/{hash}",
            put(http_put_blob).layer(DefaultBodyLimit::max(MAX_SINGLE_BLOB_BYTES)),
        )
        .route("/blobs/{hash}/range", get(http_get_blob_range))
        .route("/ws", get(ws_upgrade))
        .with_state(state)
}

pub async fn spawn_relay(config: RelayConfig) -> RelayHandle {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let origin = format!("http://{addr}");
    let ws_url = format!("ws://{addr}/ws");
    let state = Arc::new(RelayState::new(origin.clone(), config));
    let boot_id = state.boot_id;

    let app = build_router(state);

    let task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    RelayHandle {
        origin,
        ws_url,
        boot_id,
        task,
    }
}

struct TlsListener {
    inner: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok((tcp, addr)) = self.inner.accept().await else {
                continue;
            };
            if let Ok(tls) = self.acceptor.accept(tcp).await {
                return (tls, addr);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[allow(dead_code)]
pub async fn spawn_tls_relay(config: RelayConfig) -> (RelayHandle, Vec<u8>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("rcgen cert");
    let cert_der = cert.cert.der().to_vec();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );
    let tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
            key_der,
        )
        .expect("server tls config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let origin = format!("https://127.0.0.1:{}", addr.port());
    let ws_url = format!("wss://127.0.0.1:{}/ws", addr.port());
    let state = Arc::new(RelayState::new(origin.clone(), config));
    let boot_id = state.boot_id;
    let app = build_router(state);
    let tls_listener = TlsListener {
        inner: listener,
        acceptor,
    };

    let task = tokio::spawn(async move {
        let _ = axum::serve(tls_listener, app).await;
    });

    (
        RelayHandle {
            origin,
            ws_url,
            boot_id,
            task,
        },
        cert_der,
    )
}

fn check_content_length(headers: &HeaderMap, max: usize) -> Result<(), StatusCode> {
    if let Some(cl) = headers.get(axum::http::header::CONTENT_LENGTH) {
        let len: usize = cl
            .to_str()
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(StatusCode::BAD_REQUEST)?;
        if len > max {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
    }
    Ok(())
}

async fn http_challenge(
    State(state): State<Arc<RelayState>>,
    addr: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
) -> Result<Json<ChallengeResponse>, StatusCode> {
    let ip = addr
        .map(|axum::Extension(ConnectInfo(a))| a.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let resp = state.issue_challenge(ip)?;
    Ok(Json(resp))
}

async fn http_register_token(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<RegisterTokenReq>,
) -> Result<StatusCode, StatusCode> {
    let device_pk = state.verify_http_auth(&headers)?;
    let id = mailbox_id(&device_pk);
    let now = unix_now();
    let mut dir = state.directory.lock().expect("directory lock");
    let mbox = state.get_or_create_mailbox(&mut dir, id)?;
    let freed = mbox.sweep_expired(now);
    dir.total_bytes = dir.total_bytes.saturating_sub(freed);

    let mbox = dir.mailboxes.get_mut(&id).expect("mailbox");
    if mbox.tokens.len() >= MAX_TOKENS_PER_MAILBOX && !mbox.tokens.contains_key(&req.token_hash) {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    mbox.tokens.insert(
        req.token_hash,
        RegisteredToken {
            kind: req.kind,
            claims_used: 0,
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn http_revoke_token(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<RevokeTokenReq>,
) -> Result<StatusCode, StatusCode> {
    let device_pk = state.verify_http_auth(&headers)?;
    let id = mailbox_id(&device_pk);
    let mut dir = state.directory.lock().expect("directory lock");
    if let Some(mbox) = dir.mailboxes.get_mut(&id) {
        mbox.tokens.remove(&req.token_hash);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn http_upload_keypackages(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<UploadKeyPackagesReq>,
) -> Result<StatusCode, StatusCode> {
    let device_pk = state.verify_http_auth(&headers)?;
    if req.packages.len() > MAX_KEY_PACKAGES_PER_DEVICE {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    for kp in &req.packages {
        if kp.len() > MAX_KEY_PACKAGE_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
    }
    let id = mailbox_id(&device_pk);
    let mut dir = state.directory.lock().expect("directory lock");
    let mbox = state.get_or_create_mailbox(&mut dir, id)?;
    if mbox.key_packages.len() + req.packages.len() > MAX_KEY_PACKAGES_PER_DEVICE {
        return Err(StatusCode::CONFLICT);
    }
    for kp in req.packages {
        mbox.key_packages.push_back(kp.into_vec());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn http_claim_keypackage(
    State(state): State<Arc<RelayState>>,
    Json(req): Json<ClaimKeyPackageReq>,
) -> Result<Json<ClaimKeyPackageResp>, StatusCode> {
    let now = unix_now();
    let th = token_hash(&req.knock_token);
    let mut dir = state.directory.lock().expect("directory lock");
    let mbox = dir
        .mailboxes
        .get_mut(&req.mailbox_id)
        .ok_or(StatusCode::FORBIDDEN)?;
    let freed = mbox.sweep_expired(now);
    let tok = mbox.tokens.get_mut(&th).ok_or(StatusCode::FORBIDDEN)?;
    let (max_claims, expires_at) = match tok.kind {
        TokenKind::ContactKnock {
            max_claims,
            expires_at,
            ..
        } => (max_claims, expires_at),
        TokenKind::GroupPost { .. } => return Err(StatusCode::FORBIDDEN),
    };
    if now > expires_at || tok.claims_used >= max_claims {
        return Err(StatusCode::FORBIDDEN);
    }
    let kp = mbox.key_packages.pop_front().ok_or(StatusCode::GONE)?;
    tok.claims_used += 1;

    let mut ticket = [0u8; 32];
    OsRng.fill_bytes(&mut ticket);
    let ticket_exp = now.saturating_add(300);
    mbox.welcome_tickets.insert(
        ticket,
        WelcomeTicket {
            expires_at: ticket_exp,
            used_for_frame: None,
        },
    );
    dir.total_bytes = dir.total_bytes.saturating_sub(freed);

    Ok(Json(ClaimKeyPackageResp {
        key_package: kp,
        welcome_ticket: ticket,
        expires_at: ticket_exp,
    }))
}

async fn http_post_frame(
    State(state): State<Arc<RelayState>>,
    Path(id_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<EnqueuedResp>, StatusCode> {
    check_content_length(&headers, MAX_WELCOME_FRAME_BYTES + 4_096)?;
    let mbox_id = from_hex_32(&id_hex).ok_or(StatusCode::BAD_REQUEST)?;
    let req = PostFrameReq::from_bytes(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    let frame_cap = match req.kind {
        FrameKind::Standard => MAX_STD_FRAME_BYTES,
        FrameKind::Welcome => MAX_WELCOME_FRAME_BYTES,
    };
    if req.frame_bytes.len() > frame_cap {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    let now = unix_now();
    let mut dir = state.directory.lock().expect("directory lock");
    let dir_total_bytes = dir.total_bytes;
    let mbox = dir
        .mailboxes
        .get_mut(&mbox_id)
        .ok_or(StatusCode::FORBIDDEN)?;
    let freed = mbox.sweep_expired(now);
    let effective_dir_total = dir_total_bytes.saturating_sub(freed);

    let ticket_key_opt = match req.kind {
        FrameKind::Welcome => {
            let ticket_arr: [u8; 32] = req
                .capability
                .as_slice()
                .try_into()
                .map_err(|_| StatusCode::FORBIDDEN)?;
            let ticket = mbox
                .welcome_tickets
                .get(&ticket_arr)
                .ok_or(StatusCode::FORBIDDEN)?;
            if now > ticket.expires_at {
                return Err(StatusCode::FORBIDDEN);
            }
            if let Some((used_fid, existing_seq)) = ticket.used_for_frame {
                if used_fid == req.frame_id {
                    dir.total_bytes = effective_dir_total;
                    return Ok(Json(EnqueuedResp {
                        seq: existing_seq,
                        boot_id: state.boot_id,
                        deduped: true,
                    }));
                } else {
                    return Err(StatusCode::FORBIDDEN);
                }
            }
            Some(ticket_arr)
        }
        FrameKind::Standard => {
            let th = token_hash(&req.capability);
            let tok = mbox.tokens.get(&th).ok_or(StatusCode::FORBIDDEN)?;
            match tok.kind {
                TokenKind::GroupPost { expires_at, .. } => {
                    if now > expires_at {
                        return Err(StatusCode::FORBIDDEN);
                    }
                }
                TokenKind::ContactKnock { .. } => return Err(StatusCode::FORBIDDEN),
            }
            None
        }
    };

    if let Some(&(existing_seq, _)) = mbox.seen_frame_ids.get(&req.frame_id) {
        dir.total_bytes = effective_dir_total;
        return Ok(Json(EnqueuedResp {
            seq: existing_seq,
            boot_id: state.boot_id,
            deduped: true,
        }));
    }

    let frame_len = req.frame_bytes.len();
    if mbox.frames.len() >= state.config.max_mailbox_frames
        || mbox.frame_bytes_total + frame_len > state.config.max_mailbox_bytes
        || effective_dir_total + frame_len > state.config.max_total_relay_bytes
    {
        dir.total_bytes = effective_dir_total;
        return Err(StatusCode::INSUFFICIENT_STORAGE);
    }

    let seq = mbox.next_seq;
    mbox.next_seq += 1;
    let expires_at = now.saturating_add(state.config.frame_ttl_secs);
    let buffered = BufferedFrame {
        seq,
        frame_id: req.frame_id,
        kind: req.kind,
        frame_bytes: req.frame_bytes,
        expires_at,
    };
    mbox.frames.push_back(buffered.clone());
    mbox.frame_bytes_total += frame_len;
    mbox.seen_frame_ids.insert(req.frame_id, (seq, expires_at));
    mbox.seen_order.push_back(req.frame_id);
    while mbox.seen_frame_ids.len() > MAX_DEDUP_ENTRIES_PER_MAILBOX {
        if let Some(oldest_id) = mbox.seen_order.pop_front() {
            mbox.seen_frame_ids.remove(&oldest_id);
        } else {
            break;
        }
    }

    if let Some(ticket_arr) = ticket_key_opt
        && let Some(ticket) = mbox.welcome_tickets.get_mut(&ticket_arr)
    {
        ticket.used_for_frame = Some((req.frame_id, seq));
    }

    let max_bytes = state.config.max_ws_outbound_bytes;
    mbox.subscribers.retain(|sub| {
        if seq <= sub.min_seq_exclusive {
            return true;
        }
        let prev = sub.queued_bytes.load(Ordering::Relaxed);
        if prev + frame_len > max_bytes {
            let _ = sub.tx.try_send(LiveMsg::SlowConsumer);
            return false;
        }
        match sub.tx.try_send(LiveMsg::Frame(buffered.clone())) {
            Ok(()) => {
                sub.queued_bytes.fetch_add(frame_len, Ordering::Relaxed);
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let _ = sub.tx.try_send(LiveMsg::SlowConsumer);
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    });
    dir.total_bytes = effective_dir_total + frame_len;

    Ok(Json(EnqueuedResp {
        seq,
        boot_id: state.boot_id,
        deduped: false,
    }))
}

async fn http_put_blob(
    State(state): State<Arc<RelayState>>,
    Path(hash_hex): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode, StatusCode> {
    check_content_length(&headers, MAX_SINGLE_BLOB_BYTES)?;
    let device_pk = state.verify_http_auth(&headers)?;
    let blob_hash = from_hex_32(&hash_hex).ok_or(StatusCode::BAD_REQUEST)?;
    let bytes = axum::body::to_bytes(body, MAX_SINGLE_BLOB_BYTES)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;

    let ct = bytes.to_vec();
    let outboard = PostOrderMemOutboard::create(&ct, BAO_BLOCK_SIZE);
    if outboard.root.as_bytes() != &blob_hash {
        return Err(StatusCode::BAD_REQUEST);
    }

    let now = unix_now();
    let mut cache = state.blobs.lock().expect("blobs lock");
    cache.sweep_expired(now);
    let dev_used = cache.per_device_bytes.get(&device_pk).copied().unwrap_or(0);
    if !cache.blobs.contains_key(&blob_hash) {
        if dev_used + ct.len() > state.config.max_per_device_blobs_bytes
            || cache.total_bytes + ct.len() > state.config.max_blobs_bytes
        {
            return Err(StatusCode::INSUFFICIENT_STORAGE);
        }
        *cache.per_device_bytes.entry(device_pk).or_insert(0) += ct.len();
        cache.total_bytes += ct.len();
        cache.blobs.insert(
            blob_hash,
            StoredBlob {
                owner_device_pk: device_pk,
                ciphertext: ct,
                outboard,
                expires_at: now.saturating_add(state.config.blob_ttl_secs),
            },
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct BlobRangeQuery {
    chunk_start: u64,
    chunk_count: u64,
}

async fn http_get_blob_range(
    State(state): State<Arc<RelayState>>,
    Path(hash_hex): Path<String>,
    Query(q): Query<BlobRangeQuery>,
) -> Result<Vec<u8>, StatusCode> {
    let blob_hash = from_hex_32(&hash_hex).ok_or(StatusCode::BAD_REQUEST)?;
    if q.chunk_count == 0 || q.chunk_count > MAX_RANGE_CHUNKS {
        return Err(StatusCode::BAD_REQUEST);
    }

    let now = unix_now();
    let mut cache = state.blobs.lock().expect("blobs lock");
    cache.sweep_expired(now);
    let blob = cache.blobs.get(&blob_hash).ok_or(StatusCode::NOT_FOUND)?;
    let total_chunks = if blob.ciphertext.len() <= CIPHERTEXT_CHUNK_BYTES {
        1
    } else {
        (blob.ciphertext.len() as u64).div_ceil(CIPHERTEXT_CHUNK_BYTES as u64)
    };
    if q.chunk_start >= total_chunks
        || q.chunk_start
            .checked_add(q.chunk_count)
            .is_none_or(|e| e > total_chunks)
    {
        return Err(StatusCode::RANGE_NOT_SATISFIABLE);
    }

    let ranges = ChunkRanges::from(
        ChunkNum(q.chunk_start * BLAKE3_CHUNKS_PER_GROUP)
            ..ChunkNum((q.chunk_start + q.chunk_count) * BLAKE3_CHUNKS_PER_GROUP),
    );
    let mut out = Vec::new();
    encode_ranges_validated(
        blob.ciphertext.as_slice(),
        &blob.outboard,
        &ranges,
        Cursor::new(&mut out),
    )
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(out)
}

async fn ws_upgrade(
    State(state): State<Arc<RelayState>>,
    addr: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    if state.active_ws.load(Ordering::Relaxed) >= MAX_ACTIVE_WS_CONNECTIONS {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let addr = addr
        .map(|axum::Extension(ConnectInfo(a))| a)
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
    ws.max_message_size(MAX_WS_CONTROL_BYTES)
        .on_upgrade(move |socket| handle_ws(state, addr, socket))
}

async fn send_ws_with_deadline(
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    bytes: Vec<u8>,
    deadline: Duration,
) -> Result<(), ()> {
    tokio::time::timeout(deadline, ws_tx.send(Message::Binary(bytes.into())))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

async fn handle_ws(state: Arc<RelayState>, addr: SocketAddr, socket: WebSocket) {
    struct WsGuard(Arc<RelayState>);
    impl Drop for WsGuard {
        fn drop(&mut self) {
            self.0.active_ws.fetch_sub(1, Ordering::Relaxed);
        }
    }
    state.active_ws.fetch_add(1, Ordering::Relaxed);
    let _ws_guard = WsGuard(Arc::clone(&state));

    let handshake_ttl = state.config.ws_handshake_timeout;
    let send_ttl = state.config.ws_send_timeout;

    let (mut ws_tx, mut ws_rx) = socket.split();
    let Ok(chal) = state.issue_challenge(addr.ip().to_string()) else {
        return;
    };
    let chal_msg = WsServerMsg::Challenge {
        nonce: chal.nonce,
        expires_at: chal.expires_at,
        boot_id: state.boot_id,
    };
    let Ok(chal_bytes) = chal_msg.to_bytes() else {
        return;
    };
    if send_ws_with_deadline(&mut ws_tx, chal_bytes, send_ttl)
        .await
        .is_err()
    {
        return;
    }

    let device_pk = match tokio::time::timeout(handshake_ttl, ws_rx.next()).await {
        Ok(Some(Ok(Message::Binary(bytes)))) => {
            let Ok(WsClientMsg::Auth(proof)) = WsClientMsg::from_bytes(&bytes) else {
                let _ = send_ws_err(&mut ws_tx, "InvalidAuth", send_ttl).await;
                return;
            };
            match state.verify_and_consume_auth(&proof) {
                Ok(pk) => pk,
                Err(_) => {
                    let _ = send_ws_err(&mut ws_tx, "Unauthorized", send_ttl).await;
                    return;
                }
            }
        }
        _ => return,
    };

    let mbox_id = mailbox_id(&device_pk);
    let created_ok = {
        let mut dir = state.directory.lock().expect("directory lock");
        state.get_or_create_mailbox(&mut dir, mbox_id).is_ok()
    };
    if !created_ok {
        let _ = send_ws_err(&mut ws_tx, "RelayFull", send_ttl).await;
        return;
    }
    if let Ok(b) = (WsServerMsg::Authenticated {
        mailbox_id: mbox_id,
    })
    .to_bytes()
        && send_ws_with_deadline(&mut ws_tx, b, send_ttl)
            .await
            .is_err()
    {
        return;
    }

    let (since_seq, client_boot_id) = match tokio::time::timeout(handshake_ttl, ws_rx.next()).await
    {
        Ok(Some(Ok(Message::Binary(bytes)))) => match WsClientMsg::from_bytes(&bytes) {
            Ok(WsClientMsg::Subscribe {
                since_seq,
                client_boot_id,
            }) => (since_seq, client_boot_id),
            _ => {
                let _ = send_ws_err(&mut ws_tx, "ExpectedSubscribe", send_ttl).await;
                return;
            }
        },
        _ => return,
    };

    let (live_tx, mut live_rx) = mpsc::channel(state.config.max_ws_outbound_queue);
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let (backlog, header_msg) = {
        let now = unix_now();
        let mut dir = state.directory.lock().expect("directory lock");
        let dir_total = dir.total_bytes;
        let mbox = dir.mailboxes.get_mut(&mbox_id).expect("mailbox");
        let freed = mbox.sweep_expired(now);

        let latest_seq = mbox.next_seq - 1;
        let oldest_seq = mbox
            .frames
            .front()
            .map(|f| f.seq)
            .unwrap_or(mbox.expired_before_seq.max(mbox.next_seq));
        let boot_mismatch = client_boot_id.is_some_and(|b| b != state.boot_id);
        let cursor_expired = boot_mismatch
            || since_seq > latest_seq
            || since_seq.saturating_add(1) < mbox.expired_before_seq
            || since_seq.saturating_add(1) < oldest_seq;

        let effective_since = if cursor_expired {
            oldest_seq.saturating_sub(1)
        } else {
            since_seq
        };
        let backlog: Vec<BufferedFrame> = mbox
            .frames
            .iter()
            .filter(|f| f.seq > effective_since)
            .cloned()
            .collect();

        mbox.subscribers.push(LiveSubscriber {
            tx: live_tx,
            queued_bytes: Arc::clone(&queued_bytes),
            min_seq_exclusive: latest_seq,
        });

        let header = if cursor_expired {
            WsServerMsg::CursorExpired {
                boot_id: state.boot_id,
                oldest_seq,
                latest_seq,
            }
        } else {
            WsServerMsg::Subscribed {
                boot_id: state.boot_id,
                latest_seq,
            }
        };
        dir.total_bytes = dir_total.saturating_sub(freed);
        (backlog, header)
    };

    if let Ok(b) = header_msg.to_bytes()
        && send_ws_with_deadline(&mut ws_tx, b, send_ttl)
            .await
            .is_err()
    {
        return;
    }

    let mut highest_sent_seq = 0u64;

    for frame in backlog {
        let seq = frame.seq;
        let msg = WsServerMsg::Frame {
            seq,
            frame_id: frame.frame_id,
            kind: frame.kind,
            frame_bytes: frame.frame_bytes,
        };
        let Ok(b) = msg.to_bytes() else {
            return;
        };
        if send_ws_with_deadline(&mut ws_tx, b, send_ttl)
            .await
            .is_err()
        {
            return;
        }
        highest_sent_seq = highest_sent_seq.max(seq);
    }

    loop {
        tokio::select! {
            live_opt = live_rx.recv() => {
                match live_opt {
                    Some(LiveMsg::Frame(frame)) => {
                        queued_bytes.fetch_sub(frame.frame_bytes.len(), Ordering::Relaxed);
                        let seq = frame.seq;
                        let msg = WsServerMsg::Frame {
                            seq,
                            frame_id: frame.frame_id,
                            kind: frame.kind,
                            frame_bytes: frame.frame_bytes,
                        };
                        let Ok(b) = msg.to_bytes() else { return; };
                        if send_ws_with_deadline(&mut ws_tx, b, send_ttl).await.is_err() {
                            return;
                        }
                        highest_sent_seq = highest_sent_seq.max(seq);
                    }
                    Some(LiveMsg::SlowConsumer) | None => {
                        let _ = send_ws_err(&mut ws_tx, "SlowConsumer", send_ttl).await;
                        let _ = ws_tx.close().await;
                        return;
                    }
                }
            }
            inbound = ws_rx.next() => {
                match inbound {
                    Some(Ok(Message::Binary(bytes))) => {
                        if let Ok(WsClientMsg::Ack { up_to_seq }) = WsClientMsg::from_bytes(&bytes) {
                            if up_to_seq > highest_sent_seq {
                                if send_ws_err(&mut ws_tx, "AckBeyondSentFrontier", send_ttl).await.is_err() {
                                    return;
                                }
                                continue;
                            }
                            {
                                let mut dir = state.directory.lock().expect("directory lock");
                                let mut freed = 0usize;
                                if let Some(mbox) = dir.mailboxes.get_mut(&mbox_id) {
                                    while let Some(front) = mbox.frames.front() {
                                        if front.seq <= up_to_seq {
                                            let removed = mbox.frames.pop_front().unwrap();
                                            mbox.frame_bytes_total -= removed.frame_bytes.len();
                                            freed += removed.frame_bytes.len();
                                        } else {
                                            break;
                                        }
                                    }
                                }
                                dir.total_bytes = dir.total_bytes.saturating_sub(freed);
                            }
                            if let Ok(b) = (WsServerMsg::Acked { up_to_seq }).to_bytes()
                                && send_ws_with_deadline(&mut ws_tx, b, send_ttl).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => return,
                    _ => {}
                }
            }
        }
    }
}

async fn send_ws_err(
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    code: &str,
    deadline: Duration,
) -> Result<(), ()> {
    let msg = WsServerMsg::Error {
        code: code.to_string(),
    };
    let bytes = msg.to_bytes().map_err(|_| ())?;
    send_ws_with_deadline(ws_tx, bytes, deadline).await
}
