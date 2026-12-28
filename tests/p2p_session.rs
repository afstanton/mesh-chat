use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use mesh_chat::p2p_session::{
    AuthProofVerifier, P2pSessionAction, P2pSessionConfig, P2pSessionEngine, P2pSessionError,
    SyncStatus, VerifiedAuthProof, route_proof_nonce, route_proof_origin,
};
use mesh_chat::p2p_wire::MAX_P2P_WIRE_ROSTER_ENTRIES;
use mesh_chat::{
    ChatDevice, ChatEvent, ChatGroupHandle, ControlMessage, MasterKey, P2pWireMessage,
    PeerRouteInfo, StaticRoster, compute_p2p_delivery_id, select_winning_commit,
};
use rand::{Rng, SeedableRng, rngs::StdRng};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

#[derive(Clone, Copy, Default)]
struct TestProofVerifier;

fn test_proof_msg(
    nonce: &[u8; 32],
    origin: &str,
    device_pk: &[u8; 32],
    expires_at: u64,
) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"test-auth-proof/v1");
    h.update(nonce);
    h.update((origin.len() as u64).to_le_bytes());
    h.update(origin.as_bytes());
    h.update(device_pk);
    h.update(expires_at.to_le_bytes());
    h.finalize().to_vec()
}

fn sign_test_proof(
    key: &SigningKey,
    nonce: [u8; 32],
    origin: &str,
    expires_at_secs: u64,
) -> Vec<u8> {
    let pk = key.verifying_key().to_bytes();
    let msg = test_proof_msg(&nonce, origin, &pk, expires_at_secs);
    let sig = key.sign(&msg).to_bytes();
    let mut out = Vec::with_capacity(32 + 32 + 8 + 64 + origin.len());
    out.extend_from_slice(&pk);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&expires_at_secs.to_le_bytes());
    out.extend_from_slice(&sig);
    out.extend_from_slice(origin.as_bytes());
    out
}

impl AuthProofVerifier for TestProofVerifier {
    fn verify(
        &self,
        auth_proof_cbor: &[u8],
        expected_origin: &str,
        expected_nonce: &[u8; 32],
        now_secs: u64,
    ) -> Result<VerifiedAuthProof, P2pSessionError> {
        if auth_proof_cbor.len() < 136 {
            return Err(P2pSessionError::InvalidAuthProof);
        }
        let device_pk: [u8; 32] = auth_proof_cbor[0..32]
            .try_into()
            .map_err(|_| P2pSessionError::InvalidAuthProof)?;
        let nonce: [u8; 32] = auth_proof_cbor[32..64]
            .try_into()
            .map_err(|_| P2pSessionError::InvalidAuthProof)?;
        let expires_at_secs = u64::from_le_bytes(
            auth_proof_cbor[64..72]
                .try_into()
                .map_err(|_| P2pSessionError::InvalidAuthProof)?,
        );
        let sig_bytes: [u8; 64] = auth_proof_cbor[72..136]
            .try_into()
            .map_err(|_| P2pSessionError::InvalidAuthProof)?;
        let origin = std::str::from_utf8(&auth_proof_cbor[136..])
            .map_err(|_| P2pSessionError::InvalidAuthProof)?;

        if origin != expected_origin || nonce != *expected_nonce || expires_at_secs < now_secs {
            return Err(P2pSessionError::InvalidAuthProof);
        }
        let vk =
            VerifyingKey::from_bytes(&device_pk).map_err(|_| P2pSessionError::InvalidAuthProof)?;
        let msg = test_proof_msg(&nonce, origin, &device_pk, expires_at_secs);
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(&msg, &sig)
            .map_err(|_| P2pSessionError::InvalidAuthProof)?;
        Ok(VerifiedAuthProof {
            device_pk,
            nonce,
            expires_at_secs,
        })
    }
}

fn key_from_byte(b: u8) -> SigningKey {
    SigningKey::from_bytes(&[b; 32])
}

fn open_device(dir: &TempDir, name: &str, key: &SigningKey, issued_seq: u64) -> ChatDevice {
    let db_path = dir.path().join(format!("{name}.redb"));
    let master_key = MasterKey([key.to_bytes()[0]; 32]);
    ChatDevice::open_or_create(db_path, &master_key, None, key, issued_seq).unwrap()
}

fn setup_group(
    dir: &TempDir,
    prefix: &str,
    seed_offset: u8,
    count: usize,
    group_id: &[u8],
) -> (
    Vec<SigningKey>,
    Vec<ChatDevice>,
    Vec<ChatGroupHandle>,
    StaticRoster,
) {
    let keys: Vec<SigningKey> = (0..count)
        .map(|i| key_from_byte(seed_offset + i as u8))
        .collect();
    let mut devs: Vec<ChatDevice> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| open_device(dir, &format!("{prefix}-{i}"), k, 1))
        .collect();
    let roster = StaticRoster::from_members(devs.iter().map(|d| d.persona_pk()));

    let mut handles = Vec::with_capacity(count);
    let mut h0 = ChatGroupHandle::create_group(&devs[0], group_id, false, &roster).unwrap();
    if count > 1 {
        let kps: Vec<Vec<u8>> = devs[1..]
            .iter()
            .map(|d| d.create_key_package().unwrap())
            .collect();
        let kp_refs: Vec<&[u8]> = kps.iter().map(Vec::as_slice).collect();
        let (_, welcome) = h0.add_leaves(&devs[0], &kp_refs, &roster).unwrap();
        handles.push(h0);
        for dev in &mut devs[1..] {
            let h =
                ChatGroupHandle::join_from_welcome(dev, &welcome, Some(group_id), false, &roster)
                    .unwrap();
            handles.push(h);
        }
    } else {
        handles.push(h0);
    }
    (keys, devs, handles, roster)
}

fn collect_chat_texts(handle: &ChatGroupHandle) -> BTreeSet<String> {
    handle
        .history()
        .released_order()
        .iter()
        .filter_map(|id| handle.history().get(id))
        .filter(|s| s.envelope.channel == mesh_chat::Channel::Chat)
        .map(|s| String::from_utf8_lossy(&s.envelope.body).to_string())
        .collect()
}

#[derive(Clone)]
struct AdverseNet {
    rng: StdRng,
    queues: Vec<Vec<(usize, P2pWireMessage)>>,
    partitions: Vec<BTreeSet<usize>>,
    drop_rate: f64,
    dup_rate: f64,
}

impl AdverseNet {
    fn new(seed: u64, n: usize, drop_rate: f64, dup_rate: f64) -> Self {
        Self {
            rng: StdRng::seed_from_u64(seed),
            queues: vec![Vec::new(); n],
            partitions: vec![(0..n).collect()],
            drop_rate,
            dup_rate,
        }
    }

    fn set_partitions(&mut self, partitions: Vec<BTreeSet<usize>>) {
        self.partitions = partitions;
    }

    fn heal(&mut self, n: usize) {
        self.partitions = vec![(0..n).collect()];
        self.drop_rate = 0.0;
        self.dup_rate = 0.0;
    }

    fn can_reach(&self, a: usize, b: usize) -> bool {
        self.partitions
            .iter()
            .any(|p| p.contains(&a) && p.contains(&b))
    }

    fn broadcast(&mut self, from: usize, msg: &P2pWireMessage) {
        for to in 0..self.queues.len() {
            if to == from || !self.can_reach(from, to) {
                continue;
            }
            if self.rng.gen_bool(self.drop_rate) {
                continue;
            }
            self.queues[to].push((from, msg.clone()));
            if self.rng.gen_bool(self.dup_rate) {
                self.queues[to].push((from, msg.clone()));
            }
        }
    }

    fn drain_for(&mut self, peer: usize) -> Vec<(usize, P2pWireMessage)> {
        let mut q = std::mem::take(&mut self.queues[peer]);
        for i in (1..q.len()).rev() {
            let j = self.rng.gen_range(0..=i);
            q.swap(i, j);
        }
        q
    }
}

#[test]
fn auth_handshake_proof_verification_responder_disconnect_reset_and_rate_limit() {
    let verifier = TestProofVerifier;
    let cfg = P2pSessionConfig {
        rate_limit_per_peer: 4,
        rate_limit_window_ms: 10_000,
        challenge_ttl_ms: 5_000,
        ..Default::default()
    };
    let mut engine = P2pSessionEngine::new(cfg);
    let peer = [0x11u8; 32];

    // Unauthenticated GroupFrame is rejected before touching group state.
    let err = engine
        .handle_wire_message::<StaticRoster, _>(
            peer,
            P2pWireMessage::GroupFrame {
                group_id: b"grp".to_vec(),
                wire_frame: vec![1, 2, 3],
            },
            &verifier,
            None,
            None,
            None,
            1_000,
        )
        .unwrap_err();
    assert!(matches!(err, P2pSessionError::UnauthenticatedPeer));

    // Responder: AuthChallenge with missing knock token -> AuthReject.
    let no_tok = engine
        .handle_wire_message::<StaticRoster, _>(
            peer,
            P2pWireMessage::AuthChallenge {
                nonce: [1u8; 32],
                origin: "lan://1".to_string(),
                knock_token: None,
            },
            &verifier,
            None,
            None,
            None,
            1_500,
        )
        .unwrap();
    assert!(matches!(
        no_tok.as_slice(),
        [P2pSessionAction::SendWireMessage {
            message: P2pWireMessage::AuthReject { .. },
            ..
        }]
    ));

    // Responder: AuthChallenge with valid knock token -> RespondAuthChallenge (single-use).
    let tok = [0x77u8; 16];
    engine.issue_knock_token(tok, 100, 1);
    let ok_chal = engine
        .handle_wire_message::<StaticRoster, _>(
            peer,
            P2pWireMessage::AuthChallenge {
                nonce: [1u8; 32],
                origin: "lan://1".to_string(),
                knock_token: Some(tok),
            },
            &verifier,
            None,
            None,
            None,
            2_000,
        )
        .unwrap();
    assert!(matches!(
        ok_chal.as_slice(),
        [P2pSessionAction::RespondAuthChallenge { origin, .. }] if origin == "lan://1"
    ));

    // Replay of the same knock token fails with AuthReject.
    let replay_chal = engine
        .handle_wire_message::<StaticRoster, _>(
            peer,
            P2pWireMessage::AuthChallenge {
                nonce: [2u8; 32],
                origin: "lan://1".to_string(),
                knock_token: Some(tok),
            },
            &verifier,
            None,
            None,
            None,
            2_500,
        )
        .unwrap();
    assert!(matches!(
        replay_chal.as_slice(),
        [P2pSessionAction::SendWireMessage {
            message: P2pWireMessage::AuthReject { .. },
            ..
        }]
    ));

    // 5th message in window hits per-peer rate limit.
    let rate_err = engine
        .handle_wire_message::<StaticRoster, _>(
            peer,
            P2pWireMessage::AuthReject {
                reason: "busy".to_string(),
            },
            &verifier,
            None,
            None,
            None,
            3_000,
        )
        .unwrap_err();
    assert!(matches!(rate_err, P2pSessionError::RateLimited));

    // Initiator: forged AuthResponse proof (wrong nonce/signature) is rejected.
    let peer2_key = key_from_byte(22);
    let peer2 = peer2_key.verifying_key().to_bytes();
    let nonce = [9u8; 32];
    engine
        .begin_auth_challenge(
            peer2,
            nonce,
            "iroh://node".to_string(),
            None,
            Some(peer2),
            20_000,
        )
        .unwrap();
    let forged_err = engine
        .handle_wire_message::<StaticRoster, _>(
            peer2,
            P2pWireMessage::AuthResponse {
                auth_proof_cbor: vec![1, 2, 3],
                key_package_bytes: vec![3, 4],
                contact_card_cbor: None,
            },
            &verifier,
            None,
            None,
            None,
            20_500,
        )
        .unwrap_err();
    assert!(matches!(forged_err, P2pSessionError::InvalidAuthProof));
    assert!(!engine.is_peer_authenticated(&peer2));

    // Valid proof authenticates peer2; disconnect resets auth state.
    engine
        .begin_auth_challenge(
            peer2,
            nonce,
            "iroh://node".to_string(),
            None,
            Some(peer2),
            21_000,
        )
        .unwrap();
    let valid_proof = sign_test_proof(&peer2_key, nonce, "iroh://node", 300);
    let auth_actions = engine
        .handle_wire_message::<StaticRoster, _>(
            peer2,
            P2pWireMessage::AuthResponse {
                auth_proof_cbor: valid_proof,
                key_package_bytes: vec![3, 4],
                contact_card_cbor: Some(vec![5, 6]),
            },
            &verifier,
            None,
            None,
            None,
            22_000,
        )
        .unwrap();
    assert!(matches!(
        auth_actions.as_slice(),
        [P2pSessionAction::PeerAuthenticated { peer_id, device_pk, .. }]
            if *peer_id == peer2 && *device_pk == peer2
    ));
    assert!(engine.is_peer_authenticated(&peer2));

    engine.on_peer_disconnected(peer2);
    assert!(!engine.is_peer_authenticated(&peer2));
}

#[cfg(feature = "transport-protocol")]
#[test]
fn transport_auth_proof_verifier_end_to_end_handshake() {
    use mesh_chat::p2p_session::TransportAuthProofVerifier;

    let dir = TempDir::new().unwrap();
    let alice_key = key_from_byte(33);
    let bob_key = key_from_byte(34);
    let alice_dev = open_device(&dir, "alice-auth", &alice_key, 1);
    let mut bob_dev = open_device(&dir, "bob-auth", &bob_key, 1);

    let mut alice_engine = P2pSessionEngine::default();
    let mut bob_engine = P2pSessionEngine::default();
    let verifier = TransportAuthProofVerifier;

    let alice_peer = alice_dev.device_mls_pk();
    let bob_peer = bob_dev.device_mls_pk();
    let tok = [0x42u8; 16];
    let nonce = [0x88u8; 32];
    bob_engine.issue_knock_token(tok, 500, 1);

    let chal_actions = alice_engine
        .begin_auth_challenge(
            bob_peer,
            nonce,
            "lan://127.0.0.1:4242".to_string(),
            Some(tok),
            Some(bob_peer),
            10_000,
        )
        .unwrap();
    let P2pSessionAction::SendWireMessage { message: chal, .. } = &chal_actions[0] else {
        panic!("expected challenge");
    };

    let resp_actions = bob_engine
        .handle_wire_message::<StaticRoster, _>(
            alice_peer,
            chal.clone(),
            &verifier,
            None,
            Some(&mut bob_dev),
            None,
            10_100,
        )
        .unwrap();
    let P2pSessionAction::SendWireMessage { message: resp, .. } = &resp_actions[0] else {
        panic!("expected AuthResponse");
    };

    let auth_done = alice_engine
        .handle_wire_message::<StaticRoster, _>(
            bob_peer,
            resp.clone(),
            &verifier,
            None,
            None,
            None,
            10_200,
        )
        .unwrap();
    assert!(matches!(
        auth_done.as_slice(),
        [P2pSessionAction::PeerAuthenticated { device_pk, .. }] if *device_pk == bob_peer
    ));
    assert!(alice_engine.is_peer_authenticated(&bob_peer));
    let _ = alice_dev;
}

#[test]
fn p2p_future_epoch_parking_replay_receipt_and_restart_survival() {
    let verifier = TestProofVerifier;
    let dir = TempDir::new().unwrap();
    let group_id = b"p2p-park-grp".to_vec();
    let (_keys, mut devs, mut handles, roster) = setup_group(&dir, "park", 10, 2, &group_id);
    let alice_peer = [0xA1u8; 32];
    let bob_peer = [0xB1u8; 32];

    // Alice advances to epoch 2 via self_update_commit, then sends a message in epoch 2.
    let commit_e2 = handles[0].self_update_commit(&devs[0], &roster).unwrap();
    let (_, msg_e2) = handles[0]
        .send_chat(&devs[0], "hello from epoch 2", Vec::new())
        .unwrap();
    let msg_e2_delivery_id = compute_p2p_delivery_id(&group_id, &msg_e2);

    let mut alice_engine = P2pSessionEngine::default();
    alice_engine
        .mark_peer_authenticated(bob_peer, 1_000)
        .unwrap();
    alice_engine
        .on_peer_connected(bob_peer, &[(group_id.clone(), 2)], 1_000)
        .unwrap();
    alice_engine
        .enqueue_outbound(
            bob_peer,
            group_id.clone(),
            msg_e2_delivery_id,
            P2pWireMessage::GroupFrame {
                group_id: group_id.clone(),
                wire_frame: msg_e2.clone(),
            },
            1_050,
        )
        .unwrap();

    // Bob's session engine receives msg_e2 while still at epoch 1 -> parks & emits FetchCommits.
    let mut bob_engine = P2pSessionEngine::default();
    bob_engine
        .mark_peer_authenticated(alice_peer, 1_000)
        .unwrap();
    let actions = bob_engine
        .handle_wire_message(
            alice_peer,
            P2pWireMessage::GroupFrame {
                group_id: group_id.clone(),
                wire_frame: msg_e2,
            },
            &verifier,
            Some(&mut handles[1]),
            Some(&mut devs[1]),
            Some(&roster),
            1_100,
        )
        .unwrap();
    assert!(actions.iter().any(|a| matches!(
        a,
        P2pSessionAction::SyncStatusChanged {
            status: SyncStatus::CatchingUp {
                current_epoch: 1,
                target_epoch: 2,
                ..
            },
            ..
        }
    )));
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, P2pSessionAction::FetchCommits { from_epoch: 2, .. }))
    );
    assert_eq!(
        handles[1].parked_future_frame_epochs(&devs[1]).unwrap(),
        vec![2]
    );

    // Drop and reopen Bob's device & group handle to verify parked frame survives restart.
    drop(handles);
    let bob_key = key_from_byte(11);
    drop(devs);
    let mut bob_dev = open_device(&dir, "park-1", &bob_key, 1);
    let mut bob_handle = ChatGroupHandle::load_from_storage(&bob_dev, &group_id, false)
        .unwrap()
        .unwrap();
    assert_eq!(
        bob_handle.parked_future_frame_epochs(&bob_dev).unwrap(),
        vec![2]
    );

    // Deliver commit_e2 via on_commits_fetched -> parked msg_e2 replays through receive_p2p_frame
    // and emits both DeliverEvent AND SendDeliveryReceipt!
    let fetch_actions = bob_engine
        .on_commits_fetched(
            alice_peer,
            &group_id,
            2,
            std::slice::from_ref(&commit_e2),
            false,
            &mut bob_handle,
            &mut bob_dev,
            &roster,
            2_000,
        )
        .unwrap();
    assert!(fetch_actions.iter().any(|a| matches!(
        a,
        P2pSessionAction::DeliverEvent { event, .. }
            if matches!(event.as_ref(), ChatEvent::ChatMessageReceived(env)
                if env.body == b"hello from epoch 2")
    )));
    assert!(fetch_actions.iter().any(|a| matches!(
        a,
        P2pSessionAction::SendDeliveryReceipt { delivery_id, .. }
            if *delivery_id == msg_e2_delivery_id
    )));
    assert_eq!(bob_engine.sync_status(&group_id), SyncStatus::CaughtUp);
    assert!(
        bob_handle
            .parked_future_frame_epochs(&bob_dev)
            .unwrap()
            .is_empty()
    );
    assert!(collect_chat_texts(&bob_handle).contains("hello from epoch 2"));

    // Bob's device generates the MLS DeliveryReceipt control frame; Alice's engine processes it
    // and automatically releases Alice's outbox (DeliveryConfirmed).
    let (_, receipt_wire) = bob_handle
        .send_delivery_receipt(&bob_dev, msg_e2_delivery_id)
        .unwrap();
    let mut alice_dev = open_device(&dir, "park-0", &key_from_byte(10), 1);
    let mut alice_handle = ChatGroupHandle::load_from_storage(&alice_dev, &group_id, false)
        .unwrap()
        .unwrap();
    let alice_ack_actions = alice_engine
        .handle_wire_message(
            bob_peer,
            P2pWireMessage::GroupFrame {
                group_id: group_id.clone(),
                wire_frame: receipt_wire,
            },
            &verifier,
            Some(&mut alice_handle),
            Some(&mut alice_dev),
            Some(&roster),
            2_100,
        )
        .unwrap();
    assert!(alice_ack_actions.iter().any(|a| matches!(
        a,
        P2pSessionAction::DeliveryConfirmed { delivery_id, .. }
            if *delivery_id == msg_e2_delivery_id
    )));
    assert!(alice_engine.tick(20_000).is_empty());
}

#[test]
fn fetch_timeout_no_progress_and_exhaustion_status_transitions() {
    let verifier = TestProofVerifier;
    let dir = TempDir::new().unwrap();
    let group_id = b"p2p-retry-grp".to_vec();
    let (_keys, mut devs, mut handles, roster) = setup_group(&dir, "retry", 20, 2, &group_id);
    let alice_peer = [0xB1u8; 32];

    let _commit_e2 = handles[0].self_update_commit(&devs[0], &roster).unwrap();
    let (_, msg_e2) = handles[0]
        .send_chat(&devs[0], "lost commit", Vec::new())
        .unwrap();

    let cfg = P2pSessionConfig {
        max_commit_fetch_retries: 3,
        base_retry_backoff_ms: 500,
        fetch_timeout_ms: 1_000,
        ..Default::default()
    };
    let mut bob_engine = P2pSessionEngine::new(cfg);
    bob_engine.mark_peer_authenticated(alice_peer, 100).unwrap();
    bob_engine
        .on_peer_connected(alice_peer, &[(group_id.clone(), 1)], 100)
        .unwrap();

    // Receive msg_e2 -> CatchingUp with deadline = 200 + 1000 = 1200, attempts = 1.
    bob_engine
        .handle_wire_message(
            alice_peer,
            P2pWireMessage::GroupFrame {
                group_id: group_id.clone(),
                wire_frame: msg_e2.clone(),
            },
            &verifier,
            Some(&mut handles[1]),
            Some(&mut devs[1]),
            Some(&roster),
            200,
        )
        .unwrap();
    assert!(matches!(
        bob_engine.sync_status(&group_id),
        SyncStatus::CatchingUp {
            attempts: 1,
            deadline_ms: 1_200,
            ..
        }
    ));

    // Another parked frame before deadline does NOT spam FetchCommits or reset attempts.
    let (_, msg_e2_b) = handles[0]
        .send_chat(&devs[0], "second parked", Vec::new())
        .unwrap();
    let dup_actions = bob_engine
        .handle_wire_message(
            alice_peer,
            P2pWireMessage::GroupFrame {
                group_id: group_id.clone(),
                wire_frame: msg_e2_b,
            },
            &verifier,
            Some(&mut handles[1]),
            Some(&mut devs[1]),
            Some(&roster),
            300,
        )
        .unwrap();
    assert!(
        !dup_actions
            .iter()
            .any(|a| matches!(a, P2pSessionAction::FetchCommits { .. }))
    );

    // Dropped initial fetch times out at 1200 -> transitions to Incomplete (attempts = 2, retry at 2200).
    let timeout_actions = bob_engine.tick(1_200);
    assert!(timeout_actions.iter().any(|a| matches!(
        a,
        P2pSessionAction::SyncStatusChanged {
            status: SyncStatus::Incomplete {
                attempts: 2,
                next_retry_at_ms: Some(2_200),
                ..
            },
            ..
        }
    )));

    // Retry fires at 2200 (attempts = 3, next_retry_at_ms = None since max_commit_fetch_retries = 3).
    let retry_actions = bob_engine.tick(2_200);
    assert!(
        retry_actions
            .iter()
            .any(|a| matches!(a, P2pSessionAction::FetchCommits { from_epoch: 2, .. }))
    );

    // Non-empty bogus commit that makes NO epoch progress exhausts retries -> Incomplete(None), NOT ConfirmedUnavailable.
    bob_engine
        .on_commits_fetched(
            alice_peer,
            &group_id,
            2,
            &[vec![0xFF, 0x00]],
            false,
            &mut handles[1],
            &mut devs[1],
            &roster,
            2_300,
        )
        .unwrap();
    assert!(matches!(
        bob_engine.sync_status(&group_id),
        SyncStatus::Incomplete {
            current_epoch: 1,
            missing_from_epoch: 2,
            next_retry_at_ms: None,
            ..
        }
    ));

    // Only explicit cache_exhausted == true transitions to ConfirmedUnavailable.
    bob_engine
        .on_commits_fetched(
            alice_peer,
            &group_id,
            2,
            &[],
            true,
            &mut handles[1],
            &mut devs[1],
            &roster,
            2_400,
        )
        .unwrap();
    assert!(matches!(
        bob_engine.sync_status(&group_id),
        SyncStatus::ConfirmedUnavailable {
            current_epoch: 1,
            missing_from_epoch: 2,
            ..
        }
    ));
}

#[test]
fn missing_parent_sync_request_bounded_batch_and_join_epoch_enforced() {
    let verifier = TestProofVerifier;
    let dir = TempDir::new().unwrap();
    let group_id = b"p2p-sync-req".to_vec();
    let (_keys, mut devs, mut handles, roster) = setup_group(&dir, "sync", 30, 3, &group_id);
    let alice_peer = [0xC1u8; 32];
    let bob_peer = [0xC2u8; 32];
    let carol_peer = [0xC3u8; 32];

    // Send 70 missing parents in a chunked >64-parent scenario: send 15 batches of parents via child
    // (MAX_CAUSAL_PARENTS = 16 per envelope, so 5 children with 14 distinct missing parents each = 70 missing).
    let mut missing_ids = Vec::new();
    for i in 0..70 {
        let (env, _) = handles[0]
            .send_chat(&devs[0], &format!("m-{i}"), Vec::new())
            .unwrap();
        missing_ids.push(env.msg_id);
    }

    let mut bob_engine = P2pSessionEngine::default();
    let mut alice_engine = P2pSessionEngine::default();
    alice_engine.mark_peer_authenticated(bob_peer, 100).unwrap();
    bob_engine.mark_peer_authenticated(alice_peer, 100).unwrap();
    bob_engine.mark_peer_authenticated(carol_peer, 100).unwrap();

    for chunk in missing_ids.chunks(14) {
        let mut parents = chunk.to_vec();
        parents.sort_unstable();
        let (_, child) = handles[0]
            .send_chat(&devs[0], "child-batch", parents)
            .unwrap();
        // Must NOT error even when total missing_parents > 64!
        let actions = bob_engine
            .handle_wire_message(
                alice_peer,
                P2pWireMessage::GroupFrame {
                    group_id: group_id.clone(),
                    wire_frame: child,
                },
                &verifier,
                Some(&mut handles[1]),
                Some(&mut devs[1]),
                Some(&roster),
                200,
            )
            .unwrap();
        let sync_reqs: Vec<P2pWireMessage> = actions
            .into_iter()
            .filter_map(|a| match a {
                P2pSessionAction::SendWireMessage {
                    message: m @ P2pWireMessage::GroupFrame { .. },
                    ..
                } => Some(m),
                _ => None,
            })
            .collect();
        assert_eq!(sync_reqs.len(), 1);
    }

    // Verify admitted_device_join_epoch is enforced for late joiner Carol:
    // Alice sends a pre-Carol message at epoch 1, then adds a new device/updates to epoch 2,
    // and Carol joins at epoch 2. Carol's SyncRequest for the epoch-1 message gets pre_join_ids, not ciphertext!
    let (pre_carol_env, _) = handles[0]
        .send_chat(&devs[0], "pre-carol", Vec::new())
        .unwrap();
    let carol2_key = key_from_byte(39);
    let mut carol2_dev = open_device(&dir, "carol2", &carol2_key, 1);
    let carol2_roster = StaticRoster::from_members([
        devs[0].persona_pk(),
        devs[1].persona_pk(),
        devs[2].persona_pk(),
        carol2_dev.persona_pk(),
    ]);
    let kp_c2 = carol2_dev.create_key_package().unwrap();
    let (add_commit, welcome_c2) = handles[0]
        .add_leaves(&devs[0], &[kp_c2.as_slice()], &carol2_roster)
        .unwrap();
    handles[1]
        .receive_p2p_frame(&mut devs[1], &add_commit, &carol2_roster, false)
        .unwrap();
    let mut h_c2 = ChatGroupHandle::join_from_welcome(
        &carol2_dev,
        &welcome_c2,
        Some(&group_id),
        false,
        &carol2_roster,
    )
    .unwrap();
    let req_wire = h_c2
        .send_sync_request(&carol2_dev, &[pre_carol_env.msg_id])
        .unwrap();
    let c2_peer = [0xC9u8; 32];
    alice_engine.mark_peer_authenticated(c2_peer, 300).unwrap();
    let reply_actions = alice_engine
        .handle_wire_message(
            c2_peer,
            P2pWireMessage::GroupFrame {
                group_id: group_id.clone(),
                wire_frame: req_wire,
            },
            &verifier,
            Some(&mut handles[0]),
            Some(&mut devs[0]),
            Some(&carol2_roster),
            400,
        )
        .unwrap();
    // Should emit ONLY the SyncResponse control frame (no ciphertext for pre-join epoch 1!).
    let sent_frames: Vec<_> = reply_actions
        .iter()
        .filter(|a| matches!(a, P2pSessionAction::SendWireMessage { .. }))
        .collect();
    assert_eq!(sent_frames.len(), 1);
    if let P2pSessionAction::SendWireMessage {
        message: P2pWireMessage::GroupFrame { wire_frame, .. },
        ..
    } = sent_frames[0]
    {
        let outcome = h_c2
            .receive_p2p_frame(&mut carol2_dev, wire_frame, &carol2_roster, false)
            .unwrap();
        let mesh_chat::P2pReceiveOutcome::Processed { event, .. } = outcome else {
            panic!("expected processed");
        };
        let ChatEvent::ControlReceived(env) = *event else {
            panic!("expected ControlReceived");
        };
        let ctrl = ControlMessage::decode(&env.body).unwrap();
        assert!(matches!(
            ctrl,
            ControlMessage::SyncResponse { pre_join_ids, .. } if pre_join_ids == vec![pre_carol_env.msg_id]
        ));
    }
}

#[test]
fn outbox_flush_on_connect_retry_on_tick_and_receipt_ack() {
    let cfg = P2pSessionConfig {
        outbox_retry_ms: 1_000,
        ..Default::default()
    };
    let mut engine = P2pSessionEngine::new(cfg);
    let peer = [0xD1u8; 32];
    let group_id = b"outbox-grp".to_vec();
    let delivery_id = [0x55u8; 32];
    let msg = P2pWireMessage::GroupFrame {
        group_id: group_id.clone(),
        wire_frame: vec![1, 2, 3],
    };

    // Queued while disconnected -> emits nothing until peer connects.
    let queued = engine
        .enqueue_outbound(peer, group_id.clone(), delivery_id, msg, 100)
        .unwrap();
    assert!(queued.is_empty());

    // On connect -> flushes outbox + emits FetchCommits for known group.
    let on_conn = engine
        .on_peer_connected(peer, &[(group_id.clone(), 3)], 200)
        .unwrap();
    assert!(on_conn.iter().any(|a| matches!(
        a,
        P2pSessionAction::SendWireMessage { peer_id, .. } if *peer_id == peer
    )));
    assert!(
        on_conn
            .iter()
            .any(|a| matches!(a, P2pSessionAction::FetchCommits { from_epoch: 4, .. }))
    );

    // Before retry interval -> tick emits nothing; at 200 + 1000 -> retries.
    assert!(engine.tick(1_199).is_empty());
    let retried = engine.tick(1_200);
    assert_eq!(retried.len(), 1);

    // Receipt removes entry from outbox and emits DeliveryConfirmed.
    let ack = engine.on_delivery_receipt(peer, &group_id, delivery_id);
    assert_eq!(
        ack,
        vec![P2pSessionAction::DeliveryConfirmed {
            peer_id: peer,
            group_id,
            delivery_id,
        }]
    );
    assert!(engine.tick(10_000).is_empty());
}

#[test]
fn device_route_proof_verification_group_mismatch_and_blob_backfill_dispatch() {
    let verifier = TestProofVerifier;
    let dir = TempDir::new().unwrap();
    let group_id = b"route-grp".to_vec();
    let (keys, mut devs, mut handles, roster) = setup_group(&dir, "route", 70, 2, &group_id);

    let cfg = P2pSessionConfig {
        route_ttl_ms: 5_000,
        ..Default::default()
    };
    let mut engine = P2pSessionEngine::new(cfg);
    let peer = devs[1].device_mls_pk();
    engine.mark_peer_authenticated(peer, 100).unwrap();

    // Poisoned DeviceRoute (bad proof) is rejected.
    let bad_route = engine
        .handle_wire_message(
            peer,
            P2pWireMessage::DeviceRoute {
                group_id: group_id.clone(),
                peer_id: peer,
                addr: "iroh://attacker".to_string(),
                auth_proof_cbor: vec![1, 2, 3],
            },
            &verifier,
            Some(&mut handles[0]),
            Some(&mut devs[0]),
            Some(&roster),
            1_000,
        )
        .unwrap_err();
    assert!(matches!(bad_route, P2pSessionError::InvalidAuthProof));

    // Signed by a non-member key -> UntrustedRoute.
    let outsider = key_from_byte(99);
    let outsider_origin = route_proof_origin(&group_id, &peer);
    let outsider_nonce = route_proof_nonce(&group_id, &peer, "iroh://outsider");
    let outsider_proof = sign_test_proof(&outsider, outsider_nonce, &outsider_origin, 300);
    let untrusted = engine
        .handle_wire_message(
            peer,
            P2pWireMessage::DeviceRoute {
                group_id: group_id.clone(),
                peer_id: peer,
                addr: "iroh://outsider".to_string(),
                auth_proof_cbor: outsider_proof,
            },
            &verifier,
            Some(&mut handles[0]),
            Some(&mut devs[0]),
            Some(&roster),
            1_000,
        )
        .unwrap_err();
    assert!(matches!(untrusted, P2pSessionError::UntrustedRoute));

    // GroupIdMismatch on mismatched group_id.
    let mismatch = engine
        .handle_wire_message(
            peer,
            P2pWireMessage::GroupFrame {
                group_id: b"wrong-grp".to_vec(),
                wire_frame: vec![1, 2, 3],
            },
            &verifier,
            Some(&mut handles[0]),
            Some(&mut devs[0]),
            Some(&roster),
            1_000,
        )
        .unwrap_err();
    assert!(matches!(mismatch, P2pSessionError::GroupIdMismatch));

    // Valid active-leaf DeviceRoute succeeds.
    struct ActiveLeafMockVerifier([u8; 32]);
    impl AuthProofVerifier for ActiveLeafMockVerifier {
        fn verify(
            &self,
            auth_proof_cbor: &[u8],
            expected_origin: &str,
            expected_nonce: &[u8; 32],
            now_secs: u64,
        ) -> Result<VerifiedAuthProof, P2pSessionError> {
            let mut v = TestProofVerifier.verify(
                auth_proof_cbor,
                expected_origin,
                expected_nonce,
                now_secs,
            )?;
            v.device_pk = self.0;
            Ok(v)
        }
    }
    let leaf_pk = devs[1].device_mls_pk();
    let origin = route_proof_origin(&group_id, &leaf_pk);
    let nonce = route_proof_nonce(&group_id, &leaf_pk, "iroh://peer-e1");
    let valid_proof = sign_test_proof(&keys[1], nonce, &origin, 300);
    let leaf_verifier = ActiveLeafMockVerifier(leaf_pk);
    let route_actions = engine
        .handle_wire_message(
            peer,
            P2pWireMessage::DeviceRoute {
                group_id: group_id.clone(),
                peer_id: leaf_pk,
                addr: "iroh://peer-e1".to_string(),
                auth_proof_cbor: valid_proof,
            },
            &leaf_verifier,
            Some(&mut handles[0]),
            Some(&mut devs[0]),
            Some(&roster),
            1_000,
        )
        .unwrap();
    assert!(matches!(
        route_actions.as_slice(),
        [P2pSessionAction::RouteLearned { addr, .. }] if addr == "iroh://peer-e1"
    ));
    assert_eq!(
        engine.routes_for_group(&group_id),
        vec![PeerRouteInfo {
            peer_id: leaf_pk,
            addr: "iroh://peer-e1".to_string(),
        }]
    );
    const { assert!(MAX_P2P_WIRE_ROSTER_ENTRIES >= 16) };

    // BlobRange and Backfill dispatch.
    let blob_act = engine
        .handle_wire_message::<StaticRoster, _>(
            peer,
            P2pWireMessage::BlobRangeRequest {
                request_id: 1,
                group_id: group_id.clone(),
                blob_hash: [0x44u8; 32],
                start_chunk: 0,
                chunk_count: 2,
            },
            &verifier,
            None,
            None,
            None,
            1_100,
        )
        .unwrap();
    assert!(matches!(
        blob_act.as_slice(),
        [P2pSessionAction::HandleBlobRange { .. }]
    ));

    let backfill_act = engine
        .handle_wire_message::<StaticRoster, _>(
            peer,
            P2pWireMessage::BackfillComplete {
                group_id: group_id.clone(),
                blob_hash: [0x44u8; 32],
            },
            &verifier,
            None,
            None,
            None,
            1_200,
        )
        .unwrap();
    assert!(matches!(
        backfill_act.as_slice(),
        [P2pSessionAction::HandleBackfill { .. }]
    ));

    // Tick past route_ttl_ms (1_000 + 5_000) prunes the learned route.
    engine.tick(6_000);
    assert!(engine.routes_for_group(&group_id).is_empty());
}

#[test]
fn adverse_net_multi_epoch_partition_with_concurrent_commits() {
    let verifier = TestProofVerifier;
    let dir = TempDir::new().unwrap();
    let group_id = b"adv-partition".to_vec();
    let (_keys, mut devs, mut handles, roster) = setup_group(&dir, "part", 40, 3, &group_id);

    let peer_ids = [[0x01u8; 32], [0x02u8; 32], [0x03u8; 32]];
    let mut engines: Vec<P2pSessionEngine> = (0..3)
        .map(|i| {
            let mut e = P2pSessionEngine::new(P2pSessionConfig {
                rate_limit_per_peer: 512,
                ..Default::default()
            });
            for (j, pid) in peer_ids.iter().enumerate() {
                if i != j {
                    e.mark_peer_authenticated(*pid, 100).unwrap();
                }
            }
            e
        })
        .collect();

    let mut net = AdverseNet::new(7, 3, 0.20, 0.25);
    net.set_partitions(vec![BTreeSet::from([0, 1]), BTreeSet::from([2])]);

    let c2 = handles[0].self_update_commit(&devs[0], &roster).unwrap();
    net.broadcast(
        0,
        &P2pWireMessage::GroupFrame {
            group_id: group_id.clone(),
            wire_frame: c2.clone(),
        },
    );
    let (_, m_a1) = handles[0].send_chat(&devs[0], "p1-a1", Vec::new()).unwrap();
    net.broadcast(
        0,
        &P2pWireMessage::GroupFrame {
            group_id: group_id.clone(),
            wire_frame: m_a1,
        },
    );

    for (from, msg) in net.drain_for(1) {
        let _ = engines[1].handle_wire_message(
            peer_ids[from],
            msg,
            &verifier,
            Some(&mut handles[1]),
            Some(&mut devs[1]),
            Some(&roster),
            500,
        );
    }
    if handles[1].epoch() < 2 {
        engines[1]
            .on_commits_fetched(
                peer_ids[0],
                &group_id,
                2,
                std::slice::from_ref(&c2),
                false,
                &mut handles[1],
                &mut devs[1],
                &roster,
                550,
            )
            .unwrap();
    }
    let c3 = handles[1].self_update_commit(&devs[1], &roster).unwrap();
    let (_, m_b2) = handles[1].send_chat(&devs[1], "p1-b2", Vec::new()).unwrap();

    let (_, m_c1) = handles[2].send_chat(&devs[2], "p2-c1", Vec::new()).unwrap();

    net.heal(3);
    let actions = engines[2]
        .handle_wire_message(
            peer_ids[1],
            P2pWireMessage::GroupFrame {
                group_id: group_id.clone(),
                wire_frame: m_b2.clone(),
            },
            &verifier,
            Some(&mut handles[2]),
            Some(&mut devs[2]),
            Some(&roster),
            1_000,
        )
        .unwrap();
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, P2pSessionAction::FetchCommits { from_epoch: 2, .. }))
    );

    engines[2]
        .on_commits_fetched(
            peer_ids[1],
            &group_id,
            2,
            &[c2, c3.clone()],
            false,
            &mut handles[2],
            &mut devs[2],
            &roster,
            1_100,
        )
        .unwrap();
    engines[0]
        .on_commits_fetched(
            peer_ids[1],
            &group_id,
            3,
            &[c3],
            false,
            &mut handles[0],
            &mut devs[0],
            &roster,
            1_150,
        )
        .unwrap();

    for (to, frame) in [(0, m_b2), (1, m_c1.clone()), (0, m_c1)] {
        let _ = engines[to].handle_wire_message(
            peer_ids[(to + 1) % 3],
            P2pWireMessage::GroupFrame {
                group_id: group_id.clone(),
                wire_frame: frame,
            },
            &verifier,
            Some(&mut handles[to]),
            Some(&mut devs[to]),
            Some(&roster),
            1_200,
        );
    }
    let (_, m_a1_again) = handles[0]
        .send_chat(&devs[0], "p1-a1-postheal", Vec::new())
        .unwrap();
    for to in [1, 2] {
        engines[to]
            .handle_wire_message(
                peer_ids[0],
                P2pWireMessage::GroupFrame {
                    group_id: group_id.clone(),
                    wire_frame: m_a1_again.clone(),
                },
                &verifier,
                Some(&mut handles[to]),
                Some(&mut devs[to]),
                Some(&roster),
                1_300,
            )
            .unwrap();
    }

    assert_eq!(handles[0].epoch(), 3);
    assert_eq!(handles[1].epoch(), 3);
    assert_eq!(handles[2].epoch(), 3);
    assert_eq!(engines[2].sync_status(&group_id), SyncStatus::CaughtUp);
    for h in &handles {
        let texts = collect_chat_texts(h);
        assert!(texts.contains("p1-b2"));
        assert!(texts.contains("p1-a1-postheal"));
    }
}

#[test]
fn adverse_net_concurrent_multi_device_per_persona_commits() {
    let verifier = TestProofVerifier;
    let dir = TempDir::new().unwrap();
    let group_id = b"adv-multidev".to_vec();

    let alice_key = key_from_byte(50);
    let bob_key = key_from_byte(51);
    let alice_d1 = open_device(&dir, "alice-d1", &alice_key, 1);
    let alice_d2 = open_device(&dir, "alice-d2", &alice_key, 2);
    let bob_d1 = open_device(&dir, "bob-d1", &bob_key, 1);

    let roster = StaticRoster::from_members([alice_d1.persona_pk(), bob_d1.persona_pk()]);

    let mut h_a1 = ChatGroupHandle::create_group(&alice_d1, &group_id, false, &roster).unwrap();
    let kp_a2 = alice_d2.create_key_package().unwrap();
    let kp_b1 = bob_d1.create_key_package().unwrap();
    let (_, welcome) = h_a1
        .add_leaves(&alice_d1, &[&kp_a2, &kp_b1], &roster)
        .unwrap();
    let h_a2 =
        ChatGroupHandle::join_from_welcome(&alice_d2, &welcome, Some(&group_id), false, &roster)
            .unwrap();
    let h_b1 =
        ChatGroupHandle::join_from_welcome(&bob_d1, &welcome, Some(&group_id), false, &roster)
            .unwrap();

    let mut net = AdverseNet::new(99, 3, 0.25, 0.30);
    let peer_ids = [[0xA1u8; 32], [0xA2u8; 32], [0xB1u8; 32]];
    let mut engines: Vec<P2pSessionEngine> = (0..3)
        .map(|i| {
            let mut e = P2pSessionEngine::new(P2pSessionConfig {
                rate_limit_per_peer: 512,
                ..Default::default()
            });
            for (j, pid) in peer_ids.iter().enumerate() {
                if i != j {
                    e.mark_peer_authenticated(*pid, 100).unwrap();
                }
            }
            e
        })
        .collect();

    let commit_a1 = h_a1.self_update_commit(&alice_d1, &roster).unwrap();
    let (_, msg_a1) = h_a1.send_chat(&alice_d1, "from-a1-e2", Vec::new()).unwrap();
    net.broadcast(
        0,
        &P2pWireMessage::GroupFrame {
            group_id: group_id.clone(),
            wire_frame: msg_a1.clone(),
        },
    );
    net.heal(3);
    net.broadcast(
        0,
        &P2pWireMessage::GroupFrame {
            group_id: group_id.clone(),
            wire_frame: msg_a1,
        },
    );

    let mut devs = [alice_d1, alice_d2, bob_d1];
    let mut handles = [h_a1, h_a2, h_b1];
    for idx in [1usize, 2usize] {
        for (from, msg) in net.drain_for(idx) {
            let _ = engines[idx].handle_wire_message(
                peer_ids[from],
                msg,
                &verifier,
                Some(&mut handles[idx]),
                Some(&mut devs[idx]),
                Some(&roster),
                500,
            );
        }
        engines[idx]
            .on_commits_fetched(
                peer_ids[0],
                &group_id,
                2,
                std::slice::from_ref(&commit_a1),
                false,
                &mut handles[idx],
                &mut devs[idx],
                &roster,
                600,
            )
            .unwrap();
    }

    let commit_a2 = handles[1].self_update_commit(&devs[1], &roster).unwrap();
    let (_, msg_a2) = handles[1]
        .send_chat(&devs[1], "from-a2-e3", Vec::new())
        .unwrap();
    for idx in [0usize, 2usize] {
        for frame in [commit_a2.clone(), msg_a2.clone()] {
            engines[idx]
                .handle_wire_message(
                    peer_ids[1],
                    P2pWireMessage::GroupFrame {
                        group_id: group_id.clone(),
                        wire_frame: frame,
                    },
                    &verifier,
                    Some(&mut handles[idx]),
                    Some(&mut devs[idx]),
                    Some(&roster),
                    700,
                )
                .unwrap();
        }
    }

    for (idx, h) in handles.iter().enumerate() {
        assert_eq!(h.epoch(), 3);
        assert_eq!(engines[idx].sync_status(&group_id), SyncStatus::CaughtUp);
        let texts = collect_chat_texts(h);
        assert!(texts.contains("from-a1-e2"));
        assert!(texts.contains("from-a2-e3"));
    }
}

#[test]
fn adverse_net_carrier_replay_combined_with_fork_recovery() {
    let verifier = TestProofVerifier;
    let dir = TempDir::new().unwrap();
    let group_id = b"adv-fork-carrier".to_vec();
    let (_keys, mut devs, mut handles, roster) = setup_group(&dir, "fork", 60, 3, &group_id);

    let (_, pre_msg) = handles[0]
        .send_chat(&devs[0], "pre-fork", Vec::new())
        .unwrap();
    for idx in [1usize, 2usize] {
        handles[idx]
            .receive_p2p_frame(&mut devs[idx], &pre_msg, &roster, false)
            .unwrap();
    }

    let c0 = handles[0].self_update_commit(&devs[0], &roster).unwrap();
    let c1 = handles[1].self_update_commit(&devs[1], &roster).unwrap();

    handles[2]
        .receive_p2p_frame(&mut devs[2], &c0, &roster, false)
        .unwrap();

    let fork_choice = select_winning_commit(&c0, &c1).unwrap();
    let (winner_idx, winner_commit, loser_indices): (usize, Vec<u8>, Vec<usize>) = match fork_choice
    {
        mesh_chat::CommitChoice::First => (0, c0.clone(), vec![1]),
        mesh_chat::CommitChoice::Second => (1, c1.clone(), vec![0, 2]),
    };

    for &loser in &loser_indices {
        handles[loser]
            .recover_from_fork(&mut devs[loser], &winner_commit, &roster)
            .unwrap();
    }

    let peer_ids = [[0xF1u8; 32], [0xF2u8; 32], [0xF3u8; 32]];
    let mut engines: Vec<P2pSessionEngine> = (0..3)
        .map(|i| {
            let mut e = P2pSessionEngine::default();
            for (j, pid) in peer_ids.iter().enumerate() {
                if i != j {
                    e.mark_peer_authenticated(*pid, 100).unwrap();
                }
            }
            e
        })
        .collect();

    let c_next = handles[winner_idx]
        .self_update_commit(&devs[winner_idx], &roster)
        .unwrap();
    let (_, post_msg) = handles[winner_idx]
        .send_chat(&devs[winner_idx], "post-fork-converged", Vec::new())
        .unwrap();

    for idx in 0..3 {
        if idx == winner_idx {
            continue;
        }
        engines[idx]
            .handle_wire_message(
                peer_ids[winner_idx],
                P2pWireMessage::GroupFrame {
                    group_id: group_id.clone(),
                    wire_frame: post_msg.clone(),
                },
                &verifier,
                Some(&mut handles[idx]),
                Some(&mut devs[idx]),
                Some(&roster),
                1_000,
            )
            .unwrap();
        engines[idx]
            .on_commits_fetched(
                peer_ids[winner_idx],
                &group_id,
                3,
                std::slice::from_ref(&c_next),
                false,
                &mut handles[idx],
                &mut devs[idx],
                &roster,
                1_100,
            )
            .unwrap();
    }

    for (idx, h) in handles.iter().enumerate() {
        assert_eq!(h.epoch(), 3);
        assert_eq!(engines[idx].sync_status(&group_id), SyncStatus::CaughtUp);
        let texts = collect_chat_texts(h);
        assert!(texts.contains("pre-fork"));
        assert!(texts.contains("post-fork-converged"));
    }
}
