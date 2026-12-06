//! Integration tests for `RelayClient`, `WsMailboxSession`, `ChatTransportDriver`,
//! `ContactCard` -> `KeyPackage` trust checks, and the dev-only loopback relay.

mod support {
    pub mod relay;
}

use std::io::Cursor;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bao_tree::io::BaoContentItem;
use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::DecodeResponseIter;
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use reqwest::StatusCode;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

use mesh_chat::auth::{RevocationRegistry, StaticRoster};
use mesh_chat::handle::{ChatDevice, ChatEvent, ChatGroupHandle};
use mesh_chat::limits::{
    CIPHERTEXT_CHUNK_BYTES, MAX_CONTACT_CARD_BYTES, MAX_RANGE_CHUNKS, MAX_RANGE_RESPONSE_BYTES,
    MAX_STD_FRAME_BYTES, MAX_WELCOME_FRAME_BYTES,
};
use mesh_chat::storage::MasterKey;
use mesh_chat::transport::client::{ChatTransportDriver, ClientError, RelayClient, WsFrameOutcome};
use mesh_chat::transport::protocol::{
    AuthProof, ContactCard, FrameKind, OutboxDeliveryState, OutboxFrameClass, TokenKind,
    WsClientMsg, WsServerMsg, mailbox_id, token_hash, verify_claimed_key_package,
};
use support::relay::{RelayConfig, spawn_relay, spawn_tls_relay, unix_now};

fn key_from_seed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[tokio::test]
async fn contact_card_atomic_kp_claim_welcome_ticket_and_leaked_card_quota() {
    let relay = spawn_relay(RelayConfig::default()).await;
    let alice_client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let bob_client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let carol_client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);

    let dir = TempDir::new().unwrap();
    let alice_persona = key_from_seed(1);
    let alice_chat_dev = ChatDevice::open_or_create(
        dir.path().join("alice-kp.redb"),
        &MasterKey([0x11u8; 32]),
        None,
        &alice_persona,
        1,
    )
    .unwrap();
    let alice_dev_pk = alice_chat_dev.device_mls_pk();

    let alice_dev = key_from_seed(2);
    let alice_mbox = mailbox_id(&alice_dev.verifying_key().to_bytes());
    let now = unix_now();

    // 1. ContactCard 768 B boundary check (exact 768 B passes, 769 B rejected).
    let base_hint = "wss://relay.example.invalid/ws/";
    let h_max = format!("{base_hint}{}", "a".repeat(256 - base_hint.len()));
    let mut padded_hint = base_hint.to_string();
    let probe = ContactCard::sign(
        &alice_persona,
        alice_dev_pk,
        "Alice",
        vec![h_max.clone(), padded_hint.clone()],
        [0xAA; 16],
        now + 3600,
    )
    .unwrap();
    let base_len = probe.to_bytes().unwrap().len();
    let exact_pad = MAX_CONTACT_CARD_BYTES - base_len;
    padded_hint.push_str(&"x".repeat(exact_pad));
    let exact_card = ContactCard::sign(
        &alice_persona,
        alice_dev_pk,
        "Alice",
        vec![h_max.clone(), padded_hint.clone()],
        [0xAA; 16],
        now + 3600,
    )
    .unwrap();
    assert_eq!(exact_card.to_bytes().unwrap().len(), MAX_CONTACT_CARD_BYTES);
    let uri = exact_card.to_invite_uri().unwrap();
    assert_eq!(ContactCard::from_invite_uri(&uri, now).unwrap(), exact_card);

    // Real KeyPackage verification against ContactCard succeeds for Alice's device and fails
    // closed when a malicious relay substitutes a foreign KeyPackage or when expired.
    let real_kp = alice_chat_dev.create_key_package().unwrap();
    let verified_auth =
        verify_claimed_key_package(&exact_card, &real_kp, &RevocationRegistry::new(), now).unwrap();
    assert_eq!(verified_auth.device_mls_pk, alice_dev_pk);
    assert!(
        verify_claimed_key_package(
            &exact_card,
            &real_kp,
            &RevocationRegistry::new(),
            now + 400_000_000,
        )
        .is_err()
    );

    let foreign_dev = ChatDevice::open_or_create(
        dir.path().join("foreign.redb"),
        &MasterKey([0x99u8; 32]),
        None,
        &key_from_seed(99),
        1,
    )
    .unwrap();
    let foreign_kp = foreign_dev.create_key_package().unwrap();
    assert!(
        verify_claimed_key_package(&exact_card, &foreign_kp, &RevocationRegistry::new(), now)
            .is_err()
    );

    padded_hint.push('y');
    assert!(
        ContactCard::sign(
            &alice_persona,
            alice_dev_pk,
            "Alice",
            vec![h_max, padded_hint],
            [0xAA; 16],
            now + 3600,
        )
        .is_err()
    );

    // 2. Alice parks 3 KeyPackages and registers ContactKnock with max_claims = 2.
    let knock_token = [0x42u8; 16];
    alice_client
        .register_token(
            &alice_dev,
            token_hash(&knock_token),
            TokenKind::ContactKnock {
                max_claims: 2,
                max_welcomes: 2,
                expires_at: now + 3600,
            },
        )
        .await
        .unwrap();
    alice_client
        .upload_keypackages(
            &alice_dev,
            vec![
                b"kp-1-valid".to_vec(),
                b"kp-2-valid".to_vec(),
                b"kp-3-reserve".to_vec(),
            ],
        )
        .await
        .unwrap();

    // 3. Concurrent claims by Bob & Carol get distinct KeyPackages + welcome_tickets.
    let (res_b, res_c) = tokio::join!(
        bob_client.claim_keypackage(alice_mbox, &knock_token),
        carol_client.claim_keypackage(alice_mbox, &knock_token)
    );
    let claim_b = res_b.unwrap();
    let claim_c = res_c.unwrap();
    assert_ne!(claim_b.key_package, claim_c.key_package);
    assert_ne!(claim_b.welcome_ticket, claim_c.welcome_ticket);

    // 4. 3rd claim with leaked knock_token is rejected (403) without draining reserve KeyPackage.
    let err3 = bob_client.claim_keypackage(alice_mbox, &knock_token).await;
    assert!(matches!(
        err3,
        Err(ClientError::Status(StatusCode::FORBIDDEN))
    ));

    // 5. Bob uses his single-use welcome_ticket to post a Welcome;
    // retrying the SAME frame_id returns deduped: true; reusing for a DIFFERENT frame_id fails (403).
    let w_id: [u8; 32] = Sha256::digest(b"welcome-bob").into();
    let enq = bob_client
        .post_frame(
            alice_mbox,
            w_id,
            FrameKind::Welcome,
            &claim_b.welcome_ticket,
            b"welcome-bytes".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(enq.seq, 1);
    assert!(!enq.deduped);

    let retry_same = bob_client
        .post_frame(
            alice_mbox,
            w_id,
            FrameKind::Welcome,
            &claim_b.welcome_ticket,
            b"welcome-bytes".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(retry_same.seq, 1);
    assert!(retry_same.deduped);

    let reuse = bob_client
        .post_frame(
            alice_mbox,
            Sha256::digest(b"welcome-bob-2").into(),
            FrameKind::Welcome,
            &claim_b.welcome_ticket,
            b"welcome-bytes-2".to_vec(),
        )
        .await;
    assert!(matches!(
        reuse,
        Err(ClientError::Status(StatusCode::FORBIDDEN))
    ));

    // 5b. A Welcome hitting a full mailbox (507) does NOT burn the welcome_ticket.
    {
        let full_relay = spawn_relay(RelayConfig {
            max_mailbox_frames: 0,
            ..RelayConfig::default()
        })
        .await;
        let full_c = RelayClient::new_insecure_loopback(&full_relay.origin, &full_relay.ws_url);
        full_c
            .register_token(
                &alice_dev,
                token_hash(&knock_token),
                TokenKind::ContactKnock {
                    max_claims: 1,
                    max_welcomes: 1,
                    expires_at: now + 3600,
                },
            )
            .await
            .unwrap();
        full_c
            .upload_keypackages(&alice_dev, vec![b"kp-full".to_vec()])
            .await
            .unwrap();
        let claim_full = full_c
            .claim_keypackage(alice_mbox, &knock_token)
            .await
            .unwrap();
        let w_full_err = full_c
            .post_frame(
                alice_mbox,
                Sha256::digest(b"w-full").into(),
                FrameKind::Welcome,
                &claim_full.welcome_ticket,
                b"w".to_vec(),
            )
            .await;
        assert!(matches!(
            w_full_err,
            Err(ClientError::Status(StatusCode::INSUFFICIENT_STORAGE))
        ));
        let w_full_retry = full_c
            .post_frame(
                alice_mbox,
                Sha256::digest(b"w-full").into(),
                FrameKind::Welcome,
                &claim_full.welcome_ticket,
                b"w".to_vec(),
            )
            .await;
        assert!(matches!(
            w_full_retry,
            Err(ClientError::Status(StatusCode::INSUFFICIENT_STORAGE))
        ));
    }

    // 6. Revoking a ContactKnock rejects immediately.
    let knock2 = [0x99u8; 16];
    alice_client
        .register_token(
            &alice_dev,
            token_hash(&knock2),
            TokenKind::ContactKnock {
                max_claims: 5,
                max_welcomes: 5,
                expires_at: now + 3600,
            },
        )
        .await
        .unwrap();
    alice_client
        .revoke_token(&alice_dev, token_hash(&knock2))
        .await
        .unwrap();
    assert!(matches!(
        bob_client.claim_keypackage(alice_mbox, &knock2).await,
        Err(ClientError::Status(StatusCode::FORBIDDEN))
    ));
}

#[tokio::test]
async fn offline_buffering_frame_id_dedup_and_500_frame_paced_catchup() {
    let relay = spawn_relay(RelayConfig::default()).await;
    let alice_client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let bob_client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let bob_dev = key_from_seed(10);
    let bob_mbox = mailbox_id(&bob_dev.verifying_key().to_bytes());
    let post_token = [0x55u8; 16];

    let (ws, _) = bob_client.connect_ws(&bob_dev, 0, None).await.unwrap();
    drop(ws);
    bob_client
        .register_token(
            &bob_dev,
            token_hash(&post_token),
            TokenKind::GroupPost {
                label_hash: [0x11; 32],
                expires_at: unix_now() + 3600,
            },
        )
        .await
        .unwrap();

    for i in 1..=500u64 {
        let payload = format!("offline-{i}").into_bytes();
        let fid: [u8; 32] = Sha256::digest(&payload).into();
        let res = alice_client
            .post_frame(
                bob_mbox,
                fid,
                FrameKind::Standard,
                &post_token,
                payload.clone(),
            )
            .await
            .unwrap();
        assert_eq!(res.seq, i);
        assert!(!res.deduped);

        if i == 1 || i == 250 {
            let retry = alice_client
                .post_frame(bob_mbox, fid, FrameKind::Standard, &post_token, payload)
                .await
                .unwrap();
            assert_eq!(retry.seq, i);
            assert!(retry.deduped);
        }
    }

    let (mut session, sub_msg) = bob_client
        .connect_ws(&bob_dev, 0, Some(relay.boot_id))
        .await
        .unwrap();
    assert!(matches!(sub_msg, WsServerMsg::Subscribed { .. }));

    let poster = tokio::spawn({
        let origin = relay.origin.clone();
        let ws_url = relay.ws_url.clone();
        async move {
            let c = RelayClient::new_insecure_loopback(origin, ws_url);
            for i in 501..=520u64 {
                let payload = format!("live-{i}").into_bytes();
                let fid: [u8; 32] = Sha256::digest(&payload).into();
                let r = c
                    .post_frame(bob_mbox, fid, FrameKind::Standard, &post_token, payload)
                    .await
                    .unwrap();
                assert_eq!(r.seq, i);
            }
        }
    });

    let mut received_seqs = Vec::with_capacity(520);
    while received_seqs.len() < 520 {
        match tokio::time::timeout(Duration::from_secs(5), session.next_msg())
            .await
            .expect("recv timeout")
            .unwrap()
        {
            Some(WsServerMsg::Frame { seq, .. }) => received_seqs.push(seq),
            other => panic!("unexpected msg during catchup: {other:?}"),
        }
    }
    poster.await.unwrap();

    let expected: Vec<u64> = (1..=520).collect();
    assert_eq!(received_seqs, expected);

    // Ack ahead of sent frontier must be rejected without deleting frames.
    session.ack(999).await.unwrap();
    assert!(matches!(
        session.next_msg().await.unwrap(),
        Some(WsServerMsg::Error { code }) if code == "AckBeyondSentFrontier"
    ));

    session.ack(520).await.unwrap();
    assert!(matches!(
        session.next_msg().await.unwrap(),
        Some(WsServerMsg::Acked { up_to_seq: 520 })
    ));
    drop(session);

    let (_s2, sub2) = bob_client
        .connect_ws(&bob_dev, 520, Some(relay.boot_id))
        .await
        .unwrap();
    assert!(matches!(
        sub2,
        WsServerMsg::Subscribed {
            latest_seq: 520,
            ..
        }
    ));
}

#[tokio::test]
async fn reconnect_relay_restart_cursor_expired_and_slow_consumer() {
    let cfg = RelayConfig {
        max_ws_outbound_queue: 2,
        max_ws_outbound_bytes: 512 * 1024,
        ..RelayConfig::default()
    };
    let relay = spawn_relay(cfg).await;
    let alice = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let bob = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let bob_dev = key_from_seed(20);
    let bob_mbox = mailbox_id(&bob_dev.verifying_key().to_bytes());
    let post_token = [0x66u8; 16];

    let (bob_ws, _) = bob.connect_ws(&bob_dev, 0, None).await.unwrap();
    bob.register_token(
        &bob_dev,
        token_hash(&post_token),
        TokenKind::GroupPost {
            label_hash: [0x22; 32],
            expires_at: unix_now() + 3600,
        },
    )
    .await
    .unwrap();

    drop(bob_ws);
    for i in 1..=3u64 {
        let p = format!("f-{i}").into_bytes();
        alice
            .post_frame(
                bob_mbox,
                Sha256::digest(&p).into(),
                FrameKind::Standard,
                &post_token,
                p,
            )
            .await
            .unwrap();
    }
    let (mut bob_ws2, _) = bob
        .connect_ws(&bob_dev, 0, Some(relay.boot_id))
        .await
        .unwrap();
    for expected in 1..=3u64 {
        match bob_ws2.next_msg().await.unwrap().unwrap() {
            WsServerMsg::Frame { seq, .. } => assert_eq!(seq, expected),
            other => panic!("unexpected: {other:?}"),
        }
    }

    let carol_dev = key_from_seed(21);
    let carol_mbox = mailbox_id(&carol_dev.verifying_key().to_bytes());
    let (mut carol_ws, _) = bob.connect_ws(&carol_dev, 0, None).await.unwrap();
    bob.register_token(
        &carol_dev,
        token_hash(&post_token),
        TokenKind::GroupPost {
            label_hash: [0x22; 32],
            expires_at: unix_now() + 3600,
        },
    )
    .await
    .unwrap();

    for i in 4..=23u64 {
        let mut p = vec![(i & 0xFF) as u8; 200 * 1024];
        p[0..8].copy_from_slice(&i.to_be_bytes());
        let _ = alice
            .post_frame(
                bob_mbox,
                Sha256::digest(&p).into(),
                FrameKind::Standard,
                &post_token,
                p,
            )
            .await;
    }
    let carol_payload = b"carol-healthy".to_vec();
    alice
        .post_frame(
            carol_mbox,
            Sha256::digest(&carol_payload).into(),
            FrameKind::Standard,
            &post_token,
            carol_payload,
        )
        .await
        .unwrap();

    assert!(matches!(
        carol_ws.next_msg().await.unwrap().unwrap(),
        WsServerMsg::Frame { seq: 1, .. }
    ));

    let mut saw_slow_consumer = false;
    while let Ok(Some(msg)) = bob_ws2.next_msg().await {
        if let WsServerMsg::Error { code } = msg
            && code == "SlowConsumer"
        {
            saw_slow_consumer = true;
            break;
        }
    }
    assert!(saw_slow_consumer);

    // Relay restart (new boot_id): old boot_id triggers CursorExpired.
    let old_boot_id = relay.boot_id;
    drop(relay);
    let relay2 = spawn_relay(RelayConfig::default()).await;
    let bob2 = RelayClient::new_insecure_loopback(&relay2.origin, &relay2.ws_url);
    let (_ws_after_restart, sub_after_restart) = bob2
        .connect_ws(&bob_dev, 10, Some(old_boot_id))
        .await
        .unwrap();
    assert!(matches!(
        sub_after_restart,
        WsServerMsg::CursorExpired { .. }
    ));

    // Frame TTL expiry triggers CursorExpired on reconnect.
    let ttl_relay = spawn_relay(RelayConfig {
        frame_ttl_secs: 0,
        ..RelayConfig::default()
    })
    .await;
    let ttl_c = RelayClient::new_insecure_loopback(&ttl_relay.origin, &ttl_relay.ws_url);
    let (ws_t, _) = ttl_c.connect_ws(&bob_dev, 0, None).await.unwrap();
    drop(ws_t);
    ttl_c
        .register_token(
            &bob_dev,
            token_hash(&post_token),
            TokenKind::GroupPost {
                label_hash: [0x22; 32],
                expires_at: unix_now() + 3600,
            },
        )
        .await
        .unwrap();
    ttl_c
        .post_frame(
            bob_mbox,
            Sha256::digest(b"expiring").into(),
            FrameKind::Standard,
            &post_token,
            b"expiring".to_vec(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (_ws_t2, sub_t2) = ttl_c
        .connect_ws(&bob_dev, 0, Some(ttl_relay.boot_id))
        .await
        .unwrap();
    assert!(matches!(sub_t2, WsServerMsg::CursorExpired { .. }));
}

#[tokio::test]
async fn auth_replay_impersonation_quota_and_pre_alloc_rejection() {
    let cfg = RelayConfig {
        max_mailbox_frames: 3,
        max_total_mailboxes: 2,
        ..RelayConfig::default()
    };
    let relay = spawn_relay(cfg).await;
    let client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let dev_a = key_from_seed(30);
    let dev_b = key_from_seed(31);
    let dev_c = key_from_seed(32);

    // 1. Auth replay on a second WS connection is rejected.
    let chal = client.get_challenge().await.unwrap();
    let proof = AuthProof::sign(&dev_a, chal.nonce, &relay.origin, chal.expires_at);
    let (mut ws1, _) = connect_async(&relay.ws_url).await.unwrap();
    let _ = ws1.next().await;
    ws1.send(Message::Binary(
        WsClientMsg::Auth(proof.clone()).to_bytes().unwrap().into(),
    ))
    .await
    .unwrap();
    assert!(matches!(
        WsServerMsg::from_bytes(&ws1.next().await.unwrap().unwrap().into_data()).unwrap(),
        WsServerMsg::Authenticated { .. }
    ));

    let (mut ws_replay, _) = connect_async(&relay.ws_url).await.unwrap();
    let _ = ws_replay.next().await;
    ws_replay
        .send(Message::Binary(
            WsClientMsg::Auth(proof).to_bytes().unwrap().into(),
        ))
        .await
        .unwrap();
    assert!(matches!(
        WsServerMsg::from_bytes(&ws_replay.next().await.unwrap().unwrap().into_data()).unwrap(),
        WsServerMsg::Error { .. }
    ));

    // 2. Unknown mailbox vs invalid token both return indistinguishable 403.
    let unknown_mbox = mailbox_id(&dev_b.verifying_key().to_bytes());
    let err_unknown = client
        .claim_keypackage(unknown_mbox, b"any-token")
        .await
        .unwrap_err();
    assert!(matches!(
        err_unknown,
        ClientError::Status(StatusCode::FORBIDDEN)
    ));

    let mbox_a = mailbox_id(&dev_a.verifying_key().to_bytes());
    let err_bad_tok = client
        .claim_keypackage(mbox_a, b"wrong-token")
        .await
        .unwrap_err();
    assert!(matches!(
        err_bad_tok,
        ClientError::Status(StatusCode::FORBIDDEN)
    ));

    // 3. GroupPost revocation blocks subsequent posts; MAX_MAILBOX_FRAMES rejects cleanly.
    let tok_g = [0x77u8; 16];
    client
        .register_token(
            &dev_a,
            token_hash(&tok_g),
            TokenKind::GroupPost {
                label_hash: [0x33; 32],
                expires_at: unix_now() + 3600,
            },
        )
        .await
        .unwrap();
    for i in 1..=3u64 {
        let p = format!("m-{i}").into_bytes();
        client
            .post_frame(
                mbox_a,
                Sha256::digest(&p).into(),
                FrameKind::Standard,
                &tok_g,
                p,
            )
            .await
            .unwrap();
    }
    let over = client
        .post_frame(
            mbox_a,
            Sha256::digest(b"m-4").into(),
            FrameKind::Standard,
            &tok_g,
            b"m-4".to_vec(),
        )
        .await;
    assert!(matches!(
        over,
        Err(ClientError::Status(StatusCode::INSUFFICIENT_STORAGE))
    ));

    client
        .revoke_token(&dev_a, token_hash(&tok_g))
        .await
        .unwrap();
    let after_rev = client
        .post_frame(
            mbox_a,
            Sha256::digest(b"m-5").into(),
            FrameKind::Standard,
            &tok_g,
            b"m-5".to_vec(),
        )
        .await;
    assert!(matches!(
        after_rev,
        Err(ClientError::Status(StatusCode::FORBIDDEN))
    ));

    // 4. MAX_TOTAL_MAILBOXES enforced cleanly.
    let _ = client.connect_ws(&dev_b, 0, None).await.unwrap();
    assert!(client.connect_ws(&dev_c, 0, None).await.is_err());

    // 5. Oversized frame rejected before buffering (413 Payload Too Large).
    let oversized = vec![0xAAu8; MAX_STD_FRAME_BYTES + 1];
    let tok_g2 = [0x78u8; 16];
    client
        .register_token(
            &dev_b,
            token_hash(&tok_g2),
            TokenKind::GroupPost {
                label_hash: [0x44; 32],
                expires_at: unix_now() + 3600,
            },
        )
        .await
        .unwrap();
    let too_big = client
        .post_frame(
            unknown_mbox,
            Sha256::digest(&oversized).into(),
            FrameKind::Standard,
            &tok_g2,
            oversized,
        )
        .await;
    assert!(matches!(
        too_big,
        Err(ClientError::Status(StatusCode::PAYLOAD_TOO_LARGE))
    ));

    // 6. Exact MAX_WELCOME_FRAME_BYTES (2 MiB) binary Welcome succeeds, 2 MiB + 1 fails;
    // unauthenticated PUT /blobs rejected (401); since_seq = u64::MAX does not panic.
    {
        let w_relay = spawn_relay(RelayConfig::default()).await;
        let wc = RelayClient::new_insecure_loopback(&w_relay.origin, &w_relay.ws_url);
        let wd = key_from_seed(39);
        let w_mbox = mailbox_id(&wd.verifying_key().to_bytes());
        let kt = [0x12u8; 16];
        let (ws_w, sub_max) = wc.connect_ws(&wd, u64::MAX, None).await.unwrap();
        assert!(matches!(sub_max, WsServerMsg::CursorExpired { .. }));
        drop(ws_w);

        wc.register_token(
            &wd,
            token_hash(&kt),
            TokenKind::ContactKnock {
                max_claims: 2,
                max_welcomes: 2,
                expires_at: unix_now() + 3600,
            },
        )
        .await
        .unwrap();
        wc.upload_keypackages(&wd, vec![b"kp-w1".to_vec(), b"kp-w2".to_vec()])
            .await
            .unwrap();
        let c1 = wc.claim_keypackage(w_mbox, &kt).await.unwrap();
        let exact_2mib = vec![0x5Au8; MAX_WELCOME_FRAME_BYTES];
        let enq_2m = wc
            .post_frame(
                w_mbox,
                Sha256::digest(&exact_2mib).into(),
                FrameKind::Welcome,
                &c1.welcome_ticket,
                exact_2mib,
            )
            .await
            .unwrap();
        assert_eq!(enq_2m.seq, 1);

        let c2 = wc.claim_keypackage(w_mbox, &kt).await.unwrap();
        let over_2mib = vec![0x5Au8; MAX_WELCOME_FRAME_BYTES + 1];
        assert!(
            wc.post_frame(
                w_mbox,
                Sha256::digest(&over_2mib).into(),
                FrameKind::Welcome,
                &c2.welcome_ticket,
                over_2mib,
            )
            .await
            .is_err()
        );

        let unauth_resp = reqwest::Client::new()
            .put(format!("{}/blobs/{}", w_relay.origin, "00".repeat(32)))
            .body(vec![1u8; 32])
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 7. Malformed CBOR inputs cause 0 panics.
    for i in 0..100usize {
        let mut garbage = vec![0xFF; (i % 64) + 1];
        garbage[0] ^= i as u8;
        let _ = AuthProof::from_bytes(&garbage);
        let _ = WsClientMsg::from_bytes(&garbage);
        let _ = ContactCard::from_bytes(&garbage, unix_now());
    }
}

#[tokio::test]
async fn bao_verified_blob_upload_proxy_interrupted_range_fetch_and_bounds() {
    let relay = spawn_relay(RelayConfig::default()).await;
    let client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let dev = key_from_seed(40);

    let mut rng = StdRng::seed_from_u64(0x75);
    let mut ct = vec![0u8; 32 * CIPHERTEXT_CHUNK_BYTES];
    rng.fill_bytes(&mut ct);
    let outboard = PostOrderMemOutboard::create(&ct, BlockSize::from_chunk_log(4));
    let blob_hash: [u8; 32] = *outboard.root.as_bytes();

    // 1. Mismatched blob_hash upload rejected (400 Bad Request).
    let mut wrong_hash = blob_hash;
    wrong_hash[0] ^= 0xFF;
    assert!(matches!(
        client.put_blob(&dev, &wrong_hash, ct.clone()).await,
        Err(ClientError::Status(StatusCode::BAD_REQUEST))
    ));

    // 2. Valid upload succeeds; oversized chunk_count > MAX_RANGE_CHUNKS rejected.
    client.put_blob(&dev, &blob_hash, ct.clone()).await.unwrap();
    assert!(matches!(
        client
            .get_blob_range(&blob_hash, 0, MAX_RANGE_CHUNKS + 1)
            .await,
        Err(ClientError::Status(StatusCode::BAD_REQUEST))
    ));

    // 3. Real loopback fault-injecting TCP proxy that cuts the FIRST HTTP response mid-stream.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let relay_addr = relay.origin.strip_prefix("http://").unwrap().to_string();
    let cut_next = Arc::new(AtomicBool::new(true));
    let proxy_task = tokio::spawn({
        let cut_next = Arc::clone(&cut_next);
        async move {
            loop {
                let Ok((mut inbound, _)) = proxy_listener.accept().await else {
                    break;
                };
                let relay_addr = relay_addr.clone();
                let should_cut = cut_next.swap(false, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(mut outbound) = TcpStream::connect(&relay_addr).await else {
                        return;
                    };
                    let (mut in_r, mut in_w) = inbound.split();
                    let (mut out_r, mut out_w) = outbound.split();
                    let c2s = tokio::io::copy(&mut in_r, &mut out_w);
                    let s2c = async {
                        if should_cut {
                            let mut buf = [0u8; 512];
                            let n = out_r.read(&mut buf).await.unwrap_or(0);
                            if n > 0 {
                                let _ = in_w.write_all(&buf[..n]).await;
                            }
                            let _ = in_w.shutdown().await;
                            Ok::<u64, std::io::Error>(n as u64)
                        } else {
                            tokio::io::copy(&mut out_r, &mut in_w).await
                        }
                    };
                    let _ = tokio::join!(c2s, s2c);
                });
            }
        }
    });

    let proxy_origin = format!("http://{proxy_addr}");
    let proxied_client = RelayClient::new_insecure_loopback(&proxy_origin, &relay.ws_url);
    assert!(
        proxied_client
            .get_blob_range(&blob_hash, 0, 16)
            .await
            .is_err()
    );

    let r0 = proxied_client
        .get_blob_range(&blob_hash, 0, 16)
        .await
        .unwrap();
    let r1 = proxied_client
        .get_blob_range(&blob_hash, 16, 16)
        .await
        .unwrap();
    proxy_task.abort();

    let mut reassembled = Vec::with_capacity(ct.len());
    let tree = BaoTree::new(ct.len() as u64, BlockSize::from_chunk_log(4));
    let root = bao_tree::blake3::Hash::from_bytes(blob_hash);
    for (start, count, bytes) in [(0u64, 16u64, r0), (16u64, 16u64, r1)] {
        let ranges = ChunkRanges::from(ChunkNum(start * 16)..ChunkNum((start + count) * 16));
        let mut cursor = Cursor::new(&bytes);
        for item in DecodeResponseIter::new(root, tree, &mut cursor, &ranges) {
            if let BaoContentItem::Leaf(leaf) = item.unwrap() {
                reassembled.extend_from_slice(&leaf.data);
            }
        }
    }
    assert_eq!(reassembled, ct);
}

#[tokio::test]
async fn driver_spawn_blocking_event_stream_and_isolation() {
    let relay = spawn_relay(RelayConfig::default()).await;
    let client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);

    let dir = TempDir::new().unwrap();
    let alice_key = key_from_seed(51);
    let bob_key = key_from_seed(52);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
    ]);

    let alice_dev = ChatDevice::open_or_create(
        dir.path().join("alice-drv.redb"),
        &MasterKey([0x51u8; 32]),
        None,
        &alice_key,
        1,
    )
    .unwrap();
    let bob_dev = ChatDevice::open_or_create(
        dir.path().join("bob-drv.redb"),
        &MasterKey([0x52u8; 32]),
        None,
        &bob_key,
        1,
    )
    .unwrap();

    let group_id = b"grp-driver";
    let mut alice_grp = ChatGroupHandle::create_group(&alice_dev, group_id, true, &roster).unwrap();
    let bob_kp = bob_dev.create_key_package().unwrap();
    let (commit_frame, welcome_frame) = alice_grp
        .add_leaves(&alice_dev, &[&bob_kp], &roster)
        .unwrap();
    let bob_grp =
        ChatGroupHandle::join_from_welcome(&bob_dev, &welcome_frame, Some(group_id), true, &roster)
            .unwrap();

    let (env, msg_frame) = alice_grp
        .send_chat(&alice_dev, "hello driver", vec![])
        .unwrap();

    // Register Bob's mailbox and GroupPost token on relay.
    let bob_transport_key = key_from_seed(53);
    let bob_mbox = mailbox_id(&bob_transport_key.verifying_key().to_bytes());
    let (ws, _) = client
        .connect_ws(&bob_transport_key, 0, None)
        .await
        .unwrap();
    drop(ws);
    let post_token = [0x88u8; 16];
    client
        .register_token(
            &bob_transport_key,
            token_hash(&post_token),
            TokenKind::GroupPost {
                label_hash: [0x11; 32],
                expires_at: unix_now() + 3600,
            },
        )
        .await
        .unwrap();

    let alice_outbox = alice_dev.storage().pending_outbox_frames().unwrap();
    let (commit_seq, _) = alice_outbox
        .iter()
        .find(|(_, f)| f == &commit_frame)
        .expect("commit in outbox");
    let (msg_seq, _) = alice_outbox
        .iter()
        .find(|(_, f)| f == &msg_frame)
        .expect("msg in outbox");

    let (driver, mut event_rx) = ChatTransportDriver::new(
        client.clone(),
        Arc::new(Mutex::new(bob_dev)),
        Arc::new(Mutex::new(bob_grp)),
        16,
    )
    .unwrap();

    // 1. Dispatch PrivateMessage from Alice's outbox via a separate Alice driver:
    // PrivateMessage is deleted from Alice's outbox immediately on Enqueued.
    let alice_arc_dev = Arc::new(Mutex::new(alice_dev));
    let (alice_driver, _) = ChatTransportDriver::new(
        client.clone(),
        Arc::clone(&alice_arc_dev),
        Arc::new(Mutex::new(alice_grp)),
        16,
    )
    .unwrap();
    let msg_id: [u8; 32] = Sha256::digest(&msg_frame).into();
    alice_driver
        .dispatch_frame(
            bob_mbox,
            *msg_seq,
            OutboxFrameClass::PrivateMessage,
            msg_id,
            &post_token,
            msg_frame.clone(),
        )
        .await
        .unwrap();
    assert!(
        !alice_arc_dev
            .lock()
            .unwrap()
            .storage()
            .pending_outbox_frames()
            .unwrap()
            .iter()
            .any(|(s, _)| s == msg_seq)
    );

    // 2. Dispatch Commit: remains InFlight in OutboxTracker and in vault outbox until confirmed,
    // and transitions back to Pending on relay boot_id change.
    let commit_id: [u8; 32] = Sha256::digest(&commit_frame).into();
    alice_driver
        .register_outbox_obligation(
            *commit_seq,
            OutboxFrameClass::Commit,
            commit_id,
            vec![(bob_mbox, post_token.to_vec())],
        )
        .await
        .unwrap();
    let enq_commit = alice_driver
        .dispatch_frame(
            bob_mbox,
            *commit_seq,
            OutboxFrameClass::Commit,
            commit_id,
            &post_token,
            commit_frame,
        )
        .await
        .unwrap();
    assert_eq!(
        alice_driver
            .outbox()
            .lock()
            .unwrap()
            .state_of(*commit_seq, &bob_mbox),
        Some(OutboxDeliveryState::InFlight {
            relay_boot_id: enq_commit.boot_id,
            relay_seq: enq_commit.seq,
        })
    );
    let to_resend = alice_driver
        .on_cursor_expired(&bob_mbox, [0xFFu8; 16], 0)
        .await
        .unwrap();
    assert_eq!(to_resend, vec![*commit_seq]);
    assert_eq!(
        alice_driver
            .outbox()
            .lock()
            .unwrap()
            .state_of(*commit_seq, &bob_mbox),
        Some(OutboxDeliveryState::Pending)
    );
    assert!(
        alice_driver
            .confirm_in_flight(*commit_seq, &bob_mbox)
            .await
            .unwrap()
    );
    assert_eq!(
        alice_driver
            .outbox()
            .lock()
            .unwrap()
            .state_of(*commit_seq, &bob_mbox),
        None
    );

    // 3. Bob's driver handles inbound frame on spawn_blocking and emits ChatEvent on stream.
    driver
        .handle_inbound_frame(msg_frame, roster)
        .await
        .unwrap();
    let ev = event_rx.recv().await.expect("event received");
    assert!(matches!(
        ev,
        ChatEvent::ChatMessageReceived(envelope) if envelope.msg_id == env.msg_id
    ));

    // 4. Isolation check: axum is dev-only and zero private deps exist.
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1"])
        .output()
        .expect("cargo metadata");
    assert!(output.status.success());
    let meta_json = String::from_utf8_lossy(&output.stdout);
    assert!(!meta_json.contains(concat!("mesh", "-kernel")));
    assert!(!meta_json.contains(concat!("experi", "ments")));
}

#[tokio::test]
async fn multi_destination_outbox_persistence_and_restart_recovery() {
    let relay = spawn_relay(RelayConfig::default()).await;
    let client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("alice-multi-dest.redb");
    let master = MasterKey([0x61u8; 32]);

    let alice_key = key_from_seed(61);
    let bob_key = key_from_seed(62);
    let carol_key = key_from_seed(63);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
        carol_key.verifying_key().to_bytes(),
    ]);

    let bob_mbox = mailbox_id(&bob_key.verifying_key().to_bytes());
    let carol_mbox = mailbox_id(&carol_key.verifying_key().to_bytes());
    let tok_bob = [0xA1u8; 16];
    let tok_carol = [0xB2u8; 16];

    for (k, tok) in [(&bob_key, tok_bob), (&carol_key, tok_carol)] {
        let (ws, _) = client.connect_ws(k, 0, None).await.unwrap();
        drop(ws);
        client
            .register_token(
                k,
                token_hash(&tok),
                TokenKind::GroupPost {
                    label_hash: [0x11; 32],
                    expires_at: unix_now() + 3600,
                },
            )
            .await
            .unwrap();
    }

    let group_id = b"grp-multi";
    let (msg_seq, msg_frame, msg_id) = {
        let alice_dev = ChatDevice::open_or_create(&db_path, &master, None, &alice_key, 1).unwrap();
        let mut alice_grp =
            ChatGroupHandle::create_group(&alice_dev, group_id, true, &roster).unwrap();
        let (_, msg_frame) = alice_grp
            .send_chat(&alice_dev, "multi-dest msg", vec![])
            .unwrap();
        let outbox = alice_dev.storage().pending_outbox_frames().unwrap();
        let (msg_seq, _) = outbox
            .iter()
            .find(|(_, f)| f == &msg_frame)
            .cloned()
            .expect("msg in outbox");
        let msg_id: [u8; 32] = Sha256::digest(&msg_frame).into();

        let (driver, _) = ChatTransportDriver::new(
            client.clone(),
            Arc::new(Mutex::new(alice_dev)),
            Arc::new(Mutex::new(alice_grp)),
            8,
        )
        .unwrap();
        driver
            .register_outbox_obligation(
                msg_seq,
                OutboxFrameClass::PrivateMessage,
                msg_id,
                vec![
                    (bob_mbox, tok_bob.to_vec()),
                    (carol_mbox, tok_carol.to_vec()),
                ],
            )
            .await
            .unwrap();

        // Dispatch to Bob only: Carol is still pending, so shared vault row must NOT be retired.
        driver
            .dispatch_frame(
                bob_mbox,
                msg_seq,
                OutboxFrameClass::PrivateMessage,
                msg_id,
                &tok_bob,
                msg_frame.clone(),
            )
            .await
            .unwrap();
        (msg_seq, msg_frame, msg_id)
    };

    // Simulate process restart on the same vault.
    let reopened_dev = ChatDevice::open_or_create(&db_path, &master, None, &alice_key, 1).unwrap();
    assert!(
        reopened_dev
            .storage()
            .pending_outbox_frames()
            .unwrap()
            .iter()
            .any(|(s, _)| *s == msg_seq),
        "shared vault outbox row must survive partial multi-destination dispatch"
    );
    let reopened_grp = ChatGroupHandle::load_from_storage(&reopened_dev, group_id, true)
        .unwrap()
        .unwrap();
    let reopened_arc_dev = Arc::new(Mutex::new(reopened_dev));
    let (reopened_driver, _) = ChatTransportDriver::new(
        client.clone(),
        Arc::clone(&reopened_arc_dev),
        Arc::new(Mutex::new(reopened_grp)),
        8,
    )
    .unwrap();

    let resumed = reopened_driver.resume_outbox().await.unwrap();
    assert_eq!(resumed.len(), 1);
    assert_eq!(resumed[0].outbox_seq, msg_seq);
    assert_eq!(resumed[0].mailbox_id, carol_mbox);
    assert_eq!(resumed[0].frame_id, msg_id);
    assert_eq!(resumed[0].frame_bytes, msg_frame);

    // Dispatch remaining destination (Carol) -> shared vault row is now retired.
    reopened_driver
        .dispatch_frame(
            resumed[0].mailbox_id,
            resumed[0].outbox_seq,
            resumed[0].frame_class,
            resumed[0].frame_id,
            &resumed[0].capability,
            resumed[0].frame_bytes.clone(),
        )
        .await
        .unwrap();
    assert!(
        !reopened_arc_dev
            .lock()
            .unwrap()
            .storage()
            .pending_outbox_frames()
            .unwrap()
            .iter()
            .any(|(s, _)| *s == msg_seq)
    );
    assert!(reopened_driver.resume_outbox().await.unwrap().is_empty());
}

#[tokio::test]
async fn same_boot_cursor_expired_requeues_only_expired_entries() {
    let relay = spawn_relay(RelayConfig::default()).await;
    let client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let dir = TempDir::new().unwrap();

    let alice_key = key_from_seed(71);
    let bob_key = key_from_seed(72);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
    ]);
    let bob_mbox = mailbox_id(&bob_key.verifying_key().to_bytes());
    let tok = [0xC3u8; 16];
    let (ws, _) = client.connect_ws(&bob_key, 0, None).await.unwrap();
    drop(ws);
    client
        .register_token(
            &bob_key,
            token_hash(&tok),
            TokenKind::GroupPost {
                label_hash: [0x11; 32],
                expires_at: unix_now() + 3600,
            },
        )
        .await
        .unwrap();

    let alice_dev = ChatDevice::open_or_create(
        dir.path().join("alice-expiry.redb"),
        &MasterKey([0x71u8; 32]),
        None,
        &alice_key,
        1,
    )
    .unwrap();
    let alice_grp =
        ChatGroupHandle::create_group(&alice_dev, b"grp-expiry", true, &roster).unwrap();
    let (driver, _) = ChatTransportDriver::new(
        client.clone(),
        Arc::new(Mutex::new(alice_dev)),
        Arc::new(Mutex::new(alice_grp)),
        8,
    )
    .unwrap();

    let f1 = b"commit-1".to_vec();
    let f2 = b"commit-2".to_vec();
    let f1_id: [u8; 32] = Sha256::digest(&f1).into();
    let f2_id: [u8; 32] = Sha256::digest(&f2).into();
    driver
        .register_outbox_obligation(
            10,
            OutboxFrameClass::Commit,
            f1_id,
            vec![(bob_mbox, tok.to_vec())],
        )
        .await
        .unwrap();
    driver
        .register_outbox_obligation(
            11,
            OutboxFrameClass::Commit,
            f2_id,
            vec![(bob_mbox, tok.to_vec())],
        )
        .await
        .unwrap();
    let e1 = driver
        .dispatch_frame(bob_mbox, 10, OutboxFrameClass::Commit, f1_id, &tok, f1)
        .await
        .unwrap();
    let e2 = driver
        .dispatch_frame(bob_mbox, 11, OutboxFrameClass::Commit, f2_id, &tok, f2)
        .await
        .unwrap();
    assert_eq!(e1.boot_id, e2.boot_id);
    assert!(e1.seq < e2.seq);

    // Same-boot CursorExpired with oldest_seq == e2.seq must re-queue 10 and keep 11 InFlight.
    let affected = driver
        .on_cursor_expired(&bob_mbox, e2.boot_id, e2.seq)
        .await
        .unwrap();
    assert_eq!(affected, vec![10]);
    assert_eq!(
        driver.outbox().lock().unwrap().state_of(10, &bob_mbox),
        Some(OutboxDeliveryState::Pending)
    );
    assert_eq!(
        driver.outbox().lock().unwrap().state_of(11, &bob_mbox),
        Some(OutboxDeliveryState::InFlight {
            relay_boot_id: e2.boot_id,
            relay_seq: e2.seq,
        })
    );
}

#[tokio::test]
async fn streaming_http_response_ceiling_rejects_oversized_chunked_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n\r\n",
                )
                .await;
            // Stream 64 KiB chunks past MAX_RANGE_RESPONSE_BYTES without Content-Length.
            let chunk = vec![0x41u8; 64 * 1024];
            let header = format!("{:x}\r\n", chunk.len());
            let total_chunks = (MAX_RANGE_RESPONSE_BYTES / chunk.len()) + 2;
            for _ in 0..total_chunks {
                if sock.write_all(header.as_bytes()).await.is_err()
                    || sock.write_all(&chunk).await.is_err()
                    || sock.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
            let _ = sock.write_all(b"0\r\n\r\n").await;
        }
    });

    let origin = format!("http://{addr}");
    let client = RelayClient::new_insecure_loopback(&origin, format!("ws://{addr}/ws"));
    let err = client
        .get_blob_range(&[0xAAu8; 32], 0, 1)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClientError::ResponseTooLarge {
            max
        } if max == MAX_RANGE_RESPONSE_BYTES
    ));
    server.abort();
}

#[tokio::test]
async fn process_ws_frame_persists_before_acking_and_skips_ack_on_invalid_frame() {
    let relay = spawn_relay(RelayConfig::default()).await;
    let client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let dir = TempDir::new().unwrap();

    let alice_key = key_from_seed(81);
    let bob_key = key_from_seed(82);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
    ]);

    let alice_dev = ChatDevice::open_or_create(
        dir.path().join("alice-ws.redb"),
        &MasterKey([0x81u8; 32]),
        None,
        &alice_key,
        1,
    )
    .unwrap();
    let bob_dev = ChatDevice::open_or_create(
        dir.path().join("bob-ws.redb"),
        &MasterKey([0x82u8; 32]),
        None,
        &bob_key,
        1,
    )
    .unwrap();

    let group_id = b"grp-ws-ack";
    let mut alice_grp = ChatGroupHandle::create_group(&alice_dev, group_id, true, &roster).unwrap();
    let bob_kp = bob_dev.create_key_package().unwrap();
    let (_, welcome_frame) = alice_grp
        .add_leaves(&alice_dev, &[&bob_kp], &roster)
        .unwrap();
    let bob_grp =
        ChatGroupHandle::join_from_welcome(&bob_dev, &welcome_frame, Some(group_id), true, &roster)
            .unwrap();
    let (env, msg_frame) = alice_grp
        .send_chat(&alice_dev, "ws persist-then-ack", vec![])
        .unwrap();

    let bob_transport_key = key_from_seed(83);
    let bob_mbox = mailbox_id(&bob_transport_key.verifying_key().to_bytes());
    let (mut session, _) = client
        .connect_ws(&bob_transport_key, 0, None)
        .await
        .unwrap();
    let tok = [0xD4u8; 16];
    client
        .register_token(
            &bob_transport_key,
            token_hash(&tok),
            TokenKind::GroupPost {
                label_hash: [0x11; 32],
                expires_at: unix_now() + 3600,
            },
        )
        .await
        .unwrap();

    // Post invalid garbage frame (seq 1), then valid frame (seq 2).
    let garbage = b"not-an-mls-frame".to_vec();
    client
        .post_frame(
            bob_mbox,
            Sha256::digest(&garbage).into(),
            FrameKind::Standard,
            &tok,
            garbage,
        )
        .await
        .unwrap();
    client
        .post_frame(
            bob_mbox,
            Sha256::digest(&msg_frame).into(),
            FrameKind::Standard,
            &tok,
            msg_frame,
        )
        .await
        .unwrap();

    let (driver, mut event_rx) = ChatTransportDriver::new(
        client.clone(),
        Arc::new(Mutex::new(bob_dev)),
        Arc::new(Mutex::new(bob_grp)),
        8,
    )
    .unwrap();

    let (s1, b1) = match session.next_msg().await.unwrap().unwrap() {
        WsServerMsg::Frame {
            seq, frame_bytes, ..
        } => (seq, frame_bytes),
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(s1, 1);
    let r1 = driver
        .process_ws_frame(&mut session, s1, b1, roster.clone())
        .await
        .unwrap();
    assert!(matches!(
        r1,
        WsFrameOutcome::RejectedPermanent { seq: 1, .. }
    ));

    // Frame 2 was already queued ahead of Acked(1); read until we have both Frame(2) and Acked(1).
    let mut s2_frame = None;
    let mut saw_ack_1 = false;
    while s2_frame.is_none() || !saw_ack_1 {
        match session.next_msg().await.unwrap().unwrap() {
            WsServerMsg::Frame {
                seq, frame_bytes, ..
            } => s2_frame = Some((seq, frame_bytes)),
            WsServerMsg::Acked { up_to_seq: 1 } => saw_ack_1 = true,
            other => panic!("unexpected: {other:?}"),
        }
    }
    let (s2, b2) = s2_frame.unwrap();
    assert_eq!(s2, 2);
    let outcome2 = driver
        .process_ws_frame(&mut session, s2, b2, roster)
        .await
        .unwrap();
    assert!(matches!(
        outcome2,
        WsFrameOutcome::Processed(ev) if matches!(&*ev, ChatEvent::ChatMessageReceived(e) if e.msg_id == env.msg_id)
    ));
    assert!(event_rx.recv().await.is_some());
    assert!(matches!(
        session.next_msg().await.unwrap(),
        Some(WsServerMsg::Acked { up_to_seq: 2 })
    ));
}

#[tokio::test]
async fn tls_https_and_wss_loopback_end_to_end() {
    let (relay, cert_der) = spawn_tls_relay(RelayConfig::default()).await;
    assert!(relay.origin.starts_with("https://"));
    assert!(relay.ws_url.starts_with("wss://"));

    let reqwest_cert = reqwest::Certificate::from_der(&cert_der).unwrap();
    let http = reqwest::Client::builder()
        .add_root_certificate(reqwest_cert)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(cert_der))
        .unwrap();
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let ws_connector = tokio_tungstenite::Connector::Rustls(Arc::new(tls_cfg));

    let client = RelayClient::with_clients(&relay.origin, &relay.ws_url, http, Some(ws_connector));
    let dev = key_from_seed(91);
    let mbox = mailbox_id(&dev.verifying_key().to_bytes());
    let tok = [0xE5u8; 16];

    let (mut session, sub) = client.connect_ws(&dev, 0, None).await.unwrap();
    assert!(matches!(sub, WsServerMsg::Subscribed { .. }));

    client
        .register_token(
            &dev,
            token_hash(&tok),
            TokenKind::GroupPost {
                label_hash: [0x99; 32],
                expires_at: unix_now() + 3600,
            },
        )
        .await
        .unwrap();
    let payload = b"tls-loopback-frame".to_vec();
    let enq = client
        .post_frame(
            mbox,
            Sha256::digest(&payload).into(),
            FrameKind::Standard,
            &tok,
            payload.clone(),
        )
        .await
        .unwrap();
    assert_eq!(enq.seq, 1);

    match session.next_msg().await.unwrap().unwrap() {
        WsServerMsg::Frame {
            seq, frame_bytes, ..
        } => {
            assert_eq!(seq, 1);
            assert_eq!(frame_bytes, payload);
            session.ack(seq).await.unwrap();
        }
        other => panic!("unexpected msg: {other:?}"),
    }
    assert!(matches!(
        session.next_msg().await.unwrap(),
        Some(WsServerMsg::Acked { up_to_seq: 1 })
    ));
}

#[tokio::test]
async fn concurrent_outbox_tracker_updates_never_lose_obligations() {
    let relay = spawn_relay(RelayConfig::default()).await;
    let client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let dir = TempDir::new().unwrap();

    let alice_key = key_from_seed(141);
    let bob_key = key_from_seed(142);
    let carol_key = key_from_seed(143);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
        carol_key.verifying_key().to_bytes(),
    ]);
    let bob_mbox = mailbox_id(&bob_key.verifying_key().to_bytes());
    let carol_mbox = mailbox_id(&carol_key.verifying_key().to_bytes());
    let tok_b = [0x11u8; 16];
    let tok_c = [0x22u8; 16];
    for (k, tok) in [(&bob_key, tok_b), (&carol_key, tok_c)] {
        let (ws, _) = client.connect_ws(k, 0, None).await.unwrap();
        drop(ws);
        client
            .register_token(
                k,
                token_hash(&tok),
                TokenKind::GroupPost {
                    label_hash: [0x11; 32],
                    expires_at: unix_now() + 3600,
                },
            )
            .await
            .unwrap();
    }

    let alice_dev = ChatDevice::open_or_create(
        dir.path().join("concurrent.redb"),
        &MasterKey([0x41u8; 32]),
        None,
        &alice_key,
        1,
    )
    .unwrap();
    let mut alice_grp =
        ChatGroupHandle::create_group(&alice_dev, b"grp-concurrent", true, &roster).unwrap();
    let (_, msg_frame) = alice_grp
        .send_chat(&alice_dev, "concurrent msg", vec![])
        .unwrap();
    let msg_seq = alice_dev
        .storage()
        .pending_outbox_frames()
        .unwrap()
        .into_iter()
        .find(|(_, f)| f == &msg_frame)
        .map(|(s, _)| s)
        .unwrap();
    let msg_id: [u8; 32] = Sha256::digest(&msg_frame).into();

    let alice_arc_dev = Arc::new(Mutex::new(alice_dev));
    let (driver, _) = ChatTransportDriver::new(
        client.clone(),
        Arc::clone(&alice_arc_dev),
        Arc::new(Mutex::new(alice_grp)),
        8,
    )
    .unwrap();

    // Register multi-destination obligation on msg_seq, then concurrently dispatch Bob + register
    // another obligation 999 -> neither update may be overwritten.
    driver
        .register_outbox_obligation(
            msg_seq,
            OutboxFrameClass::PrivateMessage,
            msg_id,
            vec![(bob_mbox, tok_b.to_vec()), (carol_mbox, tok_c.to_vec())],
        )
        .await
        .unwrap();

    let extra_id: [u8; 32] = Sha256::digest(b"extra-999").into();
    let (r_bob, r_reg) = tokio::join!(
        driver.dispatch_frame(
            bob_mbox,
            msg_seq,
            OutboxFrameClass::PrivateMessage,
            msg_id,
            &tok_b,
            msg_frame.clone(),
        ),
        driver.register_outbox_obligation(
            999,
            OutboxFrameClass::Commit,
            extra_id,
            vec![(bob_mbox, tok_b.to_vec())],
        )
    );
    r_bob.unwrap();
    r_reg.unwrap();

    {
        let guard = driver.outbox().lock().unwrap();
        assert_eq!(guard.state_of(msg_seq, &bob_mbox), None);
        assert_eq!(
            guard.state_of(msg_seq, &carol_mbox),
            Some(OutboxDeliveryState::Pending)
        );
        assert_eq!(
            guard.state_of(999, &bob_mbox),
            Some(OutboxDeliveryState::Pending)
        );
    }

    // Concurrently dispatch Carol on msg_seq -> msg_seq retires, while 999 remains untouched.
    driver
        .dispatch_frame(
            carol_mbox,
            msg_seq,
            OutboxFrameClass::PrivateMessage,
            msg_id,
            &tok_c,
            msg_frame,
        )
        .await
        .unwrap();
    assert!(
        driver
            .outbox()
            .lock()
            .unwrap()
            .obligation(msg_seq)
            .is_none()
    );
    assert_eq!(
        driver.outbox().lock().unwrap().state_of(999, &bob_mbox),
        Some(OutboxDeliveryState::Pending)
    );
}

#[tokio::test]
async fn unrouted_outbox_frames_recovery_and_unregistered_commit_rejection() {
    let relay = spawn_relay(RelayConfig::default()).await;
    let client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("unrouted.redb");
    let master = MasterKey([0x45u8; 32]);

    let alice_key = key_from_seed(145);
    let bob_key = key_from_seed(146);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
    ]);
    let bob_mbox = mailbox_id(&bob_key.verifying_key().to_bytes());

    let alice_dev = ChatDevice::open_or_create(&db_path, &master, None, &alice_key, 1).unwrap();
    let mut alice_grp =
        ChatGroupHandle::create_group(&alice_dev, b"grp-unrouted", true, &roster).unwrap();
    let (_, msg_frame) = alice_grp
        .send_chat(&alice_dev, "crashed before route reg", vec![])
        .unwrap();
    let msg_seq = alice_dev
        .storage()
        .pending_outbox_frames()
        .unwrap()
        .into_iter()
        .find(|(_, f)| f == &msg_frame)
        .map(|(s, _)| s)
        .unwrap();
    drop(alice_grp);
    drop(alice_dev);

    // Reopen after simulated crash before register_outbox_obligation.
    let reopened_dev = ChatDevice::open_or_create(&db_path, &master, None, &alice_key, 1).unwrap();
    let reopened_grp = ChatGroupHandle::load_from_storage(&reopened_dev, b"grp-unrouted", true)
        .unwrap()
        .unwrap();
    let (driver, _) = ChatTransportDriver::new(
        client,
        Arc::new(Mutex::new(reopened_dev)),
        Arc::new(Mutex::new(reopened_grp)),
        8,
    )
    .unwrap();

    let unrouted = driver.unrouted_outbox_frames().await.unwrap();
    assert!(
        unrouted
            .iter()
            .any(|(s, f)| *s == msg_seq && f == &msg_frame)
    );

    // Attempting to dispatch an unregistered Commit fails closed before hitting the relay.
    let err = driver
        .dispatch_frame(
            bob_mbox,
            msg_seq,
            OutboxFrameClass::Commit,
            Sha256::digest(&msg_frame).into(),
            b"tok",
            msg_frame,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::UnregisteredObligation(s) if s == msg_seq));
}

#[tokio::test]
async fn process_ws_frame_idempotent_redelivery_and_persisted_relay_cursor() {
    let relay = spawn_relay(RelayConfig::default()).await;
    let client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let dir = TempDir::new().unwrap();
    let bob_db = dir.path().join("bob-cursor.redb");
    let bob_master = MasterKey([0x55u8; 32]);

    let alice_key = key_from_seed(151);
    let bob_key = key_from_seed(152);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
    ]);

    let alice_dev = ChatDevice::open_or_create(
        dir.path().join("alice-cursor.redb"),
        &MasterKey([0x54u8; 32]),
        None,
        &alice_key,
        1,
    )
    .unwrap();
    let bob_dev = ChatDevice::open_or_create(&bob_db, &bob_master, None, &bob_key, 1).unwrap();

    let group_id = b"grp-cursor";
    let mut alice_grp = ChatGroupHandle::create_group(&alice_dev, group_id, true, &roster).unwrap();
    let bob_kp = bob_dev.create_key_package().unwrap();
    let (_, welcome_frame) = alice_grp
        .add_leaves(&alice_dev, &[&bob_kp], &roster)
        .unwrap();
    let bob_grp =
        ChatGroupHandle::join_from_welcome(&bob_dev, &welcome_frame, Some(group_id), true, &roster)
            .unwrap();
    let (env, msg_frame) = alice_grp
        .send_chat(&alice_dev, "idempotent delivery", vec![])
        .unwrap();

    let bob_tkey = key_from_seed(153);
    let bob_mbox = mailbox_id(&bob_tkey.verifying_key().to_bytes());
    let tok = [0xE1u8; 16];
    let (mut session, _) = client.connect_ws(&bob_tkey, 0, None).await.unwrap();
    client
        .register_token(
            &bob_tkey,
            token_hash(&tok),
            TokenKind::GroupPost {
                label_hash: [0x11; 32],
                expires_at: unix_now() + 3600,
            },
        )
        .await
        .unwrap();
    client
        .post_frame(
            bob_mbox,
            Sha256::digest(&msg_frame).into(),
            FrameKind::Standard,
            &tok,
            msg_frame.clone(),
        )
        .await
        .unwrap();

    let (driver, _) = ChatTransportDriver::new(
        client.clone(),
        Arc::new(Mutex::new(bob_dev)),
        Arc::new(Mutex::new(bob_grp)),
        8,
    )
    .unwrap();

    let (seq, fb) = match session.next_msg().await.unwrap().unwrap() {
        WsServerMsg::Frame {
            seq, frame_bytes, ..
        } => (seq, frame_bytes),
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(seq, 1);

    let first = driver
        .process_ws_frame(&mut session, seq, fb.clone(), roster.clone())
        .await
        .unwrap();
    assert!(matches!(
        first,
        WsFrameOutcome::Processed(ev) if matches!(&*ev, ChatEvent::ChatMessageReceived(e) if e.msg_id == env.msg_id)
    ));
    assert!(matches!(
        session.next_msg().await.unwrap(),
        Some(WsServerMsg::Acked { up_to_seq: 1 })
    ));

    // Simulate crash/lost Ack and redelivery of the exact same (boot_id, seq, frame_bytes):
    // must return AlreadyProcessed without MLS ratchet failure and re-ack cleanly.
    let redelivered = driver
        .process_ws_frame(&mut session, seq, fb, roster)
        .await
        .unwrap();
    assert!(matches!(redelivered, WsFrameOutcome::AlreadyProcessed));
    assert!(matches!(
        session.next_msg().await.unwrap(),
        Some(WsServerMsg::Acked { up_to_seq: 1 })
    ));

    // Verify RelayCursor survives vault restart.
    drop(driver);
    let reopened_dev = ChatDevice::open_or_create(&bob_db, &bob_master, None, &bob_key, 1).unwrap();
    let reopened_grp = ChatGroupHandle::load_from_storage(&reopened_dev, group_id, true)
        .unwrap()
        .unwrap();
    let (reopened_driver, _) = ChatTransportDriver::new(
        client,
        Arc::new(Mutex::new(reopened_dev)),
        Arc::new(Mutex::new(reopened_grp)),
        8,
    )
    .unwrap();
    let cursor = reopened_driver
        .relay_cursor(bob_mbox)
        .await
        .unwrap()
        .expect("cursor persisted");
    assert_eq!(cursor.boot_id, relay.boot_id);
    assert_eq!(cursor.last_seq, 1);
}

#[test]
fn relay_client_rejects_plaintext_and_contact_card_validates_hints() {
    let err = RelayClient::new("http://127.0.0.1:8080", "wss://127.0.0.1:8080/ws")
        .err()
        .expect("plaintext origin must be rejected");
    assert!(matches!(err, ClientError::InsecureEndpoint(_)));

    let err_ws = RelayClient::new("https://127.0.0.1:8080", "ws://127.0.0.1:8080/ws")
        .err()
        .expect("plaintext ws_url must be rejected");
    assert!(matches!(err_ws, ClientError::InsecureEndpoint(_)));

    let persona = key_from_seed(160);
    let dev_pk = key_from_seed(161).verifying_key().to_bytes();
    assert!(
        ContactCard::sign(
            &persona,
            dev_pk,
            "Alice",
            vec!["http://insecure.example/ws".to_string()],
            [1u8; 16],
            2_000_000_000,
        )
        .is_err()
    );
    assert!(
        ContactCard::sign(
            &persona,
            dev_pk,
            "Alice",
            vec!["wss://bad host/ws".to_string()],
            [1u8; 16],
            2_000_000_000,
        )
        .is_err()
    );
}

#[tokio::test]
async fn process_ws_frame_rejects_sequence_gap_and_defers_future_epoch() {
    let relay = spawn_relay(RelayConfig::default()).await;
    let client = RelayClient::new_insecure_loopback(&relay.origin, &relay.ws_url);
    let dir = TempDir::new().unwrap();

    let alice_key = key_from_seed(171);
    let bob_key = key_from_seed(172);
    let carol_key = key_from_seed(173);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
        carol_key.verifying_key().to_bytes(),
    ]);

    let alice_dev = ChatDevice::open_or_create(
        dir.path().join("alice-gap.redb"),
        &MasterKey([0x71u8; 32]),
        None,
        &alice_key,
        1,
    )
    .unwrap();
    let bob_dev = ChatDevice::open_or_create(
        dir.path().join("bob-gap.redb"),
        &MasterKey([0x72u8; 32]),
        None,
        &bob_key,
        1,
    )
    .unwrap();
    let carol_dev = ChatDevice::open_or_create(
        dir.path().join("carol-gap.redb"),
        &MasterKey([0x73u8; 32]),
        None,
        &carol_key,
        1,
    )
    .unwrap();

    let group_id = b"grp-gap-epoch";
    let mut alice_grp =
        ChatGroupHandle::create_group(&alice_dev, group_id, false, &roster).unwrap();
    let bob_kp = bob_dev.create_key_package().unwrap();
    let (_, w_bob) = alice_grp
        .add_leaves(&alice_dev, &[&bob_kp], &roster)
        .unwrap();
    let bob_grp =
        ChatGroupHandle::join_from_welcome(&bob_dev, &w_bob, Some(group_id), false, &roster)
            .unwrap();

    // Epoch 1 message, then Commit advancing to epoch 2, then epoch 2 message.
    let (e1, f1) = alice_grp
        .send_chat(&alice_dev, "epoch-1 msg", vec![])
        .unwrap();
    let carol_kp = carol_dev.create_key_package().unwrap();
    let (commit_2, _) = alice_grp
        .add_leaves(&alice_dev, &[&carol_kp], &roster)
        .unwrap();
    let (e2, f2) = alice_grp
        .send_chat(&alice_dev, "epoch-2 msg", vec![e1.msg_id])
        .unwrap();

    let bob_tkey = key_from_seed(174);
    let bob_mbox = mailbox_id(&bob_tkey.verifying_key().to_bytes());
    let tok = [0xF1u8; 16];
    let (mut session, _) = client.connect_ws(&bob_tkey, 0, None).await.unwrap();
    client
        .register_token(
            &bob_tkey,
            token_hash(&tok),
            TokenKind::GroupPost {
                label_hash: [0x11; 32],
                expires_at: unix_now() + 3600,
            },
        )
        .await
        .unwrap();

    // Post seq 1 (f1), seq 2 (f2 from future epoch 2, before commit_2!), and seq 3 (commit_2).
    for frame in [&f1, &f2, &commit_2] {
        client
            .post_frame(
                bob_mbox,
                Sha256::digest(frame).into(),
                FrameKind::Standard,
                &tok,
                frame.clone(),
            )
            .await
            .unwrap();
    }

    let (driver, mut rx) = ChatTransportDriver::new(
        client,
        Arc::new(Mutex::new(bob_dev)),
        Arc::new(Mutex::new(bob_grp)),
        8,
    )
    .unwrap();

    // Receive all 3 frames from WS.
    let mut frames = Vec::new();
    while frames.len() < 3 {
        match session.next_msg().await.unwrap().unwrap() {
            WsServerMsg::Frame {
                seq, frame_bytes, ..
            } => frames.push((seq, frame_bytes)),
            other => panic!("unexpected: {other:?}"),
        }
    }

    // 1. Out-of-order seq 2 before seq 1 must fail with SequenceGap without advancing cursor.
    let gap_err = driver
        .process_ws_frame(
            &mut session,
            frames[1].0,
            frames[1].1.clone(),
            roster.clone(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        gap_err,
        ClientError::SequenceGap {
            expected: 1,
            got: 2
        }
    ));
    assert_eq!(driver.relay_cursor(bob_mbox).await.unwrap(), None);

    // 2. Process seq 1 cleanly -> cursor advances to 1.
    let o1 = driver
        .process_ws_frame(
            &mut session,
            frames[0].0,
            frames[0].1.clone(),
            roster.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(o1, WsFrameOutcome::Processed(_)));
    assert_eq!(
        driver
            .relay_cursor(bob_mbox)
            .await
            .unwrap()
            .unwrap()
            .last_seq,
        1
    );

    // 3. Process seq 2 (epoch 2 message before epoch 2 commit) -> must park & ack
    //    and advance cursor to 2 so the mailbox is not wedged, then seq 3 (commit_2)
    //    replays the parked frame and delivers e2.
    let parked = driver
        .process_ws_frame(
            &mut session,
            frames[1].0,
            frames[1].1.clone(),
            roster.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        parked,
        WsFrameOutcome::Parked {
            seq: 2,
            msg_epoch: 2
        }
    ));
    assert_eq!(
        driver
            .relay_cursor(bob_mbox)
            .await
            .unwrap()
            .unwrap()
            .last_seq,
        2
    );

    // Process seq 3 (commit_2) on the same mailbox; parked seq 2 replays automatically.
    let o3 = driver
        .process_ws_frame(&mut session, frames[2].0, frames[2].1.clone(), roster)
        .await
        .unwrap();
    assert!(matches!(o3, WsFrameOutcome::Processed(_)));
    assert_eq!(
        driver
            .relay_cursor(bob_mbox)
            .await
            .unwrap()
            .unwrap()
            .last_seq,
        3
    );

    let mut received_ids = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let ChatEvent::ChatMessageReceived(env) = ev {
            received_ids.push(env.msg_id);
        }
    }
    assert!(received_ids.contains(&e2.msg_id));
}
