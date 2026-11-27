//! End-to-end Phase 1 integration suite exercising `auth`, `handle`, `storage`,
//! `blobs`, `transport`, and the loopback relay across the full lifecycle.

mod support {
    pub mod relay;
}

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use mesh_chat::auth::{DeviceAuthorization, DeviceRevocation, RevocationRegistry, StaticRoster};
use mesh_chat::blobs::{
    BackfillExporter, BlobEncoder, BlobPuller, ChunkSource, HandleAdmissionProvider,
    InMemoryAdmissionProvider, InMemoryChunkSource, PendingBackfillRequest, VaultChunkStore,
};
use mesh_chat::dag::RecordProvenance;
use mesh_chat::envelope::AppArtifact;
use mesh_chat::handle::{ChatDevice, ChatEvent, ChatGroupHandle};
use mesh_chat::limits::{DEFAULT_MAX_BLOB_CACHE_BYTES, MAX_RANGE_CHUNKS};
use mesh_chat::storage::{FsChunkStore, MasterKey};
use mesh_chat::transport::client::{
    ChatTransportDriver, RelayClient, WsFrameOutcome, WsMailboxSession,
};
use mesh_chat::transport::protocol::{
    ContactCard, FrameKind, OutboxFrameClass, TokenKind, WsServerMsg, mailbox_id, token_hash,
    verify_claimed_key_package,
};
use support::relay::{RelayConfig, spawn_relay, spawn_tls_relay, unix_now};

fn key_from_seed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

async fn next_ws_frame(
    ws: &mut WsMailboxSession,
    buffered: &mut VecDeque<WsServerMsg>,
) -> (u64, FrameKind, Vec<u8>) {
    loop {
        let msg = if let Some(m) = buffered.pop_front() {
            m
        } else {
            ws.next_msg().await.unwrap().unwrap()
        };
        match msg {
            WsServerMsg::Frame {
                seq,
                kind,
                frame_bytes,
                ..
            } => return (seq, kind, frame_bytes),
            WsServerMsg::Acked { .. } => continue,
            other => panic!("expected Frame, got {other:?}"),
        }
    }
}

async fn wait_for_ack(
    ws: &mut WsMailboxSession,
    target_seq: u64,
    buffered: &mut VecDeque<WsServerMsg>,
) {
    if let Some(pos) = buffered
        .iter()
        .position(|m| matches!(m, WsServerMsg::Acked { up_to_seq } if *up_to_seq == target_seq))
    {
        buffered.remove(pos);
        return;
    }
    loop {
        match ws.next_msg().await.unwrap().unwrap() {
            WsServerMsg::Acked { up_to_seq } if up_to_seq == target_seq => return,
            other => buffered.push_back(other),
        }
    }
}

#[tokio::test]
async fn full_phase1_lifecycle_contact_card_welcome_blob_crash_restart_and_d2_backfill() {
    let dir = TempDir::new().unwrap();
    let now = unix_now();

    let alice_persona = key_from_seed(11);
    let bob_persona = key_from_seed(12);
    let roster = StaticRoster::from_members([
        alice_persona.verifying_key().to_bytes(),
        bob_persona.verifying_key().to_bytes(),
    ]);

    let alice_d1_path = dir.path().join("alice-d1.redb");
    let alice_d1_master = MasterKey([0x11u8; 32]);
    let alice_d1_dev =
        ChatDevice::open_or_create(&alice_d1_path, &alice_d1_master, None, &alice_persona, 1)
            .unwrap();
    let alice_d1_mls_pk = alice_d1_dev.device_mls_pk();

    let bob_path = dir.path().join("bob.redb");
    let bob_master = MasterKey([0x22u8; 32]);
    let bob_dev =
        ChatDevice::open_or_create(&bob_path, &bob_master, None, &bob_persona, 1).unwrap();

    // Transport keys for relay mailbox authentication.
    let alice_d1_tkey = key_from_seed(101);
    let bob_tkey = key_from_seed(102);
    let alice_d2_tkey = key_from_seed(103);
    let alice_d1_mbox = mailbox_id(&alice_d1_tkey.verifying_key().to_bytes());
    let bob_mbox = mailbox_id(&bob_tkey.verifying_key().to_bytes());
    let alice_d2_mbox = mailbox_id(&alice_d2_tkey.verifying_key().to_bytes());

    // -------------------------------------------------------------------------
    // Stage 1: ContactCard -> KeyPackage trust & malicious relay substitution
    // -------------------------------------------------------------------------
    let relay1 = spawn_relay(RelayConfig::default()).await;
    let client1 = RelayClient::new_insecure_loopback(&relay1.origin, &relay1.ws_url);

    let knock_token = [0x42u8; 16];
    let card = ContactCard::sign(
        &alice_persona,
        alice_d1_mls_pk,
        "Alice D1",
        vec!["wss://relay.example.invalid/ws".to_string()],
        knock_token,
        now + 3600,
    )
    .unwrap();
    let invite_uri = card.to_invite_uri().unwrap();
    let parsed_card = ContactCard::from_invite_uri(&invite_uri, now).unwrap();

    client1
        .register_token(
            &alice_d1_tkey,
            token_hash(&knock_token),
            TokenKind::ContactKnock {
                max_claims: 2,
                max_welcomes: 2,
                expires_at: now + 3600,
            },
        )
        .await
        .unwrap();
    let alice_d1_kp = alice_d1_dev.create_key_package().unwrap();
    client1
        .upload_keypackages(&alice_d1_tkey, vec![alice_d1_kp.clone()])
        .await
        .unwrap();

    let claim = client1
        .claim_keypackage(alice_d1_mbox, &parsed_card.knock_token)
        .await
        .unwrap();
    let verified_auth = verify_claimed_key_package(
        &parsed_card,
        &claim.key_package,
        &RevocationRegistry::new(),
        now,
    )
    .unwrap();
    assert_eq!(
        verified_auth.persona_pk,
        alice_persona.verifying_key().to_bytes()
    );
    assert_eq!(verified_auth.device_mls_pk, alice_d1_mls_pk);

    // Malicious relay substitution: foreign device KeyPackage is rejected.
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
        verify_claimed_key_package(&parsed_card, &foreign_kp, &RevocationRegistry::new(), now)
            .is_err()
    );

    // Revoked device KeyPackage is also rejected.
    let mut rev_check = RevocationRegistry::new();
    let rev = DeviceRevocation::sign(&alice_persona, alice_d1_mls_pk, 1).unwrap();
    rev_check
        .record_revocation_for_roster(&rev, &roster)
        .unwrap();
    assert!(verify_claimed_key_package(&parsed_card, &claim.key_package, &rev_check, now).is_err());

    // -------------------------------------------------------------------------
    // Stage 2: Welcome delivery over relay & group formation
    // -------------------------------------------------------------------------
    let group_id = b"e2e-phase1-group";
    let mut bob_grp = ChatGroupHandle::create_group(&bob_dev, group_id, true, &roster).unwrap();
    let (_add_commit, welcome_frame) = bob_grp
        .add_leaves(&bob_dev, &[claim.key_package.as_slice()], &roster)
        .unwrap();

    let bob_outbox = bob_dev.storage().pending_outbox_frames().unwrap();
    let (welcome_seq, _) = bob_outbox
        .iter()
        .find(|(_, f)| f == &welcome_frame)
        .cloned()
        .expect("welcome in bob outbox");

    let bob_arc_dev = Arc::new(Mutex::new(bob_dev));
    let bob_arc_grp = Arc::new(Mutex::new(bob_grp));
    let (bob_driver, mut bob_events) = ChatTransportDriver::new(
        client1.clone(),
        Arc::clone(&bob_arc_dev),
        Arc::clone(&bob_arc_grp),
        16,
    )
    .unwrap();

    let welcome_id: [u8; 32] = Sha256::digest(&welcome_frame).into();
    bob_driver
        .register_outbox_obligation(
            welcome_seq,
            OutboxFrameClass::Welcome,
            welcome_id,
            vec![(alice_d1_mbox, claim.welcome_ticket.to_vec())],
        )
        .await
        .unwrap();
    bob_driver
        .dispatch_frame(
            alice_d1_mbox,
            welcome_seq,
            OutboxFrameClass::Welcome,
            welcome_id,
            &claim.welcome_ticket,
            welcome_frame.clone(),
        )
        .await
        .unwrap();

    let (mut alice_ws, _) = client1.connect_ws(&alice_d1_tkey, 0, None).await.unwrap();
    let (w_ws_seq, w_bytes) = match alice_ws.next_msg().await.unwrap().unwrap() {
        WsServerMsg::Frame {
            seq,
            kind: FrameKind::Welcome,
            frame_bytes,
            ..
        } => (seq, frame_bytes),
        other => panic!("expected Welcome frame, got {other:?}"),
    };
    let alice_d1_grp =
        ChatGroupHandle::join_from_welcome(&alice_d1_dev, &w_bytes, Some(group_id), true, &roster)
            .unwrap();
    alice_ws.ack(w_ws_seq).await.unwrap();
    assert!(matches!(
        alice_ws.next_msg().await.unwrap(),
        Some(WsServerMsg::Acked { up_to_seq }) if up_to_seq == w_ws_seq
    ));
    bob_driver
        .confirm_in_flight(welcome_seq, &alice_d1_mbox)
        .await
        .unwrap();

    // Register GroupPost tokens for Bob and Alice D1.
    let group_tok = [0x77u8; 16];
    let (bob_ws, _) = client1.connect_ws(&bob_tkey, 0, None).await.unwrap();
    for k in [&bob_tkey, &alice_d1_tkey] {
        client1
            .register_token(
                k,
                token_hash(&group_tok),
                TokenKind::GroupPost {
                    label_hash: [0x33; 32],
                    expires_at: now + 3600,
                },
            )
            .await
            .unwrap();
    }

    // -------------------------------------------------------------------------
    // Stage 3: Offline PrivateMessage + BlobPointer lazy pull into FsChunkStore
    // -------------------------------------------------------------------------
    drop(bob_ws); // Bob goes offline.

    let alice_d1_arc_dev = Arc::new(Mutex::new(alice_d1_dev));
    let alice_d1_arc_grp = Arc::new(Mutex::new(alice_d1_grp));
    let (alice_d1_driver, alice_d1_events) = ChatTransportDriver::new(
        client1.clone(),
        Arc::clone(&alice_d1_arc_dev),
        Arc::clone(&alice_d1_arc_grp),
        16,
    )
    .unwrap();

    let mut payload = vec![0u8; 128 * 1024];
    StdRng::seed_from_u64(0xE2E1).fill_bytes(&mut payload);
    let encoded_blob = BlobEncoder::encode_bytes(&payload, "application/octet-stream").unwrap();
    client1
        .put_blob(
            &alice_d1_tkey,
            &encoded_blob.pointer.blob_hash,
            encoded_blob.ciphertext.clone(),
        )
        .await
        .unwrap();

    let pointer_bytes = encoded_blob.pointer.to_bytes().unwrap();
    let (art_env, art_frame, msg_env, msg_frame) = {
        let dev = alice_d1_arc_dev.lock().unwrap();
        let mut grp = alice_d1_arc_grp.lock().unwrap();
        let artifact = AppArtifact::sign(
            &alice_persona,
            group_id.to_vec(),
            "mesh.blob".to_string(),
            pointer_bytes,
        )
        .unwrap();
        let (art_env, art_frame) = grp.send_app_state(&dev, &artifact, vec![]).unwrap();
        let (msg_env, msg_frame) = grp
            .send_chat(
                &dev,
                "offline message with attachment",
                vec![art_env.msg_id],
            )
            .unwrap();
        (art_env, art_frame, msg_env, msg_frame)
    };

    for (frame, fid) in [
        (&art_frame, Sha256::digest(&art_frame).into()),
        (&msg_frame, Sha256::digest(&msg_frame).into()),
    ] {
        let seq = alice_d1_arc_dev
            .lock()
            .unwrap()
            .storage()
            .pending_outbox_frames()
            .unwrap()
            .into_iter()
            .find(|(_, f)| f == frame)
            .map(|(s, _)| s)
            .expect("frame in outbox");
        alice_d1_driver
            .dispatch_frame(
                bob_mbox,
                seq,
                OutboxFrameClass::PrivateMessage,
                fid,
                &group_tok,
                frame.clone(),
            )
            .await
            .unwrap();
    }

    // Bob reconnects and processes both offline frames via persist-then-ack.
    let (mut bob_ws, _) = client1
        .connect_ws(&bob_tkey, 0, Some(relay1.boot_id))
        .await
        .unwrap();
    let mut bob_buf = VecDeque::new();
    for expected_ws_seq in [1u64, 2u64] {
        let (s, _, fb) = next_ws_frame(&mut bob_ws, &mut bob_buf).await;
        assert_eq!(s, expected_ws_seq);
        bob_driver
            .process_ws_frame(&mut bob_ws, s, fb, roster.clone())
            .await
            .unwrap();
        wait_for_ack(&mut bob_ws, s, &mut bob_buf).await;
    }

    // Drain Bob's events and verify message + lazy Bao blob pull into FsChunkStore.
    let ev1 = bob_events.recv().await.unwrap();
    let ev2 = bob_events.recv().await.unwrap();
    assert!(matches!(ev1, ChatEvent::AppStateReceived { .. }));
    assert!(matches!(
        ev2,
        ChatEvent::ChatMessageReceived(ref e) if e.msg_id == msg_env.msg_id
    ));

    let received_ptr = {
        let grp = bob_arc_grp.lock().unwrap();
        let art = grp
            .app_artifacts()
            .iter()
            .find(|a| a.namespace == "mesh.blob")
            .expect("artifact stored");
        mesh_chat::blobs::BlobPointer::from_bytes(&art.payload).unwrap()
    };
    let bob_chunks = FsChunkStore::open(
        dir.path().join("bob-chunks"),
        Some(DEFAULT_MAX_BLOB_CACHE_BYTES),
    )
    .unwrap();
    let mut puller = BlobPuller::start(received_ptr.clone()).unwrap();
    while !puller.is_complete() {
        for (start, count) in puller.next_requests(4, MAX_RANGE_CHUNKS) {
            let bao = client1
                .get_blob_range(&received_ptr.blob_hash, start, count)
                .await
                .unwrap();
            let dev = bob_arc_dev.lock().unwrap();
            let store = VaultChunkStore::new(&bob_chunks, dev.storage());
            puller.ingest_range(start, count, &bao, &store).unwrap();
        }
    }
    {
        let dev = bob_arc_dev.lock().unwrap();
        let store = VaultChunkStore::new(&bob_chunks, dev.storage());
        let mut recovered_blob = Vec::new();
        puller.finish(&store, &mut recovered_blob).unwrap();
        assert_eq!(recovered_blob, payload);
    }

    // -------------------------------------------------------------------------
    // Stage 4: Relay crash (boot_id change) & durable Commit/Welcome redelivery
    // -------------------------------------------------------------------------
    let alice_d2_path = dir.path().join("alice-d2.redb");
    let alice_d2_master = MasterKey([0x33u8; 32]);
    let alice_d2_dev =
        ChatDevice::open_or_create(&alice_d2_path, &alice_d2_master, None, &alice_persona, 2)
            .unwrap();
    let alice_d2_kp = alice_d2_dev.create_key_package().unwrap();

    let (d2_commit_frame, d2_welcome_frame) = {
        let dev = alice_d1_arc_dev.lock().unwrap();
        let mut grp = alice_d1_arc_grp.lock().unwrap();
        grp.add_leaves(&dev, &[alice_d2_kp.as_slice()], &roster)
            .unwrap()
    };
    let (d2_commit_seq, d2_welcome_seq) = {
        let dev = alice_d1_arc_dev.lock().unwrap();
        let outbox = dev.storage().pending_outbox_frames().unwrap();
        let c_seq = outbox
            .iter()
            .find(|(_, f)| f == &d2_commit_frame)
            .map(|(s, _)| *s)
            .unwrap();
        let w_seq = outbox
            .iter()
            .find(|(_, f)| f == &d2_welcome_frame)
            .map(|(s, _)| *s)
            .unwrap();
        (c_seq, w_seq)
    };
    let d2_commit_id: [u8; 32] = Sha256::digest(&d2_commit_frame).into();
    let d2_welcome_id: [u8; 32] = Sha256::digest(&d2_welcome_frame).into();

    // Register D2 Welcome on relay 1, dispatch Commit (to Bob) & Welcome (to D2), then crash relay 1.
    let (d2_ws_1, _) = client1.connect_ws(&alice_d2_tkey, 0, None).await.unwrap();
    drop(d2_ws_1);
    let d2_knock_1 = [0x51u8; 16];
    client1
        .register_token(
            &alice_d2_tkey,
            token_hash(&d2_knock_1),
            TokenKind::ContactKnock {
                max_claims: 1,
                max_welcomes: 1,
                expires_at: now + 3600,
            },
        )
        .await
        .unwrap();
    client1
        .upload_keypackages(&alice_d2_tkey, vec![alice_d2_kp.clone()])
        .await
        .unwrap();
    let d2_claim_1 = client1
        .claim_keypackage(alice_d2_mbox, &d2_knock_1)
        .await
        .unwrap();

    alice_d1_driver
        .register_outbox_obligation(
            d2_commit_seq,
            OutboxFrameClass::Commit,
            d2_commit_id,
            vec![(bob_mbox, group_tok.to_vec())],
        )
        .await
        .unwrap();
    alice_d1_driver
        .register_outbox_obligation(
            d2_welcome_seq,
            OutboxFrameClass::Welcome,
            d2_welcome_id,
            vec![(alice_d2_mbox, d2_claim_1.welcome_ticket.to_vec())],
        )
        .await
        .unwrap();
    alice_d1_driver
        .dispatch_frame(
            bob_mbox,
            d2_commit_seq,
            OutboxFrameClass::Commit,
            d2_commit_id,
            &group_tok,
            d2_commit_frame.clone(),
        )
        .await
        .unwrap();
    alice_d1_driver
        .dispatch_frame(
            alice_d2_mbox,
            d2_welcome_seq,
            OutboxFrameClass::Welcome,
            d2_welcome_id,
            &d2_claim_1.welcome_ticket,
            d2_welcome_frame.clone(),
        )
        .await
        .unwrap();

    // Crash relay 1 and boot relay 2 with a new boot_id.
    let old_boot_id = relay1.boot_id;
    drop(bob_ws);
    drop(alice_ws);
    drop(relay1);

    let relay2 = spawn_relay(RelayConfig::default()).await;
    assert_ne!(relay2.boot_id, old_boot_id);
    let client2 = RelayClient::new_insecure_loopback(&relay2.origin, &relay2.ws_url);

    // Re-register mailboxes & tokens on relay 2; CursorExpired triggers re-dispatch from vault.
    let (mut bob_ws2, bob_sub2) = client2
        .connect_ws(&bob_tkey, 2, Some(old_boot_id))
        .await
        .unwrap();
    assert!(matches!(bob_sub2, WsServerMsg::CursorExpired { .. }));
    let (mut d2_ws2, _) = client2
        .connect_ws(&alice_d2_tkey, 0, Some(old_boot_id))
        .await
        .unwrap();
    let (mut d1_ws2, _) = client2
        .connect_ws(&alice_d1_tkey, 0, Some(old_boot_id))
        .await
        .unwrap();

    for k in [&bob_tkey, &alice_d1_tkey, &alice_d2_tkey] {
        client2
            .register_token(
                k,
                token_hash(&group_tok),
                TokenKind::GroupPost {
                    label_hash: [0x33; 32],
                    expires_at: now + 3600,
                },
            )
            .await
            .unwrap();
    }
    let d2_knock_2 = [0x52u8; 16];
    client2
        .register_token(
            &alice_d2_tkey,
            token_hash(&d2_knock_2),
            TokenKind::ContactKnock {
                max_claims: 1,
                max_welcomes: 1,
                expires_at: now + 3600,
            },
        )
        .await
        .unwrap();
    client2
        .upload_keypackages(&alice_d2_tkey, vec![alice_d2_kp])
        .await
        .unwrap();
    let d2_claim_2 = client2
        .claim_keypackage(alice_d2_mbox, &d2_knock_2)
        .await
        .unwrap();

    let affected_bob = alice_d1_driver
        .on_cursor_expired(&bob_mbox, relay2.boot_id, 0)
        .await
        .unwrap();
    let affected_d2 = alice_d1_driver
        .on_cursor_expired(&alice_d2_mbox, relay2.boot_id, 0)
        .await
        .unwrap();
    assert_eq!(affected_bob, vec![d2_commit_seq]);
    assert_eq!(affected_d2, vec![d2_welcome_seq]);

    let pending_redelivery = alice_d1_driver.resume_outbox().await.unwrap();
    assert_eq!(pending_redelivery.len(), 2);

    let alice_d1_driver_2 = ChatTransportDriver::new(
        client2.clone(),
        Arc::clone(&alice_d1_arc_dev),
        Arc::clone(&alice_d1_arc_grp),
        16,
    )
    .unwrap()
    .0;
    for item in pending_redelivery {
        let cap = if item.mailbox_id == alice_d2_mbox {
            d2_claim_2.welcome_ticket.to_vec()
        } else {
            item.capability
        };
        alice_d1_driver_2
            .dispatch_frame(
                item.mailbox_id,
                item.outbox_seq,
                item.frame_class,
                item.frame_id,
                &cap,
                item.frame_bytes,
            )
            .await
            .unwrap();
    }

    // Bob processes redelivered Commit; D2 joins from redelivered Welcome.
    let (bob_c_seq, bob_c_bytes) = match bob_ws2.next_msg().await.unwrap().unwrap() {
        WsServerMsg::Frame {
            seq, frame_bytes, ..
        } => (seq, frame_bytes),
        other => panic!("expected redelivered commit, got {other:?}"),
    };
    let bob_driver_2 = ChatTransportDriver::new(
        client2.clone(),
        Arc::clone(&bob_arc_dev),
        Arc::clone(&bob_arc_grp),
        16,
    )
    .unwrap()
    .0;
    bob_driver_2
        .process_ws_frame(&mut bob_ws2, bob_c_seq, bob_c_bytes, roster.clone())
        .await
        .unwrap();
    assert!(matches!(
        bob_ws2.next_msg().await.unwrap(),
        Some(WsServerMsg::Acked { .. })
    ));

    let (d2_w_seq, d2_w_bytes) = match d2_ws2.next_msg().await.unwrap().unwrap() {
        WsServerMsg::Frame {
            seq,
            kind: FrameKind::Welcome,
            frame_bytes,
            ..
        } => (seq, frame_bytes),
        other => panic!("expected redelivered welcome, got {other:?}"),
    };
    let alice_d2_grp = ChatGroupHandle::join_from_welcome(
        &alice_d2_dev,
        &d2_w_bytes,
        Some(group_id),
        true,
        &roster,
    )
    .unwrap();
    d2_ws2.ack(d2_w_seq).await.unwrap();
    assert!(matches!(
        d2_ws2.next_msg().await.unwrap(),
        Some(WsServerMsg::Acked { .. })
    ));

    assert!(
        alice_d1_driver_2
            .confirm_in_flight(d2_commit_seq, &bob_mbox)
            .await
            .unwrap()
    );
    assert!(
        alice_d1_driver_2
            .confirm_in_flight(d2_welcome_seq, &alice_d2_mbox)
            .await
            .unwrap()
    );
    assert!(
        alice_d1_arc_dev
            .lock()
            .unwrap()
            .storage()
            .pending_outbox_frames()
            .unwrap()
            .is_empty()
    );

    // -------------------------------------------------------------------------
    // Stage 5: redb process restart & D2 HPKE history backfill over relay
    // -------------------------------------------------------------------------
    drop(alice_d1_driver);
    drop(alice_d1_driver_2);
    drop(alice_d1_events);
    drop(alice_d1_arc_grp);
    drop(alice_d1_arc_dev);
    drop(bob_driver);
    drop(bob_driver_2);
    drop(bob_events);
    drop(bob_arc_grp);
    drop(bob_arc_dev);
    drop(alice_d2_grp);
    drop(alice_d2_dev);

    let d1_reopened_dev =
        ChatDevice::open_or_create(&alice_d1_path, &alice_d1_master, None, &alice_persona, 1)
            .unwrap();
    let d1_reopened_grp = ChatGroupHandle::load_from_storage(&d1_reopened_dev, group_id, true)
        .unwrap()
        .unwrap();
    let bob_reopened_dev =
        ChatDevice::open_or_create(&bob_path, &bob_master, None, &bob_persona, 1).unwrap();
    let bob_reopened_grp = ChatGroupHandle::load_from_storage(&bob_reopened_dev, group_id, true)
        .unwrap()
        .unwrap();
    let d2_reopened_dev =
        ChatDevice::open_or_create(&alice_d2_path, &alice_d2_master, None, &alice_persona, 2)
            .unwrap();
    let d2_reopened_grp = ChatGroupHandle::load_from_storage(&d2_reopened_dev, group_id, true)
        .unwrap()
        .unwrap();

    assert_eq!(d1_reopened_grp.chat_archive().len(), 1);
    assert_eq!(bob_reopened_grp.chat_archive().len(), 1);
    assert_eq!(d2_reopened_grp.chat_archive().len(), 0);
    let d2_join_epoch = d2_reopened_grp.epoch();

    // D2 creates an HPKE BackfillRequest; D1 exports the pre-join page and delivers the
    // HistoryOffer over MLS + relay 2.
    let d1_auth_key = key_from_seed(201);
    let d2_auth_key = key_from_seed(202);
    let d1_auth = DeviceAuthorization::sign(
        &alice_persona,
        d1_auth_key.verifying_key().to_bytes(),
        [0x01u8; 16],
        1,
    )
    .unwrap();
    let d2_auth = DeviceAuthorization::sign(
        &alice_persona,
        d2_auth_key.verifying_key().to_bytes(),
        [0x02u8; 16],
        2,
    )
    .unwrap();

    let mut pending_bf = PendingBackfillRequest::create(
        &d2_auth_key,
        &d2_auth,
        group_id.to_vec(),
        d2_join_epoch,
        now + 600,
        None,
    )
    .unwrap();

    let mut exporter = BackfillExporter::new(d1_auth_key, d1_auth).unwrap();
    exporter.set_group_opt_in(group_id.to_vec(), true, 0);
    if let Some(art_rec) = d1_reopened_grp.history().get(&art_env.msg_id) {
        exporter
            .push_record(group_id.to_vec(), art_rec.envelope.clone())
            .unwrap();
    }
    for env in d1_reopened_grp.chat_archive() {
        exporter
            .push_record(group_id.to_vec(), env.clone())
            .unwrap();
    }

    // D1 authorizes D2 using HandleAdmissionProvider (which checks D2's admitted leaf in the group)
    // combined with D2's same-persona DeviceAuthorization.
    let _admitted = HandleAdmissionProvider::new(&d1_reopened_grp, &roster);
    let mut mem_admission = InMemoryAdmissionProvider::default();
    mem_admission.admit(
        group_id.to_vec(),
        alice_persona.verifying_key().to_bytes(),
        d2_auth_key.verifying_key().to_bytes(),
        d2_join_epoch,
    );
    let mut mem_source = InMemoryChunkSource::default();
    let offer_bytes = exporter
        .serve_request(
            &pending_bf.1,
            &roster,
            &mem_admission,
            &RevocationRegistry::new(),
            now,
            300,
            &mut mem_source,
        )
        .unwrap();

    // D1 sends the HistoryOffer over MLS + relay 2 to D2.
    let d1_arc_dev = Arc::new(Mutex::new(d1_reopened_dev));
    let d1_arc_grp = Arc::new(Mutex::new(d1_reopened_grp));
    let (d1_driver_3, _) = ChatTransportDriver::new(
        client2.clone(),
        Arc::clone(&d1_arc_dev),
        Arc::clone(&d1_arc_grp),
        16,
    )
    .unwrap();
    let (_offer_env, offer_frame) = {
        let dev = d1_arc_dev.lock().unwrap();
        let mut grp = d1_arc_grp.lock().unwrap();
        let offer_art = AppArtifact::sign(
            &alice_persona,
            group_id.to_vec(),
            "mesh.backfill.offer".to_string(),
            offer_bytes,
        )
        .unwrap();
        grp.send_app_state(&dev, &offer_art, vec![]).unwrap()
    };
    let offer_outbox_seq = d1_arc_dev
        .lock()
        .unwrap()
        .storage()
        .pending_outbox_frames()
        .unwrap()
        .into_iter()
        .find(|(_, f)| f == &offer_frame)
        .map(|(s, _)| s)
        .unwrap();
    d1_driver_3
        .dispatch_frame(
            alice_d2_mbox,
            offer_outbox_seq,
            OutboxFrameClass::PrivateMessage,
            Sha256::digest(&offer_frame).into(),
            &group_tok,
            offer_frame,
        )
        .await
        .unwrap();

    let d2_arc_dev = Arc::new(Mutex::new(d2_reopened_dev));
    let d2_arc_grp = Arc::new(Mutex::new(d2_reopened_grp));
    let (d2_driver, mut d2_events) = ChatTransportDriver::new(
        client2.clone(),
        Arc::clone(&d2_arc_dev),
        Arc::clone(&d2_arc_grp),
        16,
    )
    .unwrap();
    let (d2_offer_ws_seq, d2_offer_frame) = match d2_ws2.next_msg().await.unwrap().unwrap() {
        WsServerMsg::Frame {
            seq, frame_bytes, ..
        } => (seq, frame_bytes),
        other => panic!("expected offer frame on D2, got {other:?}"),
    };
    d2_driver
        .process_ws_frame(&mut d2_ws2, d2_offer_ws_seq, d2_offer_frame, roster.clone())
        .await
        .unwrap();
    assert!(matches!(
        d2_ws2.next_msg().await.unwrap(),
        Some(WsServerMsg::Acked { .. })
    ));
    let _ = d2_events.recv().await.unwrap();

    let received_offer_bytes = {
        let grp = d2_arc_grp.lock().unwrap();
        grp.app_artifacts()
            .iter()
            .find(|a| a.namespace == "mesh.backfill.offer")
            .expect("offer artifact stored")
            .payload
            .clone()
    };
    let unsealed_pointer = pending_bf
        .0
        .unseal_offer(&received_offer_bytes, &RevocationRegistry::new(), now)
        .unwrap();

    // D2 lazily pulls the HistoryBundle chunks, decrypts, and imports transactionally through
    // ChatGroupHandle::import_history_bundle.
    let d2_chunks = FsChunkStore::open(
        dir.path().join("d2-chunks"),
        Some(DEFAULT_MAX_BLOB_CACHE_BYTES),
    )
    .unwrap();
    let mut bundle_puller = BlobPuller::start(unsealed_pointer.clone()).unwrap();
    let mut recovered_bundle = Vec::new();
    {
        let dev = d2_arc_dev.lock().unwrap();
        let store = VaultChunkStore::new(&d2_chunks, dev.storage());
        while !bundle_puller.is_complete() {
            for (start, count) in bundle_puller.next_requests(4, MAX_RANGE_CHUNKS) {
                let bao = mem_source
                    .serve_range(&unsealed_pointer.blob_hash, start, count)
                    .unwrap();
                bundle_puller
                    .ingest_range(start, count, &bao, &store)
                    .unwrap();
            }
        }
        bundle_puller.finish(&store, &mut recovered_bundle).unwrap();
    }
    let applied = {
        let dev = d2_arc_dev.lock().unwrap();
        let mut grp = d2_arc_grp.lock().unwrap();
        grp.import_history_bundle(&dev, 0, &recovered_bundle)
            .unwrap()
    };
    assert!(applied.imported_count >= 1);
    assert_eq!(d2_arc_grp.lock().unwrap().chat_archive().len(), 1);
    assert_eq!(
        d2_arc_grp
            .lock()
            .unwrap()
            .history()
            .get(&msg_env.msg_id)
            .unwrap()
            .provenance,
        RecordProvenance::BackfilledUnverified
    );

    // Bob sends one live message on relay 2; D1 and D2 both deliver it as LiveMlsVerified.
    let bob_arc_dev_2 = Arc::new(Mutex::new(bob_reopened_dev));
    let bob_arc_grp_2 = Arc::new(Mutex::new(bob_reopened_grp));
    let (bob_driver_3, _) = ChatTransportDriver::new(
        client2.clone(),
        Arc::clone(&bob_arc_dev_2),
        Arc::clone(&bob_arc_grp_2),
        16,
    )
    .unwrap();
    let (live_env, live_frame) = {
        let dev = bob_arc_dev_2.lock().unwrap();
        let mut grp = bob_arc_grp_2.lock().unwrap();
        grp.send_chat(&dev, "post-restart live convergence", vec![])
            .unwrap()
    };
    let live_seq = bob_arc_dev_2
        .lock()
        .unwrap()
        .storage()
        .pending_outbox_frames()
        .unwrap()
        .into_iter()
        .find(|(_, f)| f == &live_frame)
        .map(|(s, _)| s)
        .unwrap();
    let live_id: [u8; 32] = Sha256::digest(&live_frame).into();
    bob_driver_3
        .register_outbox_obligation(
            live_seq,
            OutboxFrameClass::PrivateMessage,
            live_id,
            vec![
                (alice_d1_mbox, group_tok.to_vec()),
                (alice_d2_mbox, group_tok.to_vec()),
            ],
        )
        .await
        .unwrap();
    for mbox in [alice_d1_mbox, alice_d2_mbox] {
        bob_driver_3
            .dispatch_frame(
                mbox,
                live_seq,
                OutboxFrameClass::PrivateMessage,
                live_id,
                &group_tok,
                live_frame.clone(),
            )
            .await
            .unwrap();
    }
    assert!(
        !bob_arc_dev_2
            .lock()
            .unwrap()
            .storage()
            .pending_outbox_frames()
            .unwrap()
            .iter()
            .any(|(s, _)| *s == live_seq)
    );

    let (d1_live_ws_seq, d1_live_bytes) = match d1_ws2.next_msg().await.unwrap().unwrap() {
        WsServerMsg::Frame {
            seq, frame_bytes, ..
        } => (seq, frame_bytes),
        other => panic!("expected live frame on D1, got {other:?}"),
    };
    d1_driver_3
        .process_ws_frame(&mut d1_ws2, d1_live_ws_seq, d1_live_bytes, roster.clone())
        .await
        .unwrap();

    let (d2_live_ws_seq, d2_live_bytes) = match d2_ws2.next_msg().await.unwrap().unwrap() {
        WsServerMsg::Frame {
            seq, frame_bytes, ..
        } => (seq, frame_bytes),
        other => panic!("expected live frame on D2, got {other:?}"),
    };
    d2_driver
        .process_ws_frame(&mut d2_ws2, d2_live_ws_seq, d2_live_bytes, roster)
        .await
        .unwrap();

    assert_eq!(d1_arc_grp.lock().unwrap().chat_archive().len(), 2);
    assert_eq!(d2_arc_grp.lock().unwrap().chat_archive().len(), 2);
    assert_eq!(
        d2_arc_grp
            .lock()
            .unwrap()
            .history()
            .get(&live_env.msg_id)
            .unwrap()
            .provenance,
        RecordProvenance::LiveMlsVerified
    );

    // Final restart of D2 confirms both BackfilledUnverified and LiveMlsVerified records persist.
    drop(d2_driver);
    drop(d2_events);
    drop(d2_arc_grp);
    drop(d2_arc_dev);
    let d2_final_dev =
        ChatDevice::open_or_create(&alice_d2_path, &alice_d2_master, None, &alice_persona, 2)
            .unwrap();
    let d2_final_grp = ChatGroupHandle::load_from_storage(&d2_final_dev, group_id, true)
        .unwrap()
        .unwrap();
    assert_eq!(d2_final_grp.chat_archive().len(), 2);
    assert_eq!(
        d2_final_grp
            .history()
            .get(&msg_env.msg_id)
            .unwrap()
            .provenance,
        RecordProvenance::BackfilledUnverified
    );
    assert_eq!(
        d2_final_grp
            .history()
            .get(&live_env.msg_id)
            .unwrap()
            .provenance,
        RecordProvenance::LiveMlsVerified
    );
}

#[tokio::test]
async fn e2e_tls_relay_end_to_end_mls_exchange() {
    let (relay, cert_der) = spawn_tls_relay(RelayConfig::default()).await;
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

    let dir = TempDir::new().unwrap();
    let now = unix_now();
    let alice_key = key_from_seed(111);
    let bob_key = key_from_seed(112);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
    ]);

    let alice_dev = ChatDevice::open_or_create(
        dir.path().join("tls-alice.redb"),
        &MasterKey([0xA1u8; 32]),
        None,
        &alice_key,
        1,
    )
    .unwrap();
    let bob_dev = ChatDevice::open_or_create(
        dir.path().join("tls-bob.redb"),
        &MasterKey([0xB2u8; 32]),
        None,
        &bob_key,
        1,
    )
    .unwrap();

    let alice_tkey = key_from_seed(121);
    let bob_tkey = key_from_seed(122);
    let alice_mbox = mailbox_id(&alice_tkey.verifying_key().to_bytes());
    let bob_mbox = mailbox_id(&bob_tkey.verifying_key().to_bytes());

    let knock = [0x91u8; 16];
    let card = ContactCard::sign(
        &alice_key,
        alice_dev.device_mls_pk(),
        "Alice TLS",
        vec![relay.ws_url.clone()],
        knock,
        now + 3600,
    )
    .unwrap();
    client
        .register_token(
            &alice_tkey,
            token_hash(&knock),
            TokenKind::ContactKnock {
                max_claims: 1,
                max_welcomes: 1,
                expires_at: now + 3600,
            },
        )
        .await
        .unwrap();
    client
        .upload_keypackages(&alice_tkey, vec![alice_dev.create_key_package().unwrap()])
        .await
        .unwrap();

    let claim = client.claim_keypackage(alice_mbox, &knock).await.unwrap();
    verify_claimed_key_package(&card, &claim.key_package, &RevocationRegistry::new(), now).unwrap();

    let group_id = b"tls-e2e-grp";
    let mut bob_grp = ChatGroupHandle::create_group(&bob_dev, group_id, true, &roster).unwrap();
    let (_, welcome_frame) = bob_grp
        .add_leaves(&bob_dev, &[claim.key_package.as_slice()], &roster)
        .unwrap();

    client
        .post_frame(
            alice_mbox,
            Sha256::digest(&welcome_frame).into(),
            FrameKind::Welcome,
            &claim.welcome_ticket,
            welcome_frame,
        )
        .await
        .unwrap();

    let (mut alice_ws, _) = client.connect_ws(&alice_tkey, 0, None).await.unwrap();
    let (w_seq, w_bytes) = match alice_ws.next_msg().await.unwrap().unwrap() {
        WsServerMsg::Frame {
            seq,
            kind: FrameKind::Welcome,
            frame_bytes,
            ..
        } => (seq, frame_bytes),
        other => panic!("expected Welcome over WSS, got {other:?}"),
    };
    let mut alice_grp =
        ChatGroupHandle::join_from_welcome(&alice_dev, &w_bytes, Some(group_id), true, &roster)
            .unwrap();
    alice_ws.ack(w_seq).await.unwrap();

    let gtok = [0x92u8; 16];
    let (mut bob_ws, _) = client.connect_ws(&bob_tkey, 0, None).await.unwrap();
    client
        .register_token(
            &bob_tkey,
            token_hash(&gtok),
            TokenKind::GroupPost {
                label_hash: [0x12; 32],
                expires_at: now + 3600,
            },
        )
        .await
        .unwrap();

    let (env, msg_frame) = alice_grp
        .send_chat(&alice_dev, "hello over TLS", vec![])
        .unwrap_or_else(|_| unreachable!());
    let bob_driver = ChatTransportDriver::new(
        client.clone(),
        Arc::new(Mutex::new(bob_dev)),
        Arc::new(Mutex::new(bob_grp)),
        8,
    )
    .unwrap()
    .0;
    client
        .post_frame(
            bob_mbox,
            Sha256::digest(&msg_frame).into(),
            FrameKind::Standard,
            &gtok,
            msg_frame,
        )
        .await
        .unwrap();
    let (m_seq, m_bytes) = match bob_ws.next_msg().await.unwrap().unwrap() {
        WsServerMsg::Frame {
            seq, frame_bytes, ..
        } => (seq, frame_bytes),
        other => panic!("expected message over WSS, got {other:?}"),
    };
    let outcome = bob_driver
        .process_ws_frame(&mut bob_ws, m_seq, m_bytes, roster)
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        WsFrameOutcome::Processed(ev) if matches!(&*ev, ChatEvent::ChatMessageReceived(e) if e.msg_id == env.msg_id)
    ));
}
