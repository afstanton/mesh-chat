use ed25519_dalek::SigningKey;
use mesh_chat::{
    Argon2Params, AuthError, ChatDevice, ChatEvent, ChatGroupHandle, ChatPersonaBinding,
    ControlMessage, DeviceAuthorization, MasterKey, P2pReceiveOutcome, StaticRoster, StorageError,
    compute_p2p_delivery_id, unwrap_master_key, wrap_master_key,
};
use rand::rngs::OsRng;
use tempfile::TempDir;

fn test_master_key(seed: u8) -> MasterKey {
    MasterKey([seed; 32])
}

#[test]
fn chat_persona_binding_verifies_and_rejects_substitutions() {
    let enc_key = SigningKey::generate(&mut OsRng);
    let chat_key = SigningKey::generate(&mut OsRng);
    let other_enc_key = SigningKey::generate(&mut OsRng);
    let card_cbor = b"canonical-contact-card-cbor-bytes";

    let binding = ChatPersonaBinding::sign(&enc_key, &chat_key, card_cbor, 2_000).unwrap();
    let encoded = binding.to_cbor_bytes().unwrap();
    let decoded = ChatPersonaBinding::from_cbor_bytes(&encoded).unwrap();

    let enc_pk = enc_key.verifying_key().to_bytes();
    decoded.verify(&enc_pk, card_cbor, 1_000).unwrap();

    // Wrong encounter key fails closed.
    let wrong_enc_pk = other_enc_key.verifying_key().to_bytes();
    assert!(matches!(
        decoded.verify(&wrong_enc_pk, card_cbor, 1_000),
        Err(AuthError::InvalidPublicKey)
    ));

    // Substituted ContactCard fails closed.
    assert!(matches!(
        decoded.verify(&enc_pk, b"substituted-card-cbor", 1_000),
        Err(AuthError::ContactCardHashMismatch)
    ));

    // Expired binding fails closed.
    assert!(matches!(
        decoded.verify(&enc_pk, card_cbor, 2_001),
        Err(AuthError::Expired)
    ));

    // Tampered chat_persona_pk fails signature verification.
    let mut tampered = decoded.clone();
    tampered.chat_persona_pk = other_enc_key.verifying_key().to_bytes();
    assert!(matches!(
        tampered.verify(&enc_pk, card_cbor, 1_000),
        Err(AuthError::InvalidSignature)
    ));
}

#[test]
fn argon2id_wrap_and_unwrap_master_key() {
    let master = test_master_key(0x5A);
    let params = Argon2Params {
        m_cost_kib: 8_192,
        t_cost: 1,
        p_cost: 1,
    };
    let passphrase = "correct horse battery staple";
    let wrapped = wrap_master_key(&master, passphrase, params).unwrap();
    assert_eq!(wrapped.len(), mesh_chat::WRAPPED_MASTER_KEY_BYTES);

    let unwrapped = unwrap_master_key(&wrapped, passphrase).unwrap();
    assert_eq!(unwrapped.0, master.0);

    // Wrong passphrase fails AEAD auth.
    assert!(matches!(
        unwrap_master_key(&wrapped, "wrong passphrase 12345"),
        Err(StorageError::AuthFailed)
    ));

    // Tampered header (salt byte) fails AAD check.
    let mut tampered = wrapped.clone();
    tampered[15] ^= 0x01;
    assert!(matches!(
        unwrap_master_key(&tampered, passphrase),
        Err(StorageError::AuthFailed)
    ));

    // Short passphrase rejected before KDF.
    assert!(matches!(
        wrap_master_key(&master, "too short", params),
        Err(StorageError::InvalidKeyWrap(_))
    ));
}

#[test]
fn delegated_d2_enrollment_without_persona_seed() {
    let dir = TempDir::new().unwrap();
    let d1_path = dir.path().join("d1.redb");
    let d2_path = dir.path().join("d2.redb");

    let persona_key = SigningKey::generate(&mut OsRng);
    let d1_master = test_master_key(1);
    let d2_master = test_master_key(2);

    let d1 = ChatDevice::open_or_create(&d1_path, &d1_master, None, &persona_key, 1).unwrap();
    assert_eq!(d1.persona_pk(), persona_key.verifying_key().to_bytes());

    // D2 prepares enrollment without ever holding persona_key.
    let pending = ChatDevice::prepare_delegated_enrollment(&d2_path, &d2_master, None).unwrap();
    // Idempotent if called again before finalization.
    let pending_again =
        ChatDevice::prepare_delegated_enrollment(&d2_path, &d2_master, None).unwrap();
    assert_eq!(pending, pending_again);

    // Mismatched device key is rejected.
    let other_device_pk = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
    let wrong_auth =
        DeviceAuthorization::sign(&persona_key, other_device_pk, pending.device_nonce, 2).unwrap();
    assert!(
        ChatDevice::open_with_device_authorization(&d2_path, &d2_master, None, wrong_auth).is_err()
    );

    // D1 signs authorization for D2's staged key + nonce.
    let d2_auth =
        DeviceAuthorization::sign(&persona_key, pending.device_mls_pk, pending.device_nonce, 2)
            .unwrap();
    let d2 =
        ChatDevice::open_with_device_authorization(&d2_path, &d2_master, None, d2_auth).unwrap();
    assert_eq!(d2.persona_pk(), d1.persona_pk());
    assert_eq!(d2.device_mls_pk(), pending.device_mls_pk);
    drop(d2);

    // D2 reloads cleanly via open_existing.
    let d2_reloaded = ChatDevice::open_existing(&d2_path, &d2_master, None).unwrap();
    assert_eq!(d2_reloaded.device_mls_pk(), pending.device_mls_pk);
}

#[test]
fn receive_p2p_frame_dedup_crash_safe_receipt_and_no_loop() {
    let dir = TempDir::new().unwrap();
    let alice_path = dir.path().join("alice.redb");
    let bob_path = dir.path().join("bob.redb");

    let alice_persona = SigningKey::generate(&mut OsRng);
    let bob_persona = SigningKey::generate(&mut OsRng);
    let alice_master = test_master_key(10);
    let bob_master = test_master_key(11);

    let mut alice =
        ChatDevice::open_or_create(&alice_path, &alice_master, None, &alice_persona, 1).unwrap();
    let mut bob =
        ChatDevice::open_or_create(&bob_path, &bob_master, None, &bob_persona, 1).unwrap();

    let roster = StaticRoster::from_members([alice.persona_pk(), bob.persona_pk()]);
    let group_id = b"p2p-dedup-group".to_vec();

    let mut alice_grp = ChatGroupHandle::create_group(&alice, &group_id, true, &roster).unwrap();
    let bob_kp = bob.create_key_package().unwrap();
    let (_, welcome) = alice_grp.add_leaves(&alice, &[&bob_kp], &roster).unwrap();
    let mut bob_grp =
        ChatGroupHandle::join_from_welcome(&bob, &welcome, Some(&group_id), true, &roster).unwrap();

    let (_, msg_frame) = alice_grp
        .send_chat(&alice, "hello over p2p", Vec::new())
        .unwrap();
    let expected_delivery_id = compute_p2p_delivery_id(&group_id, &msg_frame);

    // First arrival processes and records a crash-safe PendingReceiptObligation.
    let outcome1 = bob_grp
        .receive_p2p_frame(&mut bob, &msg_frame, &roster, true)
        .unwrap();
    assert!(matches!(
        outcome1,
        P2pReceiveOutcome::Processed {
            ref event,
            delivery_id,
            receipt_needed: true,
        } if matches!(**event, ChatEvent::ChatMessageReceived(_)) && delivery_id == expected_delivery_id
    ));
    let obligations = bob.pending_receipt_obligations().unwrap();
    assert_eq!(obligations.len(), 1);
    assert_eq!(obligations[0].delivery_id, expected_delivery_id);

    // Simulate Bob crashing & restarting before sending the receipt.
    drop(bob_grp);
    drop(bob);
    let mut bob = ChatDevice::open_existing(&bob_path, &bob_master, None).unwrap();
    let mut bob_grp = ChatGroupHandle::load_from_storage(&bob, &group_id, true)
        .unwrap()
        .unwrap();

    // Pending receipt obligation survived restart.
    assert_eq!(bob.pending_receipt_obligations().unwrap().len(), 1);

    // Multi-path duplicate after restart returns AlreadyProcessed with receipt_needed = true.
    let outcome2 = bob_grp
        .receive_p2p_frame(&mut bob, &msg_frame, &roster, true)
        .unwrap();
    assert_eq!(
        outcome2,
        P2pReceiveOutcome::AlreadyProcessed {
            delivery_id: expected_delivery_id,
            receipt_needed: true,
        }
    );

    // Bob sends DeliveryReceipt and acknowledges the obligation.
    let (_, receipt_frame) = bob_grp
        .send_delivery_receipt(&bob, expected_delivery_id)
        .unwrap();
    assert!(
        bob.acknowledge_receipt_sent(&group_id, &expected_delivery_id)
            .unwrap()
    );
    assert!(bob.pending_receipt_obligations().unwrap().is_empty());

    // Alice receives DeliveryReceipt via receive_p2p_frame: No-Loop Rule => receipt_needed = false.
    let receipt_outcome = alice_grp
        .receive_p2p_frame(&mut alice, &receipt_frame, &roster, true)
        .unwrap();
    match receipt_outcome {
        P2pReceiveOutcome::Processed {
            event,
            receipt_needed,
            ..
        } => {
            let ChatEvent::ControlReceived(env) = *event else {
                panic!("expected ControlReceived");
            };
            assert!(!receipt_needed);
            let ctrl = ControlMessage::decode(&env.body).unwrap();
            assert_eq!(
                ctrl,
                ControlMessage::DeliveryReceipt {
                    delivery_id: expected_delivery_id,
                    recipient_device_pk: bob.device_mls_pk(),
                }
            );
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert!(alice.pending_receipt_obligations().unwrap().is_empty());
}

#[cfg(feature = "transport-protocol")]
#[test]
fn outbox_tracker_p2p_forwarded_lifecycle() {
    use mesh_chat::{OutboxFrameClass, OutboxTracker};

    let mut tracker = OutboxTracker::new();
    let m1 = [1u8; 32];
    let m2 = [2u8; 32];
    let frame_id = [9u8; 32];
    let delivery_id = [7u8; 32];

    tracker.register_obligation(
        42,
        OutboxFrameClass::PrivateMessage,
        frame_id,
        vec![(m1, vec![]), (m2, vec![])],
    );

    // Forwarding preserves obligation until confirmed or expired.
    assert!(tracker.mark_forwarded(42, &m1, delivery_id, 1_000));
    // Delayed relay enqueue ack must NOT retire Forwarded PrivateMessage obligations.
    assert!(!tracker.on_enqueued(42, &m1, [0xAA; 16], 1));
    assert_eq!(tracker.forwarded_destinations().len(), 1);
    assert!(
        tracker
            .confirm_delivered_by_delivery_id(&delivery_id, &m1)
            .is_empty()
    );

    // Remaining destination m2 forwarded and expired after 7 days.
    assert!(tracker.mark_forwarded(42, &m2, delivery_id, 1_000));
    let retired = tracker.expire_forwarded(1_000 + 7 * 24 * 3600, 7 * 24 * 3600);
    assert_eq!(retired, vec![42]);
    assert!(tracker.forwarded_destinations().is_empty());
}

#[test]
fn verify_delivery_receipt_envelope_rejects_forged_recipient_device_pk() {
    let dir = TempDir::new().unwrap();
    let alice_key = SigningKey::generate(&mut OsRng);
    let bob_key = SigningKey::generate(&mut OsRng);
    let carol_key = SigningKey::generate(&mut OsRng);
    let alice = ChatDevice::open_or_create(
        dir.path().join("a_rcpt.redb"),
        &test_master_key(31),
        None,
        &alice_key,
        1,
    )
    .unwrap();
    let bob = ChatDevice::open_or_create(
        dir.path().join("b_rcpt.redb"),
        &test_master_key(32),
        None,
        &bob_key,
        1,
    )
    .unwrap();
    let carol = ChatDevice::open_or_create(
        dir.path().join("c_rcpt.redb"),
        &test_master_key(33),
        None,
        &carol_key,
        1,
    )
    .unwrap();

    let roster =
        StaticRoster::from_members([alice.persona_pk(), bob.persona_pk(), carol.persona_pk()]);
    let group_id = b"rcpt-auth-grp".to_vec();
    let mut alice_grp = ChatGroupHandle::create_group(&alice, &group_id, false, &roster).unwrap();
    let bob_kp = bob.create_key_package().unwrap();
    let carol_kp = carol.create_key_package().unwrap();
    let (_, welcome) = alice_grp
        .add_leaves(&alice, &[&bob_kp, &carol_kp], &roster)
        .unwrap();
    let mut bob_grp =
        ChatGroupHandle::join_from_welcome(&bob, &welcome, Some(&group_id), false, &roster)
            .unwrap();

    let delivery_id = [0x42; 32];
    let (valid_env, _) = bob_grp.send_delivery_receipt(&bob, delivery_id).unwrap();
    assert_eq!(
        ControlMessage::verify_delivery_receipt_envelope(&valid_env).unwrap(),
        (delivery_id, bob.device_mls_pk())
    );

    // Forged envelope where Bob claims recipient_device_pk == carol.device_mls_pk().
    let mut forged_env = valid_env;
    forged_env.body = ControlMessage::delivery_receipt(delivery_id, carol.device_mls_pk())
        .encode()
        .unwrap();
    assert!(matches!(
        ControlMessage::verify_delivery_receipt_envelope(&forged_env),
        Err(mesh_chat::HandleError::Auth(AuthError::InvalidPublicKey))
    ));
}

#[cfg(feature = "transport-protocol")]
#[test]
fn chat_persona_binding_verify_with_contact_card_rejects_mismatched_persona() {
    use mesh_chat::ContactCard;

    let enc_key = SigningKey::generate(&mut OsRng);
    let persona_a = SigningKey::generate(&mut OsRng);
    let persona_b = SigningKey::generate(&mut OsRng);
    let device_b = SigningKey::generate(&mut OsRng);

    let card_a = ContactCard::sign(
        &persona_a,
        persona_a.verifying_key().to_bytes(),
        "Alice",
        vec!["https://relay.example".to_string()],
        [1u8; 16],
        2_000,
    )
    .unwrap();
    let card_b = ContactCard::sign(
        &persona_b,
        device_b.verifying_key().to_bytes(),
        "Bob",
        vec!["https://relay.example".to_string()],
        [2u8; 16],
        2_000,
    )
    .unwrap();

    let card_a_bytes = card_a.to_bytes().unwrap();
    let card_b_bytes = card_b.to_bytes().unwrap();

    let binding_a_on_card_a =
        ChatPersonaBinding::sign(&enc_key, &persona_a, &card_a_bytes, 2_000).unwrap();
    let verified = binding_a_on_card_a
        .verify_with_contact_card(&enc_key.verifying_key().to_bytes(), &card_a_bytes, 1_000)
        .unwrap();
    assert_eq!(verified.persona_pk, persona_a.verifying_key().to_bytes());

    // Persona A signs a binding over Persona B's ContactCard => must fail closed.
    let mismatch_binding =
        ChatPersonaBinding::sign(&enc_key, &persona_a, &card_b_bytes, 2_000).unwrap();
    assert!(matches!(
        mismatch_binding.verify_with_contact_card(
            &enc_key.verifying_key().to_bytes(),
            &card_b_bytes,
            1_000,
        ),
        Err(AuthError::InvalidPublicKey)
    ));
}

#[cfg(feature = "blobs")]
#[test]
fn backfill_exporter_persists_opt_ins_and_replay_table_across_restart() {
    use mesh_chat::{
        BackfillError, BackfillExporter, InMemoryAdmissionProvider, InMemoryChunkSource,
        PendingBackfillRequest, RevocationRegistry,
    };

    let dir = TempDir::new().unwrap();
    let d1_path = dir.path().join("d1_bf.redb");
    let d2_path = dir.path().join("d2_bf.redb");
    let persona_key = SigningKey::generate(&mut OsRng);
    let d1_master = test_master_key(20);
    let d2_master = test_master_key(21);

    let d1 = ChatDevice::open_or_create(&d1_path, &d1_master, None, &persona_key, 1).unwrap();
    let pending = ChatDevice::prepare_delegated_enrollment(&d2_path, &d2_master, None).unwrap();
    let d2_auth =
        DeviceAuthorization::sign(&persona_key, pending.device_mls_pk, pending.device_nonce, 2)
            .unwrap();
    let d2 =
        ChatDevice::open_with_device_authorization(&d2_path, &d2_master, None, d2_auth).unwrap();

    let group_id = b"bf-persist-group".to_vec();
    let roster = StaticRoster::from_members([d1.persona_pk()]);
    let mut admission = InMemoryAdmissionProvider::default();
    admission.admit(group_id.clone(), d2.persona_pk(), d2.device_mls_pk(), 1);
    let revocations = RevocationRegistry::new();
    let mut chunk_source = InMemoryChunkSource::default();

    let mut exporter = BackfillExporter::from_device(&d1).unwrap();
    exporter
        .set_group_opt_in_persisted(&d1, group_id.clone(), true, 0)
        .unwrap();

    let (_pending_req, req_bytes) =
        PendingBackfillRequest::create_for_device(&d2, group_id.clone(), 1, 2_000, None).unwrap();

    let _offer_bytes = exporter
        .serve_request_persisted(
            &d1,
            &req_bytes,
            &roster,
            &admission,
            &revocations,
            1_000,
            600,
            &mut chunk_source,
        )
        .unwrap();

    // Restart D1 and reload BackfillExporter from vault storage.
    drop(exporter);
    drop(d1);
    let d1_restarted = ChatDevice::open_existing(&d1_path, &d1_master, None).unwrap();
    let mut exporter_restarted = BackfillExporter::from_device(&d1_restarted).unwrap();

    // Replaying the same BackfillRequest after restart is rejected.
    let replay_err = exporter_restarted
        .serve_request_persisted(
            &d1_restarted,
            &req_bytes,
            &roster,
            &admission,
            &revocations,
            1_050,
            600,
            &mut chunk_source,
        )
        .unwrap_err();
    assert!(matches!(replay_err, BackfillError::ReplayedRequest));
}
