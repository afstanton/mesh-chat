//! Integration tests for `mesh-chat` `0.1.1` public API additions.

#[cfg(any(feature = "blobs", feature = "transport-protocol"))]
use ed25519_dalek::Signer;
use ed25519_dalek::SigningKey;
use mesh_chat::MAX_STORAGE_VALUE_BYTES;
use mesh_chat::auth::StaticRoster;
use mesh_chat::handle::{ChatDevice, ChatEvent, ChatGroupHandle, HandleError};
use mesh_chat::storage::{EncryptedRedbStorage, MasterKey, MemoryAnchor, StorageError};
use tempfile::TempDir;

fn key_from_seed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn open_existing_and_load_from_storage_reload_without_persona_key() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("device.redb");
    let mk = MasterKey([0x11u8; 32]);
    let persona = key_from_seed(1);

    // Missing vault path fails closed AND does not create any file on disk
    let missing_path = dir.path().join("missing.redb");
    assert!(matches!(
        ChatDevice::open_existing(&missing_path, &mk, None),
        Err(HandleError::Storage(StorageError::Io(_)))
    ));
    assert!(!missing_path.exists());

    // Storage initialized without DEVICE_META_KEY fails closed on load_from_storage
    let empty_vault_path = dir.path().join("empty_vault.redb");
    let empty_storage = EncryptedRedbStorage::open(&empty_vault_path, &mk, None).unwrap();
    assert!(matches!(
        ChatDevice::load_from_storage(empty_storage),
        Err(HandleError::OpenMls(_))
    ));

    let (persona_pk, device_pk) = {
        let dev = ChatDevice::open_or_create(&db_path, &mk, None, &persona, 1).unwrap();
        (dev.persona_pk(), dev.device_mls_pk())
    };

    // Wrong master key fails closed
    assert!(matches!(
        ChatDevice::open_existing(&db_path, &MasterKey([0x99u8; 32]), None),
        Err(HandleError::Storage(StorageError::WrongMasterKey))
    ));

    // Anchor ahead of commit_seq fails closed with RollbackDetected
    assert!(matches!(
        ChatDevice::open_existing(&db_path, &mk, Some(Box::new(MemoryAnchor::new(999)))),
        Err(HandleError::Storage(StorageError::RollbackDetected { .. }))
    ));

    let reopened = ChatDevice::open_existing(&db_path, &mk, None).unwrap();
    assert_eq!(reopened.persona_pk(), persona_pk);
    assert_eq!(reopened.device_mls_pk(), device_pk);
    drop(reopened);

    let storage = EncryptedRedbStorage::open_existing(&db_path, &mk, None).unwrap();
    let loaded = ChatDevice::load_from_storage(storage).unwrap();
    assert_eq!(loaded.persona_pk(), persona_pk);
    assert_eq!(loaded.device_mls_pk(), device_pk);
}

#[test]
fn receive_frame_with_meta_commits_atomically_and_rejects_reserved_keys() {
    let dir = TempDir::new().unwrap();
    let alice_persona = key_from_seed(10);
    let bob_persona = key_from_seed(11);
    let alice = ChatDevice::open_or_create(
        dir.path().join("alice.redb"),
        &MasterKey([0x21u8; 32]),
        None,
        &alice_persona,
        1,
    )
    .unwrap();
    let mut bob = ChatDevice::open_or_create(
        dir.path().join("bob.redb"),
        &MasterKey([0x22u8; 32]),
        None,
        &bob_persona,
        1,
    )
    .unwrap();
    let bob_kp = bob.create_key_package().unwrap();

    let mut roster = StaticRoster::default();
    roster.insert(alice.persona_pk());
    roster.insert(bob.persona_pk());

    let mut alice_grp =
        ChatGroupHandle::create_group(&alice, b"meta-group", false, &roster).unwrap();
    let (_, welcome) = alice_grp
        .add_leaves(&alice, &[bob_kp.as_slice()], &roster)
        .unwrap();
    let mut bob_grp =
        ChatGroupHandle::join_from_welcome(&bob, &welcome, Some(b"meta-group"), false, &roster)
            .unwrap();

    let (_, frame1) = alice_grp.send_chat(&alice, "atomic meta", vec![]).unwrap();

    // Reserved internal mesh/chat/ namespace keys and empty keys are rejected before mutating state
    for bad_key in [
        b"".as_slice(),
        b"mesh/chat/device-meta/v1".as_slice(),
        b"mesh/chat/revocations-meta/v1".as_slice(),
        b"mesh/chat/group-state/v1/meta-group".as_slice(),
        b"mesh/chat/outbox-routes/v1".as_slice(),
        b"mesh/chat/qol/contacts/v1".as_slice(),
        b"mesh/chat/relay-cursor/v1/abc".as_slice(),
    ] {
        assert!(matches!(
            bob_grp.receive_frame_with_meta(&mut bob, &frame1, &roster, Some((bad_key, vec![1]))),
            Err(HandleError::OpenMls(_))
        ));
    }

    // Oversized metadata value is rejected
    assert!(matches!(
        bob_grp.receive_frame_with_meta(
            &mut bob,
            &frame1,
            &roster,
            Some((b"app/too-big", vec![0u8; MAX_STORAGE_VALUE_BYTES + 1]))
        ),
        Err(HandleError::Storage(StorageError::ValueTooLarge(_)))
    ));

    // Invalid frame rolls back metadata
    let meta_key = b"app/custom-cursor/v1";
    assert!(
        bob_grp
            .receive_frame_with_meta(&mut bob, &[0xFF; 8], &roster, Some((meta_key, vec![9])))
            .is_err()
    );
    assert_eq!(bob.storage().get_group_meta(meta_key).unwrap(), None);

    // Valid frame commits MLS state and caller metadata in one transaction
    let ev = bob_grp
        .receive_frame_with_meta(&mut bob, &frame1, &roster, Some((meta_key, vec![42])))
        .unwrap();
    assert!(matches!(ev, ChatEvent::ChatMessageReceived(_)));
    assert_eq!(
        bob.storage().get_group_meta(meta_key).unwrap(),
        Some(vec![42])
    );
}

#[cfg(feature = "transport-protocol")]
#[test]
fn device_sign_auth_proof_and_sign_with_signer_verify() {
    use mesh_chat::transport::{AuthProof, ProtocolError};

    let dir = TempDir::new().unwrap();
    let dev = ChatDevice::open_or_create(
        dir.path().join("auth.redb"),
        &MasterKey([0x33u8; 32]),
        None,
        &key_from_seed(3),
        1,
    )
    .unwrap();

    let nonce = [0x44u8; 32];
    let origin = "https://relay.example.invalid";
    let proof = dev.sign_auth_proof(nonce, origin, 2_000_000_000).unwrap();
    assert_eq!(proof.device_pk, dev.device_mls_pk());
    proof.verify(origin).unwrap();
    assert!(matches!(
        proof.verify("https://wrong.example.invalid"),
        Err(ProtocolError::InvalidDomain)
    ));

    // Weak/bad signature rejected by AuthProof::sign_with_signer
    let bad = AuthProof::sign_with_signer(
        dev.device_mls_pk(),
        |_| Ok([0xFFu8; 64]),
        nonce,
        origin,
        2_000_000_000,
    );
    assert!(matches!(bad, Err(ProtocolError::InvalidSignature)));

    // Signature from a different SigningKey is also rejected
    let other_key = key_from_seed(99);
    let wrong_key_sig = AuthProof::sign_with_signer(
        dev.device_mls_pk(),
        |msg| Ok(other_key.sign(msg).to_bytes()),
        nonce,
        origin,
        2_000_000_000,
    );
    assert!(matches!(
        wrong_key_sig,
        Err(ProtocolError::InvalidSignature)
    ));
}

#[cfg(feature = "transport-protocol")]
#[test]
fn receive_frame_with_relay_cursor_commits_and_rolls_back_atomically() {
    use mesh_chat::transport::{RelayCursor, relay_cursor_meta_key};

    let dir = TempDir::new().unwrap();
    let alice = ChatDevice::open_or_create(
        dir.path().join("alice.redb"),
        &MasterKey([0x51u8; 32]),
        None,
        &key_from_seed(51),
        1,
    )
    .unwrap();
    let mut bob = ChatDevice::open_or_create(
        dir.path().join("bob.redb"),
        &MasterKey([0x52u8; 32]),
        None,
        &key_from_seed(52),
        1,
    )
    .unwrap();
    let bob_kp = bob.create_key_package().unwrap();

    let mut roster = StaticRoster::default();
    roster.insert(alice.persona_pk());
    roster.insert(bob.persona_pk());

    let mut alice_grp =
        ChatGroupHandle::create_group(&alice, b"cursor-group", false, &roster).unwrap();
    let (_, welcome) = alice_grp
        .add_leaves(&alice, &[bob_kp.as_slice()], &roster)
        .unwrap();
    let mut bob_grp =
        ChatGroupHandle::join_from_welcome(&bob, &welcome, Some(b"cursor-group"), false, &roster)
            .unwrap();
    let (_, frame1) = alice_grp.send_chat(&alice, "with cursor", vec![]).unwrap();

    let mbox = [0xAAu8; 32];
    let cursor = RelayCursor {
        boot_id: [0xBBu8; 16],
        last_seq: 7,
    };
    let cursor_key = relay_cursor_meta_key(&mbox);

    assert!(
        bob_grp
            .receive_frame_with_relay_cursor(&mut bob, &[0xFF; 8], &roster, &mbox, &cursor)
            .is_err()
    );
    assert_eq!(bob.storage().get_group_meta(&cursor_key).unwrap(), None);

    let ev = bob_grp
        .receive_frame_with_relay_cursor(&mut bob, &frame1, &roster, &mbox, &cursor)
        .unwrap();
    assert!(matches!(ev, ChatEvent::ChatMessageReceived(_)));
    assert!(bob.storage().get_group_meta(&cursor_key).unwrap().is_some());
}

#[cfg(feature = "blobs")]
#[test]
fn backfill_exporter_and_request_work_directly_from_chat_device() {
    use mesh_chat::blobs::{
        BackfillExporter, BlobPuller, ChunkSource, HandleAdmissionProvider, InMemoryChunkSource,
        PendingBackfillRequest, SparseMemoryStore,
    };

    let dir = TempDir::new().unwrap();
    let persona = key_from_seed(7);
    let peer = key_from_seed(8);

    let d1 = ChatDevice::open_or_create(
        dir.path().join("d1.redb"),
        &MasterKey([0x41u8; 32]),
        None,
        &persona,
        1,
    )
    .unwrap();
    let d2 = ChatDevice::open_or_create(
        dir.path().join("d2.redb"),
        &MasterKey([0x42u8; 32]),
        None,
        &persona,
        2,
    )
    .unwrap();
    let peer_dev = ChatDevice::open_or_create(
        dir.path().join("peer.redb"),
        &MasterKey([0x43u8; 32]),
        None,
        &peer,
        1,
    )
    .unwrap();

    let d2_kp = d2.create_key_package().unwrap();
    let peer_kp = peer_dev.create_key_package().unwrap();

    let mut roster = StaticRoster::default();
    roster.insert(d1.persona_pk());
    roster.insert(peer_dev.persona_pk());

    let group_id = b"backfill-device-api".to_vec();
    let mut d1_grp = ChatGroupHandle::create_group(&d1, &group_id, false, &roster).unwrap();
    let _ = d1_grp
        .add_leaves(&d1, &[peer_kp.as_slice()], &roster)
        .unwrap();
    let (env1, _) = d1_grp
        .send_chat(&d1, "historical msg from d1", vec![])
        .unwrap();
    let (_, welcome_for_d2) = d1_grp
        .add_leaves(&d1, &[d2_kp.as_slice()], &roster)
        .unwrap();
    let d2_join_epoch = d1_grp.epoch();

    let mut d2_grp =
        ChatGroupHandle::join_from_welcome(&d2, &welcome_for_d2, Some(&group_id), false, &roster)
            .unwrap();

    // D1 exports using BackfillExporter::from_device without raw SigningKey extraction
    let mut exporter = BackfillExporter::from_device(&d1).unwrap();
    exporter.set_group_opt_in(group_id.clone(), true, 0);
    exporter.push_record(group_id.clone(), env1).unwrap();

    let now = 1_700_000_000u64;
    let (mut pending_req, req_bytes) = PendingBackfillRequest::create_for_device(
        &d2,
        group_id.clone(),
        d2_join_epoch,
        now + 600,
        None,
    )
    .unwrap();

    let mut chunk_source = InMemoryChunkSource::default();
    let admission = HandleAdmissionProvider::new(&d1_grp, &roster);
    let offer_bytes = exporter
        .serve_request(
            &req_bytes,
            &roster,
            &admission,
            &d1.revocations,
            now,
            600,
            &mut chunk_source,
        )
        .unwrap();

    let pointer = pending_req
        .unseal_offer(&offer_bytes, &d2.revocations, now)
        .unwrap();
    let mut puller = BlobPuller::start(pointer.clone()).unwrap();
    let store = SparseMemoryStore::default();
    while !puller.is_complete() {
        for (start_chunk, chunk_count) in puller.next_requests(4, 16) {
            let bao = chunk_source
                .serve_range(&pointer.blob_hash, start_chunk, chunk_count)
                .unwrap();
            puller
                .ingest_range(start_chunk, chunk_count, &bao, &store)
                .unwrap();
        }
    }
    let mut bundle_bytes = Vec::new();
    puller.finish(&store, &mut bundle_bytes).unwrap();

    let applied = d2_grp.import_history_bundle(&d2, 0, &bundle_bytes).unwrap();
    assert_eq!(applied.imported_count, 1);
}
