use std::fs::{self, File};
use std::io::Write;
use std::sync::Arc;
use std::time::Instant;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use tempfile::TempDir;

use mesh_chat::limits::{MAX_CHUNK_FILE_BYTES, MAX_TX_BYTES, MAX_TX_OPS};
use mesh_chat::{
    EncryptedOpenMlsProvider, EncryptedRedbStorage, FsChunkStore, MasterKey, StorageError,
};

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

fn make_credential(
    provider: &EncryptedOpenMlsProvider,
    identity: &[u8],
) -> (CredentialWithKey, SignatureKeyPair) {
    let cred = BasicCredential::new(identity.to_vec());
    let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
    let tx = provider.storage().begin_tx().unwrap();
    signer.store(provider.storage()).unwrap();
    tx.commit().unwrap();
    (
        CredentialWithKey {
            credential: cred.into(),
            signature_key: signer.public().into(),
        },
        signer,
    )
}

fn make_key_package(
    provider: &EncryptedOpenMlsProvider,
    cred: &CredentialWithKey,
    signer: &SignatureKeyPair,
) -> KeyPackage {
    let tx = provider.storage().begin_tx().unwrap();
    let kp = KeyPackage::builder()
        .build(CIPHERSUITE, provider, signer, cred.clone())
        .unwrap();
    tx.commit().unwrap();
    kp.key_package().clone()
}

#[test]
fn openmls_restart_round_trip_and_persist_before_send() {
    let dir = TempDir::new().unwrap();
    let alice_db = dir.path().join("alice.redb");
    let bob_db = dir.path().join("bob.redb");
    let alice_key = MasterKey([0x11; 32]);
    let bob_key = MasterKey([0x22; 32]);

    let (group_id, alice_cred, alice_signer, bob_cred, bob_signer) = {
        let alice_prov = EncryptedOpenMlsProvider::new(
            EncryptedRedbStorage::open(&alice_db, &alice_key, None).unwrap(),
        );
        let bob_prov = EncryptedOpenMlsProvider::new(
            EncryptedRedbStorage::open(&bob_db, &bob_key, None).unwrap(),
        );

        let (alice_cred, alice_signer) = make_credential(&alice_prov, b"alice-persona-pk-sentinel");
        let (bob_cred, bob_signer) = make_credential(&bob_prov, b"bob-persona-pk-sentinel");
        let bob_kp = make_key_package(&bob_prov, &bob_cred, &bob_signer);

        let group_config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();

        let tx = alice_prov.storage().begin_tx().unwrap();
        let mut alice_group = MlsGroup::new(
            &alice_prov,
            &alice_signer,
            &group_config,
            alice_cred.clone(),
        )
        .unwrap();
        let (_commit, welcome, _) = alice_group
            .add_members(&alice_prov, &alice_signer, &[bob_kp])
            .unwrap();
        alice_group.merge_pending_commit(&alice_prov).unwrap();
        let group_id = alice_group.group_id().clone();
        tx.commit().unwrap();

        let welcome_bytes = welcome.tls_serialize_detached().unwrap();
        let welcome_in = MlsMessageIn::tls_deserialize(&mut welcome_bytes.as_slice()).unwrap();
        let welcome_body = match welcome_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => panic!("expected Welcome"),
        };

        let tx_b = bob_prov.storage().begin_tx().unwrap();
        let staged = StagedWelcome::new_from_welcome(
            &bob_prov,
            group_config.join_config(),
            welcome_body,
            None,
        )
        .unwrap();
        let mut bob_group = staged.into_group(&bob_prov).unwrap();
        tx_b.commit().unwrap();

        for step in 1..=10u64 {
            let tx_a = alice_prov.storage().begin_tx().unwrap();
            let (commit_msg, _welcome_opt, _) = alice_group
                .self_update(&alice_prov, &alice_signer, LeafNodeParameters::default())
                .unwrap()
                .into_contents();
            alice_group.merge_pending_commit(&alice_prov).unwrap();
            let app_msg = alice_group
                .create_message(
                    &alice_prov,
                    &alice_signer,
                    format!("hello-epoch-{step}").as_bytes(),
                )
                .unwrap();
            let commit_bytes = commit_msg.tls_serialize_detached().unwrap();
            let app_bytes = app_msg.tls_serialize_detached().unwrap();
            alice_prov
                .storage()
                .stage_outbox_frame(commit_bytes.clone())
                .unwrap();
            alice_prov
                .storage()
                .stage_outbox_frame(app_bytes.clone())
                .unwrap();
            let receipt = tx_a.commit().unwrap();
            assert_eq!(receipt.released_outbox.len(), 2);

            let tx_b = bob_prov.storage().begin_tx().unwrap();
            let mls_in = MlsMessageIn::tls_deserialize(&mut commit_bytes.as_slice()).unwrap();
            let proc_msg = bob_group
                .process_message(&bob_prov, mls_in.try_into_protocol_message().unwrap())
                .unwrap();
            if let ProcessedMessageContent::StagedCommitMessage(sc) = proc_msg.into_content() {
                bob_group.merge_staged_commit(&bob_prov, *sc).unwrap();
            } else {
                panic!("expected staged commit");
            }
            let app_in = MlsMessageIn::tls_deserialize(&mut app_bytes.as_slice()).unwrap();
            let proc_app = bob_group
                .process_message(&bob_prov, app_in.try_into_protocol_message().unwrap())
                .unwrap();
            match proc_app.into_content() {
                ProcessedMessageContent::ApplicationMessage(am) => {
                    assert_eq!(am.into_bytes(), format!("hello-epoch-{step}").as_bytes());
                }
                _ => panic!("expected application message"),
            }
            tx_b.commit().unwrap();
        }

        assert_eq!(alice_group.epoch().as_u64(), 11);
        assert_eq!(bob_group.epoch().as_u64(), 11);
        (group_id, alice_cred, alice_signer, bob_cred, bob_signer)
    };

    let alice_prov2 = EncryptedOpenMlsProvider::new(
        EncryptedRedbStorage::open(&alice_db, &alice_key, None).unwrap(),
    );
    let bob_prov2 =
        EncryptedOpenMlsProvider::new(EncryptedRedbStorage::open(&bob_db, &bob_key, None).unwrap());

    let mut alice_group2 = MlsGroup::load(alice_prov2.storage(), &group_id)
        .unwrap()
        .expect("alice group loaded");
    let mut bob_group2 = MlsGroup::load(bob_prov2.storage(), &group_id)
        .unwrap()
        .expect("bob group loaded");
    assert_eq!(alice_group2.epoch().as_u64(), 11);
    assert_eq!(bob_group2.epoch().as_u64(), 11);

    let tx_a = alice_prov2.storage().begin_tx().unwrap();
    let msg = alice_group2
        .create_message(&alice_prov2, &alice_signer, b"post-restart-secret-msg")
        .unwrap();
    let msg_bytes = msg.tls_serialize_detached().unwrap();
    let outbox_seq = alice_prov2
        .storage()
        .stage_outbox_frame(msg_bytes.clone())
        .unwrap();
    let receipt = tx_a.commit().unwrap();
    assert_eq!(receipt.released_outbox.len(), 1);
    assert_eq!(
        alice_prov2.storage().pending_outbox_frames().unwrap().len(),
        21
    );

    let tx_ack = alice_prov2.storage().begin_tx().unwrap();
    alice_prov2.storage().ack_outbox_frame(outbox_seq).unwrap();
    tx_ack.commit().unwrap();

    let tx_b = bob_prov2.storage().begin_tx().unwrap();
    let msg_in = MlsMessageIn::tls_deserialize(&mut msg_bytes.as_slice()).unwrap();
    let proc_msg = bob_group2
        .process_message(&bob_prov2, msg_in.try_into_protocol_message().unwrap())
        .unwrap();
    match proc_msg.into_content() {
        ProcessedMessageContent::ApplicationMessage(am) => {
            assert_eq!(am.into_bytes(), b"post-restart-secret-msg");
        }
        _ => panic!("expected app message"),
    }
    tx_b.commit().unwrap();

    let _ = (alice_cred, bob_cred, bob_signer);
}

#[test]
fn outbox_sequence_high_water_mark_persists_across_drain_and_reopen() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("outbox_seq.redb");
    let key = MasterKey([0x66; 32]);

    {
        let s = EncryptedRedbStorage::open(&db_path, &key, None).unwrap();
        let tx = s.begin_tx().unwrap();
        let seq1 = s.stage_outbox_frame(b"frame-1".to_vec()).unwrap();
        assert_eq!(seq1, 1);
        tx.commit().unwrap();

        let tx_ack = s.begin_tx().unwrap();
        s.ack_outbox_frame(seq1).unwrap();
        tx_ack.commit().unwrap();
        assert!(s.pending_outbox_frames().unwrap().is_empty());
    }

    // Reopen after outbox drained: sequence must continue at 2, not reset to 1.
    let s2 = EncryptedRedbStorage::open(&db_path, &key, None).unwrap();
    let tx2 = s2.begin_tx().unwrap();
    let seq2 = s2.stage_outbox_frame(b"frame-2".to_vec()).unwrap();
    assert_eq!(seq2, 2);
    tx2.commit().unwrap();

    // Delayed ack for seq 1 must not delete seq 2.
    let tx_late = s2.begin_tx().unwrap();
    s2.ack_outbox_frame(1).unwrap();
    tx_late.commit().unwrap();

    let pending = s2.pending_outbox_frames().unwrap();
    assert_eq!(pending, vec![(2, b"frame-2".to_vec())]);
}

#[test]
fn fs_chunk_store_durability_cleanup_preflight_bounded_read_and_eviction() {
    let dir = TempDir::new().unwrap();
    let cache_dir = dir.path().join("chunks");

    let hash_a = [0x11u8; 32];
    let hash_b = [0x22u8; 32];
    let hash_c = [0x33u8; 32];

    let store = FsChunkStore::open(&cache_dir, Some(32 * 1024)).unwrap();

    assert!(matches!(
        store.write_verified_chunk(&hash_a, 0, &vec![0u8; MAX_CHUNK_FILE_BYTES + 1]),
        Err(StorageError::ChunkTooLarge(_))
    ));

    let chunk = vec![0xABu8; MAX_CHUNK_FILE_BYTES];
    assert!(
        store
            .write_verified_chunk(&hash_a, 0, &chunk)
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .write_verified_chunk(&hash_b, 0, &chunk)
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.current_bytes(), 32 * 1024);

    let chunk_v2 = vec![0xCDu8; MAX_CHUNK_FILE_BYTES];
    assert!(
        store
            .write_verified_chunk(&hash_a, 0, &chunk_v2)
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.read_chunk(&hash_a, 0).unwrap().unwrap(), chunk_v2);

    let _ = store.read_chunk(&hash_b, 0).unwrap();
    let evicted = store.write_verified_chunk(&hash_a, 1, &chunk).unwrap();
    assert_eq!(evicted.into_vec(), vec![hash_b]);
    assert!(store.read_chunk(&hash_a, 0).unwrap().is_some());
    assert!(store.read_chunk(&hash_a, 1).unwrap().is_some());
    assert!(store.read_chunk(&hash_b, 0).unwrap().is_none());

    let evicted_c = store.write_verified_chunk(&hash_c, 0, &chunk).unwrap();
    assert_eq!(evicted_c.into_vec(), vec![hash_a]);
    assert!(store.read_chunk(&hash_a, 0).unwrap().is_none());
    assert!(store.read_chunk(&hash_c, 0).unwrap().is_some());

    store.pin_blob(hash_c);
    assert!(
        store
            .write_verified_chunk(&hash_b, 0, &chunk)
            .unwrap()
            .is_empty()
    );
    store.pin_blob(hash_b);
    assert!(matches!(
        store.write_verified_chunk(&hash_a, 0, &chunk),
        Err(StorageError::CacheQuotaExceeded)
    ));

    // Preflight quota check: if unpinned hash_b (16 KiB) cannot cover a 32 KiB quota when
    // hash_c (16 KiB) is pinned and we write a 16 KiB chunk while hash_c is 24 KiB?
    // Test with a 24 KiB quota store: 16 KiB pinned + 8 KiB unpinned; writing 16 KiB fails
    // WITHOUT deleting the 8 KiB unpinned blob.
    let preflight_dir = dir.path().join("preflight");
    let preflight_store = FsChunkStore::open(&preflight_dir, Some(24 * 1024)).unwrap();
    let _ = preflight_store
        .write_verified_chunk(&hash_c, 0, &vec![1u8; 16 * 1024])
        .unwrap();
    preflight_store.pin_blob(hash_c);
    let _ = preflight_store
        .write_verified_chunk(&hash_b, 0, &vec![2u8; 8 * 1024])
        .unwrap();
    assert!(matches!(
        preflight_store.write_verified_chunk(&hash_a, 0, &vec![3u8; 16 * 1024]),
        Err(StorageError::CacheQuotaExceeded)
    ));
    assert!(preflight_store.read_chunk(&hash_b, 0).unwrap().is_some());

    // Bounded chunk read rejects oversized on-disk chunk without reading past MAX_CHUNK_FILE_BYTES + 1.
    let oversized_path = cache_dir.join("2222").join("22".repeat(32)).join("7.chunk");
    let mut big_f = File::create(&oversized_path).unwrap();
    big_f
        .write_all(&vec![0xEFu8; MAX_CHUNK_FILE_BYTES + 4096])
        .unwrap();
    assert!(matches!(
        store.read_chunk(&hash_b, 7),
        Err(StorageError::ChunkTooLarge(n)) if n == MAX_CHUNK_FILE_BYTES + 1
    ));

    // Orphan .tmp file swept on reopen.
    let orphan_tmp = cache_dir
        .join("2222")
        .join("22".repeat(32))
        .join("99.chunk.tmp.9999.1");
    let mut f = File::create(&orphan_tmp).unwrap();
    f.write_all(b"partial-crash").unwrap();
    drop(store);

    let reopened = FsChunkStore::open(&cache_dir, Some(32 * 1024)).unwrap();
    assert!(!orphan_tmp.exists());
    assert!(reopened.read_chunk(&hash_b, 99).unwrap().is_none());
    reopened.delete_blob(&hash_b).unwrap();
    assert_eq!(reopened.current_bytes(), 16 * 1024);
}

#[test]
fn scale_compaction_and_bao_checkpoint_helpers() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("scale.redb");
    let key = MasterKey([0x77; 32]);
    let mut storage = EncryptedRedbStorage::open(&db_path, &key, None).unwrap();

    let large_tree = vec![0xCDu8; 600 * 1024];
    let t0 = Instant::now();
    for epoch in 1..=50u64 {
        let tx = storage.begin_tx().unwrap();
        storage
            .put_group_meta(b"large-group", large_tree.clone())
            .unwrap();
        storage
            .append_message(b"large-group", epoch, 1, b"epoch-msg".to_vec())
            .unwrap();
        tx.commit().unwrap();
    }
    let avg_ms = t0.elapsed().as_secs_f64() * 1000.0 / 50.0;
    let max_avg_ms = if cfg!(debug_assertions) {
        2_000.0
    } else {
        200.0
    };
    assert!(
        avg_ms < max_avg_ms,
        "unexpectedly slow 600KB commit: {avg_ms:.2} ms (limit {max_avg_ms:.0} ms)"
    );

    let blob_hash = [0x99u8; 32];
    let pair = ([0x11u8; 32], [0x22u8; 32]);
    {
        let tx = storage.begin_tx().unwrap();
        storage
            .put_checkpoint(&blob_hash, b"cp-v1".to_vec())
            .unwrap();
        storage.put_bao_parent(&blob_hash, 0, pair).unwrap();
        storage
            .put_group_snapshot(b"large-group", b"snap-v1".to_vec())
            .unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(
        storage.get_checkpoint(&blob_hash).unwrap().unwrap(),
        b"cp-v1"
    );
    assert_eq!(storage.get_bao_parent(&blob_hash, 0).unwrap(), Some(pair));
    assert_eq!(
        storage.get_group_snapshot(b"large-group").unwrap().unwrap(),
        b"snap-v1"
    );

    {
        let tx = storage.begin_tx().unwrap();
        storage.delete_checkpoint(&blob_hash).unwrap();
        storage.delete_bao_parent(&blob_hash, 0).unwrap();
        tx.commit().unwrap();
    }
    assert!(storage.get_checkpoint(&blob_hash).unwrap().is_none());
    assert!(storage.get_bao_parent(&blob_hash, 0).unwrap().is_none());

    let size_before = fs::metadata(&db_path).unwrap().len();
    let _ = storage.compact().unwrap();
    let size_after = fs::metadata(&db_path).unwrap().len();
    assert!(size_after <= size_before);
}

#[test]
fn multi_opener_lock_no_tx_guard_and_tx_caps() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("lock.redb");
    let key = MasterKey([0x88; 32]);

    let s1 = EncryptedRedbStorage::open(&db_path, &key, None).unwrap();

    assert!(matches!(
        EncryptedRedbStorage::open(&db_path, &key, None),
        Err(StorageError::DatabaseLocked)
    ));

    assert!(matches!(
        s1.put_group_meta(b"g", b"v".to_vec()),
        Err(StorageError::NoActiveTransaction)
    ));

    {
        let tx = s1.begin_tx().unwrap();
        let one_mb = vec![0x11u8; 1024 * 1024];
        for i in 0..32u8 {
            s1.put_group_meta(&[i], one_mb.clone()).unwrap();
        }
        assert!(matches!(
            s1.put_group_meta(b"overflow", vec![1]),
            Err(StorageError::TxBytesLimitExceeded)
        ));
        s1.put_group_meta(&[0], vec![0x22; 100]).unwrap();
        s1.put_group_meta(b"fits-now", vec![0x33; 1024]).unwrap();
        assert_eq!(MAX_TX_BYTES, 32 * 1024 * 1024);
        tx.rollback();
    }

    {
        let tx = s1.begin_tx().unwrap();
        for i in 0..MAX_TX_OPS {
            s1.put_group_meta(&i.to_be_bytes(), vec![1]).unwrap();
        }
        assert!(matches!(
            s1.put_group_meta(b"one-too-many", vec![1]),
            Err(StorageError::TxOpsLimitExceeded)
        ));
        tx.rollback();
    }

    {
        let shared = Arc::new(s1);
        let tx = shared.begin_tx().unwrap();
        shared
            .put_group_meta(b"committed-key", b"committed-val".to_vec())
            .unwrap();
        tx.commit().unwrap();

        let tx2 = shared.begin_tx().unwrap();
        shared
            .put_group_meta(b"committed-key", b"uncommitted-val".to_vec())
            .unwrap();
        std::thread::scope(|scope| {
            let s_ref = Arc::clone(&shared);
            scope.spawn(move || {
                assert_eq!(
                    s_ref.get_group_meta(b"committed-key").unwrap().unwrap(),
                    b"committed-val"
                );
                assert!(matches!(
                    s_ref.put_group_meta(b"other-thread", b"x".to_vec()),
                    Err(StorageError::TxOwnedByOtherThread)
                ));
            });
        });
        tx2.rollback();
    }
}
