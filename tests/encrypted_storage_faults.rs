use std::fs;
use std::process::Command;
use std::sync::{Arc, Barrier};

use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use tempfile::TempDir;

use mesh_chat::{
    AnchorProvider, CommitFault, EncryptedOpenMlsProvider, EncryptedRedbStorage, MasterKey,
    MemoryAnchor, StorageError,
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

fn find_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn encryption_at_rest_wrong_key_tamper_swap_and_rollback() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("vault.redb");
    let key = MasterKey([0x33; 32]);
    let anchor = Arc::new(MemoryAnchor::default());

    let group_id_bytes = b"sentinel-group-id-xyz";
    let persona_sentinel = b"sentinel-persona-pk-999";
    let msg_sentinel = b"super-secret-plaintext-message-42";
    let blob_key_sentinel = b"sentinel-blob-key-0123456789abcd";

    let raw_mls_key = {
        struct SharedAnchor(Arc<MemoryAnchor>);
        impl AnchorProvider for SharedAnchor {
            fn read_commit_seq(&self) -> Result<u64, StorageError> {
                self.0.read_commit_seq()
            }
            fn advance_commit_seq(&self, new_seq: u64) -> Result<(), StorageError> {
                self.0.advance_commit_seq(new_seq)
            }
        }

        let storage = EncryptedRedbStorage::open(
            &db_path,
            &key,
            Some(Box::new(SharedAnchor(anchor.clone()))),
        )
        .unwrap();
        let tx = storage.begin_tx().unwrap();
        storage
            .put_group_meta(group_id_bytes, persona_sentinel.to_vec())
            .unwrap();
        storage
            .append_message(group_id_bytes, 1, 1, msg_sentinel.to_vec())
            .unwrap();
        storage
            .put_checkpoint(&[0xAA; 32], blob_key_sentinel.to_vec())
            .unwrap();
        tx.commit().unwrap();

        let prov = EncryptedOpenMlsProvider::new(storage);
        let (cred, signer) = make_credential(&prov, persona_sentinel);
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .build();
        let tx2 = prov.storage().begin_tx().unwrap();
        let grp = MlsGroup::new(&prov, &signer, &cfg, cred).unwrap();
        let raw_key = EncryptedRedbStorage::raw_group_state_key(grp.group_id()).unwrap();
        tx2.commit().unwrap();
        raw_key
    };

    let raw_db = fs::read(&db_path).unwrap();
    assert!(!find_subslice(&raw_db, group_id_bytes));
    assert!(!find_subslice(&raw_db, persona_sentinel));
    assert!(!find_subslice(&raw_db, msg_sentinel));
    assert!(!find_subslice(&raw_db, blob_key_sentinel));

    let wrong_key = MasterKey([0x44; 32]);
    assert!(matches!(
        EncryptedRedbStorage::open(&db_path, &wrong_key, None),
        Err(StorageError::WrongMasterKey)
    ));

    let backup_path = dir.path().join("vault.backup.redb");
    fs::copy(&db_path, &backup_path).unwrap();
    {
        struct SharedAnchor(Arc<MemoryAnchor>);
        impl AnchorProvider for SharedAnchor {
            fn read_commit_seq(&self) -> Result<u64, StorageError> {
                self.0.read_commit_seq()
            }
            fn advance_commit_seq(&self, new_seq: u64) -> Result<(), StorageError> {
                self.0.advance_commit_seq(new_seq)
            }
        }
        let s = EncryptedRedbStorage::open(
            &db_path,
            &key,
            Some(Box::new(SharedAnchor(anchor.clone()))),
        )
        .unwrap();
        let tx = s.begin_tx().unwrap();
        s.put_group_meta(group_id_bytes, b"newer-epoch".to_vec())
            .unwrap();
        tx.commit().unwrap();

        assert!(matches!(
            EncryptedRedbStorage::open(
                &backup_path,
                &key,
                Some(Box::new(SharedAnchor(anchor.clone())))
            ),
            Err(StorageError::RollbackDetected { .. })
        ));
        assert!(EncryptedRedbStorage::open(&backup_path, &key, None).is_ok());
    }

    {
        let s = EncryptedRedbStorage::open(&backup_path, &key, None).unwrap();
        s.raw_tamper_mls_record(&raw_mls_key).unwrap();
        let prov = EncryptedOpenMlsProvider::new(s);
        let gid: GroupId =
            serde_json::from_slice(&raw_mls_key[b"GroupState".len()..raw_mls_key.len() - 2])
                .unwrap();
        assert!(MlsGroup::load(prov.storage(), &gid).is_err());
    }
    {
        let s = EncryptedRedbStorage::open(&backup_path, &key, None).unwrap();
        s.raw_truncate_mls_record(&raw_mls_key).unwrap();
        let prov = EncryptedOpenMlsProvider::new(s);
        let gid: GroupId =
            serde_json::from_slice(&raw_mls_key[b"GroupState".len()..raw_mls_key.len() - 2])
                .unwrap();
        assert!(MlsGroup::load(prov.storage(), &gid).is_err());
    }
    {
        let s = EncryptedRedbStorage::open(&backup_path, &key, None).unwrap();
        s.raw_swap_app_to_mls(group_id_bytes, &raw_mls_key).unwrap();
        let prov = EncryptedOpenMlsProvider::new(s);
        let gid: GroupId =
            serde_json::from_slice(&raw_mls_key[b"GroupState".len()..raw_mls_key.len() - 2])
                .unwrap();
        assert!(MlsGroup::load(prov.storage(), &gid).is_err());
    }

    {
        let forged_db = dir.path().join("forged_seq.redb");
        fs::copy(&backup_path, &forged_db).unwrap();
        let s = EncryptedRedbStorage::open(&forged_db, &key, None).unwrap();
        s.raw_tamper_commit_seq(999).unwrap();
        drop(s);
        assert!(matches!(
            EncryptedRedbStorage::open(&forged_db, &key, Some(Box::new(MemoryAnchor::new(1)))),
            Err(StorageError::AuthFailed)
        ));
    }

    {
        let missing_meta_db = dir.path().join("missing_meta.redb");
        fs::copy(&backup_path, &missing_meta_db).unwrap();
        let s = EncryptedRedbStorage::open(&missing_meta_db, &key, None).unwrap();
        s.raw_delete_meta_table().unwrap();
        drop(s);
        assert!(matches!(
            EncryptedRedbStorage::open(&missing_meta_db, &key, None),
            Err(StorageError::AuthFailed)
        ));
    }

    {
        let missing_db = dir.path().join("fresh_with_nonzero_anchor.redb");
        assert!(matches!(
            EncryptedRedbStorage::open(&missing_db, &key, Some(Box::new(MemoryAnchor::new(5)))),
            Err(StorageError::RollbackDetected {
                db_seq: 0,
                anchor_seq: 5
            })
        ));
    }
}

#[test]
#[ignore]
fn crash_worker_entry() {
    let db_path = std::env::var("MESH_CHAT_CRASH_DB").expect("MESH_CHAT_CRASH_DB");
    let mode = std::env::var("MESH_CHAT_CRASH_MODE").expect("MESH_CHAT_CRASH_MODE");
    let step: u64 = std::env::var("MESH_CHAT_CRASH_STEP")
        .expect("MESH_CHAT_CRASH_STEP")
        .parse()
        .expect("step u64");

    let key = MasterKey([0x5Au8; 32]);
    let storage = EncryptedRedbStorage::open(db_path, &key, None).expect("open vault");
    let group_id = b"crash-group";

    let tx = storage.begin_tx().expect("begin_tx");
    let meta = format!("epoch={step}").into_bytes();
    storage
        .put_group_meta(group_id, meta)
        .expect("put_group_meta");
    storage
        .append_message(group_id, step, 1, format!("msg-{step}").into_bytes())
        .expect("append_message");
    storage
        .stage_outbox_frame(format!("frame-{step}").into_bytes())
        .expect("stage_outbox_frame");

    match mode.as_str() {
        "commit" => {
            tx.commit().expect("commit");
        }
        "abort_mid_tx" => {
            std::process::abort();
        }
        "fault_before" => {
            let _ = tx.commit_with_fault(CommitFault::BeforeCommit);
            std::process::abort();
        }
        other => panic!("unknown mode: {other}"),
    }
}

#[test]
fn atomic_rollback_stale_handle_ambiguous_commit_and_subprocess_crash() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("tx.redb");
    let key = MasterKey([0x5A; 32]);

    let storage = EncryptedRedbStorage::open(&db_path, &key, None).unwrap();
    let group_id = b"tx-group".to_vec();
    let tx = storage.begin_tx().unwrap();
    storage
        .put_group_meta(&group_id, b"epoch=1".to_vec())
        .unwrap();
    tx.commit().unwrap();

    let handle = storage.bind_group_handle(group_id.clone());
    assert!(storage.ensure_fresh_handle(&handle).is_ok());

    let tx2 = storage.begin_tx().unwrap();
    storage
        .put_group_meta(&group_id, b"epoch=2".to_vec())
        .unwrap();
    tx2.rollback();
    assert_eq!(
        storage.get_group_meta(&group_id).unwrap().unwrap(),
        b"epoch=1"
    );
    assert!(matches!(
        storage.ensure_fresh_handle(&handle),
        Err(StorageError::StaleGroupHandle)
    ));

    let handle2 = storage.bind_group_handle(group_id.clone());
    let tx3 = storage.begin_tx().unwrap();
    storage
        .put_group_meta(&group_id, b"epoch=3".to_vec())
        .unwrap();
    assert!(tx3.commit_with_fault(CommitFault::BeforeCommit).is_err());
    assert_eq!(
        storage.get_group_meta(&group_id).unwrap().unwrap(),
        b"epoch=1"
    );
    assert!(matches!(
        storage.ensure_fresh_handle(&handle2),
        Err(StorageError::StaleGroupHandle)
    ));

    let tx4 = storage.begin_tx().unwrap();
    storage
        .put_group_meta(&group_id, b"epoch=4".to_vec())
        .unwrap();
    assert!(matches!(
        tx4.commit_with_fault(CommitFault::AmbiguousCommit),
        Err(StorageError::CommitAmbiguous { commit_seq: 2, .. })
    ));
    assert!(matches!(storage.begin_tx(), Err(StorageError::Poisoned)));
    assert!(matches!(
        storage.pending_outbox_frames(),
        Err(StorageError::Poisoned)
    ));
    drop(storage);

    let reopened = EncryptedRedbStorage::open(&db_path, &key, None).unwrap();
    assert_eq!(
        reopened.get_group_meta(&group_id).unwrap().unwrap(),
        b"epoch=4"
    );

    {
        let tx_out = reopened.begin_tx().unwrap();
        let seq = reopened
            .stage_outbox_frame(b"ephemeral-frame".to_vec())
            .unwrap();
        reopened.ack_outbox_frame(seq).unwrap();
        let receipt = tx_out.commit().unwrap();
        assert!(receipt.released_outbox.is_empty());
        assert!(reopened.pending_outbox_frames().unwrap().is_empty());
    }
    drop(reopened);

    // Anchor failure after redb commit returns CommitAmbiguous, poisons outbox reads,
    // blocks concurrent outbox readers until reconciliation completes, and reconciles on reopen.
    {
        struct BarrierFailAnchor {
            inner: Arc<MemoryAnchor>,
            entered: Arc<Barrier>,
        }
        impl AnchorProvider for BarrierFailAnchor {
            fn read_commit_seq(&self) -> Result<u64, StorageError> {
                self.inner.read_commit_seq()
            }
            fn advance_commit_seq(&self, _new_seq: u64) -> Result<(), StorageError> {
                self.entered.wait();
                std::thread::sleep(std::time::Duration::from_millis(50));
                Err(StorageError::Anchor("injected anchor failure".to_string()))
            }
        }
        struct OkAnchor(Arc<MemoryAnchor>);
        impl AnchorProvider for OkAnchor {
            fn read_commit_seq(&self) -> Result<u64, StorageError> {
                self.0.read_commit_seq()
            }
            fn advance_commit_seq(&self, new_seq: u64) -> Result<(), StorageError> {
                self.0.advance_commit_seq(new_seq)
            }
        }

        let anchor_db = dir.path().join("anchor_fail.redb");
        let shared = Arc::new(MemoryAnchor::new(0));
        let entered = Arc::new(Barrier::new(2));
        let s = Arc::new(
            EncryptedRedbStorage::open(
                &anchor_db,
                &key,
                Some(Box::new(BarrierFailAnchor {
                    inner: shared.clone(),
                    entered: entered.clone(),
                })),
            )
            .unwrap(),
        );
        let handle_a = s.bind_group_handle(group_id.clone());

        let reader_res = std::thread::scope(|scope| {
            let s_reader = Arc::clone(&s);
            let entered_reader = Arc::clone(&entered);
            let reader_handle = scope.spawn(move || {
                entered_reader.wait();
                s_reader.pending_outbox_frames()
            });

            let tx_a = s.begin_tx().unwrap();
            s.put_group_meta(&group_id, b"committed-despite-anchor".to_vec())
                .unwrap();
            s.stage_outbox_frame(b"unreconciled-frame".to_vec())
                .unwrap();
            let commit_res = tx_a.commit();
            assert!(matches!(
                commit_res,
                Err(StorageError::CommitAmbiguous { commit_seq: 1, .. })
            ));
            reader_handle.join().unwrap()
        });

        assert!(matches!(reader_res, Err(StorageError::Poisoned)));
        assert!(matches!(
            s.pending_outbox_frames(),
            Err(StorageError::Poisoned)
        ));
        assert!(matches!(s.begin_tx(), Err(StorageError::Poisoned)));
        assert!(matches!(
            s.ensure_fresh_handle(&handle_a),
            Err(StorageError::Poisoned)
        ));
        assert_eq!(shared.read_commit_seq().unwrap(), 0);
        drop(s);

        let s2 =
            EncryptedRedbStorage::open(&anchor_db, &key, Some(Box::new(OkAnchor(shared.clone()))))
                .unwrap();
        assert_eq!(s2.commit_seq().unwrap(), 1);
        assert_eq!(shared.read_commit_seq().unwrap(), 1);
        assert_eq!(
            s2.pending_outbox_frames().unwrap(),
            vec![(1, b"unreconciled-frame".to_vec())]
        );
    }

    let crash_db = dir.path().join("crash.redb");
    let exe = std::env::current_exe().unwrap();
    let mut committed_steps = 0u64;
    for iter in 1..=30u64 {
        let mode = if iter % 3 == 0 {
            "abort_mid_tx"
        } else if iter % 5 == 0 {
            "fault_before"
        } else {
            "commit"
        };
        let status = Command::new(&exe)
            .args(["--exact", "crash_worker_entry", "--ignored"])
            .env("MESH_CHAT_CRASH_DB", crash_db.to_str().unwrap())
            .env("MESH_CHAT_CRASH_MODE", mode)
            .env("MESH_CHAT_CRASH_STEP", iter.to_string())
            .status()
            .expect("spawn crash_worker_entry");
        if mode == "commit" {
            assert!(status.success());
            committed_steps += 1;
        } else {
            assert!(!status.success());
        }
    }

    let final_s = EncryptedRedbStorage::open(&crash_db, &key, None).unwrap();
    assert_eq!(final_s.commit_seq().unwrap(), committed_steps);
    let msgs = final_s
        .list_messages_paginated(b"crash-group", 0, 0, 100)
        .unwrap();
    assert_eq!(msgs.len() as u64, committed_steps);
    assert_eq!(
        final_s.pending_outbox_frames().unwrap().len() as u64,
        committed_steps
    );
}
