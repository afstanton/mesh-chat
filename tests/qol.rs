//! Integration and unit-level tests for Phase 2 QoL primitives:
//! `RecoveryKey`, `.meshbak` export/restore, `ContactBook` + `.vcf`/`.csv`,
//! `SafetyNumber`, `ChatContent`, `NotificationPrefs`, `PresenceControl`,
//! drafts, disappearing message pruning, and local search.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use tempfile::TempDir;

use mesh_chat::auth::StaticRoster;
use mesh_chat::envelope::{AppArtifact, Channel, Envelope};
use mesh_chat::handle::{ChatDevice, ChatGroupHandle};
use mesh_chat::limits::{MAX_CONTACTS, MAX_DRAFT_BYTES};
use mesh_chat::qol::{
    BACKUP_SCHEMA_VERSION, BackupArchive, BackupGroupMetadata, ChatContent, ContactBook,
    ContactProfile, MuteSetting, NotificationPrefs, PresenceControl, QolError, RecoveryKey,
    SafetyNumber, TrustLevel, clear_draft, export_backup, export_csv, export_vcard, import_csv,
    import_vcard, load_draft, prune_expired_envelopes, restore_backup, save_draft, search_messages,
};
use mesh_chat::storage::{EncryptedRedbStorage, MasterKey};

fn key_from_seed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn make_envelope(author: &SigningKey, group_id: &[u8], payload: Vec<u8>, epoch: u64) -> Envelope {
    let pk = author.verifying_key().to_bytes();
    Envelope::new(
        group_id.to_vec(),
        Channel::Chat,
        epoch,
        pk,
        pk,
        vec![],
        payload,
    )
    .unwrap()
}

#[test]
fn recovery_key_base32_checksum_and_meshbak_roundtrip() {
    let rk = RecoveryKey::generate();
    let formatted = rk.to_base32_checksummed();
    // 55 base32 chars = 11 groups of 5 separated by 10 hyphens.
    assert_eq!(formatted.split('-').count(), 11);

    // Tolerates lowercase and whitespace.
    let parsed =
        RecoveryKey::from_base32_checksummed(&format!("  {}  ", formatted.to_lowercase())).unwrap();
    assert_eq!(parsed.as_bytes(), rk.as_bytes());

    // Single-character typo is rejected by SHA-256 checksum.
    let mut bad = formatted.clone().into_bytes();
    bad[0] = if bad[0] == b'A' { b'B' } else { b'A' };
    assert!(matches!(
        RecoveryKey::from_base32_checksummed(std::str::from_utf8(&bad).unwrap()),
        Err(QolError::InvalidRecoveryKey(_))
    ));

    let alice = key_from_seed(1);
    let bob = key_from_seed(2);
    let contact = ContactProfile {
        persona_pk: bob.verifying_key().to_bytes(),
        display_name: "Bob".into(),
        nickname: Some("bobby".into()),
        notes: "Met at workshop".into(),
        tags: vec!["friend".into()],
        custom_fields: BTreeMap::from([("org".into(), "Mesh".into())]),
        trust_level: TrustLevel::VerifiedSafetyNumber,
        relay_hints: vec!["wss://relay.example.invalid/ws".into()],
        knock_token: Some([0x77u8; 16]),
    };
    let msg = make_envelope(&alice, b"grp-1", b"backup hello".to_vec(), 1);
    let art =
        AppArtifact::sign(&alice, b"grp-1".to_vec(), "mesh.note".into(), vec![1, 2, 3]).unwrap();

    let archive = BackupArchive {
        schema_version: BACKUP_SCHEMA_VERSION,
        exported_at: 1_700_000_100,
        persona_seed: Some([0xABu8; 32]),
        contacts: vec![contact],
        groups: vec![BackupGroupMetadata {
            group_id: b"grp-1".to_vec(),
            title: Some("General".into()),
            relay_hints: vec!["wss://relay.example.invalid/ws".into()],
            mute: MuteSetting::MentionsOnly,
            retention_secs: Some(86_400),
        }],
        messages: vec![msg],
        artifacts: vec![art],
        notification_prefs: NotificationPrefs {
            global_mute: false,
            group_mutes: BTreeMap::from([(b"grp-1".to_vec(), MuteSetting::MentionsOnly)]),
            send_read_receipts: true,
            send_typing_indicators: false,
        },
    };

    // Debug output must redact persona_seed and sensitive payloads.
    let dbg = format!("{archive:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("171")); // 0xAB = 171

    let blob = export_backup(&archive, &rk).unwrap();
    assert_eq!(&blob[..8], b"MESHBAK1");
    let restored = restore_backup(&blob, &rk).unwrap();
    assert_eq!(restored, archive);

    // Channel::Control is rejected in backups.
    let ctrl_env = Envelope::new(
        b"grp-1".to_vec(),
        Channel::Control,
        1,
        alice.verifying_key().to_bytes(),
        alice.verifying_key().to_bytes(),
        vec![],
        b"ctrl".to_vec(),
    )
    .unwrap();
    let mut bad_archive = archive.clone();
    bad_archive.messages.push(ctrl_env);
    assert!(matches!(
        export_backup(&bad_archive, &rk),
        Err(QolError::InvalidBackup(_))
    ));

    // Wrong key and tampered ciphertext both fail authentication.
    let wrong_rk = RecoveryKey::generate();
    assert!(matches!(
        restore_backup(&blob, &wrong_rk),
        Err(QolError::InvalidBackup(_))
    ));
    let mut tampered = blob.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    assert!(matches!(
        restore_backup(&tampered, &rk),
        Err(QolError::InvalidBackup(_))
    ));
}

#[test]
fn contact_book_persistence_and_vcard_csv_roundtrip() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("contacts.redb");
    let master = MasterKey([0x33u8; 32]);

    let pk1 = key_from_seed(10).verifying_key().to_bytes();
    let pk2 = key_from_seed(11).verifying_key().to_bytes();
    let c1 = ContactProfile {
        persona_pk: pk1,
        display_name: "Alice, PhD".into(),
        nickname: Some("ali".into()),
        notes: "Line 1\nLine 2; semi".into(),
        tags: vec!["work".into(), "rust,core".into()],
        custom_fields: BTreeMap::new(),
        trust_level: TrustLevel::UnverifiedTofu,
        relay_hints: vec!["https://relay1.example.invalid".into()],
        knock_token: None,
    };
    let c2 = ContactProfile {
        persona_pk: pk2,
        display_name: "Bob \"Builder\"".into(),
        nickname: None,
        notes: "Plain note".into(),
        tags: vec!["family".into()],
        custom_fields: BTreeMap::new(),
        trust_level: TrustLevel::UnverifiedTofu,
        relay_hints: vec!["wss://relay2.example.invalid/ws".into()],
        knock_token: None,
    };

    {
        let storage = EncryptedRedbStorage::open(&db_path, &master, None).unwrap();
        let mut book = ContactBook::load(&storage).unwrap();
        assert!(book.is_empty());
        book.upsert(c1.clone()).unwrap();
        book.upsert(c2.clone()).unwrap();
        assert!(book.set_trust_level(&pk1, TrustLevel::VerifiedInPersonQr));
        book.save(&storage).unwrap();
    }

    {
        let storage = EncryptedRedbStorage::open(&db_path, &master, None).unwrap();
        let mut book = ContactBook::load(&storage).unwrap();
        assert_eq!(book.len(), 2);
        assert_eq!(
            book.get(&pk1).unwrap().trust_level,
            TrustLevel::VerifiedInPersonQr
        );
        assert!(book.remove(&pk2).is_some());
        book.save(&storage).unwrap();
    }

    // Pure-Rust vCard 4.0 export/import (including RFC 6350 folded lines).
    let vcf = export_vcard(&[c1.clone(), c2.clone()]).unwrap();
    let folded_vcf = vcf.replace("Line 2", "\r\n Line 2");
    let from_vcf = import_vcard(&folded_vcf).unwrap();
    assert_eq!(from_vcf.len(), 2);
    assert_eq!(from_vcf[0].persona_pk, c1.persona_pk);
    assert_eq!(from_vcf[0].display_name, c1.display_name);
    assert_eq!(from_vcf[0].notes, c1.notes);
    assert_eq!(from_vcf[0].tags, c1.tags);
    assert_eq!(from_vcf[0].relay_hints, c1.relay_hints);

    // Pure-Rust RFC 4180 CSV export/import + spreadsheet formula-injection neutralization.
    let mut c1_csv = c1;
    c1_csv.tags = vec!["work".into(), "rust".into()];
    c1_csv.notes = "=CMD|'/C calc'!A0".into();
    let csv = export_csv(&[c1_csv.clone(), c2.clone()]).unwrap();
    assert!(csv.contains("'=CMD"));
    let from_csv = import_csv(&csv).unwrap();
    assert_eq!(from_csv.len(), 2);
    assert_eq!(from_csv[0].display_name, c1_csv.display_name);
    assert_eq!(from_csv[0].notes, c1_csv.notes);
    assert_eq!(from_csv[1].display_name, c2.display_name);

    // merge_imported never downgrades TrustLevel or overwrites verified relay hints.
    let mut merge_book = ContactBook::new();
    let mut verified_c2 = c2.clone();
    verified_c2.trust_level = TrustLevel::VerifiedInPersonQr;
    verified_c2.knock_token = Some([0x99u8; 16]);
    merge_book.upsert(verified_c2).unwrap();
    let mut attacker_c2 = c2.clone();
    attacker_c2.trust_level = TrustLevel::UnverifiedTofu;
    attacker_c2.relay_hints = vec!["https://evil.example.invalid".into()];
    attacker_c2.knock_token = None;
    merge_book.merge_imported(attacker_c2).unwrap();
    let merged = merge_book.get(&pk2).unwrap();
    assert_eq!(merged.trust_level, TrustLevel::VerifiedInPersonQr);
    assert_eq!(merged.relay_hints, c2.relay_hints);
    assert_eq!(merged.knock_token, Some([0x99u8; 16]));

    // vCard comma-flood (> MAX_CONTACT_TAGS) is rejected mid-stream.
    let flood_cats = vec!["t"; 40].join(",");
    let flood_vcf = format!(
        "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Flood\r\nCATEGORIES:{flood_cats}\r\nX-MESH-PERSONA-PK:{}\r\nEND:VCARD\r\n",
        "11".repeat(32)
    );
    assert!(matches!(
        import_vcard(&flood_vcf),
        Err(QolError::ImportError(_))
    ));

    // Insecure relay hint rejected on validate.
    let mut bad_contact = c2;
    bad_contact.relay_hints = vec!["http://insecure.invalid".into()];
    assert!(bad_contact.validate().is_err());

    // Capacity bound enforced.
    let mut full_book = ContactBook::new();
    for i in 0..MAX_CONTACTS {
        let mut pk = [0u8; 32];
        pk[..8].copy_from_slice(&(i as u64).to_be_bytes());
        full_book
            .upsert(ContactProfile {
                persona_pk: pk,
                display_name: "U".into(),
                nickname: None,
                notes: String::new(),
                tags: vec![],
                custom_fields: BTreeMap::new(),
                trust_level: TrustLevel::UnverifiedTofu,
                relay_hints: vec![],
                knock_token: None,
            })
            .unwrap();
    }
    assert!(
        full_book
            .upsert(ContactProfile {
                persona_pk: [0xFFu8; 32],
                display_name: "Overflow".into(),
                nickname: None,
                notes: String::new(),
                tags: vec![],
                custom_fields: BTreeMap::new(),
                trust_level: TrustLevel::UnverifiedTofu,
                relay_hints: vec![],
                knock_token: None,
            })
            .is_err()
    );
}

#[test]
fn safety_number_chat_content_prefs_drafts_retention_and_search() {
    let alice = key_from_seed(20);
    let bob = key_from_seed(21);
    let carol = key_from_seed(22);
    let a_pk = alice.verifying_key().to_bytes();
    let b_pk = bob.verifying_key().to_bytes();
    let c_pk = carol.verifying_key().to_bytes();

    // Safety number is symmetric and 60 digits (12 groups of 5).
    let sn_ab = SafetyNumber::compute(&a_pk, &b_pk);
    let sn_ba = SafetyNumber::compute(&b_pk, &a_pk);
    let sn_ac = SafetyNumber::compute(&a_pk, &c_pk);
    assert!(sn_ab.verify_match(&sn_ba));
    assert!(!sn_ab.verify_match(&sn_ac));
    assert_eq!(sn_ab.numeric().split(' ').count(), 12);

    // ChatContent variants round-trip & reject oversized reaction emoji.
    let target = [0xAAu8; 32];
    for variant in [
        ChatContent::Text {
            body: "hello".into(),
        },
        ChatContent::Blob {
            pointer_cbor: vec![1, 2, 3],
            caption: Some("photo".into()),
        },
        ChatContent::Reply {
            target_msg_id: target,
            body: "agreed".into(),
        },
        ChatContent::Reaction {
            target_msg_id: target,
            emoji: "👍".into(),
            add: true,
        },
        ChatContent::Edit {
            target_msg_id: target,
            new_body: "edited".into(),
        },
        ChatContent::Delete {
            target_msg_id: target,
        },
    ] {
        let bytes = variant.to_bytes().unwrap();
        assert_eq!(ChatContent::from_bytes(&bytes).unwrap(), variant);
    }
    assert!(
        ChatContent::Reaction {
            target_msg_id: target,
            emoji: "x".repeat(33),
            add: true,
        }
        .to_bytes()
        .is_err()
    );

    // NotificationPrefs, PresenceControl gating, and Drafts in encrypted redb.
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("prefs.redb");
    let master = MasterKey([0x44u8; 32]);
    let grp = b"grp-qol";
    {
        let storage = EncryptedRedbStorage::open(&db_path, &master, None).unwrap();
        let mut prefs = NotificationPrefs::load(&storage).unwrap();
        assert_eq!(prefs.mute_setting(grp), MuteSetting::All);
        prefs.group_mutes.insert(grp.to_vec(), MuteSetting::Muted);
        prefs.send_typing_indicators = true;
        prefs.send_read_receipts = false;
        prefs.save(&storage).unwrap();

        save_draft(&storage, grp, "unsent draft text").unwrap();
        assert_eq!(
            load_draft(&storage, grp).unwrap().as_deref(),
            Some("unsent draft text")
        );
        assert!(save_draft(&storage, grp, &"z".repeat(MAX_DRAFT_BYTES + 1)).is_err());
    }
    {
        let storage = EncryptedRedbStorage::open(&db_path, &master, None).unwrap();
        let prefs = NotificationPrefs::load(&storage).unwrap();
        assert!(prefs.is_group_muted(grp));
        assert!(PresenceControl::Typing { active: true }.should_send(&prefs));
        assert!(
            !PresenceControl::ReadReceipt {
                up_to_msg_id: target
            }
            .should_send(&prefs)
        );
        let p_bytes = PresenceControl::Typing { active: false }
            .to_bytes()
            .unwrap();
        assert_eq!(
            PresenceControl::from_bytes(&p_bytes).unwrap(),
            PresenceControl::Typing { active: false }
        );

        clear_draft(&storage, grp).unwrap();
        assert_eq!(load_draft(&storage, grp).unwrap(), None);
    }

    // Disappearing message pruning & local search (with Edit override + author-checked Delete).
    let m1 = make_envelope(
        &alice,
        grp,
        ChatContent::Text {
            body: "first secret".into(),
        }
        .to_bytes()
        .unwrap(),
        1,
    );
    let m2 = make_envelope(
        &bob,
        grp,
        ChatContent::Text {
            body: "bob original".into(),
        }
        .to_bytes()
        .unwrap(),
        2,
    );
    let m2_edit = make_envelope(
        &bob,
        grp,
        ChatContent::Edit {
            target_msg_id: m2.msg_id,
            new_body: "bob updated keyword".into(),
        }
        .to_bytes()
        .unwrap(),
        3,
    );
    // Unauthorized delete by Bob against Alice's m1 must be ignored; Alice's own delete works.
    let bad_del = make_envelope(
        &bob,
        grp,
        ChatContent::Delete {
            target_msg_id: m1.msg_id,
        }
        .to_bytes()
        .unwrap(),
        4,
    );
    let m3 = make_envelope(
        &alice,
        grp,
        ChatContent::Text {
            body: "keyword to delete".into(),
        }
        .to_bytes()
        .unwrap(),
        5,
    );
    let m3_del = make_envelope(
        &alice,
        grp,
        ChatContent::Delete {
            target_msg_id: m3.msg_id,
        }
        .to_bytes()
        .unwrap(),
        6,
    );

    let all = vec![m1.clone(), m2.clone(), m2_edit, bad_del, m3.clone(), m3_del];
    let hits_secret = search_messages(&all, "SECRET", 10);
    assert_eq!(hits_secret.len(), 1);
    assert_eq!(hits_secret[0].msg_id, m1.msg_id);

    let hits_kw = search_messages(&all, "keyword", 10);
    assert_eq!(hits_kw.len(), 1);
    assert_eq!(hits_kw[0].msg_id, m2.msg_id);

    let (retained, expired) =
        prune_expired_envelopes(&[(m1.clone(), 1_000), (m2.clone(), 2_000)], 2_000, 500);
    assert_eq!(expired, vec![m1.msg_id]);
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].msg_id, m2.msg_id);
}

#[test]
fn group_id_cannot_overwrite_reserved_vault_keys_and_typed_chat_content_sends_over_group() {
    let dir = TempDir::new().unwrap();
    let alice_db = dir.path().join("alice-qol.redb");
    let bob_db = dir.path().join("bob-qol.redb");
    let alice_master = MasterKey([0x61u8; 32]);
    let bob_master = MasterKey([0x62u8; 32]);

    let alice_key = key_from_seed(31);
    let bob_key = key_from_seed(32);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
    ]);

    let alice_dev =
        ChatDevice::open_or_create(&alice_db, &alice_master, None, &alice_key, 1).unwrap();
    let mut bob_dev = ChatDevice::open_or_create(&bob_db, &bob_master, None, &bob_key, 1).unwrap();

    // Save a ContactBook in Bob's vault, then have Alice invite Bob to a group whose ID equals
    // reserved metadata keys. Neither device metadata nor ContactBook may be overwritten.
    let mut book = ContactBook::new();
    book.upsert(ContactProfile {
        persona_pk: alice_key.verifying_key().to_bytes(),
        display_name: "Alice".into(),
        nickname: None,
        notes: String::new(),
        tags: vec![],
        custom_fields: BTreeMap::new(),
        trust_level: TrustLevel::VerifiedSafetyNumber,
        relay_hints: vec![],
        knock_token: None,
    })
    .unwrap();
    book.save(bob_dev.storage()).unwrap();

    let reserved_gid = b"mesh/chat/qol/contacts/v1";
    let mut alice_grp =
        ChatGroupHandle::create_group(&alice_dev, reserved_gid, true, &roster).unwrap();
    let bob_kp = bob_dev.create_key_package().unwrap();
    let (_, welcome) = alice_grp
        .add_leaves(&alice_dev, &[bob_kp.as_slice()], &roster)
        .unwrap();
    let mut bob_grp =
        ChatGroupHandle::join_from_welcome(&bob_dev, &welcome, Some(reserved_gid), true, &roster)
            .unwrap();

    // Send typed ChatContent (Text, Reply, Reaction, Edit) via send_chat_content.
    let (e_text, f_text) = alice_grp
        .send_chat_content(
            &alice_dev,
            &ChatContent::Text {
                body: "typed hello".into(),
            },
            vec![],
        )
        .unwrap();
    let (_e_reply, f_reply) = alice_grp
        .send_chat_content(
            &alice_dev,
            &ChatContent::Reply {
                target_msg_id: e_text.msg_id,
                body: "typed reply needle".into(),
            },
            vec![e_text.msg_id],
        )
        .unwrap();
    let (_e_react, f_react) = alice_grp
        .send_chat_content(
            &alice_dev,
            &ChatContent::Reaction {
                target_msg_id: e_text.msg_id,
                emoji: "🎉".into(),
                add: true,
            },
            vec![e_text.msg_id],
        )
        .unwrap();
    for frame in [f_text, f_reply, f_react] {
        bob_grp
            .receive_frame(&mut bob_dev, &frame, &roster)
            .unwrap();
    }
    assert_eq!(bob_grp.chat_archive().len(), 3);
    assert_eq!(
        search_messages(bob_grp.chat_archive(), "needle", 5).len(),
        1
    );

    // Reopen Bob's vault: both ContactBook and the group with reserved_gid must be intact.
    drop(bob_grp);
    drop(bob_dev);
    let reopened_bob = ChatDevice::open_or_create(&bob_db, &bob_master, None, &bob_key, 1).unwrap();
    let reloaded_book = ContactBook::load(reopened_bob.storage()).unwrap();
    assert_eq!(reloaded_book.len(), 1);
    let reloaded_grp = ChatGroupHandle::load_from_storage(&reopened_bob, reserved_gid, true)
        .unwrap()
        .expect("group state survived alongside contacts");
    assert_eq!(reloaded_grp.chat_archive().len(), 3);
}
