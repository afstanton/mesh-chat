use ed25519_dalek::SigningKey;
use mesh_chat::{
    APP_ARTIFACT_DOMAIN, AppArtifact, AuthError, CausalHistory, CborError, CertifiedRoster,
    Channel, DagError, DeviceAuthorization, DeviceRevocation, Envelope, EnvelopeError,
    ForkComparison, ForkSnapshotRing, MAX_CAUSAL_PARENTS, MAX_CBOR_DEPTH, MAX_ENVELOPE_BYTES,
    MAX_FORK_SNAPSHOTS, MAX_PENDING_PER_GROUP, MAX_PENDING_PER_SENDER, MAX_REPLAY_BATCH_RECORDS,
    MAX_REVOCATION_ENTRIES, MAX_REVOCATIONS_PER_PERSONA, MeshIdentityRoster, RecordProvenance,
    RevocationRegistry, StaticRoster, SyncControl, VerifiedLiveEnvelope, compare_frontier_heads,
    from_det_slice, to_det_vec,
};
use rand::rngs::OsRng;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn gen_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

fn live(env: Envelope) -> VerifiedLiveEnvelope {
    VerifiedLiveEnvelope::from_authenticated_mls(env)
}

#[test]
fn device_auth_and_revocation_lifecycle() {
    let persona = gen_key();
    let device_key = gen_key();
    let device_pk = device_key.verifying_key().to_bytes();

    let auth_v1 = DeviceAuthorization::sign(&persona, device_pk, [1u8; 16], 1).unwrap();
    let auth_v2 = DeviceAuthorization::sign(&persona, device_pk, [2u8; 16], 5).unwrap();
    auth_v1.verify().unwrap();
    auth_v2.verify().unwrap();

    let mut tampered = auth_v1.clone();
    tampered.issued_seq = 2;
    assert_eq!(tampered.verify(), Err(AuthError::InvalidSignature));

    let rev = DeviceRevocation::sign(&persona, device_pk, 3).unwrap();
    let roster = StaticRoster::from_members([persona.verifying_key().to_bytes()]);
    let mut registry = RevocationRegistry::new();
    registry
        .record_revocation_for_roster(&rev, &roster)
        .unwrap();

    assert!(registry.is_revoked(&auth_v1));
    assert!(!registry.is_revoked(&auth_v2));
    assert!(matches!(
        registry.verify_unrevoked(&auth_v1),
        Err(AuthError::Revoked {
            issued_seq: 1,
            revoked_seq: 3
        })
    ));
    registry.verify_unrevoked(&auth_v2).unwrap();
}

#[test]
fn revocation_registry_checks_roster_and_enforces_limit() {
    let member = gen_key();
    let outsider = gen_key();
    let num_members = MAX_REVOCATION_ENTRIES / MAX_REVOCATIONS_PER_PERSONA;
    let members: Vec<SigningKey> = std::iter::once(member)
        .chain((1..num_members).map(|_| gen_key()))
        .collect();
    let member_pks: Vec<[u8; 32]> = members
        .iter()
        .map(|k| k.verifying_key().to_bytes())
        .collect();
    let roster = StaticRoster::from_members(member_pks);

    let mut registry = RevocationRegistry::new();
    let outsider_rev = DeviceRevocation::sign(&outsider, [1u8; 32], 1).unwrap();
    assert_eq!(
        registry.record_revocation_for_roster(&outsider_rev, &roster),
        Err(AuthError::NotCertifiedMember)
    );

    // Single persona is capped at MAX_REVOCATIONS_PER_PERSONA (64), leaving room for others.
    let member_rev = DeviceRevocation::sign(&members[0], [2u8; 32], 1).unwrap();
    registry
        .record_revocation_for_roster(&member_rev, &roster)
        .unwrap();

    for i in 1..MAX_REVOCATIONS_PER_PERSONA {
        let mut dev = [0u8; 32];
        dev[..8].copy_from_slice(&(i as u64 + 10).to_be_bytes());
        let r = DeviceRevocation::sign(&members[0], dev, 1).unwrap();
        registry.record_revocation_for_roster(&r, &roster).unwrap();
    }

    let per_persona_overflow = DeviceRevocation::sign(&members[0], [254u8; 32], 1).unwrap();
    assert_eq!(
        registry.record_revocation_for_roster(&per_persona_overflow, &roster),
        Err(AuthError::RegistryFull {
            limit: MAX_REVOCATIONS_PER_PERSONA
        })
    );

    // Remaining personas can fill the global registry up to MAX_REVOCATION_ENTRIES.
    for m in &members[1..] {
        for i in 0..MAX_REVOCATIONS_PER_PERSONA {
            let mut dev = [0u8; 32];
            dev[..8].copy_from_slice(&(i as u64 + 10).to_be_bytes());
            let r = DeviceRevocation::sign(m, dev, 1).unwrap();
            registry.record_revocation_for_roster(&r, &roster).unwrap();
        }
    }

    // Updating an existing entry monotonically is still permitted at capacity.
    let monotonic_update = DeviceRevocation::sign(&members[0], [2u8; 32], 9).unwrap();
    registry
        .record_revocation_for_roster(&monotonic_update, &roster)
        .unwrap();
}

#[test]
fn static_roster_and_mesh_identity_roster_trait_bounds() {
    fn assert_roster<R: CertifiedRoster>(roster: &R, key: &[u8; 32], expected: bool) {
        assert_eq!(roster.is_certified_member(key), expected);
    }

    let alice = gen_key().verifying_key().to_bytes();
    let bob = gen_key().verifying_key().to_bytes();
    let mut roster = StaticRoster::from_members([alice]);
    assert_roster(&roster, &alice, true);
    assert_roster(&roster, &bob, false);
    roster.insert(bob);
    assert_roster(&roster, &bob, true);
    roster.remove(&alice);
    assert_roster(&roster, &alice, false);

    fn _typecheck_mesh_identity_roster(r: &MeshIdentityRoster<'_>, k: &[u8; 32]) -> bool {
        r.is_certified_member(k)
    }
}

#[test]
fn app_artifact_is_bound_to_group_id() {
    assert_eq!(APP_ARTIFACT_DOMAIN, "mesh/chat/app-artifact/v1");
    let author = gen_key();
    let group_a = b"group-alpha".to_vec();
    let group_b = b"group-beta".to_vec();

    let artifact = AppArtifact::sign(
        &author,
        group_a.clone(),
        "app.canvas/v1".to_string(),
        b"state-blob".to_vec(),
    )
    .unwrap();

    artifact.verify_for_group(&group_a).unwrap();
    assert_eq!(
        artifact.verify_for_group(&group_b),
        Err(EnvelopeError::GroupMismatch)
    );

    let env = Envelope::new(
        group_a.clone(),
        Channel::AppState("app.canvas/v1".to_string()),
        1,
        author.verifying_key().to_bytes(),
        gen_key().verifying_key().to_bytes(),
        vec![],
        to_det_vec(&artifact).unwrap(),
    )
    .unwrap();

    let decoded = env.decode_app_artifact(&group_a).unwrap();
    assert_eq!(decoded, artifact);
    assert_eq!(
        env.decode_app_artifact(&group_b),
        Err(EnvelopeError::GroupMismatch)
    );
}

#[test]
fn envelope_validation_and_cbor_roundtrip() {
    let persona = gen_key().verifying_key().to_bytes();
    let device = gen_key().verifying_key().to_bytes();
    let group_id = b"group-1".to_vec();

    let p1 = [1u8; 32];
    let p2 = [2u8; 32];

    let err = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        persona,
        device,
        vec![p2, p1],
        b"hello".to_vec(),
    )
    .unwrap_err();
    assert_eq!(err, EnvelopeError::UnsortedOrDuplicateParents);

    let err = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        persona,
        device,
        vec![p1, p1],
        b"hello".to_vec(),
    )
    .unwrap_err();
    assert_eq!(err, EnvelopeError::UnsortedOrDuplicateParents);

    let too_many: Vec<[u8; 32]> = (0..=MAX_CAUSAL_PARENTS as u8).map(|i| [i; 32]).collect();
    let err = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        persona,
        device,
        too_many,
        b"hello".to_vec(),
    )
    .unwrap_err();
    assert!(matches!(err, EnvelopeError::TooManyParents { .. }));

    let env = Envelope::new(
        group_id,
        Channel::Chat,
        4,
        persona,
        device,
        vec![p1, p2],
        b"hello world".to_vec(),
    )
    .unwrap();
    let bytes = env.to_cbor_bytes().unwrap();
    let decoded = Envelope::from_cbor_bytes(&bytes).unwrap();
    assert_eq!(decoded, env);
}

#[test]
fn causal_history_live_cascade_control_rejection_and_pending_limits() {
    let group_id = b"dag-group".to_vec();
    let alice = gen_key().verifying_key().to_bytes();
    let device = gen_key().verifying_key().to_bytes();

    let mut history = CausalHistory::new(group_id.clone(), BTreeSet::new());

    // Channel::Control is rejected in insert_live as well as backfill.
    let ctrl = Envelope::new(
        group_id.clone(),
        Channel::Control,
        1,
        alice,
        device,
        vec![],
        b"ctrl".to_vec(),
    )
    .unwrap();
    assert_eq!(
        history.insert_live(live(ctrl)),
        Err(DagError::ControlNotAllowed)
    );

    let root = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        alice,
        device,
        vec![],
        b"root".to_vec(),
    )
    .unwrap();

    let child = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        alice,
        device,
        vec![root.msg_id],
        b"child".to_vec(),
    )
    .unwrap();

    let released = history.insert_live(live(child.clone())).unwrap();
    assert!(released.is_empty());
    assert_eq!(history.pending_count(), 1);
    assert_eq!(history.missing_parents(), vec![root.msg_id]);

    let released = history.insert_live(live(root.clone())).unwrap();
    assert_eq!(released, vec![root.msg_id, child.msg_id]);
    assert_eq!(history.pending_count(), 0);
    assert_eq!(history.frontier(), vec![child.msg_id]);
    assert_eq!(
        history.get(&root.msg_id).unwrap().provenance,
        RecordProvenance::LiveMlsVerified
    );

    // Enforce MAX_PENDING_PER_SENDER.
    let missing = [99u8; 32];
    for i in 0..MAX_PENDING_PER_SENDER {
        let e = Envelope::new(
            group_id.clone(),
            Channel::Chat,
            2,
            alice,
            device,
            vec![missing],
            format!("pending-{i}").into_bytes(),
        )
        .unwrap();
        history.insert_live(live(e)).unwrap();
    }
    let overflow = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        2,
        alice,
        device,
        vec![missing],
        b"overflow".to_vec(),
    )
    .unwrap();
    assert_eq!(
        history.insert_live(live(overflow)),
        Err(DagError::SenderPendingFull {
            limit: MAX_PENDING_PER_SENDER
        })
    );

    // Enforce MAX_PENDING_PER_GROUP across multiple senders.
    let mut group_hist = CausalHistory::new(group_id.clone(), BTreeSet::new());
    for i in 0..MAX_PENDING_PER_GROUP {
        let mut sender = [0u8; 32];
        sender[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let e = Envelope::new(
            group_id.clone(),
            Channel::Chat,
            2,
            sender,
            device,
            vec![missing],
            format!("g-{i}").into_bytes(),
        )
        .unwrap();
        group_hist.insert_live(live(e)).unwrap();
    }
    let overflow_group = Envelope::new(
        group_id,
        Channel::Chat,
        2,
        [255u8; 32],
        device,
        vec![missing],
        b"group-overflow".to_vec(),
    )
    .unwrap();
    assert_eq!(
        group_hist.insert_live(live(overflow_group)),
        Err(DagError::GroupPendingFull {
            limit: MAX_PENDING_PER_GROUP
        })
    );

    // Evicting from heaviest sender and older epochs frees pending slots cleanly.
    assert!(group_hist.evict_oldest_from_heaviest_sender());
    assert_eq!(
        group_hist.evict_older_than_epoch(3),
        MAX_PENDING_PER_GROUP - 1
    );
    assert!(group_hist.missing_parents().is_empty());
}

#[test]
fn late_parent_backfill_does_not_become_frontier_head() {
    let group_id = b"late-parent-group".to_vec();
    let alice = gen_key().verifying_key().to_bytes();
    let device = gen_key().verifying_key().to_bytes();

    let parent = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        alice,
        device,
        vec![],
        b"parent".to_vec(),
    )
    .unwrap();
    let child = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        2,
        alice,
        device,
        vec![parent.msg_id],
        b"child".to_vec(),
    )
    .unwrap();

    // Peer A receives parent then child in order.
    let mut in_order = CausalHistory::new(group_id.clone(), BTreeSet::new());
    in_order.insert_live(live(parent.clone())).unwrap();
    in_order.insert_live(live(child.clone())).unwrap();
    assert_eq!(in_order.frontier(), vec![child.msg_id]);

    // Peer B starts with parent.msg_id in pruned_parents, receives child live, then backfills parent.
    let mut late = CausalHistory::new(group_id, BTreeSet::from([parent.msg_id]));
    late.insert_live(live(child.clone())).unwrap();
    assert_eq!(late.frontier(), vec![child.msg_id]);

    let summary = late.import_backfilled(vec![parent]).unwrap();
    assert_eq!(summary.accepted, 1);
    assert_eq!(summary.attached_late_parents, 1);
    assert_eq!(late.frontier(), vec![child.msg_id]);
    assert_eq!(
        compare_frontier_heads(&in_order.frontier(), &late.frontier()),
        ForkComparison::Identical
    );
}

#[test]
fn live_delivery_upgrades_backfilled_provenance_for_released_and_pending() {
    let group_id = b"upgrade-group".to_vec();
    let alice = gen_key().verifying_key().to_bytes();
    let device = gen_key().verifying_key().to_bytes();

    let released_msg = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        alice,
        device,
        vec![],
        b"released".to_vec(),
    )
    .unwrap();
    let pending_msg = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        alice,
        device,
        vec![[42u8; 32]],
        b"pending".to_vec(),
    )
    .unwrap();

    let mut history = CausalHistory::new(group_id, BTreeSet::new());
    history
        .import_backfilled(vec![released_msg.clone(), pending_msg.clone()])
        .unwrap();
    assert_eq!(
        history.get(&released_msg.msg_id).unwrap().provenance,
        RecordProvenance::BackfilledUnverified
    );
    assert_eq!(
        history.get(&pending_msg.msg_id).unwrap().provenance,
        RecordProvenance::BackfilledUnverified
    );

    // Live arrival upgrades both without emitting duplicate release IDs.
    assert!(
        history
            .insert_live(live(released_msg.clone()))
            .unwrap()
            .is_empty()
    );
    assert!(
        history
            .insert_live(live(pending_msg.clone()))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        history.get(&released_msg.msg_id).unwrap().provenance,
        RecordProvenance::LiveMlsVerified
    );
    assert_eq!(
        history.get(&pending_msg.msg_id).unwrap().provenance,
        RecordProvenance::LiveMlsVerified
    );
}

#[test]
fn import_backfilled_is_bounded_and_atomic_on_capacity_failure() {
    let group_id = b"atomic-backfill".to_vec();
    let alice = gen_key().verifying_key().to_bytes();
    let device = gen_key().verifying_key().to_bytes();

    let mut history = CausalHistory::new(group_id.clone(), BTreeSet::new());

    // Reject oversized batch before any mutation.
    let too_many: Vec<Envelope> = (0..=MAX_REPLAY_BATCH_RECORDS)
        .map(|i| {
            Envelope::new(
                group_id.clone(),
                Channel::Chat,
                1,
                alice,
                device,
                vec![],
                format!("m-{i}").into_bytes(),
            )
            .unwrap()
        })
        .collect();
    assert_eq!(
        history.import_backfilled(too_many),
        Err(DagError::BatchTooLarge {
            actual: MAX_REPLAY_BATCH_RECORDS + 1,
            max: MAX_REPLAY_BATCH_RECORDS
        })
    );
    assert!(history.released_order().is_empty());

    // Fill sender pending to MAX_PENDING_PER_SENDER - 1.
    let missing = [88u8; 32];
    for i in 0..(MAX_PENDING_PER_SENDER - 1) {
        let e = Envelope::new(
            group_id.clone(),
            Channel::Chat,
            1,
            alice,
            device,
            vec![missing],
            format!("pre-{i}").into_bytes(),
        )
        .unwrap();
        history.insert_live(live(e)).unwrap();
    }
    let pending_before = history.pending_count();

    // Batch contains 1 ready record + 2 pending records (exceeds sender cap by 1).
    let ready = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        alice,
        device,
        vec![],
        b"ready".to_vec(),
    )
    .unwrap();
    let p1 = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        alice,
        device,
        vec![missing],
        b"p1".to_vec(),
    )
    .unwrap();
    let p2 = Envelope::new(
        group_id,
        Channel::Chat,
        1,
        alice,
        device,
        vec![missing],
        b"p2".to_vec(),
    )
    .unwrap();

    assert_eq!(
        history.import_backfilled(vec![ready.clone(), p1.clone(), p2]),
        Err(DagError::SenderPendingFull {
            limit: MAX_PENDING_PER_SENDER
        })
    );
    // Nothing was stranded or released.
    assert_eq!(history.pending_count(), pending_before);
    assert!(history.released_order().is_empty());
    assert!(history.get(&ready.msg_id).is_none());
    assert!(history.get(&p1.msg_id).is_none());
}

#[test]
fn replay_batch_enforces_pre_join_boundary_before_record_lookup() {
    let group_id = b"replay-boundary".to_vec();
    let alice = gen_key().verifying_key().to_bytes();
    let device = gen_key().verifying_key().to_bytes();

    let pre_join_stored = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        alice,
        device,
        vec![],
        b"secret-before-join".to_vec(),
    )
    .unwrap();
    let post_join_stored = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        2,
        alice,
        device,
        vec![pre_join_stored.msg_id],
        b"after-join".to_vec(),
    )
    .unwrap();
    let missing_id = [22u8; 32];

    let mut history = CausalHistory::new(group_id, BTreeSet::new());
    history.insert_live(live(pre_join_stored.clone())).unwrap();
    history.insert_live(live(post_join_stored.clone())).unwrap();

    let pre_join_frontier = BTreeSet::from([pre_join_stored.msg_id]);
    let batch = history.build_replay_batch(
        &[pre_join_stored.msg_id, post_join_stored.msg_id, missing_id],
        &pre_join_frontier,
    );
    match batch {
        SyncControl::ReplayBatch {
            records,
            pre_join_ids,
            unavailable_ids,
        } => {
            assert_eq!(records, vec![post_join_stored]);
            assert_eq!(pre_join_ids, vec![pre_join_stored.msg_id]);
            assert_eq!(unavailable_ids, vec![missing_id]);
        }
        other => panic!("unexpected SyncControl variant: {other:?}"),
    }
}

#[test]
fn fork_comparison_and_snapshot_ring() {
    let h1 = [1u8; 32];
    let h2 = [2u8; 32];
    assert_eq!(
        compare_frontier_heads(&[h1, h2], &[h2, h1]),
        ForkComparison::Identical
    );
    assert!(matches!(
        compare_frontier_heads(&[h1], &[h2]),
        ForkComparison::Divergent { .. }
    ));

    let mut ring = ForkSnapshotRing::new();
    for epoch in 0..(MAX_FORK_SNAPSHOTS as u64 + 3) {
        ring.push(epoch, format!("state-{epoch}"));
    }
    assert_eq!(ring.len(), MAX_FORK_SNAPSHOTS);
    assert_eq!(ring.get(0), None);
    assert_eq!(ring.get(3).map(String::as_str), Some("state-3"));
    assert_eq!(
        ring.latest().map(|(e, s)| (e, s.as_str())),
        Some((10, "state-10"))
    );
    assert_eq!(ring.iter().count(), MAX_FORK_SNAPSHOTS);
    assert_eq!(ring.take(5).as_deref(), Some("state-5"));
    assert_eq!(ring.get(5), None);
}

#[test]
fn malformed_cbor_never_panics_and_rejects_noncanonical() {
    let persona = gen_key().verifying_key().to_bytes();
    let device = gen_key().verifying_key().to_bytes();
    let env = Envelope::new(
        b"cbor-group".to_vec(),
        Channel::Chat,
        1,
        persona,
        device,
        vec![],
        b"ok".to_vec(),
    )
    .unwrap();
    let mut valid = env.to_cbor_bytes().unwrap();

    valid.push(0x00);
    assert_eq!(
        from_det_slice::<Envelope>(&valid, MAX_ENVELOPE_BYTES),
        Err(CborError::NonCanonical)
    );

    let huge = vec![0u8; MAX_ENVELOPE_BYTES + 1];
    assert!(matches!(
        from_det_slice::<Envelope>(&huge, MAX_ENVELOPE_BYTES),
        Err(CborError::TooLarge { .. })
    ));

    let deep = vec![0x81u8; MAX_CBOR_DEPTH + 4];
    assert!(from_det_slice::<Envelope>(&deep, MAX_ENVELOPE_BYTES).is_err());

    for len in 0..valid.len() {
        let _ = Envelope::from_cbor_bytes(&valid[..len]);
    }
}

#[test]
fn public_repo_hygiene_has_no_private_references() {
    let forbidden = [
        "mesh-kernel",
        "experiments",
        "chat-0",
        "notion",
        "m-016",
        "p-006",
    ];
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files_to_scan = vec![
        root.join("Cargo.toml"),
        root.join("README.md"),
        root.join("AGENTS.md"),
    ];
    for dir in [
        "src",
        "src/storage",
        "src/blobs",
        "src/transport",
        "src/qol",
        "tests",
        "tests/support",
        ".github/workflows",
    ] {
        let dir_path = root.join(dir);
        if dir_path.exists() {
            for entry in fs::read_dir(dir_path).unwrap() {
                files_to_scan.push(entry.unwrap().path());
            }
        }
    }

    let cargo_toml = fs::read_to_string(root.join("Cargo.toml"))
        .unwrap()
        .to_lowercase();
    let mut in_deps = false;
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_deps = trimmed.starts_with("[dependencies")
                || trimmed.starts_with("[dev-dependencies")
                || trimmed.starts_with("[build-dependencies");
            continue;
        }
        if in_deps {
            assert!(
                !trimmed.contains("path =") && !trimmed.contains("path="),
                "forbidden path dependency found in Cargo.toml: {trimmed}"
            );
            assert!(
                !trimmed.contains("git =") && !trimmed.contains("git="),
                "forbidden git dependency found in Cargo.toml: {trimmed}"
            );
        }
    }

    let this_test_file = root.join("tests/core_protocol.rs");
    for path in files_to_scan {
        if path == this_test_file || !path.is_file() {
            continue;
        }
        let content_lower = fs::read_to_string(&path).unwrap().to_lowercase();
        for needle in forbidden {
            assert!(
                !content_lower.contains(needle),
                "forbidden reference `{needle}` found in {}",
                path.display()
            );
        }
    }
}
