use std::collections::BTreeSet;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use mesh_chat::limits::MAX_SYNC_BATCH_MESSAGES;
use mesh_chat::{
    AppArtifact, Channel, ChatDevice, ChatEvent, ChatGroupHandle, CommitChoice, ControlMessage,
    DeviceRevocation, EncryptedRedbStorage, Envelope, HandleError, MasterKey, StaticRoster,
    WireFrame, select_winning_commit,
};
use openmls::prelude::tls_codec::Serialize as TlsSerialize;
use rand::{Rng, SeedableRng, rngs::StdRng};
use tempfile::TempDir;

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

struct AdverseNet {
    rng: StdRng,
    queues: Vec<Vec<Vec<u8>>>,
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

    fn broadcast(&mut self, from: usize, frame: &[u8]) {
        for to in 0..self.queues.len() {
            if to == from || !self.can_reach(from, to) {
                continue;
            }
            if self.rng.gen_bool(self.drop_rate) {
                continue;
            }
            self.queues[to].push(frame.to_vec());
            if self.rng.gen_bool(self.dup_rate) {
                self.queues[to].push(frame.to_vec());
            }
        }
    }

    fn drain_for(&mut self, peer: usize) -> Vec<Vec<u8>> {
        let mut q = std::mem::take(&mut self.queues[peer]);
        // Deterministic shuffle.
        for i in (1..q.len()).rev() {
            let j = self.rng.gen_range(0..=i);
            q.swap(i, j);
        }
        q
    }
}

#[test]
fn one_to_one_lifecycle_and_termination() {
    let dir = TempDir::new().unwrap();
    let alice_key = key_from_byte(1);
    let bob_key = key_from_byte(2);

    let mut alice_dev = open_device(&dir, "alice", &alice_key, 1);
    let mut bob_dev = open_device(&dir, "bob", &bob_key, 1);

    let roster = StaticRoster::from_members([alice_dev.persona_pk(), bob_dev.persona_pk()]);

    let mut alice_handle =
        ChatGroupHandle::create_group(&alice_dev, b"dm-1", true, &roster).unwrap();
    let bob_kp = bob_dev.create_key_package().unwrap();
    let (_commit, welcome) = alice_handle
        .add_leaves(&alice_dev, &[&bob_kp], &roster)
        .unwrap();
    let mut bob_handle =
        ChatGroupHandle::join_from_welcome(&bob_dev, &welcome, Some(b"dm-1"), true, &roster)
            .unwrap();

    let (_, chat_a) = alice_handle
        .send_chat(&alice_dev, "hello bob", vec![])
        .unwrap();
    let ev = bob_handle
        .receive_frame(&mut bob_dev, &chat_a, &roster)
        .unwrap();
    assert!(matches!(ev, ChatEvent::ChatMessageReceived(_)));

    let art_b = AppArtifact::sign(
        &bob_key,
        b"dm-1".to_vec(),
        "mesh.game.clue".to_string(),
        b"ashfall-layer-2".to_vec(),
    )
    .unwrap();
    let (_, app_b) = bob_handle.send_app_state(&bob_dev, &art_b, vec![]).unwrap();
    let ev = alice_handle
        .receive_frame(&mut alice_dev, &app_b, &roster)
        .unwrap();
    assert!(matches!(ev, ChatEvent::AppStateReceived { .. }));

    let leave_frame = alice_handle.leave_group(&alice_dev).unwrap();
    assert!(alice_handle.is_archived());
    assert!(matches!(
        alice_handle.send_chat(&alice_dev, "after leave", vec![]),
        Err(HandleError::GroupArchived)
    ));

    let (_, bob_partition_msg) = bob_handle
        .send_chat(&bob_dev, "are you there?", vec![])
        .unwrap();
    assert!(matches!(
        alice_handle.receive_frame(&mut alice_dev, &bob_partition_msg, &roster),
        Err(HandleError::GroupArchived)
    ));

    let ev = bob_handle
        .receive_frame(&mut bob_dev, &leave_frame, &roster)
        .unwrap();
    assert_eq!(ev, ChatEvent::GroupArchived);
    assert!(bob_handle.is_archived());
    assert!(matches!(
        bob_handle.send_chat(&bob_dev, "after termination", vec![]),
        Err(HandleError::GroupArchived)
    ));

    assert_eq!(bob_handle.chat_archive().len(), 1);
    assert_eq!(alice_handle.app_artifacts().len(), 1);

    let mut alice_handle_2 =
        ChatGroupHandle::create_group(&alice_dev, b"dm-2", true, &roster).unwrap();
    let bob_kp_2 = bob_dev.create_key_package().unwrap();
    let (_, welcome_2) = alice_handle_2
        .add_leaves(&alice_dev, &[&bob_kp_2], &roster)
        .unwrap();
    let mut bob_handle_2 =
        ChatGroupHandle::join_from_welcome(&bob_dev, &welcome_2, Some(b"dm-2"), true, &roster)
            .unwrap();

    let (_, msg_2) = alice_handle_2
        .send_chat(&alice_dev, "fresh thread", vec![])
        .unwrap();
    assert!(
        bob_handle_2
            .receive_frame(&mut bob_dev, &msg_2, &roster)
            .is_ok()
    );
    assert!(
        bob_handle_2
            .receive_frame(&mut bob_dev, &bob_partition_msg, &roster)
            .is_err()
    );
}

#[test]
fn multi_device_revocation_and_full_persona_ejection() {
    let dir = TempDir::new().unwrap();
    let alice_key = key_from_byte(10);
    let bob_key = key_from_byte(11);
    let carol_key = key_from_byte(12);

    let mut alice_d1 = open_device(&dir, "a1", &alice_key, 1);
    let mut alice_d2 = open_device(&dir, "a2", &alice_key, 2);
    let mut alice_d3 = open_device(&dir, "a3", &alice_key, 3);
    let mut bob_dev = open_device(&dir, "bob", &bob_key, 1);
    let carol_dev = open_device(&dir, "carol", &carol_key, 1);

    let roster_ab = StaticRoster::from_members([alice_d1.persona_pk(), bob_dev.persona_pk()]);
    let mut h_d1 = ChatGroupHandle::create_group(&alice_d1, b"grp-rev", false, &roster_ab).unwrap();

    let kp_d2 = alice_d2.create_key_package().unwrap();
    let kp_bob = bob_dev.create_key_package().unwrap();
    let (_, welcome) = h_d1
        .add_leaves(&alice_d1, &[&kp_d2, &kp_bob], &roster_ab)
        .unwrap();

    let mut h_d2 = ChatGroupHandle::join_from_welcome(
        &alice_d2,
        &welcome,
        Some(b"grp-rev"),
        false,
        &roster_ab,
    )
    .unwrap();
    let mut h_bob =
        ChatGroupHandle::join_from_welcome(&bob_dev, &welcome, Some(b"grp-rev"), false, &roster_ab)
            .unwrap();

    let (_, m1) = h_d1.send_chat(&alice_d1, "from d1", vec![]).unwrap();
    let (_, m2) = h_d2.send_chat(&alice_d2, "from d2", vec![]).unwrap();
    let (_, mb) = h_bob.send_chat(&bob_dev, "from bob", vec![]).unwrap();

    assert!(h_bob.receive_frame(&mut bob_dev, &m1, &roster_ab).is_ok());
    assert!(h_bob.receive_frame(&mut bob_dev, &m2, &roster_ab).is_ok());
    assert!(h_d1.receive_frame(&mut alice_d1, &m2, &roster_ab).is_ok());
    assert!(h_d1.receive_frame(&mut alice_d1, &mb, &roster_ab).is_ok());
    assert!(h_d2.receive_frame(&mut alice_d2, &m1, &roster_ab).is_ok());
    assert!(h_d2.receive_frame(&mut alice_d2, &mb, &roster_ab).is_ok());

    let rev_d2 = DeviceRevocation::sign(&alice_key, alice_d2.device_mls_pk(), 2).unwrap();
    let commit_rev = h_bob
        .revoke_device(&mut bob_dev, &rev_d2, &roster_ab)
        .unwrap();
    let ev = h_d1
        .receive_frame(&mut alice_d1, &commit_rev, &roster_ab)
        .unwrap();
    assert!(matches!(ev, ChatEvent::CommitMerged { .. }));
    assert!(alice_d1.revocations.is_revoked(&alice_d2.auth));

    let (_, post_rev) = h_bob.send_chat(&bob_dev, "d2 is gone", vec![]).unwrap();
    assert!(
        h_d1.receive_frame(&mut alice_d1, &post_rev, &roster_ab)
            .is_ok()
    );
    assert!(
        h_d2.receive_frame(&mut alice_d2, &post_rev, &roster_ab)
            .is_err()
    );

    let roster_abc = StaticRoster::from_members([
        alice_d1.persona_pk(),
        bob_dev.persona_pk(),
        carol_dev.persona_pk(),
    ]);
    let kp_d3 = alice_d3.create_key_package().unwrap();
    let kp_carol = carol_dev.create_key_package().unwrap();
    let (commit_add, welcome_abc) = h_bob
        .add_leaves(&bob_dev, &[&kp_d3, &kp_carol], &roster_abc)
        .unwrap();
    h_d1.receive_frame(&mut alice_d1, &commit_add, &roster_abc)
        .unwrap();
    let mut h_d3 = ChatGroupHandle::join_from_welcome(
        &alice_d3,
        &welcome_abc,
        Some(b"grp-rev"),
        false,
        &roster_abc,
    )
    .unwrap();
    let mut h_carol = ChatGroupHandle::join_from_welcome(
        &carol_dev,
        &welcome_abc,
        Some(b"grp-rev"),
        false,
        &roster_abc,
    )
    .unwrap();

    let roster_bc = StaticRoster::from_members([bob_dev.persona_pk(), carol_dev.persona_pk()]);
    let full_eject_commit = h_carol
        .remove_persona(&carol_dev, alice_d1.persona_pk(), &roster_bc)
        .unwrap();
    let (_, after_eject) = h_carol
        .send_chat(&carol_dev, "alice ejected", vec![])
        .unwrap();

    let ev1 = h_d1
        .receive_frame(&mut alice_d1, &full_eject_commit, &roster_bc)
        .unwrap();
    let ev3 = h_d3
        .receive_frame(&mut alice_d3, &full_eject_commit, &roster_bc)
        .unwrap();
    assert!(matches!(
        ev1,
        ChatEvent::CommitMerged {
            self_removed: true,
            ..
        }
    ));
    assert!(matches!(
        ev3,
        ChatEvent::CommitMerged {
            self_removed: true,
            ..
        }
    ));
    assert!(
        h_d1.receive_frame(&mut alice_d1, &after_eject, &roster_bc)
            .is_err()
    );
    assert!(
        h_d3.receive_frame(&mut alice_d3, &after_eject, &roster_bc)
            .is_err()
    );
}

#[test]
fn offline_partition_and_causal_dag_convergence() {
    let dir = TempDir::new().unwrap();
    let (keys, mut devs, mut handles, roster) = setup_group(&dir, "dag", 100, 5, b"grp-dag");
    let mut net = AdverseNet::new(42, 5, 0.30, 0.25);

    net.set_partitions(vec![BTreeSet::from([0, 1]), BTreeSet::from([2, 3, 4])]);

    let mut expected_count = 0usize;
    for round in 0..3 {
        for &sender in &[0usize, 1, 2, 3, 4] {
            let parents = handles[sender].history().frontier();
            let (_env, wire) = if round % 2 == 0 {
                handles[sender]
                    .send_chat(&devs[sender], &format!("p{sender}-r{round}"), parents)
                    .unwrap()
            } else {
                let art = AppArtifact::sign(
                    &keys[sender],
                    b"grp-dag".to_vec(),
                    "mesh.game.obs".to_string(),
                    format!("obs-{sender}-{round}").into_bytes(),
                )
                .unwrap();
                handles[sender]
                    .send_app_state(&devs[sender], &art, parents)
                    .unwrap()
            };
            expected_count += 1;
            net.broadcast(sender, &wire);
        }
        for peer in 0..5 {
            for frame in net.drain_for(peer) {
                let _ = handles[peer].receive_frame(&mut devs[peer], &frame, &roster);
            }
        }
    }
    assert_eq!(expected_count, 15);

    net.heal(5);
    for _sync_round in 0..8 {
        for peer in 0..5 {
            let summary = handles[peer].send_frontier_summary(&devs[peer]).unwrap();
            net.broadcast(peer, &summary);
        }

        let mut peer_wants: Vec<BTreeSet<[u8; 32]>> = vec![BTreeSet::new(); 5];
        for peer in 0..5 {
            for frame in net.drain_for(peer) {
                if let Ok(ChatEvent::ControlReceived(ctrl_env)) =
                    handles[peer].receive_frame(&mut devs[peer], &frame, &roster)
                    && let Ok(ctrl) = ControlMessage::decode(&ctrl_env.body)
                {
                    match ctrl {
                        ControlMessage::FrontierSummary { tips } => {
                            for id in tips {
                                if !handles[peer].history().contains_delivered(&id) {
                                    peer_wants[peer].insert(id);
                                }
                            }
                        }
                        ControlMessage::SyncRequest { want_ids } => {
                            let reply = handles[peer]
                                .handle_sync_request(&devs[peer], &want_ids, 0)
                                .unwrap();
                            for cf in reply.ciphertext_frames {
                                net.broadcast(peer, &cf);
                            }
                            net.broadcast(peer, &reply.control_frame);
                        }
                        ControlMessage::SyncResponse { .. } => {
                            let _ = handles[peer].apply_sync_response(&devs[peer], &ctrl);
                        }
                        ControlMessage::DeliveryReceipt { .. } => {}
                    }
                }
            }
            for mp in handles[peer].history().missing_parents() {
                peer_wants[peer].insert(mp);
            }
        }

        for (peer, wants) in peer_wants.iter().enumerate() {
            if wants.is_empty() {
                continue;
            }
            let want_vec: Vec<[u8; 32]> = wants.iter().copied().collect();
            for chunk in want_vec.chunks(MAX_SYNC_BATCH_MESSAGES) {
                let req = handles[peer].send_sync_request(&devs[peer], chunk).unwrap();
                net.broadcast(peer, &req);
            }
        }

        for peer in 0..5 {
            for frame in net.drain_for(peer) {
                if let Ok(ChatEvent::ControlReceived(ctrl_env)) =
                    handles[peer].receive_frame(&mut devs[peer], &frame, &roster)
                    && let Ok(ctrl) = ControlMessage::decode(&ctrl_env.body)
                {
                    match ctrl {
                        ControlMessage::SyncRequest { want_ids } => {
                            let reply = handles[peer]
                                .handle_sync_request(&devs[peer], &want_ids, 0)
                                .unwrap();
                            for cf in reply.ciphertext_frames {
                                net.broadcast(peer, &cf);
                            }
                            net.broadcast(peer, &reply.control_frame);
                        }
                        ControlMessage::SyncResponse { .. } => {
                            let _ = handles[peer].apply_sync_response(&devs[peer], &ctrl);
                        }
                        ControlMessage::FrontierSummary { .. }
                        | ControlMessage::DeliveryReceipt { .. } => {}
                    }
                }
            }
        }
    }

    let expected_ids = handles[0].history().delivered_ids();
    assert_eq!(expected_ids.len(), expected_count);
    for (i, h) in handles.iter().enumerate() {
        assert_eq!(
            h.history().delivered_ids(),
            expected_ids,
            "peer {i} failed to converge to full causal DAG"
        );
        assert_eq!(
            h.history().pending_count(),
            0,
            "peer {i} still has pending msgs"
        );
    }
}

#[test]
fn leave_eject_cutoff_straggler_rule_and_durable_app_state() {
    let dir = TempDir::new().unwrap();
    let alice_key = key_from_byte(20);
    let bob_key = key_from_byte(21);
    let carol_key = key_from_byte(22);
    let dave_key = key_from_byte(23);

    let alice_dev = open_device(&dir, "alice-cut", &alice_key, 1);
    let mut bob_dev = open_device(&dir, "bob-cut", &bob_key, 1);
    let mut carol_dev = open_device(&dir, "carol-cut", &carol_key, 1);
    let mut dave_dev = open_device(&dir, "dave-cut", &dave_key, 1);

    let roster_all = StaticRoster::from_members([
        alice_dev.persona_pk(),
        bob_dev.persona_pk(),
        carol_dev.persona_pk(),
        dave_dev.persona_pk(),
    ]);

    let mut h_alice =
        ChatGroupHandle::create_group(&alice_dev, b"grp-cut", false, &roster_all).unwrap();
    let kp_b = bob_dev.create_key_package().unwrap();
    let kp_c = carol_dev.create_key_package().unwrap();
    let kp_d = dave_dev.create_key_package().unwrap();
    let (_, welcome) = h_alice
        .add_leaves(&alice_dev, &[&kp_b, &kp_c, &kp_d], &roster_all)
        .unwrap();

    let mut h_bob = ChatGroupHandle::join_from_welcome(
        &bob_dev,
        &welcome,
        Some(b"grp-cut"),
        false,
        &roster_all,
    )
    .unwrap();
    let mut h_carol = ChatGroupHandle::join_from_welcome(
        &carol_dev,
        &welcome,
        Some(b"grp-cut"),
        false,
        &roster_all,
    )
    .unwrap();
    let mut h_dave = ChatGroupHandle::join_from_welcome(
        &dave_dev,
        &welcome,
        Some(b"grp-cut"),
        false,
        &roster_all,
    )
    .unwrap();

    let art = AppArtifact::sign(
        &alice_key,
        b"grp-cut".to_vec(),
        "mesh.game.discovery".to_string(),
        b"seal-broken".to_vec(),
    )
    .unwrap();
    let (_, app_frame) = h_alice.send_app_state(&alice_dev, &art, vec![]).unwrap();
    h_bob
        .receive_frame(&mut bob_dev, &app_frame, &roster_all)
        .unwrap();
    assert_eq!(h_bob.app_artifacts().len(), 1);

    let (_, bob_straggler) = h_bob
        .send_chat(&bob_dev, "epoch-E straggler", vec![])
        .unwrap();

    let roster_no_bob = StaticRoster::from_members([
        alice_dev.persona_pk(),
        carol_dev.persona_pk(),
        dave_dev.persona_pk(),
    ]);
    let eject_commit = h_alice
        .remove_persona(&alice_dev, bob_dev.persona_pk(), &roster_no_bob)
        .unwrap();
    let (_, post_eject_chat) = h_alice
        .send_chat(&alice_dev, "secret in E+1", vec![])
        .unwrap();

    h_dave
        .receive_frame(&mut dave_dev, &eject_commit, &roster_no_bob)
        .unwrap();
    h_bob
        .receive_frame(&mut bob_dev, &eject_commit, &roster_no_bob)
        .unwrap();
    assert!(h_bob.is_archived());
    assert!(matches!(
        h_bob.send_chat(&bob_dev, "cant send", vec![]),
        Err(HandleError::GroupArchived)
    ));
    assert!(
        h_bob
            .receive_frame(&mut bob_dev, &post_eject_chat, &roster_no_bob)
            .is_err()
    );

    assert!(
        h_carol
            .receive_frame(&mut carol_dev, &bob_straggler, &roster_all)
            .is_ok()
    );
    let dave_res = h_dave.receive_frame(&mut dave_dev, &bob_straggler, &roster_no_bob);
    assert!(
        matches!(dave_res, Err(HandleError::RemovedLeafStraggler)) || dave_res.is_err(),
        "Dave must reject late epoch-E straggler from removed leaf: {dave_res:?}"
    );

    assert!(
        h_bob.app_artifacts()[0]
            .verify_for_group(b"grp-cut")
            .is_ok()
    );
}

#[test]
fn three_member_self_remove_leave_and_commit() {
    let dir = TempDir::new().unwrap();
    let alice_key = key_from_byte(40);
    let bob_key = key_from_byte(41);
    let carol_key = key_from_byte(42);

    let mut alice_dev = open_device(&dir, "alice-3l", &alice_key, 1);
    let mut bob_dev = open_device(&dir, "bob-3l", &bob_key, 1);
    let carol_dev = open_device(&dir, "carol-3l", &carol_key, 1);

    let roster_all = StaticRoster::from_members([
        alice_dev.persona_pk(),
        bob_dev.persona_pk(),
        carol_dev.persona_pk(),
    ]);
    let mut h_alice =
        ChatGroupHandle::create_group(&alice_dev, b"grp-3leave", false, &roster_all).unwrap();
    let kp_b = bob_dev.create_key_package().unwrap();
    let kp_c = carol_dev.create_key_package().unwrap();
    let (_, welcome) = h_alice
        .add_leaves(&alice_dev, &[&kp_b, &kp_c], &roster_all)
        .unwrap();
    let mut h_bob = ChatGroupHandle::join_from_welcome(
        &bob_dev,
        &welcome,
        Some(b"grp-3leave"),
        false,
        &roster_all,
    )
    .unwrap();

    let leave_carol = {
        let mut h_carol = ChatGroupHandle::join_from_welcome(
            &carol_dev,
            &welcome,
            Some(b"grp-3leave"),
            false,
            &roster_all,
        )
        .unwrap();
        h_carol.leave_group(&carol_dev).unwrap()
    };

    let roster_ab = StaticRoster::from_members([alice_dev.persona_pk(), bob_dev.persona_pk()]);
    let ev = h_alice
        .receive_frame(&mut alice_dev, &leave_carol, &roster_ab)
        .unwrap();
    assert_eq!(ev, ChatEvent::ProposalQueued);
    let ev_bob_prop = h_bob
        .receive_frame(&mut bob_dev, &leave_carol, &roster_ab)
        .unwrap();
    assert_eq!(ev_bob_prop, ChatEvent::ProposalQueued);
    let commit_rem = h_alice
        .commit_pending_proposals(&alice_dev, &roster_ab)
        .unwrap();
    let ev_b = h_bob
        .receive_frame(&mut bob_dev, &commit_rem, &roster_ab)
        .unwrap();
    assert!(matches!(ev_b, ChatEvent::CommitMerged { .. }));
}

#[test]
fn forward_only_join_parent_pruning_and_app_state_catchup() {
    let dir = TempDir::new().unwrap();
    let alice_key = key_from_byte(110);
    let bob_key = key_from_byte(111);
    let carol_key = key_from_byte(112);

    let alice_dev = open_device(&dir, "alice-fo", &alice_key, 1);
    let mut bob_dev = open_device(&dir, "bob-fo", &bob_key, 1);
    let mut carol_dev = open_device(&dir, "carol-fo", &carol_key, 1);

    let roster_ab = StaticRoster::from_members([alice_dev.persona_pk(), bob_dev.persona_pk()]);
    let mut h_alice =
        ChatGroupHandle::create_group(&alice_dev, b"grp-fo", false, &roster_ab).unwrap();
    let kp_b = bob_dev.create_key_package().unwrap();
    let (_, w_ab) = h_alice
        .add_leaves(&alice_dev, &[&kp_b], &roster_ab)
        .unwrap();
    let mut h_bob =
        ChatGroupHandle::join_from_welcome(&bob_dev, &w_ab, Some(b"grp-fo"), false, &roster_ab)
            .unwrap();

    let (pre_env, pre_frame) = h_alice
        .send_chat(&alice_dev, "pre-join secret", vec![])
        .unwrap();
    h_bob
        .receive_frame(&mut bob_dev, &pre_frame, &roster_ab)
        .unwrap();
    let pre_epoch = h_alice.epoch();

    let roster_abc = StaticRoster::from_members([
        alice_dev.persona_pk(),
        bob_dev.persona_pk(),
        carol_dev.persona_pk(),
    ]);
    let kp_c = carol_dev.create_key_package().unwrap();
    let (commit_c, w_c) = h_alice
        .add_leaves(&alice_dev, &[&kp_c], &roster_abc)
        .unwrap();
    let ev_bob = h_bob
        .receive_frame(&mut bob_dev, &commit_c, &roster_abc)
        .unwrap();
    assert!(matches!(ev_bob, ChatEvent::MemberJoined { .. }));

    let mut h_carol =
        ChatGroupHandle::join_from_welcome(&carol_dev, &w_c, Some(b"grp-fo"), false, &roster_abc)
            .unwrap();
    h_carol
        .set_authenticated_join_frontier(&carol_dev, BTreeSet::from([pre_env.msg_id]))
        .unwrap();
    let carol_join_epoch = h_carol.epoch();
    assert!(carol_join_epoch > pre_epoch);

    assert!(
        h_carol
            .receive_frame(&mut carol_dev, &pre_frame, &roster_abc)
            .is_err()
    );

    // A current-epoch parent mislabeled as pre-join (not in join_frontier) must NOT be pruned.
    let mislabeled_parent = [0xAAu8; 32];
    let (_, mislabeled_child) = h_alice
        .send_chat(&alice_dev, "needs-real-parent", vec![mislabeled_parent])
        .unwrap();
    assert!(matches!(
        h_carol.receive_frame(&mut carol_dev, &mislabeled_child, &roster_abc),
        Ok(ChatEvent::MessageBuffered { .. })
    ));
    let _ = h_carol
        .send_sync_request(&carol_dev, &[mislabeled_parent])
        .unwrap();
    let spoofed_resp = ControlMessage::SyncResponse {
        pre_join_ids: vec![mislabeled_parent],
        unavailable_ids: vec![],
    };
    assert_eq!(
        h_carol
            .apply_sync_response(&carol_dev, &spoofed_resp)
            .unwrap(),
        0
    );
    assert_eq!(h_carol.history().pending_count(), 1);

    let (_, post_chat) = h_alice
        .send_chat(&alice_dev, "welcome carol!", vec![pre_env.msg_id])
        .unwrap();
    let ev_c = h_carol
        .receive_frame(&mut carol_dev, &post_chat, &roster_abc)
        .unwrap();
    assert!(matches!(ev_c, ChatEvent::MessageBuffered { .. }));
    assert_eq!(h_carol.history().pending_count(), 2);

    let missing = h_carol.history().missing_parents();
    let _ = h_carol
        .send_sync_request(&carol_dev, &[pre_env.msg_id])
        .unwrap();
    let reply = h_alice
        .handle_sync_request(&alice_dev, &missing, carol_join_epoch)
        .unwrap();
    if let ChatEvent::ControlReceived(ctrl_env) = h_carol
        .receive_frame(&mut carol_dev, &reply.control_frame, &roster_abc)
        .unwrap()
    {
        let ctrl = ControlMessage::decode(&ctrl_env.body).unwrap();
        let delivered = h_carol.apply_sync_response(&carol_dev, &ctrl).unwrap();
        assert_eq!(delivered, 1);
    }
    // Only post_chat was released; mislabeled_child remains pending.
    assert_eq!(h_carol.history().pending_count(), 1);
    assert_eq!(h_carol.chat_archive().len(), 1);
    let cascaded = h_carol.drain_events();
    assert_eq!(cascaded.len(), 1);
    assert!(matches!(cascaded[0], ChatEvent::ChatMessageReceived(_)));

    let snap_art = AppArtifact::sign(
        &alice_key,
        b"grp-fo".to_vec(),
        "mesh.game.snapshot".to_string(),
        b"frontier-v2".to_vec(),
    )
    .unwrap();
    let (_, snap_frame) = h_alice
        .send_app_state(&alice_dev, &snap_art, h_alice.history().frontier())
        .unwrap();
    let ev_snap = h_carol
        .receive_frame(&mut carol_dev, &snap_frame, &roster_abc)
        .unwrap();
    assert!(matches!(ev_snap, ChatEvent::AppStateReceived { .. }));
    assert_eq!(h_carol.app_artifacts().len(), 1);
    assert!(
        h_carol.app_artifacts()[0]
            .verify_for_group(b"grp-fo")
            .is_ok()
    );
}

#[test]
fn fork_recovery_fast_path_transactional_and_readd_fallback() {
    let dir = TempDir::new().unwrap();
    let (_, mut devs, mut handles, roster) = setup_group(&dir, "fork", 120, 4, b"grp-fork");
    let parent_epoch = handles[0].epoch();

    let commit_0 = handles[0].self_update_commit(&devs[0], &roster).unwrap();
    handles[1]
        .receive_frame(&mut devs[1], &commit_0, &roster)
        .unwrap();
    let (env_0, msg_0) = handles[0]
        .send_chat(&devs[0], "from branch 0", vec![])
        .unwrap();
    handles[1]
        .receive_frame(&mut devs[1], &msg_0, &roster)
        .unwrap();

    let commit_2 = handles[2].self_update_commit(&devs[2], &roster).unwrap();
    handles[3]
        .receive_frame(&mut devs[3], &commit_2, &roster)
        .unwrap();
    let (env_2, msg_2) = handles[2]
        .send_chat(&devs[2], "from branch 2", vec![])
        .unwrap();
    handles[3]
        .receive_frame(&mut devs[3], &msg_2, &roster)
        .unwrap();

    let choice = select_winning_commit(&commit_0, &commit_2).unwrap();
    let (win_commit, win_msg, win_peers, lose_peers) = match choice {
        CommitChoice::First => (&commit_0, &msg_0, [0usize, 1], [2usize, 3]),
        CommitChoice::Second => (&commit_2, &msg_2, [2usize, 3], [0usize, 1]),
    };

    let lp0 = lose_peers[0];
    let wp0 = win_peers[0];
    let iso_roster = StaticRoster::from_members([devs[lp0].persona_pk(), devs[wp0].persona_pk()]);
    let mut h_iso_lp0 =
        ChatGroupHandle::create_group(&devs[lp0], b"grp-iso", false, &iso_roster).unwrap();
    let kp_wp0_iso = devs[wp0].create_key_package().unwrap();
    let (_, w_iso) = h_iso_lp0
        .add_leaves(&devs[lp0], &[&kp_wp0_iso], &iso_roster)
        .unwrap();
    let mut h_iso_wp0 = ChatGroupHandle::join_from_welcome(
        &devs[wp0],
        &w_iso,
        Some(b"grp-iso"),
        false,
        &iso_roster,
    )
    .unwrap();

    let epoch_before_bad = handles[lp0].epoch();
    assert!(
        handles[lp0]
            .recover_from_fork(&mut devs[lp0], b"not-a-valid-commit", &roster)
            .is_err()
    );
    assert_eq!(handles[lp0].epoch(), epoch_before_bad);

    let mut resent_all = Vec::new();
    for &lp in &lose_peers {
        let resent = handles[lp]
            .recover_from_fork(&mut devs[lp], win_commit, &roster)
            .unwrap();
        let _ = handles[lp].receive_frame(&mut devs[lp], win_msg, &roster);
        resent_all.extend(resent);
    }

    let (_, iso_msg) = h_iso_lp0
        .send_chat(&devs[lp0], "isolated group intact", vec![])
        .unwrap();
    assert!(
        h_iso_wp0
            .receive_frame(&mut devs[wp0], &iso_msg, &iso_roster)
            .is_ok()
    );

    for &wp in &win_peers {
        for rf in &resent_all {
            handles[wp]
                .receive_frame(&mut devs[wp], rf, &roster)
                .unwrap();
        }
    }

    let expected_ids = BTreeSet::from([env_0.msg_id, env_2.msg_id]);
    for (i, h) in handles.iter().enumerate() {
        assert_eq!(h.epoch(), parent_epoch + 1, "peer {i} epoch mismatch");
        assert_eq!(
            h.history().delivered_ids(),
            expected_ids,
            "peer {i} missing messages after fork recovery"
        );
    }

    // Re-add fallback path.
    let target_leaf = handles[win_peers[0]]
        .active_leaves()
        .unwrap()
        .into_iter()
        .find(|(_, a)| a.persona_pk == devs[lp0].persona_pk())
        .unwrap()
        .0;
    let fresh_kp = devs[lp0].create_key_package().unwrap();
    let (_readd_commit, readd_welcome) = handles[win_peers[0]]
        .re_add_forked_leaf(&devs[win_peers[0]], target_leaf, &fresh_kp, &roster)
        .unwrap();
    let mut h_rejoined = ChatGroupHandle::rejoin_from_welcome(
        &devs[lp0],
        &readd_welcome,
        Some(b"grp-fork"),
        false,
        &roster,
    )
    .unwrap();
    let (_, after_readd) = handles[win_peers[0]]
        .send_chat(&devs[win_peers[0]], "welcome back", vec![])
        .unwrap();
    assert!(
        h_rejoined
            .receive_frame(&mut devs[lp0], &after_readd, &roster)
            .is_ok()
    );
    // Rejoined device (same device_mls_pk) must be able to send without hitting RemovedLeafStraggler.
    let (_, from_rejoined) = h_rejoined
        .send_chat(&devs[lp0], "rejoined-and-sending", vec![])
        .unwrap();
    assert!(
        handles[win_peers[0]]
            .receive_frame(&mut devs[win_peers[0]], &from_rejoined, &roster)
            .is_ok()
    );
}

#[test]
fn restart_persistence_outbox_and_forged_author_rejection() {
    let dir = TempDir::new().unwrap();
    let alice_key = key_from_byte(50);
    let bob_key = key_from_byte(51);

    let alice_db = dir.path().join("alice-restart.redb");
    let bob_db = dir.path().join("bob-restart.redb");
    let alice_master = MasterKey([0xA1; 32]);
    let bob_master = MasterKey([0xB2; 32]);

    let (roster, orig_alice_pk, forged_wire, valid_bob_wire, alice_sent_id) = {
        let alice_dev =
            ChatDevice::open_or_create(&alice_db, &alice_master, None, &alice_key, 1).unwrap();
        let mut bob_dev =
            ChatDevice::open_or_create(&bob_db, &bob_master, None, &bob_key, 1).unwrap();
        let roster = StaticRoster::from_members([alice_dev.persona_pk(), bob_dev.persona_pk()]);

        let mut h_alice =
            ChatGroupHandle::create_group(&alice_dev, b"grp-persist", true, &roster).unwrap();
        let kp_b = bob_dev.create_key_package().unwrap();
        let (_commit, welcome) = h_alice.add_leaves(&alice_dev, &[&kp_b], &roster).unwrap();
        let mut h_bob = ChatGroupHandle::join_from_welcome(
            &bob_dev,
            &welcome,
            Some(b"grp-persist"),
            true,
            &roster,
        )
        .unwrap();
        let (sent_env, wire_to_bob) = h_alice
            .send_chat(&alice_dev, "persisted-outbox-msg", vec![])
            .unwrap();
        assert!(
            h_bob
                .receive_frame(&mut bob_dev, &wire_to_bob, &roster)
                .is_ok()
        );
        // Commit + Welcome + Chat = 3 frames staged in outbox.
        assert_eq!(
            alice_dev.storage().pending_outbox_frames().unwrap().len(),
            3
        );

        let forged_env = Envelope::new(
            b"grp-persist".to_vec(),
            Channel::Chat,
            h_bob.epoch(),
            alice_dev.persona_pk(),
            bob_dev.device_mls_pk(),
            vec![],
            b"forged".to_vec(),
        )
        .unwrap();
        let mut bob_group = openmls::prelude::MlsGroup::load(
            bob_dev.storage(),
            &openmls::prelude::GroupId::from_slice(b"grp-persist"),
        )
        .unwrap()
        .unwrap();
        let tx = bob_dev.storage().begin_tx().unwrap();
        let forged_mls = bob_group
            .create_message(
                &bob_dev.provider,
                &bob_dev.signer,
                &forged_env.to_cbor_bytes().unwrap(),
            )
            .unwrap();
        tx.commit().unwrap();
        let forged_wire = mesh_chat::to_det_vec(&WireFrame::Mls(
            forged_mls.tls_serialize_detached().unwrap(),
        ))
        .unwrap();

        let (_, valid_bob_wire) = h_bob
            .send_chat(&bob_dev, "valid-after-forged", vec![])
            .unwrap();

        (
            roster,
            alice_dev.device_mls_pk(),
            forged_wire,
            valid_bob_wire,
            sent_env.msg_id,
        )
    };

    // Reopen both devices from disk and reload MlsGroups.
    let alice_storage2 = EncryptedRedbStorage::open(&alice_db, &alice_master, None).unwrap();
    assert_eq!(alice_storage2.pending_outbox_frames().unwrap().len(), 3);
    let mut alice_dev2 = ChatDevice::new_with_storage(alice_storage2, &alice_key, 2).unwrap();
    assert_eq!(alice_dev2.device_mls_pk(), orig_alice_pk);
    let mut h_alice2 = ChatGroupHandle::load_from_storage(&alice_dev2, b"grp-persist", true)
        .unwrap()
        .expect("group reloaded");
    assert_eq!(h_alice2.epoch(), 1);
    assert!(h_alice2.history().contains_delivered(&alice_sent_id));

    // Reject forged-author frame; in-memory ratchet must reload cleanly so valid_bob_wire succeeds.
    assert!(matches!(
        h_alice2.receive_frame(&mut alice_dev2, &forged_wire, &roster),
        Err(HandleError::CommitValidationFailed(_))
    ));
    assert!(matches!(
        h_alice2.receive_frame(&mut alice_dev2, &valid_bob_wire, &roster),
        Ok(ChatEvent::ChatMessageReceived(_))
    ));

    // Reopened Alice sends a message and reopened Bob receives it cleanly.
    let mut bob_dev2 = ChatDevice::open_or_create(&bob_db, &bob_master, None, &bob_key, 2).unwrap();
    let mut h_bob2 = ChatGroupHandle::load_from_storage(&bob_dev2, b"grp-persist", true)
        .unwrap()
        .expect("bob group reloaded");
    let (_, after_restart) = h_alice2
        .send_chat(&alice_dev2, "sent-after-restart", vec![])
        .unwrap();
    assert!(matches!(
        h_bob2.receive_frame(&mut bob_dev2, &after_restart, &roster),
        Ok(ChatEvent::ChatMessageReceived(_))
    ));

    // Archiving survives restart.
    let _leave = h_alice2.leave_group(&alice_dev2).unwrap();
    assert!(h_alice2.is_archived());
    drop(h_alice2);
    drop(alice_dev2);

    let alice_dev3 =
        ChatDevice::open_or_create(&alice_db, &alice_master, None, &alice_key, 3).unwrap();
    let mut h_alice3 = ChatGroupHandle::load_from_storage(&alice_dev3, b"grp-persist", true)
        .unwrap()
        .expect("archived group reloaded");
    assert!(h_alice3.is_archived());
    assert!(matches!(
        h_alice3.send_chat(&alice_dev3, "cannot-send-after-restart", vec![]),
        Err(HandleError::GroupArchived)
    ));
}

#[ignore]
#[test]
fn scale_64_leaf_smoke() {
    let dir = TempDir::new().unwrap();
    let t0 = Instant::now();
    let (_, mut devs, mut handles, roster) = setup_group(&dir, "smoke", 1, 64, b"grp-smoke");
    let (_, msg) = handles[0].send_chat(&devs[0], "smoke-msg", vec![]).unwrap();
    assert!(
        handles[1]
            .receive_frame(&mut devs[1], &msg, &roster)
            .is_ok()
    );
    let _ = t0.elapsed();
}

#[ignore]
#[test]
fn scale_1536_leaf_group_benchmark() {
    use mesh_chat::limits::{MAX_GROUP_LEAVES, MAX_WELCOME_FRAME_BYTES, MAX_WIRE_FRAME_BYTES};
    let dir = TempDir::new().unwrap();
    let persona_count = 192usize;
    let devices_per_persona = MAX_GROUP_LEAVES / persona_count; // 8 * 192 = 1536
    assert_eq!(persona_count * devices_per_persona, MAX_GROUP_LEAVES);

    let mut keys = Vec::with_capacity(persona_count);
    let mut devs = Vec::with_capacity(MAX_GROUP_LEAVES);
    for p in 0..persona_count {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(p as u64 + 1).to_be_bytes());
        let sk = SigningKey::from_bytes(&seed);
        for d in 0..devices_per_persona {
            devs.push(open_device(
                &dir,
                &format!("s1536-p{p}-d{d}"),
                &sk,
                d as u64 + 1,
            ));
        }
        keys.push(sk);
    }
    let roster = StaticRoster::from_members(keys.iter().map(|k| k.verifying_key().to_bytes()));
    let mut h0 = ChatGroupHandle::create_group(&devs[0], b"grp-1536", false, &roster).unwrap();

    // Add remaining 1,535 leaves in batches of 64 and verify frame ceilings.
    let mut kps = Vec::with_capacity(MAX_GROUP_LEAVES - 1);
    for dev in &devs[1..] {
        kps.push(dev.create_key_package().unwrap());
    }
    let kp_refs: Vec<&[u8]> = kps.iter().map(Vec::as_slice).collect();
    let mut max_commit_len = 0usize;
    let mut last_welcome = Vec::new();
    for chunk in kp_refs.chunks(64) {
        let (commit_bytes, welcome_bytes) = h0.add_leaves(&devs[0], chunk, &roster).unwrap();
        assert!(
            commit_bytes.len() <= MAX_WIRE_FRAME_BYTES,
            "commit {} > {MAX_WIRE_FRAME_BYTES}",
            commit_bytes.len()
        );
        assert!(
            welcome_bytes.len() <= MAX_WELCOME_FRAME_BYTES,
            "welcome {} > {MAX_WELCOME_FRAME_BYTES}",
            welcome_bytes.len()
        );
        max_commit_len = max_commit_len.max(commit_bytes.len());
        last_welcome = welcome_bytes;
    }
    eprintln!(
        "scale_1536: max_commit={} B (limit {MAX_WIRE_FRAME_BYTES}), final_welcome={} B (limit {MAX_WELCOME_FRAME_BYTES})",
        max_commit_len,
        last_welcome.len()
    );
    assert_eq!(h0.active_leaves().unwrap().len(), MAX_GROUP_LEAVES);

    let last_idx = MAX_GROUP_LEAVES - 1;
    let mut h_last = ChatGroupHandle::join_from_welcome(
        &devs[last_idx],
        &last_welcome,
        Some(b"grp-1536"),
        false,
        &roster,
    )
    .unwrap();
    let (_, msg) = h0.send_chat(&devs[0], "hello-1536", vec![]).unwrap();
    assert!(
        h_last
            .receive_frame(&mut devs[last_idx], &msg, &roster)
            .is_ok()
    );
}

#[test]
fn history_exceeding_two_mib_persists_and_continues_after_restart() {
    let dir = TempDir::new().unwrap();
    let alice_key = key_from_byte(0x51);
    let bob_key = key_from_byte(0x52);
    let alice_dev = open_device(&dir, "alice-2mb", &alice_key, 1);
    let mut bob_dev = open_device(&dir, "bob-2mb", &bob_key, 1);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
    ]);

    let group_id = b"grp-over-2mib";
    let mut alice = ChatGroupHandle::create_group(&alice_dev, group_id, true, &roster).unwrap();
    let bob_kp = bob_dev.create_key_package().unwrap();
    let (_, welcome) = alice.add_leaves(&alice_dev, &[&bob_kp], &roster).unwrap();
    let mut bob =
        ChatGroupHandle::join_from_welcome(&bob_dev, &welcome, Some(group_id), true, &roster)
            .unwrap();

    // 60 messages * 40 KiB = 2.4 MiB > MAX_STORAGE_VALUE_BYTES (2 MiB).
    let payload = "X".repeat(40 * 1024);
    let mut parents = Vec::new();
    for _ in 0..60 {
        let (env, frame) = alice.send_chat(&alice_dev, &payload, parents).unwrap();
        bob.receive_frame(&mut bob_dev, &frame, &roster).unwrap();
        parents = vec![env.msg_id];
    }
    assert_eq!(alice.history().released_order().len(), 60);
    assert_eq!(bob.chat_archive().len(), 60);

    // Restart Alice's device and group handle from disk.
    drop(alice);
    drop(alice_dev);
    let mut alice_reopened_dev = open_device(&dir, "alice-2mb", &alice_key, 1);
    let mut alice_reopened =
        ChatGroupHandle::load_from_storage(&alice_reopened_dev, group_id, true)
            .unwrap()
            .expect("persisted group");
    assert_eq!(alice_reopened.history().released_order().len(), 60);
    assert_eq!(alice_reopened.chat_archive().len(), 60);

    // Continue exchanging messages after restart.
    let (env_post, frame_post) = alice_reopened
        .send_chat(&alice_reopened_dev, "after-2mb-restart", parents)
        .unwrap();
    bob.receive_frame(&mut bob_dev, &frame_post, &roster)
        .unwrap();
    let (_env_bob, frame_bob) = bob
        .send_chat(&bob_dev, "bob-reply-after-restart", vec![env_post.msg_id])
        .unwrap();
    alice_reopened
        .receive_frame(&mut alice_reopened_dev, &frame_bob, &roster)
        .unwrap();
    assert_eq!(alice_reopened.history().released_order().len(), 62);
    assert_eq!(bob.history().released_order().len(), 62);
}

#[test]
fn revocation_persists_across_restart_and_blocks_stale_auth() {
    let dir = TempDir::new().unwrap();
    let alice_key = key_from_byte(0x61);
    let bob_key = key_from_byte(0x62);
    let mut alice_d1 = open_device(&dir, "alice-rev-d1", &alice_key, 1);
    let alice_d2 = open_device(&dir, "alice-rev-d2", &alice_key, 2);
    let mut bob_dev = open_device(&dir, "bob-rev", &bob_key, 1);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
    ]);

    let group_id = b"grp-rev-persist";
    let mut h_a1 = ChatGroupHandle::create_group(&alice_d1, group_id, false, &roster).unwrap();
    let kp_a2_stale = alice_d2.create_key_package().unwrap();
    let kp_a2_join = alice_d2.create_key_package().unwrap();
    let kp_bob = bob_dev.create_key_package().unwrap();
    let (_, welcome) = h_a1
        .add_leaves(&alice_d1, &[&kp_a2_join, &kp_bob], &roster)
        .unwrap();
    let mut h_bob =
        ChatGroupHandle::join_from_welcome(&bob_dev, &welcome, Some(group_id), false, &roster)
            .unwrap();

    let rev = DeviceRevocation::sign(&alice_key, alice_d2.device_mls_pk(), 2).unwrap();
    let rev_commit = h_a1.revoke_device(&mut alice_d1, &rev, &roster).unwrap();
    h_bob
        .receive_frame(&mut bob_dev, &rev_commit, &roster)
        .unwrap();

    // Restart Bob's device and group handle from disk and verify revocation persisted.
    drop(h_bob);
    drop(bob_dev);
    let bob_reopened = open_device(&dir, "bob-rev", &bob_key, 1);
    let mut h_bob_reopened = ChatGroupHandle::load_from_storage(&bob_reopened, group_id, false)
        .unwrap()
        .expect("persisted group");
    assert!(matches!(
        h_bob_reopened.add_leaves(&bob_reopened, &[&kp_a2_stale], &roster),
        Err(HandleError::Auth(_))
    ));
}

#[test]
fn export_secret_matches_within_epoch_and_diverges_after_removal() {
    let dir = TempDir::new().unwrap();
    let alice_key = key_from_byte(0x71);
    let bob_key = key_from_byte(0x72);
    let alice_dev = open_device(&dir, "alice-exp", &alice_key, 1);
    let bob_dev = open_device(&dir, "bob-exp", &bob_key, 1);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
    ]);

    let group_id = b"grp-export-sec";
    let mut alice = ChatGroupHandle::create_group(&alice_dev, group_id, false, &roster).unwrap();
    let bob_kp = bob_dev.create_key_package().unwrap();
    let (_, welcome) = alice.add_leaves(&alice_dev, &[&bob_kp], &roster).unwrap();
    let bob =
        ChatGroupHandle::join_from_welcome(&bob_dev, &welcome, Some(group_id), false, &roster)
            .unwrap();

    let s_alice_1 = alice
        .export_secret(&alice_dev, "mesh-chat:reconnect-knock:v3", b"nonce-1", 16)
        .unwrap();
    let s_bob_1 = bob
        .export_secret(&bob_dev, "mesh-chat:reconnect-knock:v3", b"nonce-1", 16)
        .unwrap();
    assert_eq!(s_alice_1.len(), 16);
    assert_eq!(s_alice_1, s_bob_1);

    // After Alice removes Bob, Alice's new epoch secret differs from Bob's old epoch secret.
    let updated_roster = StaticRoster::from_members([alice_key.verifying_key().to_bytes()]);
    let bob_pk = bob_key.verifying_key().to_bytes();
    alice
        .remove_persona(&alice_dev, bob_pk, &updated_roster)
        .unwrap();
    let s_alice_2 = alice
        .export_secret(&alice_dev, "mesh-chat:reconnect-knock:v3", b"nonce-1", 16)
        .unwrap();
    assert_ne!(s_alice_2, s_bob_1);
}

/// Core `mesh-chat` fixture for cross-epoch delivery, mixed `Chat`/`AppState`
/// provenance, and restart deduplication (transport-level `CarrierCache` /
/// `fetch_commits` reconnect is tested separately).
#[test]
fn phase0_cross_epoch_reconnect_and_mixed_channel_baseline() {
    let dir = TempDir::new().unwrap();
    let group_id = b"grp-phase0-baseline";
    let (keys, mut devs, mut handles, roster) = setup_group(&dir, "p0", 0x90, 2, group_id);

    let (alice_dev, mut bob_dev) = {
        let mut it = devs.drain(..);
        (it.next().unwrap(), it.next().unwrap())
    };
    let (mut alice, mut bob) = {
        let mut it = handles.drain(..);
        (it.next().unwrap(), it.next().unwrap())
    };
    let initial_epoch = alice.epoch();
    assert_eq!(bob.epoch(), initial_epoch);

    // Bob goes offline. Alice enrolls a secondary device (A2) to advance the MLS epoch.
    let alice_2_dev = open_device(&dir, "p0-a2", &keys[0], 2);
    let alice_2_kp = alice_2_dev.create_key_package().unwrap();
    let (commit_wire, _welcome_a2) = alice
        .add_leaves(&alice_dev, &[&alice_2_kp], &roster)
        .unwrap();
    let new_epoch = alice.epoch();
    assert!(new_epoch > initial_epoch);

    // In the new epoch, Alice sends both an encrypted Chat message and an encrypted AppState
    // game observation.
    let (_, chat_wire) = alice
        .send_chat(&alice_dev, "hello across epoch", alice.history().frontier())
        .unwrap();
    let game_obs = AppArtifact::sign(
        &keys[0],
        group_id.to_vec(),
        "mesh.game.obs".to_string(),
        b"tile:12,34:discovered".to_vec(),
    )
    .unwrap();
    let (_, app_wire) = alice
        .send_app_state(&alice_dev, &game_obs, alice.history().frontier())
        .unwrap();

    // Before Bob receives the missed commit (e.g., if a sender restarted and lost its
    // volatile commit cache), new-epoch frames cannot be decrypted or delivered and
    // must surface a retryable `FutureEpoch` error.
    let chat_err = bob
        .receive_p2p_frame(&mut bob_dev, &chat_wire, &roster, true)
        .unwrap_err();
    assert!(matches!(chat_err, HandleError::FutureEpoch { .. }));
    assert!(chat_err.is_retryable());
    let app_err = bob
        .receive_p2p_frame(&mut bob_dev, &app_wire, &roster, true)
        .unwrap_err();
    assert!(matches!(app_err, HandleError::FutureEpoch { .. }));
    assert!(app_err.is_retryable());
    assert_eq!(bob.epoch(), initial_epoch);
    assert_eq!(bob.history().delivered_ids().len(), 0);

    // Bob reconnects and fetches/applies the missed commit frame.
    let commit_outcome = bob
        .receive_p2p_frame(&mut bob_dev, &commit_wire, &roster, false)
        .unwrap();
    assert!(matches!(
        commit_outcome,
        mesh_chat::P2pReceiveOutcome::Processed { .. }
    ));
    assert_eq!(bob.epoch(), new_epoch);

    // Bob now receives both the Chat and AppState frames cleanly with LiveMlsVerified provenance.
    let chat_outcome = bob
        .receive_p2p_frame(&mut bob_dev, &chat_wire, &roster, true)
        .unwrap();
    assert!(matches!(
        chat_outcome,
        mesh_chat::P2pReceiveOutcome::Processed {
            receipt_needed: true,
            ..
        }
    ));
    let app_outcome = bob
        .receive_p2p_frame(&mut bob_dev, &app_wire, &roster, true)
        .unwrap();
    assert!(matches!(
        app_outcome,
        mesh_chat::P2pReceiveOutcome::Processed {
            receipt_needed: true,
            ..
        }
    ));
    assert_eq!(bob.history().delivered_ids().len(), 2);
    assert_eq!(bob.chat_archive().len(), 1);
    assert_eq!(bob.chat_archive()[0].body, b"hello across epoch");
    assert_eq!(bob.app_artifacts().len(), 1);
    assert_eq!(bob.app_artifacts()[0].namespace, "mesh.game.obs");
    assert_eq!(
        bob.app_artifacts()[0].payload,
        b"tile:12,34:discovered".to_vec()
    );
    for id in bob.history().delivered_ids() {
        let rec = bob.history().get(&id).unwrap();
        assert_eq!(rec.provenance, mesh_chat::RecordProvenance::LiveMlsVerified);
    }

    // Simulate Bob restarting from persisted vault storage and receiving duplicates.
    drop(bob);
    drop(bob_dev);
    let bob_master = MasterKey([keys[1].to_bytes()[0]; 32]);
    let mut bob_reopened =
        ChatDevice::open_existing(dir.path().join("p0-1.redb"), &bob_master, None).unwrap();
    let mut h_bob_reopened = ChatGroupHandle::load_from_storage(&bob_reopened, group_id, false)
        .unwrap()
        .expect("persisted group");

    let dup_chat = h_bob_reopened
        .receive_p2p_frame(&mut bob_reopened, &chat_wire, &roster, true)
        .unwrap();
    assert!(matches!(
        dup_chat,
        mesh_chat::P2pReceiveOutcome::AlreadyProcessed { .. }
    ));
    let dup_app = h_bob_reopened
        .receive_p2p_frame(&mut bob_reopened, &app_wire, &roster, true)
        .unwrap();
    assert!(matches!(
        dup_app,
        mesh_chat::P2pReceiveOutcome::AlreadyProcessed { .. }
    ));
    assert_eq!(h_bob_reopened.history().delivered_ids().len(), 2);
}
