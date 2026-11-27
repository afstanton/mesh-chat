use ed25519_dalek::SigningKey;
use mesh_chat::{ChatDevice, ChatGroupHandle, HandleError, MasterKey, StaticRoster};
use tempfile::TempDir;

fn key_from_byte(b: u8) -> SigningKey {
    SigningKey::from_bytes(&[b; 32])
}

#[test]
fn partial_persona_removal_commit_rejected() {
    let dir = TempDir::new().unwrap();
    let alice_key = key_from_byte(13);
    let bob_key = key_from_byte(14);
    let carol_key = key_from_byte(15);

    let alice_d1 = ChatDevice::open_or_create(
        dir.path().join("a1.redb"),
        &MasterKey([0x11; 32]),
        None,
        &alice_key,
        1,
    )
    .unwrap();
    let alice_d2 = ChatDevice::open_or_create(
        dir.path().join("a2.redb"),
        &MasterKey([0x12; 32]),
        None,
        &alice_key,
        2,
    )
    .unwrap();
    let bob_dev = ChatDevice::open_or_create(
        dir.path().join("bob.redb"),
        &MasterKey([0x13; 32]),
        None,
        &bob_key,
        1,
    )
    .unwrap();
    let mut carol_dev = ChatDevice::open_or_create(
        dir.path().join("carol.redb"),
        &MasterKey([0x14; 32]),
        None,
        &carol_key,
        1,
    )
    .unwrap();

    let roster_abc = StaticRoster::from_members([
        alice_d1.persona_pk(),
        bob_dev.persona_pk(),
        carol_dev.persona_pk(),
    ]);
    let mut h_bob =
        ChatGroupHandle::create_group(&bob_dev, b"grp-partial", false, &roster_abc).unwrap();
    let kp_d1 = alice_d1.create_key_package().unwrap();
    let kp_d2 = alice_d2.create_key_package().unwrap();
    let kp_carol = carol_dev.create_key_package().unwrap();
    let (_, welcome) = h_bob
        .add_leaves(&bob_dev, &[&kp_d1, &kp_d2, &kp_carol], &roster_abc)
        .unwrap();
    let mut h_carol = ChatGroupHandle::join_from_welcome(
        &carol_dev,
        &welcome,
        Some(b"grp-partial"),
        false,
        &roster_abc,
    )
    .unwrap();

    let d1_idx = h_bob
        .active_leaves()
        .unwrap()
        .into_iter()
        .find(|(_, a)| a.device_mls_pk == alice_d1.device_mls_pk())
        .unwrap()
        .0;
    let roster_bc = StaticRoster::from_members([bob_dev.persona_pk(), carol_dev.persona_pk()]);
    let partial_commit = h_bob
        .build_unchecked_remove_commit_for_test(&bob_dev, &[d1_idx])
        .unwrap();
    let res = h_carol.receive_frame(&mut carol_dev, &partial_commit, &roster_bc);
    assert!(
        matches!(res, Err(HandleError::CommitValidationFailed(_))),
        "honest receiver must reject partial persona removal: {res:?}"
    );
}
