use mesh_chat::cbor::to_det_vec;
#[cfg(feature = "transport-protocol")]
use mesh_chat::p2p_wire::MAX_P2P_WIRE_JSON_DEPTH;
use mesh_chat::p2p_wire::{
    MAX_ISSUED_KNOCK_TOKENS, MAX_P2P_WIRE_AUTH_PROOF_BYTES, MAX_P2P_WIRE_BACKFILL_OFFER_BYTES,
    MAX_P2P_WIRE_BACKFILL_REQUEST_BYTES, MAX_P2P_WIRE_ORIGIN_BYTES, MAX_P2P_WIRE_PAYLOAD_BYTES,
    MAX_P2P_WIRE_PRESENCE_BYTES, MAX_P2P_WIRE_RANGE_CHUNKS, MAX_P2P_WIRE_REASON_BYTES,
    MAX_P2P_WIRE_ROSTER_ENTRIES, MAX_P2P_WIRE_TITLE_BYTES, MAX_SANITIZED_ERROR_BYTES,
    TAG_AUTH_CHALLENGE, TAG_AUTH_REJECT, TAG_AUTH_RESPONSE, TAG_BACKFILL_COMPLETE,
    TAG_BACKFILL_OFFER, TAG_BACKFILL_RANGE_REQUEST, TAG_BACKFILL_RANGE_RESPONSE,
    TAG_BACKFILL_REQUEST, TAG_BLOB_RANGE_REQUEST, TAG_BLOB_RANGE_RESPONSE, TAG_DEVICE_ROUTE,
    TAG_GROUP_FRAME, TAG_PRESENCE, TAG_WELCOME,
};
use mesh_chat::{
    KnockTokenRegistry, P2pWireError, P2pWireMessage, PeerRateLimiter, PeerRouteInfo,
    sanitize_transport_error,
};
use sha2::{Digest, Sha256};

fn all_14_sample_messages() -> Vec<P2pWireMessage> {
    let gid = vec![0xAA, 0xBB, 0xCC, 0xDD];
    let peer_a = [0x11u8; 32];
    let peer_b = [0x22u8; 32];
    let blob_hash = [0x44u8; 32];

    vec![
        P2pWireMessage::AuthChallenge {
            nonce: [0x01u8; 32],
            origin: "lan://127.0.0.1:4242".to_string(),
            knock_token: Some([0x99u8; 16]),
        },
        P2pWireMessage::AuthResponse {
            auth_proof_cbor: vec![0xA1, 0x01, 0x02],
            key_package_bytes: vec![0x0A, 0x0B, 0x0C, 0x0D],
            contact_card_cbor: Some(vec![0xC1, 0xC2]),
        },
        P2pWireMessage::Welcome {
            group_id: gid.clone(),
            title: "Test Group".to_string(),
            is_one_to_one: false,
            roster_persona_pks: vec![peer_a, peer_b],
            welcome_frame: vec![0x57, 0x45, 0x4C],
            peer_routes: vec![PeerRouteInfo {
                peer_id: peer_a,
                addr: "iroh://node-a".to_string(),
            }],
        },
        P2pWireMessage::GroupFrame {
            group_id: gid.clone(),
            wire_frame: vec![0x01, 0x02, 0x03, 0x04],
        },
        P2pWireMessage::AuthReject {
            reason: "endpoint mismatch".to_string(),
        },
        P2pWireMessage::Presence {
            group_id: gid.clone(),
            presence_cbor: vec![0xA1, 0x61, 0x74, 0xF5],
        },
        P2pWireMessage::BlobRangeRequest {
            request_id: 7,
            group_id: gid.clone(),
            blob_hash,
            start_chunk: 0,
            chunk_count: 16,
        },
        P2pWireMessage::BlobRangeResponse {
            request_id: 7,
            range_bytes: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            error: None,
        },
        P2pWireMessage::BackfillRequest {
            request_id: 8,
            group_id: gid.clone(),
            request_bytes: vec![0xB0, 0xB1, 0xB2],
        },
        P2pWireMessage::BackfillOffer {
            request_id: 8,
            offer_bytes: Some(vec![0x0F, 0xFE, 0xEE]),
            error: None,
        },
        P2pWireMessage::BackfillRangeRequest {
            request_id: 9,
            group_id: gid.clone(),
            blob_hash,
            start_chunk: 2,
            chunk_count: 4,
        },
        P2pWireMessage::BackfillRangeResponse {
            request_id: 9,
            range_bytes: None,
            error: Some("unavailable".to_string()),
        },
        P2pWireMessage::BackfillComplete {
            group_id: gid.clone(),
            blob_hash,
        },
        P2pWireMessage::DeviceRoute {
            group_id: gid,
            peer_id: peer_b,
            addr: "tor://abcd.onion:9471".to_string(),
            auth_proof_cbor: vec![0xD0, 0xD1],
        },
    ]
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn cbor_roundtrip_and_tags_for_all_14_variants() {
    let expected_tags = [
        TAG_AUTH_CHALLENGE,
        TAG_AUTH_RESPONSE,
        TAG_WELCOME,
        TAG_GROUP_FRAME,
        TAG_AUTH_REJECT,
        TAG_PRESENCE,
        TAG_BLOB_RANGE_REQUEST,
        TAG_BLOB_RANGE_RESPONSE,
        TAG_BACKFILL_REQUEST,
        TAG_BACKFILL_OFFER,
        TAG_BACKFILL_RANGE_REQUEST,
        TAG_BACKFILL_RANGE_RESPONSE,
        TAG_BACKFILL_COMPLETE,
        TAG_DEVICE_ROUTE,
    ];
    let msgs = all_14_sample_messages();
    assert_eq!(msgs.len(), expected_tags.len());

    for (msg, expected_tag) in msgs.iter().zip(expected_tags) {
        assert_eq!(msg.tag(), expected_tag);
        let cbor = msg.to_cbor_bytes().unwrap();
        let decoded = P2pWireMessage::from_cbor_bytes(&cbor).unwrap();
        assert_eq!(&decoded, msg);
    }
}

#[cfg(feature = "transport-protocol")]
#[test]
fn legacy_json_roundtrip_matches_cbor_for_all_14_variants() {
    for msg in all_14_sample_messages() {
        let json_wire = msg.to_legacy_json_bytes().unwrap();
        assert_eq!(json_wire[0], msg.tag());
        let decoded = P2pWireMessage::from_legacy_json_bytes(&json_wire).unwrap();
        assert_eq!(decoded, msg);
    }
}

#[test]
fn canonical_cbor_golden_vectors_are_frozen() {
    let msgs = all_14_sample_messages();
    let hashes: Vec<(u8, String)> = msgs
        .iter()
        .map(|m| (m.tag(), sha256_hex(&m.to_cbor_bytes().unwrap())))
        .collect();

    let expected = [
        (
            TAG_AUTH_CHALLENGE,
            "d38f141f4469866a9a259bc6c7a2f9e5e892c2714963e3fe540926bad2eeb513",
        ),
        (
            TAG_AUTH_RESPONSE,
            "781b9332b719decb2b2fb79a56bb710d12ffe971a8c6cd925d7c274fd62e18d8",
        ),
        (
            TAG_WELCOME,
            "b4fd830b01ac2f5dd90e4c41f9d61ff3bd4e748fc99de5824a32bdae602bf9fe",
        ),
        (
            TAG_GROUP_FRAME,
            "2b324d5fcb5c8842c4c95127cc58237363a7f07a58650432828eb0c16b9e03c5",
        ),
        (
            TAG_AUTH_REJECT,
            "7435e32f9d73181813848965754c3f22edeb59bedf1096894b3e485404964541",
        ),
        (
            TAG_PRESENCE,
            "f039cfc4d942f500404f54dae217ed890d0ae362eeed0c8aae50bbd6538481ea",
        ),
        (
            TAG_BLOB_RANGE_REQUEST,
            "d26cf0bbb3e2c40601f084ead14bb2b0326d6278962a455c737b0056ac1c4535",
        ),
        (
            TAG_BLOB_RANGE_RESPONSE,
            "cf614bbf29e70b232374304b3132bb9fe8542ef11503fbac5ec2518586e79953",
        ),
        (
            TAG_BACKFILL_REQUEST,
            "9fffe02b385415c74eb5c125cb70a6f6f0fcaeb00e10a8ad2b495667106b8c2a",
        ),
        (
            TAG_BACKFILL_OFFER,
            "5edd25d67cec0857eaa18312732e114dc3b98a31c6dc791e85892f548a234a5c",
        ),
        (
            TAG_BACKFILL_RANGE_REQUEST,
            "035ec0ce1e69b32ac95cc96cb3fecdf9adfa8b7aae2c9c868f05c0b5c622f391",
        ),
        (
            TAG_BACKFILL_RANGE_RESPONSE,
            "bf730cf87c75ba6c49baba8f48b0e0f74cd6116d1a78cf31f236df54f25dd9e4",
        ),
        (
            TAG_BACKFILL_COMPLETE,
            "5ba3a96073071ff18c02f178ced5562b2cedace1186f06630760697d9e13c1ef",
        ),
        (
            TAG_DEVICE_ROUTE,
            "266fa4e32f1933b649af68fb3ac8d9ff3dfdee1d903555ba9e57d153a77b8ceb",
        ),
    ];

    for ((tag, actual_hash), (exp_tag, exp_hash)) in hashes.iter().zip(expected.iter()) {
        assert_eq!(tag, exp_tag);
        assert_eq!(
            actual_hash, exp_hash,
            "golden CBOR hash mismatch for tag 0x{tag:02x}"
        );
    }
}

#[test]
fn adversarial_wire_bounds_and_malformed_inputs_are_rejected() {
    assert_eq!(
        P2pWireMessage::from_cbor_bytes(&[]),
        Err(P2pWireError::Empty)
    );
    let oversized = vec![0u8; MAX_P2P_WIRE_PAYLOAD_BYTES + 1];
    assert!(matches!(
        P2pWireMessage::from_cbor_bytes(&oversized),
        Err(P2pWireError::PayloadTooLarge { .. })
    ));

    // Unsupported version byte.
    let bad_ver = cbor2::to_vec(&(
        2u8,
        P2pWireMessage::AuthReject {
            reason: "bad".to_string(),
        },
    ))
    .unwrap();
    assert_eq!(
        P2pWireMessage::from_cbor_bytes(&bad_ver),
        Err(P2pWireError::UnsupportedVersion(2))
    );

    // Oversized strings and payloads.
    assert!(
        P2pWireMessage::AuthChallenge {
            nonce: [0; 32],
            origin: "x".repeat(MAX_P2P_WIRE_ORIGIN_BYTES + 1),
            knock_token: None,
        }
        .validate()
        .is_err()
    );
    assert!(
        P2pWireMessage::AuthReject {
            reason: "r".repeat(MAX_P2P_WIRE_REASON_BYTES + 1),
        }
        .validate()
        .is_err()
    );
    assert!(
        P2pWireMessage::Presence {
            group_id: vec![1],
            presence_cbor: vec![0xA0; MAX_P2P_WIRE_PRESENCE_BYTES + 1],
        }
        .validate()
        .is_err()
    );
    assert!(
        P2pWireMessage::BlobRangeRequest {
            request_id: 1,
            group_id: vec![1],
            blob_hash: [0; 32],
            start_chunk: 0,
            chunk_count: 0,
        }
        .validate()
        .is_err()
    );
    assert!(
        P2pWireMessage::BlobRangeRequest {
            request_id: 1,
            group_id: vec![1],
            blob_hash: [0; 32],
            start_chunk: 0,
            chunk_count: MAX_P2P_WIRE_RANGE_CHUNKS + 1,
        }
        .validate()
        .is_err()
    );
    assert!(
        P2pWireMessage::Welcome {
            group_id: vec![1],
            title: "t".repeat(MAX_P2P_WIRE_TITLE_BYTES + 1),
            is_one_to_one: false,
            roster_persona_pks: vec![[1; 32]],
            welcome_frame: vec![1],
            peer_routes: vec![],
        }
        .validate()
        .is_err()
    );
    assert!(
        P2pWireMessage::Welcome {
            group_id: vec![1],
            title: "ok".to_string(),
            is_one_to_one: false,
            roster_persona_pks: vec![[1; 32]; MAX_P2P_WIRE_ROSTER_ENTRIES + 1],
            welcome_frame: vec![1],
            peer_routes: vec![],
        }
        .validate()
        .is_err()
    );
    assert!(
        P2pWireMessage::BackfillRequest {
            request_id: 1,
            group_id: vec![1],
            request_bytes: vec![1; MAX_P2P_WIRE_BACKFILL_REQUEST_BYTES + 1],
        }
        .validate()
        .is_err()
    );
    assert!(
        P2pWireMessage::BackfillOffer {
            request_id: 1,
            offer_bytes: Some(vec![1; MAX_P2P_WIRE_BACKFILL_OFFER_BYTES + 1]),
            error: None,
        }
        .validate()
        .is_err()
    );
    assert!(
        P2pWireMessage::DeviceRoute {
            group_id: vec![1],
            peer_id: [1; 32],
            addr: "lan://127.0.0.1".to_string(),
            auth_proof_cbor: vec![1; MAX_P2P_WIRE_AUTH_PROOF_BYTES + 1],
        }
        .validate()
        .is_err()
    );
}

#[cfg(feature = "transport-protocol")]
#[test]
fn legacy_json_rejects_deep_nesting_unknown_tag_and_bad_hex() {
    assert_eq!(
        P2pWireMessage::from_legacy_json_bytes(&[]),
        Err(P2pWireError::Empty)
    );
    assert_eq!(
        P2pWireMessage::from_legacy_json_bytes(b"\x7f{}"),
        Err(P2pWireError::UnknownTag(0x7F))
    );

    let mut deep = Vec::with_capacity(2 + (MAX_P2P_WIRE_JSON_DEPTH + 2) * 2);
    deep.push(TAG_AUTH_REJECT);
    for _ in 0..=MAX_P2P_WIRE_JSON_DEPTH {
        deep.extend_from_slice(br#"{"a":"#);
    }
    deep.extend_from_slice(b"1");
    deep.extend(std::iter::repeat_n(b'}', MAX_P2P_WIRE_JSON_DEPTH + 1));
    assert_eq!(
        P2pWireMessage::from_legacy_json_bytes(&deep),
        Err(P2pWireError::JsonDepthExceeded {
            max: MAX_P2P_WIRE_JSON_DEPTH
        })
    );

    let bad_hex = b"\x04{\"group_id_hex\":\"zz\",\"wire_frame_b64\":\"AQ==\"}";
    assert!(matches!(
        P2pWireMessage::from_legacy_json_bytes(bad_hex),
        Err(P2pWireError::InvalidField(_))
    ));
}

#[test]
fn peer_rate_limiter_enforces_per_peer_global_and_peer_cap() {
    let mut limiter = PeerRateLimiter::new(10_000, 2, Some(3), 2);
    let p1 = [1u8; 32];
    let p2 = [2u8; 32];
    let p3 = [3u8; 32];

    assert!(limiter.check_and_record(p1, 1_000));
    assert!(limiter.check_and_record(p1, 1_001));
    // Per-peer ceiling reached.
    assert!(!limiter.check_and_record(p1, 1_002));

    // Peer 2 allowed up to global ceiling (3).
    assert!(limiter.check_and_record(p2, 1_003));
    assert!(!limiter.check_and_record(p2, 1_004));

    // After window expires, old entries are pruned; p3 is rejected if 2 peers are active,
    // and allowed once previous peers expire.
    assert!(limiter.check_and_record(p1, 20_000));
    assert!(limiter.check_and_record(p2, 20_000));
    assert!(!limiter.check_and_record(p3, 20_001));
    assert!(limiter.check_and_record(p3, 40_000));
}

#[test]
fn knock_token_registry_enforces_ttl_single_use_and_capacity() {
    let mut reg = KnockTokenRegistry::new(2);
    let t1 = [1u8; 16];
    let t2 = [2u8; 16];
    let t3 = [3u8; 16];

    reg.issue(t1, 100, 50);
    reg.issue(t2, 200, 50);
    assert_eq!(reg.len(), 2);

    // Issuing a third evicts the oldest (t1).
    reg.issue(t3, 200, 50);
    assert_eq!(reg.len(), 2);
    assert!(!reg.verify_and_consume(&t1, 60));

    // Valid token succeeds once and is consumed.
    assert!(reg.verify_and_consume(&t2, 150));
    assert!(!reg.verify_and_consume(&t2, 150));

    // Expired token is pruned and rejected.
    assert!(!reg.verify_and_consume(&t3, 201));
    assert!(reg.is_empty());

    // Clamped at MAX_ISSUED_KNOCK_TOKENS.
    let mut full = KnockTokenRegistry::new(MAX_ISSUED_KNOCK_TOKENS + 10);
    for i in 0..(MAX_ISSUED_KNOCK_TOKENS + 5) {
        let mut tok = [0u8; 16];
        tok[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        full.issue(tok, 1_000, 0);
    }
    assert_eq!(full.len(), MAX_ISSUED_KNOCK_TOKENS);
}

#[test]
fn sanitize_transport_error_redacts_paths_preserves_urls_and_bounds_length() {
    let raw = r#"Failed at /Users/alice/Library/Application Support/tor_state, /Volumes/Private Vault/chat.redb, /Volumes/Private Vault/chat backup.redb, "/Volumes/Private Vault/chat.redb", /storage/emulated/0/mesh.db, /sdcard/Download/v.redb, /root/.tor, ~/.config/mesh/key, file:///Users/bob/x.db, file:///Users/bob/Application Support/x.db, %APPDATA%\mesh\vault.redb, \\fileserver\share\vault.redb, and C:\Users\Alice Smith\AppData\tor_state (see https://user:secret@example.org:8443/status/check?token=abc#frag, https://[::1]:8443/status?token=placeholder, [https://[::1]:8443/status?token=placeholder])"#;
    let sanitized = sanitize_transport_error(raw);
    for leaked in [
        "/Users/alice",
        "Support",
        "tor_state",
        "/Volumes/Private",
        "Vault",
        "chat.redb",
        "backup.redb",
        "/storage/emulated",
        "/sdcard/Download",
        "/root/.tor",
        "~/.config",
        "bob",
        "x.db",
        "APPDATA",
        "vault.redb",
        "fileserver",
        "Alice Smith",
        "user:secret",
        "token=abc",
        "#frag",
        "token=placeholder",
    ] {
        assert!(
            !sanitized.contains(leaked),
            "leaked {leaked} in {sanitized}"
        );
    }
    assert!(sanitized.contains("https://example.org:8443/status/check"));
    assert!(sanitized.contains("https://[::1]:8443/status"));
    assert!(sanitized.contains("[https://[::1]:8443/status]"));
    assert!(sanitized.contains("<path>"));

    let long = "é".repeat(MAX_SANITIZED_ERROR_BYTES);
    let bounded = sanitize_transport_error(&long);
    assert!(bounded.len() <= MAX_SANITIZED_ERROR_BYTES);
}

#[cfg(feature = "transport-protocol")]
#[test]
fn legacy_json_accepts_empty_optional_byte_fields_rejected_by_cbor() {
    let cases = [
        (
            TAG_AUTH_RESPONSE,
            r#"{"auth_proof_b64":"AQ==","key_package_b64":"Ag==","contact_card_b64":""}"#,
            P2pWireMessage::AuthResponse {
                auth_proof_cbor: vec![1],
                key_package_bytes: vec![2],
                contact_card_cbor: Some(Vec::new()),
            },
        ),
        (
            TAG_BLOB_RANGE_RESPONSE,
            r#"{"request_id":7,"range_b64":""}"#,
            P2pWireMessage::BlobRangeResponse {
                request_id: 7,
                range_bytes: Some(Vec::new()),
                error: None,
            },
        ),
        (
            TAG_BACKFILL_RANGE_RESPONSE,
            r#"{"request_id":9,"range_b64":""}"#,
            P2pWireMessage::BackfillRangeResponse {
                request_id: 9,
                range_bytes: Some(Vec::new()),
                error: None,
            },
        ),
    ];

    for (tag, json_body, expected) in cases {
        let mut raw = vec![tag];
        raw.extend_from_slice(json_body.as_bytes());
        let decoded = P2pWireMessage::from_legacy_json_bytes(&raw).expect("legacy decode");
        assert_eq!(decoded, expected);
        assert!(matches!(
            decoded.to_cbor_bytes(),
            Err(P2pWireError::InvalidField(_))
        ));
    }

    let mut empty_offer = vec![TAG_BACKFILL_OFFER];
    empty_offer.extend_from_slice(br#"{"request_id":8,"offer_b64":""}"#);
    assert!(matches!(
        P2pWireMessage::from_legacy_json_bytes(&empty_offer),
        Err(P2pWireError::InvalidField(_))
    ));
}

#[test]
fn cbor_version_is_checked_before_body_deserialization() {
    let future_payload = to_det_vec(&(2u8, "unexpected-future-layout", 42u64)).expect("encode");
    assert_eq!(
        P2pWireMessage::from_cbor_bytes(&future_payload),
        Err(P2pWireError::UnsupportedVersion(2))
    );
}

#[test]
fn welcome_title_utf8_bytes_vs_legacy_utf16_code_units() {
    let title_65_e_acute = "é".repeat(65); // 65 UTF-16 code units, 130 UTF-8 bytes
    let msg = P2pWireMessage::Welcome {
        group_id: vec![0xAA, 0xBB],
        title: title_65_e_acute,
        is_one_to_one: true,
        roster_persona_pks: vec![[0x11u8; 32]],
        welcome_frame: vec![0x01, 0x02],
        peer_routes: Vec::new(),
    };
    // Canonical CBOR enforces the 128 UTF-8 byte ceiling.
    assert!(matches!(
        msg.to_cbor_bytes(),
        Err(P2pWireError::InvalidField(_))
    ));

    #[cfg(feature = "transport-protocol")]
    {
        let encoded = msg
            .to_legacy_json_bytes()
            .expect("65 UTF-16 code units allowed in legacy JSON");
        let decoded = P2pWireMessage::from_legacy_json_bytes(&encoded).expect("decode legacy");
        assert_eq!(decoded, msg);

        let too_long = P2pWireMessage::Welcome {
            group_id: vec![0xAA, 0xBB],
            title: "é".repeat(MAX_P2P_WIRE_TITLE_BYTES + 1),
            is_one_to_one: true,
            roster_persona_pks: vec![[0x11u8; 32]],
            welcome_frame: vec![0x01, 0x02],
            peer_routes: Vec::new(),
        };
        assert!(matches!(
            too_long.to_legacy_json_bytes(),
            Err(P2pWireError::InvalidField(_))
        ));
    }
}

#[test]
fn cbor_golden_byte_vectors_match_small_messages() {
    let cases = [
        (
            P2pWireMessage::AuthReject {
                reason: "bad".to_string(),
            },
            "8201a16a4175746852656a656374a166726561736f6e63626164",
        ),
        (
            P2pWireMessage::GroupFrame {
                group_id: vec![0xAA, 0xBB],
                wire_frame: vec![0x01, 0x02],
            },
            "8201a16a47726f75704672616d65a26867726f75705f696442aabb6a776972655f6672616d65420102",
        ),
        (
            P2pWireMessage::BackfillComplete {
                group_id: vec![0xAA],
                blob_hash: [0x11u8; 32],
            },
            "8201a1704261636b66696c6c436f6d706c657465a26867726f75705f696441aa69626c6f625f6861736858201111111111111111111111111111111111111111111111111111111111111111",
        ),
    ];
    for (msg, expected_hex) in cases {
        let encoded = msg.to_cbor_bytes().expect("encode");
        let actual_hex: String = encoded.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(actual_hex, expected_hex);
        assert_eq!(P2pWireMessage::from_cbor_bytes(&encoded).unwrap(), msg);
    }
}
