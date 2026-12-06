//! Integration and adversarial tests for chunked lazy blobs, two-store crash recovery,
//! and HPKE multi-device history backfill.

use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

use ed25519_dalek::SigningKey;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use tempfile::TempDir;

use mesh_chat::auth::{DeviceAuthorization, DeviceRevocation, RevocationRegistry, StaticRoster};
use mesh_chat::blobs::{
    BackfillError, BackfillExporter, BlobEncoder, BlobError, BlobKey, BlobPointer, BlobPuller,
    ChunkSource, ChunkStore, GroupAdmissionProvider, HandleAdmissionProvider, HistoryBundle,
    InMemoryAdmissionProvider, InMemoryChunkSource, PendingBackfillRequest, PullManager,
    SparseMemoryStore, VaultChunkStore, chunk_nonce, import_history_bundle, verify_bao_range,
};
use mesh_chat::cbor::to_det_vec;
use mesh_chat::dag::{CausalHistory, RecordProvenance, VerifiedLiveEnvelope};
use mesh_chat::envelope::{AppArtifact, Channel, Envelope};
use mesh_chat::handle::{ChatDevice, ChatGroupHandle};
use mesh_chat::limits::{
    AEAD_TAG_BYTES, CIPHERTEXT_CHUNK_BYTES, MAX_BACKFILL_REQUEST_TTL_SECS, MAX_BLOB_BYTES,
    MAX_BLOB_CHUNKS, MAX_BLOB_POINTER_BYTES, MAX_CONCURRENT_PULLS, MAX_ENVELOPE_BYTES,
    MAX_HISTORY_BUNDLE_BYTES, MAX_RANGE_CHUNKS, PLAINTEXT_CHUNK_BYTES, expected_ciphertext_len,
    total_chunks,
};
use mesh_chat::storage::{EncryptedRedbStorage, FsChunkStore, MasterKey, StorageError};

fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut out = vec![0u8; len];
    rng.fill_bytes(&mut out);
    out
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn drive_adverse_pull(
    pointer: BlobPointer,
    source: &InMemoryChunkSource,
    seed: u64,
    interrupt_after_chunks: Option<u64>,
    max_chunks_per_range: u64,
) -> Vec<u8> {
    let mut rng = StdRng::seed_from_u64(seed);
    let store = SparseMemoryStore::default();
    let mut puller = BlobPuller::start(pointer.clone()).expect("start pull");
    let total = puller.total_chunks();

    let mut resumed = false;
    let mut steps = 0usize;

    while !puller.is_complete() {
        steps += 1;
        assert!(steps < 50_000, "pull did not converge");

        if !resumed
            && let Some(limit) = interrupt_after_chunks
            && puller.received_count() >= limit
        {
            let checkpoint = puller.save_progress().expect("save_progress");
            puller = BlobPuller::resume_from_progress(&pointer, &checkpoint, &store)
                .expect("resume_from_progress");
            resumed = true;
        }

        let mut reqs = puller.next_requests(4, max_chunks_per_range);
        for i in (1..reqs.len()).rev() {
            let j = (rng.next_u64() as usize) % (i + 1);
            reqs.swap(i, j);
        }

        for (start, count) in reqs {
            if (rng.next_u64() % 10) < 3 && total > 1 {
                continue;
            }
            let bao = source
                .serve_range(&puller.pointer().blob_hash, start, count)
                .expect("serve_range");
            puller
                .ingest_range(start, count, &bao, &store)
                .expect("ingest_range");
        }
    }

    let mut out = Vec::new();
    puller.finish(&store, &mut out).expect("finish");
    out
}

#[test]
fn interrupted_and_out_of_order_lazy_pull() {
    for (label, size, interrupt, batch) in [
        ("0B", 0usize, None, 1u64),
        ("50B", 50usize, None, 1u64),
        ("2MiB", 2 * 1024 * 1024, Some(40), 1u64),
        ("64MiB", MAX_BLOB_BYTES as usize, Some(1_000), 64u64),
    ] {
        let pt = deterministic_bytes(0xB100 + size as u64, size);
        let encoded = BlobEncoder::encode_bytes(&pt, "application/octet-stream")
            .unwrap_or_else(|e| panic!("{label} encode failed: {e}"));

        let direct_b3 = blake3::hash(&encoded.ciphertext);
        assert_eq!(
            &encoded.pointer.blob_hash,
            direct_b3.as_bytes(),
            "{label}: root hash mismatch"
        );

        if size == MAX_BLOB_BYTES as usize {
            assert_eq!(total_chunks(size as u64).unwrap(), MAX_BLOB_CHUNKS);
            assert_eq!(MAX_BLOB_CHUNKS, 4_101);
            let sparse_store = SparseMemoryStore::default();
            let mut sparse_puller = BlobPuller::start(encoded.pointer.clone()).unwrap();
            assert_eq!(sparse_store.chunk_count_for(&encoded.pointer.blob_hash), 0);
            let mut sparse_src = InMemoryChunkSource::default();
            sparse_src.insert(&encoded);
            let bao = sparse_src
                .serve_range(&encoded.pointer.blob_hash, 0, 1)
                .unwrap();
            sparse_puller
                .ingest_range(0, 1, &bao, &sparse_store)
                .unwrap();
            assert_eq!(sparse_store.chunk_count_for(&encoded.pointer.blob_hash), 1);
        }

        let mut source = InMemoryChunkSource::default();
        source.insert(&encoded);

        let recovered = drive_adverse_pull(
            encoded.pointer.clone(),
            &source,
            42 + size as u64,
            interrupt,
            batch,
        );
        assert_eq!(recovered, pt, "{label}: plaintext mismatch");
    }

    // Also exercise interrupted pull and resume on VaultChunkStore (FsChunkStore + EncryptedRedbStorage).
    let dir = TempDir::new().unwrap();
    let vault = EncryptedRedbStorage::open(
        dir.path().join("vault.redb"),
        &MasterKey([0x44u8; 32]),
        None,
    )
    .unwrap();
    let chunks = FsChunkStore::open(dir.path().join("chunks"), None).unwrap();
    let store = VaultChunkStore::new(&chunks, &vault);

    let pt = deterministic_bytes(0xC0DE, PLAINTEXT_CHUNK_BYTES * 5 + 321);
    let encoded = BlobEncoder::encode_bytes(&pt, "application/octet-stream").unwrap();
    let mut source = InMemoryChunkSource::default();
    source.insert(&encoded);

    let mut puller = BlobPuller::start(encoded.pointer.clone()).unwrap();
    let bao0 = source
        .serve_range(&encoded.pointer.blob_hash, 0, 2)
        .unwrap();
    puller.ingest_range(0, 2, &bao0, &store).unwrap();
    let cp = puller.save_progress().unwrap();
    store
        .save_checkpoint(&encoded.pointer.blob_hash, cp)
        .unwrap();

    let loaded_cp = store
        .load_checkpoint(&encoded.pointer.blob_hash)
        .unwrap()
        .unwrap();
    let mut resumed =
        BlobPuller::resume_from_progress(&encoded.pointer, &loaded_cp, &store).unwrap();
    for (start, count) in resumed.next_requests(4, 2) {
        let bao = source
            .serve_range(&encoded.pointer.blob_hash, start, count)
            .unwrap();
        resumed.ingest_range(start, count, &bao, &store).unwrap();
    }
    let mut out = Vec::new();
    resumed.finish(&store, &mut out).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn adversarial_chunk_checkpoint_proof_and_fuzz_rejection() {
    let pt = deterministic_bytes(0xB2, PLAINTEXT_CHUNK_BYTES * 3 + 123);
    let encoded = BlobEncoder::encode_bytes(&pt, "image/png").unwrap();
    let mut source = InMemoryChunkSource::default();
    source.insert(&encoded);

    // 1. Tampered chunk bytes in Bao range.
    {
        let store = SparseMemoryStore::default();
        let mut puller = BlobPuller::start(encoded.pointer.clone()).unwrap();
        let mut bao = source
            .serve_range(&encoded.pointer.blob_hash, 0, 1)
            .unwrap();
        let last = bao.len() - 1;
        bao[last] ^= 0x01;
        assert!(puller.ingest_range(0, 1, &bao, &store).is_err());
        assert_eq!(store.chunk_count_for(&encoded.pointer.blob_hash), 0);
    }

    // 2. Corrupted Bao proof header/parent hash.
    {
        let store = SparseMemoryStore::default();
        let mut puller = BlobPuller::start(encoded.pointer.clone()).unwrap();
        let mut bao = source
            .serve_range(&encoded.pointer.blob_hash, 0, 1)
            .unwrap();
        bao[0] ^= 0xFF;
        assert!(puller.ingest_range(0, 1, &bao, &store).is_err());
    }

    // 3. Swapped chunk index (0 <-> 1).
    {
        let store = SparseMemoryStore::default();
        let mut puller = BlobPuller::start(encoded.pointer.clone()).unwrap();
        let bao_chunk1 = source
            .serve_range(&encoded.pointer.blob_hash, 1, 1)
            .unwrap();
        assert!(puller.ingest_range(0, 1, &bao_chunk1, &store).is_err());
    }

    // 4. Truncated final chunk.
    {
        let store = SparseMemoryStore::default();
        let mut puller = BlobPuller::start(encoded.pointer.clone()).unwrap();
        let mut bao_final = source
            .serve_range(&encoded.pointer.blob_hash, 3, 1)
            .unwrap();
        bao_final.pop();
        assert!(puller.ingest_range(3, 1, &bao_final, &store).is_err());
    }

    // 5. Mismatched ciphertext_bytes, MAX_BLOB_BYTES + 1, and 4,102-chunk pointer.
    {
        let mut bad_ptr = encoded.pointer.clone();
        bad_ptr.ciphertext_bytes += 1;
        assert!(BlobPuller::start(bad_ptr).is_err());

        let oversized_ptr = BlobPointer {
            blob_hash: [1u8; 32],
            blob_key: BlobKey([2u8; 32]),
            plaintext_bytes: MAX_BLOB_BYTES + 1,
            ciphertext_bytes: (MAX_BLOB_BYTES + 1)
                + (MAX_BLOB_CHUNKS + 1) * (AEAD_TAG_BYTES as u64),
            mime: "application/octet-stream".to_string(),
        };
        assert!(BlobPuller::start(oversized_ptr).is_err());
        assert!(total_chunks(MAX_BLOB_BYTES + 1).is_err());
    }

    // 6. Wrong blob_hash.
    {
        let mut bad_ptr = encoded.pointer.clone();
        bad_ptr.blob_hash[0] ^= 0x80;
        let store = SparseMemoryStore::default();
        let mut puller = BlobPuller::start(bad_ptr).unwrap();
        let bao = source
            .serve_range(&encoded.pointer.blob_hash, 0, 1)
            .unwrap();
        assert!(puller.ingest_range(0, 1, &bao, &store).is_err());
    }

    // 7. Checkpoint bound to expected_pointer + Bao & AEAD re-verification on resume.
    {
        let store = SparseMemoryStore::default();
        let mut puller = BlobPuller::start(encoded.pointer.clone()).unwrap();
        let bao = source
            .serve_range(&encoded.pointer.blob_hash, 0, 1)
            .unwrap();
        puller.ingest_range(0, 1, &bao, &store).unwrap();
        let mut checkpoint = puller.save_progress().unwrap();

        // Trailing bitmap bit tampering -> rejected.
        let cp_last = checkpoint.len() - 1;
        checkpoint[cp_last] ^= 0x80;
        assert!(BlobPuller::resume_from_progress(&encoded.pointer, &checkpoint, &store).is_err());
        checkpoint[cp_last] ^= 0x80;

        // Domain/hash tampering -> rejected.
        checkpoint[10] ^= 0x01;
        assert!(BlobPuller::resume_from_progress(&encoded.pointer, &checkpoint, &store).is_err());
        checkpoint[10] ^= 0x01;

        // Mismatched expected_pointer -> rejected.
        let mut wrong_ptr = encoded.pointer.clone();
        wrong_ptr.blob_hash[0] ^= 0x01;
        assert!(BlobPuller::resume_from_progress(&wrong_ptr, &checkpoint, &store).is_err());

        // Tampered Bao parent + tampered stored chunk -> resume fails closed.
        store
            .write_bao_parent(&encoded.pointer.blob_hash, 1, ([0u8; 32], [0u8; 32]))
            .unwrap();
        let mut bad_ct = store
            .read_chunk(&encoded.pointer.blob_hash, 0)
            .unwrap()
            .unwrap();
        bad_ct[0] ^= 0x42;
        store
            .write_verified_chunk(&encoded.pointer.blob_hash, 0, bad_ct)
            .unwrap();
        assert!(BlobPuller::resume_from_progress(&encoded.pointer, &checkpoint, &store).is_err());
    }

    // 8. PullManager: duplicate start rejected, 9th pull rejected, RAII drop & cancel_pull free slots.
    {
        let mut mgr = PullManager::default();
        let store = SparseMemoryStore::default();
        let mut active = Vec::new();
        for i in 0..MAX_CONCURRENT_PULLS {
            let mut ptr = encoded.pointer.clone();
            ptr.blob_hash[0] = ptr.blob_hash[0].wrapping_add(i as u8 + 1);
            active.push(mgr.start_pull(ptr).expect("within limit"));
        }
        assert_eq!(mgr.active_count(), MAX_CONCURRENT_PULLS);

        // Duplicate active pull rejected.
        let mut dup_ptr = encoded.pointer.clone();
        dup_ptr.blob_hash[0] = dup_ptr.blob_hash[0].wrapping_add(1);
        assert!(matches!(
            mgr.start_pull(dup_ptr),
            Err(BlobError::PullAlreadyActive)
        ));

        // 9th distinct pull rejected.
        let mut ptr9 = encoded.pointer.clone();
        ptr9.blob_hash[1] ^= 0xFF;
        assert!(matches!(
            mgr.start_pull(ptr9.clone()),
            Err(BlobError::TooManyConcurrentPulls)
        ));

        // Cancel one pull -> frees a slot and deletes chunks.
        let p0 = active.pop().unwrap();
        mgr.cancel_pull(p0, &store).unwrap();
        assert_eq!(mgr.active_count(), MAX_CONCURRENT_PULLS - 1);

        // Drop another abandoned puller -> RAII frees its slot automatically.
        drop(active.pop().unwrap());
        assert_eq!(mgr.active_count(), MAX_CONCURRENT_PULLS - 2);

        // Now ptr9 can start.
        let _p9 = mgr.start_pull(ptr9).expect("slot freed");
    }

    // 9. serve_range bounds checks (0 count, > MAX_RANGE_CHUNKS, overflow / out-of-bounds).
    {
        assert!(matches!(
            source.serve_range(&encoded.pointer.blob_hash, 0, 0),
            Err(BlobError::InvalidChunkRange { .. })
        ));
        assert!(matches!(
            source.serve_range(&encoded.pointer.blob_hash, 0, MAX_RANGE_CHUNKS + 1),
            Err(BlobError::RangeTooLarge(_))
        ));
        assert!(matches!(
            source.serve_range(&encoded.pointer.blob_hash, u64::MAX, 1),
            Err(BlobError::InvalidChunkRange { .. })
        ));
    }

    // 10. Nonce uniqueness across all MAX_BLOB_CHUNKS chunks.
    {
        let mut seen = BTreeSet::new();
        for idx in 0..MAX_BLOB_CHUNKS {
            assert!(seen.insert(chunk_nonce(idx)));
        }
    }

    // 11. 550 mutated/oversized/malformed CBOR inputs with 0 panics.
    let valid_ptr_bytes = encoded.pointer.to_bytes().unwrap();
    let mut rng = StdRng::seed_from_u64(0xF022);
    for i in 0..550usize {
        let mut buf = if i % 3 == 0 {
            vec![0xFF; (i % 700) + 1]
        } else {
            valid_ptr_bytes.clone()
        };
        if !buf.is_empty() {
            let pos = (rng.next_u64() as usize) % buf.len();
            buf[pos] ^= (rng.next_u64() as u8) | 1;
        }
        let _ = BlobPointer::from_bytes(&buf);
        let _ =
            BlobPuller::resume_from_progress(&encoded.pointer, &buf, &SparseMemoryStore::default());
        let _ = verify_bao_range(
            &encoded.pointer.blob_hash,
            encoded.pointer.ciphertext_bytes,
            encoded.pointer.plaintext_bytes,
            0,
            1,
            &buf,
        );
    }

    assert_eq!(expected_ciphertext_len(0).unwrap(), AEAD_TAG_BYTES as u64);
    assert_eq!(
        expected_ciphertext_len(PLAINTEXT_CHUNK_BYTES as u64).unwrap(),
        CIPHERTEXT_CHUNK_BYTES as u64
    );
}

#[test]
fn relay_blindness_and_keyless_bao_verification() {
    let pt = b"identical secret media payload repeated twice".repeat(1_000);
    let enc1 = BlobEncoder::encode_bytes(&pt, "video/mp4").unwrap();
    let enc2 = BlobEncoder::encode_bytes(&pt, "video/mp4").unwrap();

    assert_ne!(enc1.pointer.blob_hash, enc2.pointer.blob_hash);
    assert_ne!(enc1.ciphertext, enc2.ciphertext);

    let mut source = InMemoryChunkSource::default();
    source.insert(&enc1);
    let range0 = source.serve_range(&enc1.pointer.blob_hash, 0, 2).unwrap();
    let verified_chunks = verify_bao_range(
        &enc1.pointer.blob_hash,
        enc1.pointer.ciphertext_bytes,
        enc1.pointer.plaintext_bytes,
        0,
        2,
        &range0,
    )
    .expect("relay Bao check without blob_key");
    assert_eq!(verified_chunks.len(), 2);
}

#[test]
fn vault_chunk_store_missing_chunk_resume_and_eviction_order() {
    // Part A: Missing `.chunk` file on disk clears checkpoint bit and re-fetches cleanly.
    {
        let dir = TempDir::new().unwrap();
        let chunks_dir = dir.path().join("chunks");
        let vault = EncryptedRedbStorage::open(
            dir.path().join("vault.redb"),
            &MasterKey([0x71u8; 32]),
            None,
        )
        .unwrap();
        let chunks = FsChunkStore::open(&chunks_dir, None).unwrap();
        let store = VaultChunkStore::new(&chunks, &vault);

        let pt = deterministic_bytes(0x5150, PLAINTEXT_CHUNK_BYTES * 3 + 77);
        let encoded = BlobEncoder::encode_bytes(&pt, "application/octet-stream").unwrap();
        let mut source = InMemoryChunkSource::default();
        source.insert(&encoded);

        let mut puller = BlobPuller::start(encoded.pointer.clone()).unwrap();
        let bao0 = source
            .serve_range(&encoded.pointer.blob_hash, 0, 2)
            .unwrap();
        puller.ingest_range(0, 2, &bao0, &store).unwrap();
        let cp = puller.save_progress().unwrap();
        store
            .save_checkpoint(&encoded.pointer.blob_hash, cp)
            .unwrap();

        // Simulate crash window where chunk 1 file is missing on disk despite checkpoint bit set.
        let hex = to_hex(&encoded.pointer.blob_hash);
        let chunk1_path = chunks_dir.join(&hex[..4]).join(&hex).join("1.chunk");
        assert!(chunk1_path.exists());
        fs::remove_file(&chunk1_path).unwrap();

        drop(chunks);
        let reopened_chunks = FsChunkStore::open(&chunks_dir, None).unwrap();
        let reopened_store = VaultChunkStore::new(&reopened_chunks, &vault);
        let loaded_cp = reopened_store
            .load_checkpoint(&encoded.pointer.blob_hash)
            .unwrap()
            .unwrap();

        let mut resumed =
            BlobPuller::resume_from_progress(&encoded.pointer, &loaded_cp, &reopened_store)
                .unwrap();
        assert_eq!(resumed.received_count(), 1);
        let reqs = resumed.next_requests(4, 2);
        assert_eq!(reqs, vec![(1, 2), (3, 1)]);
        for (start, count) in reqs {
            let bao = source
                .serve_range(&encoded.pointer.blob_hash, start, count)
                .unwrap();
            resumed
                .ingest_range(start, count, &bao, &reopened_store)
                .unwrap();
        }
        let mut out = Vec::new();
        resumed.finish(&reopened_store, &mut out).unwrap();
        assert_eq!(out, pt);
    }

    // Part B: LRU eviction protects target blob and deletes victim vault metadata before disk files.
    {
        let dir = TempDir::new().unwrap();
        let chunks_dir = dir.path().join("chunks");
        let vault = EncryptedRedbStorage::open(
            dir.path().join("vault.redb"),
            &MasterKey([0x72u8; 32]),
            None,
        )
        .unwrap();
        // Quota fits ~3 full chunks (49,152 B), forcing eviction of blob A when blob B writes 2 chunks.
        let chunks = FsChunkStore::open(&chunks_dir, Some(CIPHERTEXT_CHUNK_BYTES * 3)).unwrap();
        let store = VaultChunkStore::new(&chunks, &vault);

        let pt_a = deterministic_bytes(0xA1, PLAINTEXT_CHUNK_BYTES * 2 + 50);
        let enc_a = BlobEncoder::encode_bytes(&pt_a, "application/octet-stream").unwrap();
        let mut src_a = InMemoryChunkSource::default();
        src_a.insert(&enc_a);

        let mut pull_a = BlobPuller::start(enc_a.pointer.clone()).unwrap();
        let bao_a = src_a.serve_range(&enc_a.pointer.blob_hash, 0, 2).unwrap();
        pull_a.ingest_range(0, 2, &bao_a, &store).unwrap();
        store
            .save_checkpoint(&enc_a.pointer.blob_hash, pull_a.save_progress().unwrap())
            .unwrap();
        assert!(
            !vault
                .list_bao_parent_nodes(&enc_a.pointer.blob_hash)
                .unwrap()
                .is_empty()
        );

        let pt_b = deterministic_bytes(0xB2, PLAINTEXT_CHUNK_BYTES * 2 + 50);
        let enc_b = BlobEncoder::encode_bytes(&pt_b, "application/octet-stream").unwrap();
        let mut src_b = InMemoryChunkSource::default();
        src_b.insert(&enc_b);

        let mut pull_b = BlobPuller::start(enc_b.pointer.clone()).unwrap();
        let bao_b = src_b.serve_range(&enc_b.pointer.blob_hash, 0, 2).unwrap();
        pull_b.ingest_range(0, 2, &bao_b, &store).unwrap();

        // Blob A's checkpoint, Bao parents, and chunk files must all be evicted.
        assert!(
            store
                .load_checkpoint(&enc_a.pointer.blob_hash)
                .unwrap()
                .is_none()
        );
        assert!(
            vault
                .list_bao_parent_nodes(&enc_a.pointer.blob_hash)
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .read_chunk(&enc_a.pointer.blob_hash, 0)
                .unwrap()
                .is_none()
        );
        // Blob B (target) remains intact.
        assert!(
            store
                .read_chunk(&enc_b.pointer.blob_hash, 0)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .read_chunk(&enc_b.pointer.blob_hash, 1)
                .unwrap()
                .is_some()
        );
    }

    // Part C: Missing Bao parent in vault clears chunk bit on resume and re-fetches cleanly.
    {
        let dir = TempDir::new().unwrap();
        let chunks_dir = dir.path().join("chunks");
        let vault = EncryptedRedbStorage::open(
            dir.path().join("vault.redb"),
            &MasterKey([0x73u8; 32]),
            None,
        )
        .unwrap();
        let chunks = FsChunkStore::open(&chunks_dir, None).unwrap();
        let store = VaultChunkStore::new(&chunks, &vault);

        let pt = deterministic_bytes(0x5151, PLAINTEXT_CHUNK_BYTES * 3 + 77);
        let encoded = BlobEncoder::encode_bytes(&pt, "application/octet-stream").unwrap();
        let mut source = InMemoryChunkSource::default();
        source.insert(&encoded);

        let mut puller = BlobPuller::start(encoded.pointer.clone()).unwrap();
        let bao0 = source
            .serve_range(&encoded.pointer.blob_hash, 0, 2)
            .unwrap();
        puller.ingest_range(0, 2, &bao0, &store).unwrap();
        let cp = puller.save_progress().unwrap();
        store
            .save_checkpoint(&encoded.pointer.blob_hash, cp)
            .unwrap();

        // Simulate crash where Bao parents were not persisted for the blob.
        let nodes = vault
            .list_bao_parent_nodes(&encoded.pointer.blob_hash)
            .unwrap();
        assert!(!nodes.is_empty());
        {
            let tx = vault.begin_tx().unwrap();
            for node in nodes {
                vault
                    .delete_bao_parent(&encoded.pointer.blob_hash, node)
                    .unwrap();
            }
            tx.commit().unwrap();
        }

        let loaded_cp = store
            .load_checkpoint(&encoded.pointer.blob_hash)
            .unwrap()
            .unwrap();
        let mut resumed =
            BlobPuller::resume_from_progress(&encoded.pointer, &loaded_cp, &store).unwrap();
        assert_eq!(resumed.received_count(), 0);
        for (start, count) in resumed.next_requests(4, 2) {
            let bao = source
                .serve_range(&encoded.pointer.blob_hash, start, count)
                .unwrap();
            resumed.ingest_range(start, count, &bao, &store).unwrap();
        }
        let mut out = Vec::new();
        resumed.finish(&store, &mut out).unwrap();
        assert_eq!(out, pt);
    }

    // Part D: Evicting on VaultChunkStore while holding an open TxGuard fails cleanly with
    // TxAlreadyActive and does not delete victim chunk files.
    {
        let dir = TempDir::new().unwrap();
        let chunks_dir = dir.path().join("chunks");
        let vault = EncryptedRedbStorage::open(
            dir.path().join("vault.redb"),
            &MasterKey([0x74u8; 32]),
            None,
        )
        .unwrap();
        let chunks = FsChunkStore::open(&chunks_dir, Some(CIPHERTEXT_CHUNK_BYTES * 2)).unwrap();
        let store = VaultChunkStore::new(&chunks, &vault);

        let pt_a = deterministic_bytes(0xD1, PLAINTEXT_CHUNK_BYTES * 2);
        let enc_a = BlobEncoder::encode_bytes(&pt_a, "application/octet-stream").unwrap();
        let mut src_a = InMemoryChunkSource::default();
        src_a.insert(&enc_a);
        let mut pull_a = BlobPuller::start(enc_a.pointer.clone()).unwrap();
        let bao_a = src_a.serve_range(&enc_a.pointer.blob_hash, 0, 2).unwrap();
        pull_a.ingest_range(0, 2, &bao_a, &store).unwrap();

        let pt_b = deterministic_bytes(0xD2, PLAINTEXT_CHUNK_BYTES);
        let enc_b = BlobEncoder::encode_bytes(&pt_b, "application/octet-stream").unwrap();
        let mut src_b = InMemoryChunkSource::default();
        src_b.insert(&enc_b);
        let mut pull_b = BlobPuller::start(enc_b.pointer.clone()).unwrap();
        let bao_b = src_b.serve_range(&enc_b.pointer.blob_hash, 0, 1).unwrap();

        let _held_tx = vault.begin_tx().unwrap();
        let err = pull_b.ingest_range(0, 1, &bao_b, &store).unwrap_err();
        assert!(matches!(
            err,
            BlobError::Storage(StorageError::TxAlreadyActive)
        ));
        assert!(
            store
                .read_chunk(&enc_a.pointer.blob_hash, 0)
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn resumable_multi_device_history_backfill() {
    let mut rng = StdRng::seed_from_u64(0xB4);
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let alice_persona = SigningKey::from_bytes(&seed);
    rng.fill_bytes(&mut seed);
    let d1_key = SigningKey::from_bytes(&seed);
    rng.fill_bytes(&mut seed);
    let d2_key = SigningKey::from_bytes(&seed);
    rng.fill_bytes(&mut seed);
    let d3_unadmitted_key = SigningKey::from_bytes(&seed);
    rng.fill_bytes(&mut seed);
    let bob_persona = SigningKey::from_bytes(&seed);
    rng.fill_bytes(&mut seed);
    let bob_d1_key = SigningKey::from_bytes(&seed);

    let d1_auth = DeviceAuthorization::sign(
        &alice_persona,
        d1_key.verifying_key().to_bytes(),
        [1u8; 16],
        1,
    )
    .unwrap();
    let d2_auth = DeviceAuthorization::sign(
        &alice_persona,
        d2_key.verifying_key().to_bytes(),
        [2u8; 16],
        2,
    )
    .unwrap();
    let d3_auth = DeviceAuthorization::sign(
        &alice_persona,
        d3_unadmitted_key.verifying_key().to_bytes(),
        [4u8; 16],
        3,
    )
    .unwrap();
    let bob_auth = DeviceAuthorization::sign(
        &bob_persona,
        bob_d1_key.verifying_key().to_bytes(),
        [3u8; 16],
        1,
    )
    .unwrap();

    let group_id = b"group-alpha-01".to_vec();
    let d2_join_epoch = 5u64;
    let history_from_epoch = 2u64;

    let roster = StaticRoster::from_members([
        alice_persona.verifying_key().to_bytes(),
        bob_persona.verifying_key().to_bytes(),
    ]);

    let mut admission = InMemoryAdmissionProvider::default();
    admission.admit(
        group_id.clone(),
        alice_persona.verifying_key().to_bytes(),
        d2_key.verifying_key().to_bytes(),
        d2_join_epoch,
    );

    let mut exporter = BackfillExporter::new(d1_key.clone(), d1_auth.clone()).unwrap();
    exporter.set_group_opt_in(group_id.clone(), true, history_from_epoch);
    exporter.set_max_records_per_page(2);

    let r1 = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        2,
        alice_persona.verifying_key().to_bytes(),
        d1_key.verifying_key().to_bytes(),
        vec![],
        b"epoch 2 hello".to_vec(),
    )
    .unwrap();
    let art = AppArtifact::sign(
        &bob_persona,
        group_id.clone(),
        "game.move".to_string(),
        b"e2-e4".to_vec(),
    )
    .unwrap();
    let r2 = Envelope::new(
        group_id.clone(),
        Channel::AppState("game.move".to_string()),
        3,
        bob_persona.verifying_key().to_bytes(),
        bob_d1_key.verifying_key().to_bytes(),
        vec![r1.msg_id],
        to_det_vec(&art).unwrap(),
    )
    .unwrap();
    let r3 = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        4,
        alice_persona.verifying_key().to_bytes(),
        d1_key.verifying_key().to_bytes(),
        vec![r2.msg_id],
        b"epoch 4 reply".to_vec(),
    )
    .unwrap();
    let r4 = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        5,
        bob_persona.verifying_key().to_bytes(),
        bob_d1_key.verifying_key().to_bytes(),
        vec![r3.msg_id],
        b"epoch 5 overlap".to_vec(),
    )
    .unwrap();
    let r_old = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        1,
        alice_persona.verifying_key().to_bytes(),
        d1_key.verifying_key().to_bytes(),
        vec![],
        b"epoch 1 excluded".to_vec(),
    )
    .unwrap();
    let r_future = Envelope::new(
        group_id.clone(),
        Channel::Chat,
        6,
        alice_persona.verifying_key().to_bytes(),
        d1_key.verifying_key().to_bytes(),
        vec![r4.msg_id],
        b"epoch 6 excluded".to_vec(),
    )
    .unwrap();

    for r in [&r_old, &r1, &r2, &r3, &r4, &r_future] {
        exporter.push_record(group_id.clone(), r.clone()).unwrap();
    }

    // D2 receives r4 live first with r3 pruned; backfill attaches r1..r3 and preserves r4 provenance.
    let mut d2_history = CausalHistory::new(group_id.clone(), BTreeSet::from([r3.msg_id]));
    d2_history
        .insert_live(VerifiedLiveEnvelope::from_authenticated_mls(r4.clone()))
        .unwrap();
    assert!(d2_history.contains_delivered(&r4.msg_id));

    let revocations = RevocationRegistry::default();
    let mut source = InMemoryChunkSource::default();
    let now = 1_700_000_000u64;

    let mut cursor = None;
    let mut total_imported = 0usize;
    let mut total_dedup = 0usize;
    let mut total_attached = 0usize;
    let mut pages = 0usize;
    let mut pulled_hashes = Vec::new();

    loop {
        pages += 1;
        let (mut pending, req_bytes) = PendingBackfillRequest::create(
            &d2_key,
            &d2_auth,
            group_id.clone(),
            d2_join_epoch,
            now + 600,
            cursor,
        )
        .unwrap();

        let offer_bytes = exporter
            .serve_request(
                &req_bytes,
                &roster,
                &admission,
                &revocations,
                now,
                300,
                &mut source,
            )
            .unwrap();

        // Replayed request_id rejected.
        assert!(matches!(
            exporter.serve_request(
                &req_bytes,
                &roster,
                &admission,
                &revocations,
                now,
                300,
                &mut source
            ),
            Err(BackfillError::ReplayedRequest)
        ));

        // Hostile/forged offer does not burn D2's ephemeral key; valid offer still succeeds,
        // and a second call after success returns RequestAlreadyConsumed.
        assert!(
            pending
                .unseal_offer(b"garbage", &revocations, now + 10)
                .is_err()
        );
        let ptr = pending
            .unseal_offer(&offer_bytes, &revocations, now + 10)
            .unwrap();
        assert!(matches!(
            pending.unseal_offer(&offer_bytes, &revocations, now + 10),
            Err(BackfillError::RequestAlreadyConsumed)
        ));
        pulled_hashes.push(ptr.blob_hash);
        let bundle_bytes = drive_adverse_pull(ptr, &source, 77 + pages as u64, Some(0), 1);
        let summary = import_history_bundle(
            &mut d2_history,
            &alice_persona.verifying_key().to_bytes(),
            1,
            d2_join_epoch,
            &bundle_bytes,
        )
        .unwrap();
        total_imported += summary.imported_count;
        total_dedup += summary.deduplicated_count;
        total_attached += summary.attached_late_parents;

        if let Some(next) = summary.next_cursor {
            cursor = Some(next);
        } else {
            break;
        }
    }

    assert_eq!(pages, 2);
    assert_eq!(total_imported, 3);
    assert_eq!(total_dedup, 1);
    assert_eq!(total_attached, 1);
    assert!(d2_history.pruned_parents().is_empty());
    assert_eq!(d2_history.frontier(), vec![r4.msg_id]);
    assert_eq!(
        d2_history.get(&r1.msg_id).unwrap().provenance,
        RecordProvenance::BackfilledUnverified
    );
    assert_eq!(
        d2_history.get(&r4.msg_id).unwrap().provenance,
        RecordProvenance::LiveMlsVerified
    );

    // Exporter offer cleanup & TTL pruning.
    exporter.complete_offer(&pulled_hashes[0], &mut source);
    assert!(!source.contains(&pulled_hashes[0]));
    assert!(source.contains(&pulled_hashes[1]));
    assert_eq!(exporter.prune_expired_offers(now + 301, &mut source), 1);
    assert!(!source.contains(&pulled_hashes[1]));

    // Real ChatGroupHandle + HandleAdmissionProvider + CertifiedRoster integration.
    {
        let dir = TempDir::new().unwrap();
        let d1_storage =
            EncryptedRedbStorage::open(dir.path().join("d1.redb"), &MasterKey([0x11u8; 32]), None)
                .unwrap();
        let d2_storage =
            EncryptedRedbStorage::open(dir.path().join("d2.redb"), &MasterKey([0x22u8; 32]), None)
                .unwrap();
        let d1_dev = ChatDevice::new_with_storage(d1_storage, &alice_persona, 1).unwrap();
        let d2_dev = ChatDevice::new_with_storage(d2_storage, &alice_persona, 2).unwrap();

        let mut handle_roster =
            StaticRoster::from_members([alice_persona.verifying_key().to_bytes()]);
        let mut d1_group =
            ChatGroupHandle::create_group(&d1_dev, &group_id, false, &handle_roster).unwrap();
        let kp_d2 = d2_dev.create_key_package().unwrap();
        let (_commit, welcome) = d1_group
            .add_leaves(&d1_dev, &[kp_d2.as_slice()], &handle_roster)
            .unwrap();
        let _d2_group = ChatGroupHandle::join_from_welcome(
            &d2_dev,
            &welcome,
            Some(&group_id),
            false,
            &handle_roster,
        )
        .unwrap();

        let alice_pk = alice_persona.verifying_key().to_bytes();
        let handle_admission = HandleAdmissionProvider::new(&d1_group, &handle_roster);
        assert_eq!(
            handle_admission.admitted_join_epoch(&group_id, &alice_pk, &d2_dev.device_mls_pk()),
            Some(1)
        );
        // Unadmitted device fails closed.
        assert_eq!(
            handle_admission.admitted_join_epoch(
                &group_id,
                &alice_pk,
                &d3_unadmitted_key.verifying_key().to_bytes()
            ),
            None
        );

        // Removing persona from CertifiedRoster fails closed immediately.
        handle_roster.remove(&alice_pk);
        let handle_admission_removed = HandleAdmissionProvider::new(&d1_group, &handle_roster);
        assert_eq!(
            handle_admission_removed.admitted_join_epoch(
                &group_id,
                &alice_pk,
                &d2_dev.device_mls_pk()
            ),
            None
        );
    }

    // Negative: authorized same-persona device with NO group admission -> DeviceNotAdmitted.
    let (_p_d3, req_d3) = PendingBackfillRequest::create(
        &d3_unadmitted_key,
        &d3_auth,
        group_id.clone(),
        d2_join_epoch,
        now + 600,
        None,
    )
    .unwrap();
    assert!(matches!(
        exporter.serve_request(
            &req_d3,
            &roster,
            &admission,
            &revocations,
            now,
            300,
            &mut source
        ),
        Err(BackfillError::DeviceNotAdmitted)
    ));

    // Negative: admitted D2 claiming a later join epoch -> EpochOutOfBounds.
    let (_p_late, req_late) = PendingBackfillRequest::create(
        &d2_key,
        &d2_auth,
        group_id.clone(),
        d2_join_epoch + 1,
        now + 600,
        None,
    )
    .unwrap();
    assert!(matches!(
        exporter.serve_request(
            &req_late,
            &roster,
            &admission,
            &revocations,
            now,
            300,
            &mut source
        ),
        Err(BackfillError::EpochOutOfBounds)
    ));

    // Negative: expired BackfillRequest -> RequestExpired.
    let (_p_exp_req, req_exp) = PendingBackfillRequest::create(
        &d2_key,
        &d2_auth,
        group_id.clone(),
        d2_join_epoch,
        now - 1,
        None,
    )
    .unwrap();
    assert!(matches!(
        exporter.serve_request(
            &req_exp,
            &roster,
            &admission,
            &revocations,
            now,
            300,
            &mut source
        ),
        Err(BackfillError::RequestExpired)
    ));

    // Negative: missing cursor -> CursorNotFound (and does not burn replay cache).
    let (_p_missing_cur, req_missing_cur) = PendingBackfillRequest::create(
        &d2_key,
        &d2_auth,
        group_id.clone(),
        d2_join_epoch,
        now + 600,
        Some([0xAA; 32]),
    )
    .unwrap();
    for _ in 0..2 {
        assert!(matches!(
            exporter.serve_request(
                &req_missing_cur,
                &roster,
                &admission,
                &revocations,
                now,
                300,
                &mut source
            ),
            Err(BackfillError::CursorNotFound)
        ));
    }

    // Negative: unbounded TTL (e.g. u64::MAX) -> RequestTtlExceeded (no replay cache burn).
    let (_p_ttl, req_ttl) = PendingBackfillRequest::create(
        &d2_key,
        &d2_auth,
        group_id.clone(),
        d2_join_epoch,
        u64::MAX,
        None,
    )
    .unwrap();
    const { assert!(MAX_BACKFILL_REQUEST_TTL_SECS < 10_000) };
    for _ in 0..2 {
        assert!(matches!(
            exporter.serve_request(
                &req_ttl,
                &roster,
                &admission,
                &revocations,
                now,
                300,
                &mut source
            ),
            Err(BackfillError::RequestTtlExceeded)
        ));
    }

    // Negative: byte-budget pagination splits pages and rejects a single record > budget.
    {
        let mut byte_exp = BackfillExporter::new(d1_key.clone(), d1_auth.clone()).unwrap();
        byte_exp.set_group_opt_in(group_id.clone(), true, 1);
        byte_exp.set_max_records_per_page(100);
        byte_exp.set_max_bundle_bytes(640);
        byte_exp.push_record(group_id.clone(), r1.clone()).unwrap();
        byte_exp.push_record(group_id.clone(), r2.clone()).unwrap();
        let (mut p_b, req_b) = PendingBackfillRequest::create(
            &d2_key,
            &d2_auth,
            group_id.clone(),
            d2_join_epoch,
            now + 600,
            None,
        )
        .unwrap();
        let offer_b = byte_exp
            .serve_request(
                &req_b,
                &roster,
                &admission,
                &revocations,
                now,
                300,
                &mut source,
            )
            .unwrap();
        let ptr_b = p_b.unseal_offer(&offer_b, &revocations, now).unwrap();
        let page1_bytes = drive_adverse_pull(ptr_b, &source, 11, None, 1);
        let page1 = HistoryBundle::from_bytes(&page1_bytes).unwrap();
        assert_eq!(page1.records.len(), 1);
        assert!(page1.next_cursor.is_some());

        // Single record > max_bundle_bytes -> RecordTooLargeForBundle.
        let big_rec = Envelope::new(
            group_id.clone(),
            Channel::Chat,
            2,
            alice_persona.verifying_key().to_bytes(),
            d1_key.verifying_key().to_bytes(),
            vec![],
            vec![0x55; 2_000],
        )
        .unwrap();
        let mut tiny_exp = BackfillExporter::new(d1_key.clone(), d1_auth.clone()).unwrap();
        tiny_exp.set_group_opt_in(group_id.clone(), true, 1);
        tiny_exp.set_max_bundle_bytes(512);
        tiny_exp.push_record(group_id.clone(), big_rec).unwrap();
        let (_p_big, req_big) = PendingBackfillRequest::create(
            &d2_key,
            &d2_auth,
            group_id.clone(),
            d2_join_epoch,
            now + 600,
            None,
        )
        .unwrap();
        assert!(matches!(
            tiny_exp.serve_request(
                &req_big,
                &roster,
                &admission,
                &revocations,
                now,
                300,
                &mut source
            ),
            Err(BackfillError::RecordTooLargeForBundle)
        ));
    }

    // Negative: expired offer, cross-persona, revoked D2, Control record, cross-group AppArtifact.
    let (mut p_exp, req_exp_o) = PendingBackfillRequest::create(
        &d2_key,
        &d2_auth,
        group_id.clone(),
        d2_join_epoch,
        now + 600,
        None,
    )
    .unwrap();
    let offer_exp = exporter
        .serve_request(
            &req_exp_o,
            &roster,
            &admission,
            &revocations,
            now,
            300,
            &mut source,
        )
        .unwrap();
    assert!(matches!(
        p_exp.unseal_offer(&offer_exp, &revocations, now + 301),
        Err(BackfillError::OfferExpired)
    ));

    let (_p_bob, bob_req_bytes) = PendingBackfillRequest::create(
        &bob_d1_key,
        &bob_auth,
        group_id.clone(),
        d2_join_epoch,
        now + 600,
        None,
    )
    .unwrap();
    assert!(matches!(
        exporter.serve_request(
            &bob_req_bytes,
            &roster,
            &admission,
            &revocations,
            now,
            300,
            &mut source
        ),
        Err(BackfillError::PersonaMismatch)
    ));

    let mut rev_reg = RevocationRegistry::default();
    let rev_d2 =
        DeviceRevocation::sign(&alice_persona, d2_key.verifying_key().to_bytes(), 2).unwrap();
    rev_reg
        .record_revocation_for_roster(&rev_d2, &roster)
        .unwrap();
    let (_p_rev, req_rev) = PendingBackfillRequest::create(
        &d2_key,
        &d2_auth,
        group_id.clone(),
        d2_join_epoch,
        now + 600,
        None,
    )
    .unwrap();
    assert!(matches!(
        exporter.serve_request(
            &req_rev,
            &roster,
            &admission,
            &rev_reg,
            now,
            300,
            &mut source
        ),
        Err(BackfillError::Auth(
            mesh_chat::auth::AuthError::Revoked { .. }
        ))
    ));

    // Control record in HistoryBundle rejected.
    let ctrl_rec = Envelope::new(
        group_id.clone(),
        Channel::Control,
        2,
        alice_persona.verifying_key().to_bytes(),
        d1_key.verifying_key().to_bytes(),
        vec![],
        b"sync".to_vec(),
    )
    .unwrap();
    let ctrl_bundle = HistoryBundle {
        domain: "mesh/chat/history-bundle/v1".to_string(),
        group_id: group_id.clone(),
        persona_pk: alice_persona.verifying_key().to_bytes(),
        history_available_from_epoch: 2,
        d2_join_epoch,
        next_cursor: None,
        records: vec![ctrl_rec],
    };
    assert!(matches!(
        import_history_bundle(
            &mut d2_history,
            &alice_persona.verifying_key().to_bytes(),
            1,
            d2_join_epoch,
            &to_det_vec(&ctrl_bundle).unwrap(),
        ),
        Err(BackfillError::ControlRecordNotAllowed)
    ));

    // Cross-group AppArtifact replay inside HistoryBundle rejected.
    let foreign_art = AppArtifact::sign(
        &bob_persona,
        b"other-group".to_vec(),
        "game.move".to_string(),
        b"e2-e4".to_vec(),
    )
    .unwrap();
    let foreign_env = Envelope::new(
        group_id.clone(),
        Channel::AppState("game.move".to_string()),
        3,
        bob_persona.verifying_key().to_bytes(),
        bob_d1_key.verifying_key().to_bytes(),
        vec![],
        to_det_vec(&foreign_art).unwrap(),
    )
    .unwrap();
    let foreign_bundle = HistoryBundle {
        domain: "mesh/chat/history-bundle/v1".to_string(),
        group_id,
        persona_pk: alice_persona.verifying_key().to_bytes(),
        history_available_from_epoch: 2,
        d2_join_epoch,
        next_cursor: None,
        records: vec![foreign_env],
    };
    assert!(matches!(
        import_history_bundle(
            &mut d2_history,
            &alice_persona.verifying_key().to_bytes(),
            1,
            d2_join_epoch,
            &to_det_vec(&foreign_bundle).unwrap(),
        ),
        Err(BackfillError::Envelope(
            mesh_chat::envelope::EnvelopeError::GroupMismatch
        ))
    ));

    assert!(MAX_HISTORY_BUNDLE_BYTES < MAX_BLOB_BYTES as usize);
}

#[test]
fn wire_seam_and_dependency_hygiene() {
    let persona_key = SigningKey::from_bytes(&[7u8; 32]);
    let persona_pk = persona_key.verifying_key().to_bytes();
    let device_pk = [9u8; 32];
    let device_nonce = [3u8; 16];

    let auth = DeviceAuthorization::sign(&persona_key, device_pk, device_nonce, 1).unwrap();
    let auth_bytes = auth.to_credential_bytes().unwrap();
    assert_eq!(
        DeviceAuthorization::from_credential_bytes(&auth_bytes).unwrap(),
        auth
    );

    let art = AppArtifact::sign(
        &persona_key,
        b"group-seam".to_vec(),
        "game.move".to_string(),
        b"e2-e4".to_vec(),
    )
    .unwrap();
    art.verify_for_group(b"group-seam").unwrap();

    // BlobPointer canonical CBOR <= 512 B and fits inside Envelope (<< 64 KiB).
    let encoded = BlobEncoder::encode_bytes(b"hello seam", "image/webp").unwrap();
    let ptr_bytes = encoded.pointer.to_bytes().unwrap();
    assert!(ptr_bytes.len() <= MAX_BLOB_POINTER_BYTES);
    let blob_env = Envelope::new(
        b"group-seam".to_vec(),
        Channel::Chat,
        1,
        persona_pk,
        device_pk,
        vec![],
        ptr_bytes,
    )
    .unwrap();
    assert!(blob_env.to_cbor_bytes().unwrap().len() <= MAX_ENVELOPE_BYTES);

    // Confirm via `cargo metadata` that the resolved dependency graph has zero private deps.
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1"])
        .output()
        .expect("cargo metadata");
    assert!(output.status.success());
    let metadata_json = String::from_utf8_lossy(&output.stdout);
    assert!(!metadata_json.contains(concat!("mesh", "-kernel")));
    assert!(!metadata_json.contains(concat!("experi", "ments")));
}

#[test]
fn handle_transactional_backfill_import_overlaps_live_and_persists_restart() {
    let dir = TempDir::new().unwrap();
    let alice_key = SigningKey::from_bytes(&[0xA1u8; 32]);
    let bob_key = SigningKey::from_bytes(&[0xB2u8; 32]);
    let roster = StaticRoster::from_members([
        alice_key.verifying_key().to_bytes(),
        bob_key.verifying_key().to_bytes(),
    ]);
    let group_id = b"grp-handle-backfill".to_vec();

    let d1_dev = ChatDevice::open_or_create(
        dir.path().join("d1.redb"),
        &MasterKey([0x11u8; 32]),
        None,
        &alice_key,
        1,
    )
    .unwrap();
    let mut d2_dev = ChatDevice::open_or_create(
        dir.path().join("d2.redb"),
        &MasterKey([0x22u8; 32]),
        None,
        &alice_key,
        2,
    )
    .unwrap();

    // D1 creates group and sends pre-join message r1 at epoch 0.
    let mut h_d1 = ChatGroupHandle::create_group(&d1_dev, &group_id, false, &roster).unwrap();
    let (r1, _f1) = h_d1.send_chat(&d1_dev, "pre-join msg", vec![]).unwrap();

    // D1 adds D2 at epoch 1.
    let kp_d2 = d2_dev.create_key_package().unwrap();
    let (_commit, welcome) = h_d1
        .add_leaves(&d1_dev, &[kp_d2.as_slice()], &roster)
        .unwrap();
    let mut h_d2 =
        ChatGroupHandle::join_from_welcome(&d2_dev, &welcome, Some(&group_id), false, &roster)
            .unwrap();

    // D1 sends live message r2 (referencing pre-join r1, so D2 buffers it) and live message r3
    // (no parents, so D2 delivers it immediately as LiveMlsVerified).
    let (r2, f2) = h_d1
        .send_chat(&d1_dev, "live buffered msg", vec![r1.msg_id])
        .unwrap();
    let (r3, f3) = h_d1
        .send_chat(&d1_dev, "live delivered overlap msg", vec![])
        .unwrap();
    h_d2.receive_frame(&mut d2_dev, &f2, &roster).unwrap();
    h_d2.receive_frame(&mut d2_dev, &f3, &roster).unwrap();
    assert_eq!(h_d2.chat_archive().len(), 1);
    assert_eq!(h_d2.history().pending_count(), 1);

    // Build a HistoryBundle containing r1 (pre-join), r2 (overlapping pending), and r3 (overlapping delivered).
    let bundle = HistoryBundle {
        domain: "mesh/chat/history-bundle/v1".to_string(),
        group_id: group_id.clone(),
        persona_pk: alice_key.verifying_key().to_bytes(),
        history_available_from_epoch: 0,
        d2_join_epoch: h_d2.epoch(),
        next_cursor: None,
        records: vec![r1.clone(), r2.clone(), r3.clone()],
    };
    let bundle_bytes = bundle.to_bytes().unwrap();

    let applied = h_d2
        .import_history_bundle(&d2_dev, 0, &bundle_bytes)
        .unwrap();
    assert_eq!(applied.imported_count, 1);
    assert_eq!(applied.deduplicated_count, 2);
    assert_eq!(applied.attached_late_parents, 1);
    assert_eq!(h_d2.chat_archive().len(), 3);
    assert_eq!(h_d2.history().pending_count(), 0);
    assert_eq!(
        h_d2.history().get(&r1.msg_id).unwrap().provenance,
        RecordProvenance::BackfilledUnverified
    );
    assert_eq!(
        h_d2.history().get(&r2.msg_id).unwrap().provenance,
        RecordProvenance::LiveMlsVerified
    );
    assert_eq!(
        h_d2.history().get(&r3.msg_id).unwrap().provenance,
        RecordProvenance::LiveMlsVerified
    );

    // Restart D2 and verify all three records and their provenance survive restart.
    drop(h_d2);
    drop(d2_dev);
    let d2_reopened_dev = ChatDevice::open_or_create(
        dir.path().join("d2.redb"),
        &MasterKey([0x22u8; 32]),
        None,
        &alice_key,
        2,
    )
    .unwrap();
    let h_d2_reopened = ChatGroupHandle::load_from_storage(&d2_reopened_dev, &group_id, false)
        .unwrap()
        .expect("persisted group");
    assert_eq!(h_d2_reopened.chat_archive().len(), 3);
    assert_eq!(
        h_d2_reopened.history().get(&r1.msg_id).unwrap().provenance,
        RecordProvenance::BackfilledUnverified
    );
    assert_eq!(
        h_d2_reopened.history().get(&r2.msg_id).unwrap().provenance,
        RecordProvenance::LiveMlsVerified
    );
    assert_eq!(
        h_d2_reopened.history().get(&r3.msg_id).unwrap().provenance,
        RecordProvenance::LiveMlsVerified
    );
}

#[test]
fn serve_range_from_file_matches_in_memory_and_validates_inputs() {
    let dir = TempDir::new().unwrap();
    let plaintext = deterministic_bytes(0x5EED, 128 * 1024 + 123);
    let encoded =
        BlobEncoder::encode_bytes(&plaintext, "application/octet-stream").expect("encode");

    let mut source = InMemoryChunkSource::default();
    source.insert(&encoded);
    let expected = source
        .serve_range(&encoded.pointer.blob_hash, 2, 3)
        .expect("in-memory serve_range");

    let ct_path = dir.path().join("blob.ct");
    fs::write(&ct_path, &encoded.ciphertext).unwrap();

    let ob_path = dir.path().join("blob.bao");
    let from_file = mesh_chat::serve_range_from_file(
        &ct_path,
        &encoded.pointer.blob_hash,
        encoded.pointer.plaintext_bytes,
        2,
        3,
        Some(&ob_path),
    )
    .expect("serve_range_from_file");
    assert_eq!(from_file, expected);
    assert!(ob_path.exists());

    // Second call reuses the cached outboard file.
    let from_cached = mesh_chat::serve_range_from_file(
        &ct_path,
        &encoded.pointer.blob_hash,
        encoded.pointer.plaintext_bytes,
        2,
        3,
        Some(&ob_path),
    )
    .expect("serve_range_from_file cached");
    assert_eq!(from_cached, expected);

    // Wrong hash is rejected when uncached.
    let mut bad_hash = encoded.pointer.blob_hash;
    bad_hash[0] ^= 0xff;
    assert!(
        mesh_chat::serve_range_from_file(
            &ct_path,
            &bad_hash,
            encoded.pointer.plaintext_bytes,
            2,
            3,
            None,
        )
        .is_err()
    );

    // Missing file returns BlobNotFound.
    assert!(matches!(
        mesh_chat::serve_range_from_file(
            &dir.path().join("missing.ct"),
            &encoded.pointer.blob_hash,
            encoded.pointer.plaintext_bytes,
            0,
            1,
            None,
        ),
        Err(BlobError::BlobNotFound)
    ));
}
