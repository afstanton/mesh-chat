//! Chunked ChaCha20Poly1305 encryption, `bao-tree` verified streaming,
//! and transport-agnostic resumable [`BlobPuller`].

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use bao_tree::io::BaoContentItem;
use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{
    DecodeResponseIter, Outboard, ReadAt, encode_ranges_validated, outboard_post_order,
};
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges, TreeNode};
use cbor2::Value;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::cbor::{CborError, from_det_slice, to_det_vec};
use crate::limits::{
    AEAD_TAG_BYTES, CIPHERTEXT_CHUNK_BYTES, LimitsError, MAX_BAO_PROOF_BYTES,
    MAX_BLOB_POINTER_BYTES, MAX_CHECKPOINT_BYTES, MAX_CONCURRENT_PULLS, MAX_MIME_BYTES,
    MAX_RANGE_CHUNKS, PLAINTEXT_CHUNK_BYTES, expected_ciphertext_len, total_chunks,
};
use crate::storage::{BaoHashPair, EncryptedRedbStorage, FsChunkStore, StorageError};

const DOMAIN_BLOB_PTR: &str = "mesh/chat/blob-ptr/v1";
const DOMAIN_BLOB_CHUNK: &str = "mesh/chat/blob-chunk/v1";
const DOMAIN_CHECKPOINT: &str = "mesh/chat/blob-checkpoint/v1";

/// `BlockSize::from_chunk_log(4)` = 16 * 1 KiB = 16,384 bytes = [`CIPHERTEXT_CHUNK_BYTES`].
pub const BAO_BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(4);
const BLAKE3_CHUNKS_PER_GROUP: u64 = 16;

/// Errors returned by chunked blob encoding, verification, storage, and pulling.
#[derive(Debug, Error)]
pub enum BlobError {
    /// Blob size or chunk count exceeded configured limits.
    #[error("limits error: {0}")]
    Limits(#[from] LimitsError),
    /// Deterministic CBOR encoding or decoding failed.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),
    /// Persistent chunk or vault storage failed.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    /// Domain separation tag did not match the expected value.
    #[error("invalid domain tag")]
    InvalidDomain,
    /// MIME type exceeded [`MAX_MIME_BYTES`].
    #[error("MIME type exceeds {MAX_MIME_BYTES} bytes: {0}")]
    MimeTooLong(usize),
    /// Serialized [`BlobPointer`] exceeded [`MAX_BLOB_POINTER_BYTES`].
    #[error("BlobPointer exceeds {MAX_BLOB_POINTER_BYTES} bytes: {0}")]
    PointerTooLarge(usize),
    /// Ciphertext byte length did not match the expected length for `plaintext_bytes`.
    #[error("ciphertext length mismatch: expected {expected}, got {got}")]
    CiphertextLenMismatch {
        /// Expected ciphertext length in bytes.
        expected: u64,
        /// Actual ciphertext length in bytes.
        got: u64,
    },
    /// Requested chunk range was empty, out of bounds, or overflowed.
    #[error("invalid chunk range: start={start}, count={count}, total={total}")]
    InvalidChunkRange {
        /// First chunk index in the range.
        start: u64,
        /// Number of chunks requested.
        count: u64,
        /// Total number of chunks in the blob.
        total: u64,
    },
    /// Requested chunk count exceeded [`MAX_RANGE_CHUNKS`].
    #[error("range chunk count {0} exceeds MAX_RANGE_CHUNKS ({MAX_RANGE_CHUNKS})")]
    RangeTooLarge(u64),
    /// Encoded Bao range exceeded the defensive byte ceiling for the requested chunks.
    #[error("Bao range exceeds ceiling ({max} bytes): {got} bytes")]
    BaoRangeTooLarge {
        /// Maximum allowed bytes.
        max: usize,
        /// Actual received bytes.
        got: usize,
    },
    /// Bao Merkle proof or leaf verification failed.
    #[error("Bao verification failed: {0}")]
    BaoVerify(String),
    /// AEAD encryption or decryption failed at `chunk_index`.
    #[error("AEAD encryption/decryption failed at chunk {0}")]
    Aead(u64),
    /// Required chunk `chunk_index` was missing from the [`ChunkStore`].
    #[error("missing chunk {0} in ChunkStore")]
    MissingChunk(u64),
    /// Final BLAKE3 root hash over stored chunks did not match `blob_hash`.
    #[error("final BLAKE3 root hash mismatch")]
    RootHashMismatch,
    /// Checkpoint payload was malformed, mismatched, or tampered with.
    #[error("checkpoint invalid or tampered: {0}")]
    InvalidCheckpoint(String),
    /// Concurrent pull ceiling ([`MAX_CONCURRENT_PULLS`]) was reached.
    #[error("too many concurrent pulls (max {MAX_CONCURRENT_PULLS})")]
    TooManyConcurrentPulls,
    /// A pull for the same `blob_hash` is already active in [`PullManager`].
    #[error("pull is already active for this blob_hash")]
    PullAlreadyActive,
    /// [`BlobPuller::finish`] was called before all chunks were received.
    #[error("pull incomplete: {received}/{total} chunks")]
    Incomplete {
        /// Number of verified chunks currently present.
        received: u64,
        /// Total chunks required for the blob.
        total: u64,
    },
    /// Puller has already finished or been cancelled.
    #[error("pull already finished")]
    AlreadyFinished,
    /// Underlying I/O error while streaming decrypted plaintext.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Requested blob was not found in [`ChunkSource`].
    #[error("blob not found in ChunkSource")]
    BlobNotFound,
}

/// Per-blob ChaCha20Poly1305 key, zeroized on drop and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BlobKey(#[serde(with = "serde_bytes")] pub [u8; 32]);

impl fmt::Debug for BlobKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobKey([REDACTED])")
    }
}

/// Content-addressed pointer to an encrypted lazy blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobPointer {
    /// BLAKE3 root hash of the chunked ciphertext.
    pub blob_hash: [u8; 32],
    /// Per-blob ChaCha20Poly1305 decryption key.
    pub blob_key: BlobKey,
    /// Total plaintext byte length.
    pub plaintext_bytes: u64,
    /// Total ciphertext byte length (including per-chunk AEAD tags).
    pub ciphertext_bytes: u64,
    /// MIME type label (bounded by [`MAX_MIME_BYTES`]).
    pub mime: String,
}

#[derive(Serialize, Deserialize)]
struct BlobPointerWire {
    domain: String,
    #[serde(with = "serde_bytes")]
    blob_hash: [u8; 32],
    blob_key: BlobKey,
    plaintext_bytes: u64,
    ciphertext_bytes: u64,
    mime: String,
}

impl BlobPointer {
    /// Validate MIME length, plaintext ceiling, and exact ciphertext length, returning total chunks.
    pub fn validate(&self) -> Result<u64, BlobError> {
        if self.mime.len() > MAX_MIME_BYTES {
            return Err(BlobError::MimeTooLong(self.mime.len()));
        }
        let chunks = total_chunks(self.plaintext_bytes)?;
        let expected_ct = expected_ciphertext_len(self.plaintext_bytes)?;
        if self.ciphertext_bytes != expected_ct {
            return Err(BlobError::CiphertextLenMismatch {
                expected: expected_ct,
                got: self.ciphertext_bytes,
            });
        }
        Ok(chunks)
    }

    /// Encode this [`BlobPointer`] to canonical CBOR (`<= MAX_BLOB_POINTER_BYTES`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, BlobError> {
        self.validate()?;
        let wire = BlobPointerWire {
            domain: DOMAIN_BLOB_PTR.to_string(),
            blob_hash: self.blob_hash,
            blob_key: self.blob_key.clone(),
            plaintext_bytes: self.plaintext_bytes,
            ciphertext_bytes: self.ciphertext_bytes,
            mime: self.mime.clone(),
        };
        let bytes = to_det_vec(&wire)?;
        if bytes.len() > MAX_BLOB_POINTER_BYTES {
            return Err(BlobError::PointerTooLarge(bytes.len()));
        }
        Ok(bytes)
    }

    /// Decode and validate a [`BlobPointer`] from untrusted canonical CBOR bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BlobError> {
        let wire: BlobPointerWire = from_det_slice(bytes, MAX_BLOB_POINTER_BYTES)?;
        if wire.domain != DOMAIN_BLOB_PTR {
            return Err(BlobError::InvalidDomain);
        }
        let ptr = Self {
            blob_hash: wire.blob_hash,
            blob_key: wire.blob_key,
            plaintext_bytes: wire.plaintext_bytes,
            ciphertext_bytes: wire.ciphertext_bytes,
            mime: wire.mime,
        };
        ptr.validate()?;
        Ok(ptr)
    }

    /// Explicitly zeroize `blob_key`.
    pub fn zeroize_key(&mut self) {
        self.blob_key.zeroize();
    }
}

/// Deterministic 12-byte nonce per chunk under a fresh per-blob key: `[0u8; 4] || chunk_index.to_be_bytes()`.
pub fn chunk_nonce(chunk_index: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&chunk_index.to_be_bytes());
    nonce
}

/// Canonical CBOR AAD per chunk: `["mesh/chat/blob-chunk/v1", chunk_index, is_final, total_plaintext_bytes]`.
pub fn chunk_aad(chunk_index: u64, is_final: bool, total_plaintext_bytes: u64) -> Vec<u8> {
    let arr = Value::Array(vec![
        Value::Text(DOMAIN_BLOB_CHUNK.to_string()),
        Value::Integer(chunk_index.into()),
        Value::Bool(is_final),
        Value::Integer(total_plaintext_bytes.into()),
    ]);
    cbor2::to_vec(&arr).expect("canonical CBOR array")
}

/// Expected ciphertext length of a specific chunk index.
pub fn expected_chunk_ciphertext_len(
    plaintext_bytes: u64,
    chunk_index: u64,
) -> Result<usize, BlobError> {
    let chunks = total_chunks(plaintext_bytes)?;
    if chunk_index >= chunks {
        return Err(BlobError::InvalidChunkRange {
            start: chunk_index,
            count: 1,
            total: chunks,
        });
    }
    if chunk_index + 1 < chunks {
        Ok(CIPHERTEXT_CHUNK_BYTES)
    } else if plaintext_bytes == 0 {
        Ok(AEAD_TAG_BYTES)
    } else {
        let rem = (plaintext_bytes % (PLAINTEXT_CHUNK_BYTES as u64)) as usize;
        let pt_len = if rem == 0 { PLAINTEXT_CHUNK_BYTES } else { rem };
        Ok(pt_len + AEAD_TAG_BYTES)
    }
}

/// Output of [`BlobEncoder::encode_bytes`].
pub struct EncodedBlob {
    /// Content-addressed pointer with fresh per-blob key.
    pub pointer: BlobPointer,
    /// Full chunked ciphertext bytes.
    pub ciphertext: Vec<u8>,
    /// Post-order Bao outboard tree for verified range serving.
    pub outboard: PostOrderMemOutboard,
}

/// Chunked ChaCha20Poly1305 + `bao-tree` outboard encoder.
pub struct BlobEncoder;

impl BlobEncoder {
    /// Encrypt `plaintext` in `16,368`-byte chunks with a fresh random key and build its Bao outboard.
    pub fn encode_bytes(
        plaintext: &[u8],
        mime: impl Into<String>,
    ) -> Result<EncodedBlob, BlobError> {
        let mime = mime.into();
        if mime.len() > MAX_MIME_BYTES {
            return Err(BlobError::MimeTooLong(mime.len()));
        }
        let plaintext_bytes = plaintext.len() as u64;
        let chunks = total_chunks(plaintext_bytes)?;
        let expected_ct = expected_ciphertext_len(plaintext_bytes)?;

        let mut key_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut key_bytes);
        let blob_key = BlobKey(key_bytes);
        let cipher = ChaCha20Poly1305::new((&blob_key.0).into());

        let mut ciphertext = Vec::with_capacity(expected_ct as usize);
        for chunk_index in 0..chunks {
            let start = (chunk_index as usize) * PLAINTEXT_CHUNK_BYTES;
            let end = ((chunk_index as usize + 1) * PLAINTEXT_CHUNK_BYTES).min(plaintext.len());
            let pt_slice = if plaintext.is_empty() {
                &[][..]
            } else {
                &plaintext[start..end]
            };
            let is_final = chunk_index + 1 == chunks;
            let nonce_bytes = chunk_nonce(chunk_index);
            let aad = chunk_aad(chunk_index, is_final, plaintext_bytes);
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: pt_slice,
                        aad: &aad,
                    },
                )
                .map_err(|_| BlobError::Aead(chunk_index))?;
            ciphertext.extend_from_slice(&ct);
        }

        debug_assert_eq!(ciphertext.len() as u64, expected_ct);

        let outboard = PostOrderMemOutboard::create(&ciphertext, BAO_BLOCK_SIZE);
        let blob_hash: [u8; 32] = *outboard.root().as_bytes();

        let pointer = BlobPointer {
            blob_hash,
            blob_key,
            plaintext_bytes,
            ciphertext_bytes: expected_ct,
            mime,
        };
        pointer.validate()?;

        Ok(EncodedBlob {
            pointer,
            ciphertext,
            outboard,
        })
    }
}

/// Transport-agnostic source serving `bao-tree` validated encoded ranges.
pub trait ChunkSource {
    /// Serve a Bao-encoded range covering `[chunk_start, chunk_start + chunk_count)`.
    fn serve_range(
        &self,
        blob_hash: &[u8; 32],
        chunk_start: u64,
        chunk_count: u64,
    ) -> Result<Vec<u8>, BlobError>;
}

/// In-memory [`ChunkSource`] backed by `bao-tree`'s `encode_ranges_validated`.
#[derive(Default)]
pub struct InMemoryChunkSource {
    blobs: BTreeMap<[u8; 32], (u64, Vec<u8>, PostOrderMemOutboard)>,
}

impl InMemoryChunkSource {
    /// Insert an encoded blob into the source.
    pub fn insert(&mut self, encoded: &EncodedBlob) {
        self.blobs.insert(
            encoded.pointer.blob_hash,
            (
                encoded.pointer.plaintext_bytes,
                encoded.ciphertext.clone(),
                encoded.outboard.clone(),
            ),
        );
    }

    /// Remove a blob by `blob_hash`, returning `true` if it existed.
    pub fn remove(&mut self, blob_hash: &[u8; 32]) -> bool {
        self.blobs.remove(blob_hash).is_some()
    }

    /// Return `true` if `blob_hash` is present in the source.
    pub fn contains(&self, blob_hash: &[u8; 32]) -> bool {
        self.blobs.contains_key(blob_hash)
    }

    /// Borrow the raw ciphertext for `blob_hash`, if present.
    pub fn get_ciphertext(&self, blob_hash: &[u8; 32]) -> Option<&[u8]> {
        self.blobs.get(blob_hash).map(|(_, ct, _)| ct.as_slice())
    }
}

fn bao_chunk_ranges(chunk_start: u64, chunk_count: u64) -> ChunkRanges {
    let start_b3 = ChunkNum(chunk_start * BLAKE3_CHUNKS_PER_GROUP);
    let end_b3 = ChunkNum((chunk_start + chunk_count) * BLAKE3_CHUNKS_PER_GROUP);
    ChunkRanges::from(start_b3..end_b3)
}

impl ChunkSource for InMemoryChunkSource {
    fn serve_range(
        &self,
        blob_hash: &[u8; 32],
        chunk_start: u64,
        chunk_count: u64,
    ) -> Result<Vec<u8>, BlobError> {
        let (plaintext_bytes, ct, outboard) =
            self.blobs.get(blob_hash).ok_or(BlobError::BlobNotFound)?;
        let total = total_chunks(*plaintext_bytes)?;
        if chunk_count == 0 {
            return Err(BlobError::InvalidChunkRange {
                start: chunk_start,
                count: chunk_count,
                total,
            });
        }
        if chunk_count > MAX_RANGE_CHUNKS {
            return Err(BlobError::RangeTooLarge(chunk_count));
        }
        if chunk_start >= total
            || chunk_start
                .checked_add(chunk_count)
                .is_none_or(|end| end > total)
        {
            return Err(BlobError::InvalidChunkRange {
                start: chunk_start,
                count: chunk_count,
                total,
            });
        }
        let ranges = bao_chunk_ranges(chunk_start, chunk_count);
        let mut out = Vec::new();
        encode_ranges_validated(ct.as_slice(), outboard, &ranges, &mut out)
            .map_err(|e| BlobError::BaoVerify(e.to_string()))?;
        Ok(out)
    }
}

struct FileReadAt(RefCell<std::fs::File>);

impl ReadAt for FileReadAt {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut file = self.0.borrow_mut();
        file.seek(SeekFrom::Start(offset))?;
        file.read(buf)
    }
}

/// Serve a Bao-validated range directly from a ciphertext file on disk without
/// loading the entire file into memory.
///
/// When `outboard_path` is provided, the post-order Bao outboard is loaded from
/// `outboard_path` if present with the expected byte length; otherwise it is
/// computed from `path`, verified against `blob_hash`, and atomically cached at
/// `outboard_path`.
pub fn serve_range_from_file(
    path: &Path,
    blob_hash: &[u8; 32],
    total_plaintext_bytes: u64,
    chunk_start: u64,
    chunk_count: u64,
    outboard_path: Option<&Path>,
) -> Result<Vec<u8>, BlobError> {
    let expected_ct = expected_ciphertext_len(total_plaintext_bytes)?;
    let total = total_chunks(total_plaintext_bytes)?;
    if chunk_count == 0 {
        return Err(BlobError::InvalidChunkRange {
            start: chunk_start,
            count: chunk_count,
            total,
        });
    }
    if chunk_count > MAX_RANGE_CHUNKS {
        return Err(BlobError::RangeTooLarge(chunk_count));
    }
    if chunk_start >= total
        || chunk_start
            .checked_add(chunk_count)
            .is_none_or(|end| end > total)
    {
        return Err(BlobError::InvalidChunkRange {
            start: chunk_start,
            count: chunk_count,
            total,
        });
    }
    let file = std::fs::File::open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            BlobError::BlobNotFound
        } else {
            BlobError::BaoVerify(e.to_string())
        }
    })?;
    let actual_ct = file
        .metadata()
        .map_err(|e| BlobError::BaoVerify(e.to_string()))?
        .len();
    if actual_ct != expected_ct {
        return Err(BlobError::CiphertextLenMismatch {
            expected: expected_ct,
            got: actual_ct,
        });
    }

    let tree = BaoTree::new(expected_ct, BAO_BLOCK_SIZE);
    let expected_ob_len = usize::try_from(tree.outboard_size())
        .map_err(|_| BlobError::BaoVerify("outboard size overflow".to_owned()))?;
    let cached_ob = outboard_path
        .and_then(|ob| std::fs::read(ob).ok())
        .filter(|bytes| bytes.len() == expected_ob_len);

    let outboard = if let Some(outboard_data) = cached_ob {
        PostOrderMemOutboard {
            root: bao_tree::blake3::Hash::from_bytes(*blob_hash),
            tree,
            data: outboard_data,
        }
    } else {
        let mut outboard_data = Vec::new();
        let root = outboard_post_order(&file, tree, &mut outboard_data)
            .map_err(|e| BlobError::BaoVerify(e.to_string()))?;
        if root.as_bytes() != blob_hash {
            return Err(BlobError::BaoVerify(
                "ciphertext hash does not match blob_hash".to_owned(),
            ));
        }
        if let Some(ob) = outboard_path {
            let tmp = ob.with_extension("bao.tmp");
            if std::fs::write(&tmp, &outboard_data).is_ok() {
                let _ = std::fs::rename(&tmp, ob);
            }
        }
        PostOrderMemOutboard {
            root,
            tree,
            data: outboard_data,
        }
    };

    let reader = FileReadAt(RefCell::new(file));
    let ranges = bao_chunk_ranges(chunk_start, chunk_count);
    let mut out = Vec::new();
    encode_ranges_validated(&reader, &outboard, &ranges, &mut out)
        .map_err(|e| BlobError::BaoVerify(e.to_string()))?;
    Ok(out)
}

/// Verified Merkle parent node pairs returned by [`verify_bao_range_with_parents`].
pub type VerifiedBaoParents = Vec<(u64, BaoHashPair)>;

/// Verify a `bao-tree` encoded range against `blob_hash` and `ciphertext_bytes`,
/// returning both the verified ciphertext chunks and the verified Merkle parent pairs.
pub fn verify_bao_range_with_parents(
    blob_hash: &[u8; 32],
    ciphertext_bytes: u64,
    plaintext_bytes: u64,
    chunk_start: u64,
    chunk_count: u64,
    bao_range_bytes: &[u8],
) -> Result<(Vec<Vec<u8>>, VerifiedBaoParents), BlobError> {
    let total = total_chunks(plaintext_bytes)?;
    let expected_ct = expected_ciphertext_len(plaintext_bytes)?;
    if ciphertext_bytes != expected_ct {
        return Err(BlobError::CiphertextLenMismatch {
            expected: expected_ct,
            got: ciphertext_bytes,
        });
    }
    if chunk_count == 0
        || chunk_start >= total
        || chunk_start
            .checked_add(chunk_count)
            .is_none_or(|end| end > total)
    {
        return Err(BlobError::InvalidChunkRange {
            start: chunk_start,
            count: chunk_count,
            total,
        });
    }
    if chunk_count > MAX_RANGE_CHUNKS {
        return Err(BlobError::RangeTooLarge(chunk_count));
    }
    // Each chunk group is at most CIPHERTEXT_CHUNK_BYTES; a multi-chunk Bao range
    // also carries up to (chunk_count - 1) * 64 internal parent hash pairs plus <= MAX_BAO_PROOF_BYTES
    // for the Merkle path to the root. For chunk_count == 1, this equals 16,384 + 4,096 = 20,480.
    let max_bytes = (chunk_count as usize)
        .saturating_mul(CIPHERTEXT_CHUNK_BYTES)
        .saturating_add((chunk_count as usize).saturating_sub(1).saturating_mul(64))
        .saturating_add(MAX_BAO_PROOF_BYTES);
    if bao_range_bytes.len() > max_bytes {
        return Err(BlobError::BaoRangeTooLarge {
            max: max_bytes,
            got: bao_range_bytes.len(),
        });
    }

    let tree = BaoTree::new(ciphertext_bytes, BAO_BLOCK_SIZE);
    let ranges = bao_chunk_ranges(chunk_start, chunk_count);
    let root = bao_tree::blake3::Hash::from_bytes(*blob_hash);
    let mut cursor = Cursor::new(bao_range_bytes);
    let mut iter = DecodeResponseIter::new(root, tree, &mut cursor, &ranges);

    let mut chunks_out: Vec<Vec<u8>> = Vec::with_capacity(chunk_count as usize);
    let mut parents_out: VerifiedBaoParents = Vec::new();
    let mut current_chunk_buf: Vec<u8> = Vec::new();
    let mut current_idx = chunk_start;

    for item in &mut iter {
        match item.map_err(|e| BlobError::BaoVerify(e.to_string()))? {
            BaoContentItem::Parent(parent) => {
                parents_out.push((
                    parent.node.mid().0 - 1,
                    (*parent.pair.0.as_bytes(), *parent.pair.1.as_bytes()),
                ));
            }
            BaoContentItem::Leaf(leaf) => {
                let expected_offset = current_idx * (CIPHERTEXT_CHUNK_BYTES as u64);
                if current_chunk_buf.is_empty() && leaf.offset != expected_offset {
                    return Err(BlobError::BaoVerify(format!(
                        "unexpected leaf offset {} (expected {})",
                        leaf.offset, expected_offset
                    )));
                }
                current_chunk_buf.extend_from_slice(&leaf.data);
                let expected_len = expected_chunk_ciphertext_len(plaintext_bytes, current_idx)?;
                if current_chunk_buf.len() > expected_len {
                    return Err(BlobError::BaoVerify(format!(
                        "chunk {current_idx} exceeded expected length {expected_len}"
                    )));
                }
                if current_chunk_buf.len() == expected_len {
                    chunks_out.push(std::mem::take(&mut current_chunk_buf));
                    current_idx += 1;
                }
            }
        }
    }

    if !current_chunk_buf.is_empty() || chunks_out.len() != chunk_count as usize {
        return Err(BlobError::BaoVerify(format!(
            "decoded {} chunks, expected {chunk_count}",
            chunks_out.len()
        )));
    }
    if cursor.position() != bao_range_bytes.len() as u64 {
        return Err(BlobError::BaoVerify(
            "trailing unconsumed bytes in Bao range".to_string(),
        ));
    }

    Ok((chunks_out, parents_out))
}

/// Relay-usable Bao range verification without `blob_key`.
pub fn verify_bao_range(
    blob_hash: &[u8; 32],
    ciphertext_bytes: u64,
    plaintext_bytes: u64,
    chunk_start: u64,
    chunk_count: u64,
    bao_range_bytes: &[u8],
) -> Result<Vec<Vec<u8>>, BlobError> {
    let (chunks, _) = verify_bao_range_with_parents(
        blob_hash,
        ciphertext_bytes,
        plaintext_bytes,
        chunk_start,
        chunk_count,
        bao_range_bytes,
    )?;
    Ok(chunks)
}

/// Sparse/on-disk chunk and Bao parent storage abstraction with `&self` interior mutability.
pub trait ChunkStore {
    /// Persist a verified ciphertext chunk for `(blob_hash, chunk_index)`.
    fn write_verified_chunk(
        &self,
        blob_hash: &[u8; 32],
        chunk_index: u64,
        ct_chunk: Vec<u8>,
    ) -> Result<(), BlobError>;

    /// Read a cached ciphertext chunk for `(blob_hash, chunk_index)`, if present.
    fn read_chunk(
        &self,
        blob_hash: &[u8; 32],
        chunk_index: u64,
    ) -> Result<Option<Vec<u8>>, BlobError>;

    /// Persist a verified Bao parent hash pair for `(blob_hash, node)`.
    fn write_bao_parent(
        &self,
        blob_hash: &[u8; 32],
        node: u64,
        pair: BaoHashPair,
    ) -> Result<(), BlobError>;

    /// Persist a batch of verified Bao parent hash pairs for `blob_hash`.
    fn write_bao_parents(
        &self,
        blob_hash: &[u8; 32],
        parents: &[(u64, BaoHashPair)],
    ) -> Result<(), BlobError> {
        for (node, pair) in parents {
            self.write_bao_parent(blob_hash, *node, *pair)?;
        }
        Ok(())
    }

    /// Read a persisted Bao parent hash pair for `(blob_hash, node)`.
    fn read_bao_parent(
        &self,
        blob_hash: &[u8; 32],
        node: u64,
    ) -> Result<Option<BaoHashPair>, BlobError>;

    /// Delete all chunks and Bao parent metadata belonging to `blob_hash`.
    fn delete_blob(&self, blob_hash: &[u8; 32]) -> Result<(), BlobError>;
}

#[derive(Default)]
struct SparseMemoryInner {
    chunks: BTreeMap<([u8; 32], u64), Vec<u8>>,
    bao_parents: BTreeMap<([u8; 32], u64), BaoHashPair>,
}

/// Sparse in-memory [`ChunkStore`] allocating only chunks and Bao parents actually written.
#[derive(Default)]
pub struct SparseMemoryStore {
    inner: Mutex<SparseMemoryInner>,
}

impl SparseMemoryStore {
    /// Return the number of chunks currently stored for `blob_hash`.
    pub fn chunk_count_for(&self, blob_hash: &[u8; 32]) -> usize {
        let guard = self.inner.lock().expect("sparse store lock");
        guard
            .chunks
            .range((*blob_hash, 0)..=(*blob_hash, u64::MAX))
            .count()
    }
}

impl ChunkStore for SparseMemoryStore {
    fn write_verified_chunk(
        &self,
        blob_hash: &[u8; 32],
        chunk_index: u64,
        ct_chunk: Vec<u8>,
    ) -> Result<(), BlobError> {
        let mut guard = self.inner.lock().expect("sparse store lock");
        guard.chunks.insert((*blob_hash, chunk_index), ct_chunk);
        Ok(())
    }

    fn read_chunk(
        &self,
        blob_hash: &[u8; 32],
        chunk_index: u64,
    ) -> Result<Option<Vec<u8>>, BlobError> {
        let guard = self.inner.lock().expect("sparse store lock");
        Ok(guard.chunks.get(&(*blob_hash, chunk_index)).cloned())
    }

    fn write_bao_parent(
        &self,
        blob_hash: &[u8; 32],
        node: u64,
        pair: BaoHashPair,
    ) -> Result<(), BlobError> {
        let mut guard = self.inner.lock().expect("sparse store lock");
        guard.bao_parents.insert((*blob_hash, node), pair);
        Ok(())
    }

    fn read_bao_parent(
        &self,
        blob_hash: &[u8; 32],
        node: u64,
    ) -> Result<Option<BaoHashPair>, BlobError> {
        let guard = self.inner.lock().expect("sparse store lock");
        Ok(guard.bao_parents.get(&(*blob_hash, node)).copied())
    }

    fn delete_blob(&self, blob_hash: &[u8; 32]) -> Result<(), BlobError> {
        let mut guard = self.inner.lock().expect("sparse store lock");
        let chunk_keys: Vec<_> = guard
            .chunks
            .range((*blob_hash, 0)..=(*blob_hash, u64::MAX))
            .map(|(k, _)| *k)
            .collect();
        for k in chunk_keys {
            guard.chunks.remove(&k);
        }
        let parent_keys: Vec<_> = guard
            .bao_parents
            .range((*blob_hash, 0)..=(*blob_hash, u64::MAX))
            .map(|(k, _)| *k)
            .collect();
        for k in parent_keys {
            guard.bao_parents.remove(&k);
        }
        Ok(())
    }
}

/// Two-store [`ChunkStore`] combining [`FsChunkStore`] for ciphertext chunks and
/// [`EncryptedRedbStorage`] for encrypted Bao parents and pull checkpoints.
///
/// Enforces the two-store crash-recovery and lock-ordering invariants:
/// - Vault metadata (`app_checkpoints` and `bao_parents`) is always deleted before chunk
///   directories are unlinked during LRU eviction or explicit blob deletion.
/// - Callers must not invoke [`VaultChunkStore::write_verified_chunk`] or
///   [`VaultChunkStore::delete_blob`] while holding an active [`crate::storage::TxGuard`],
///   because eviction/deletion opens its own vault transactions.
pub struct VaultChunkStore<'a> {
    chunks: &'a FsChunkStore,
    vault: &'a EncryptedRedbStorage,
}

impl<'a> VaultChunkStore<'a> {
    /// Construct a [`VaultChunkStore`] backed by `chunks` and `vault`.
    pub fn new(chunks: &'a FsChunkStore, vault: &'a EncryptedRedbStorage) -> Self {
        Self { chunks, vault }
    }

    /// Borrow the underlying [`FsChunkStore`].
    pub fn chunks(&self) -> &'a FsChunkStore {
        self.chunks
    }

    /// Borrow the underlying [`EncryptedRedbStorage`].
    pub fn vault(&self) -> &'a EncryptedRedbStorage {
        self.vault
    }

    /// Persist an encrypted pull checkpoint in the vault in its own transaction.
    pub fn save_checkpoint(&self, blob_hash: &[u8; 32], bytes: Vec<u8>) -> Result<(), BlobError> {
        let tx = self.vault.begin_tx()?;
        self.vault.put_checkpoint(blob_hash, bytes)?;
        tx.commit()?;
        Ok(())
    }

    /// Load and decrypt a pull checkpoint from the vault, if present.
    pub fn load_checkpoint(&self, blob_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, BlobError> {
        Ok(self.vault.get_checkpoint(blob_hash)?)
    }

    /// Delete a pull checkpoint from the vault in its own transaction.
    pub fn delete_checkpoint(&self, blob_hash: &[u8; 32]) -> Result<(), BlobError> {
        let tx = self.vault.begin_tx()?;
        self.vault.delete_checkpoint(blob_hash)?;
        tx.commit()?;
        Ok(())
    }
}

impl ChunkStore for VaultChunkStore<'_> {
    fn write_verified_chunk(
        &self,
        blob_hash: &[u8; 32],
        chunk_index: u64,
        ct_chunk: Vec<u8>,
    ) -> Result<(), BlobError> {
        let _evicted = self.chunks.write_verified_chunk_with_eviction_hook(
            blob_hash,
            chunk_index,
            &ct_chunk,
            |victims| {
                for victim in victims {
                    self.vault.delete_blob_metadata_committed(victim)?;
                }
                Ok(())
            },
        )?;
        Ok(())
    }

    fn read_chunk(
        &self,
        blob_hash: &[u8; 32],
        chunk_index: u64,
    ) -> Result<Option<Vec<u8>>, BlobError> {
        Ok(self.chunks.read_chunk(blob_hash, chunk_index)?)
    }

    fn write_bao_parent(
        &self,
        blob_hash: &[u8; 32],
        node: u64,
        pair: BaoHashPair,
    ) -> Result<(), BlobError> {
        let tx = self.vault.begin_tx()?;
        self.vault.put_bao_parent(blob_hash, node, pair)?;
        tx.commit()?;
        Ok(())
    }

    fn write_bao_parents(
        &self,
        blob_hash: &[u8; 32],
        parents: &[(u64, BaoHashPair)],
    ) -> Result<(), BlobError> {
        if parents.is_empty() {
            return Ok(());
        }
        let tx = self.vault.begin_tx()?;
        self.vault.put_bao_parents(blob_hash, parents)?;
        tx.commit()?;
        Ok(())
    }

    fn read_bao_parent(
        &self,
        blob_hash: &[u8; 32],
        node: u64,
    ) -> Result<Option<BaoHashPair>, BlobError> {
        Ok(self.vault.get_bao_parent(blob_hash, node)?)
    }

    fn delete_blob(&self, blob_hash: &[u8; 32]) -> Result<(), BlobError> {
        self.vault.delete_blob_metadata_committed(blob_hash)?;
        self.chunks.delete_blob(blob_hash)?;
        Ok(())
    }
}

struct ChunkStoreOutboardReader<'a, S: ChunkStore> {
    pointer: &'a BlobPointer,
    store: &'a S,
    missing_parent: std::cell::Cell<bool>,
}

impl<S: ChunkStore> ReadAt for ChunkStoreOutboardReader<'_, S> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.pointer.ciphertext_bytes || buf.is_empty() {
            return Ok(0);
        }
        let chunk_idx = offset / (CIPHERTEXT_CHUNK_BYTES as u64);
        let in_chunk = (offset % (CIPHERTEXT_CHUNK_BYTES as u64)) as usize;
        let chunk = self
            .store
            .read_chunk(&self.pointer.blob_hash, chunk_idx)
            .map_err(|e| io::Error::other(e.to_string()))?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing chunk"))?;
        if in_chunk >= chunk.len() {
            return Ok(0);
        }
        let n = buf.len().min(chunk.len() - in_chunk);
        buf[..n].copy_from_slice(&chunk[in_chunk..in_chunk + n]);
        Ok(n)
    }
}

impl<S: ChunkStore> Outboard for ChunkStoreOutboardReader<'_, S> {
    fn root(&self) -> bao_tree::blake3::Hash {
        bao_tree::blake3::Hash::from_bytes(self.pointer.blob_hash)
    }

    fn tree(&self) -> BaoTree {
        BaoTree::new(self.pointer.ciphertext_bytes, BAO_BLOCK_SIZE)
    }

    fn load(
        &self,
        node: TreeNode,
    ) -> io::Result<Option<(bao_tree::blake3::Hash, bao_tree::blake3::Hash)>> {
        if self.tree().pre_order_offset(node).is_none() {
            return Ok(None);
        }
        let Some((left, right)) = self
            .store
            .read_bao_parent(&self.pointer.blob_hash, node.mid().0 - 1)
            .map_err(|e| io::Error::other(e.to_string()))?
        else {
            self.missing_parent.set(true);
            // Return zero hashes so Bao validation fails closed if a parent is missing.
            return Ok(Some((
                bao_tree::blake3::Hash::from_bytes([0u8; 32]),
                bao_tree::blake3::Hash::from_bytes([0u8; 32]),
            )));
        };
        Ok(Some((
            bao_tree::blake3::Hash::from_bytes(left),
            bao_tree::blake3::Hash::from_bytes(right),
        )))
    }
}

/// Checkpoint omits `blob_key` so resume must be bound to an independently trusted [`BlobPointer`].
#[derive(Serialize, Deserialize)]
struct CheckpointWire {
    domain: String,
    #[serde(with = "serde_bytes")]
    blob_hash: [u8; 32],
    plaintext_bytes: u64,
    ciphertext_bytes: u64,
    #[serde(with = "serde_bytes")]
    received_bitmap: Vec<u8>,
}

struct PullSlotGuard {
    blob_hash: [u8; 32],
    active: Arc<Mutex<BTreeSet<[u8; 32]>>>,
}

impl Drop for PullSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active.lock() {
            guard.remove(&self.blob_hash);
        }
    }
}

/// Transport-agnostic resumable puller for a single [`BlobPointer`].
pub struct BlobPuller {
    pointer: BlobPointer,
    total_chunks: u64,
    received_bitmap: Vec<u8>,
    received_count: u64,
    finished: bool,
    _slot_guard: Option<PullSlotGuard>,
}

impl BlobPuller {
    /// Start a fresh pull for `pointer`.
    pub fn start(pointer: BlobPointer) -> Result<Self, BlobError> {
        let total = pointer.validate()?;
        let bitmap_len = (total as usize).div_ceil(8);
        Ok(Self {
            pointer,
            total_chunks: total,
            received_bitmap: vec![0u8; bitmap_len],
            received_count: 0,
            finished: false,
            _slot_guard: None,
        })
    }

    /// Borrow the [`BlobPointer`] associated with this pull.
    pub fn pointer(&self) -> &BlobPointer {
        &self.pointer
    }

    /// Return the total number of chunks expected for this blob.
    pub fn total_chunks(&self) -> u64 {
        self.total_chunks
    }

    /// Return the number of verified chunks currently present.
    pub fn received_count(&self) -> u64 {
        self.received_count
    }

    /// Return `true` when all chunks have been verified and stored.
    pub fn is_complete(&self) -> bool {
        self.received_count == self.total_chunks
    }

    fn is_chunk_received(&self, idx: u64) -> bool {
        let byte_idx = (idx / 8) as usize;
        let bit = (idx % 8) as u8;
        (self.received_bitmap[byte_idx] >> bit) & 1 == 1
    }

    fn set_chunk_received(&mut self, idx: u64) {
        if !self.is_chunk_received(idx) {
            let byte_idx = (idx / 8) as usize;
            let bit = (idx % 8) as u8;
            self.received_bitmap[byte_idx] |= 1 << bit;
            self.received_count += 1;
        }
    }

    fn clear_chunk_received(&mut self, idx: u64) {
        let byte_idx = (idx / 8) as usize;
        let bit = (idx % 8) as u8;
        self.received_bitmap[byte_idx] &= !(1 << bit);
    }

    /// Return missing contiguous `(chunk_start, chunk_count)` ranges up to `max_batch` ranges,
    /// each capped at `min(max_chunks_per_range, MAX_RANGE_CHUNKS)` chunks.
    pub fn next_requests(&self, max_batch: usize, max_chunks_per_range: u64) -> Vec<(u64, u64)> {
        if self.finished || max_batch == 0 || max_chunks_per_range == 0 {
            return Vec::new();
        }
        let cap = max_chunks_per_range.min(MAX_RANGE_CHUNKS);
        let mut out = Vec::new();
        let mut idx = 0u64;
        while idx < self.total_chunks && out.len() < max_batch {
            if self.is_chunk_received(idx) {
                idx += 1;
                continue;
            }
            let start = idx;
            let mut count = 0u64;
            while idx < self.total_chunks && !self.is_chunk_received(idx) && count < cap {
                idx += 1;
                count += 1;
            }
            out.push((start, count));
        }
        out
    }

    /// Verify Bao range and AEAD tags for every chunk before writing chunks and Bao parents to `store`.
    pub fn ingest_range<S: ChunkStore>(
        &mut self,
        chunk_start: u64,
        chunk_count: u64,
        bao_range_bytes: &[u8],
        store: &S,
    ) -> Result<(), BlobError> {
        if self.finished {
            return Err(BlobError::AlreadyFinished);
        }
        let (ct_chunks, bao_parents) = verify_bao_range_with_parents(
            &self.pointer.blob_hash,
            self.pointer.ciphertext_bytes,
            self.pointer.plaintext_bytes,
            chunk_start,
            chunk_count,
            bao_range_bytes,
        )?;

        let cipher = ChaCha20Poly1305::new((&self.pointer.blob_key.0).into());
        for (offset, ct_chunk) in ct_chunks.iter().enumerate() {
            let chunk_index = chunk_start + offset as u64;
            let is_final = chunk_index + 1 == self.total_chunks;
            let nonce_bytes = chunk_nonce(chunk_index);
            let aad = chunk_aad(chunk_index, is_final, self.pointer.plaintext_bytes);
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: ct_chunk,
                        aad: &aad,
                    },
                )
                .map_err(|_| BlobError::Aead(chunk_index))?;
        }

        for (offset, ct_chunk) in ct_chunks.into_iter().enumerate() {
            let chunk_index = chunk_start + offset as u64;
            store.write_verified_chunk(&self.pointer.blob_hash, chunk_index, ct_chunk)?;
            self.set_chunk_received(chunk_index);
        }
        store.write_bao_parents(&self.pointer.blob_hash, &bao_parents)?;

        Ok(())
    }

    /// Serialize progress to canonical CBOR (`<= MAX_CHECKPOINT_BYTES`) without `blob_key`.
    pub fn save_progress(&self) -> Result<Vec<u8>, BlobError> {
        if self.finished {
            return Err(BlobError::AlreadyFinished);
        }
        let wire = CheckpointWire {
            domain: DOMAIN_CHECKPOINT.to_string(),
            blob_hash: self.pointer.blob_hash,
            plaintext_bytes: self.pointer.plaintext_bytes,
            ciphertext_bytes: self.pointer.ciphertext_bytes,
            received_bitmap: self.received_bitmap.clone(),
        };
        let bytes = to_det_vec(&wire)?;
        if bytes.len() > MAX_CHECKPOINT_BYTES {
            return Err(BlobError::InvalidCheckpoint(format!(
                "checkpoint exceeds {MAX_CHECKPOINT_BYTES} bytes: {}",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    /// Restore from canonical CBOR checkpoint bound to an independently trusted `expected_pointer`,
    /// re-verifying every present marked chunk in `ChunkStore` against both `blob_hash` (Bao) and AEAD.
    ///
    /// If a marked chunk's file is missing from `store` (e.g. after a crash between store updates),
    /// its bitmap bit is cleared so it will be re-fetched cleanly instead of failing.
    pub fn resume_from_progress<S: ChunkStore>(
        expected_pointer: &BlobPointer,
        checkpoint_bytes: &[u8],
        store: &S,
    ) -> Result<Self, BlobError> {
        let total = expected_pointer.validate()?;
        let wire: CheckpointWire = from_det_slice(checkpoint_bytes, MAX_CHECKPOINT_BYTES)?;
        if wire.domain != DOMAIN_CHECKPOINT {
            return Err(BlobError::InvalidCheckpoint("wrong domain".to_string()));
        }
        if wire.blob_hash != expected_pointer.blob_hash
            || wire.plaintext_bytes != expected_pointer.plaintext_bytes
            || wire.ciphertext_bytes != expected_pointer.ciphertext_bytes
        {
            return Err(BlobError::InvalidCheckpoint(
                "checkpoint does not match expected BlobPointer".to_string(),
            ));
        }

        let expected_bitmap_len = (total as usize).div_ceil(8);
        if wire.received_bitmap.len() != expected_bitmap_len {
            return Err(BlobError::InvalidCheckpoint(
                "bitmap length mismatch".to_string(),
            ));
        }
        let unused_bits = (expected_bitmap_len * 8) - (total as usize);
        if unused_bits > 0 {
            let last_byte = wire.received_bitmap[expected_bitmap_len - 1];
            let used_bits = 8 - unused_bits;
            if (last_byte >> used_bits) != 0 {
                return Err(BlobError::InvalidCheckpoint(
                    "non-zero trailing bitmap bits".to_string(),
                ));
            }
        }

        let mut puller = Self {
            pointer: expected_pointer.clone(),
            total_chunks: total,
            received_bitmap: wire.received_bitmap,
            received_count: 0,
            finished: false,
            _slot_guard: None,
        };

        let outboard_reader = ChunkStoreOutboardReader {
            pointer: expected_pointer,
            store,
            missing_parent: std::cell::Cell::new(false),
        };
        let cipher = ChaCha20Poly1305::new((&puller.pointer.blob_key.0).into());
        for idx in 0..total {
            if puller.is_chunk_received(idx) {
                let Some(ct_chunk) = store.read_chunk(&puller.pointer.blob_hash, idx)? else {
                    puller.clear_chunk_received(idx);
                    continue;
                };
                let expected_len =
                    expected_chunk_ciphertext_len(puller.pointer.plaintext_bytes, idx)?;
                if ct_chunk.len() != expected_len {
                    return Err(BlobError::InvalidCheckpoint(format!(
                        "chunk {idx} length mismatch"
                    )));
                }
                // 1. Re-verify stored chunk against blob_hash via Bao outboard.
                outboard_reader.missing_parent.set(false);
                let ranges = bao_chunk_ranges(idx, 1);
                if let Err(e) =
                    encode_ranges_validated(&outboard_reader, &outboard_reader, &ranges, io::sink())
                {
                    if outboard_reader.missing_parent.get() {
                        puller.clear_chunk_received(idx);
                        continue;
                    }
                    return Err(BlobError::BaoVerify(format!("resume chunk {idx}: {e}")));
                }

                // 2. Re-verify AEAD tag under expected_pointer.blob_key.
                let is_final = idx + 1 == total;
                let nonce_bytes = chunk_nonce(idx);
                let aad = chunk_aad(idx, is_final, puller.pointer.plaintext_bytes);
                cipher
                    .decrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: &ct_chunk,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| BlobError::Aead(idx))?;
                puller.received_count += 1;
            }
        }

        Ok(puller)
    }

    /// Stream verified, decrypted plaintext into `writer`, then zeroize `blob_key`.
    pub fn finish<S: ChunkStore, W: Write>(
        &mut self,
        store: &S,
        writer: &mut W,
    ) -> Result<(), BlobError> {
        if self.finished {
            return Err(BlobError::AlreadyFinished);
        }
        if !self.is_complete() {
            return Err(BlobError::Incomplete {
                received: self.received_count,
                total: self.total_chunks,
            });
        }

        // Streaming BLAKE3 pass over all chunks before emitting any plaintext.
        let mut hasher = blake3::Hasher::new();
        for idx in 0..self.total_chunks {
            let ct_chunk = store
                .read_chunk(&self.pointer.blob_hash, idx)?
                .ok_or(BlobError::MissingChunk(idx))?;
            hasher.update(&ct_chunk);
        }
        if hasher.finalize().as_bytes() != &self.pointer.blob_hash {
            return Err(BlobError::RootHashMismatch);
        }

        let cipher = ChaCha20Poly1305::new((&self.pointer.blob_key.0).into());
        for idx in 0..self.total_chunks {
            let ct_chunk = store
                .read_chunk(&self.pointer.blob_hash, idx)?
                .ok_or(BlobError::MissingChunk(idx))?;
            let is_final = idx + 1 == self.total_chunks;
            let nonce_bytes = chunk_nonce(idx);
            let aad = chunk_aad(idx, is_final, self.pointer.plaintext_bytes);
            let pt = cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ct_chunk,
                        aad: &aad,
                    },
                )
                .map_err(|_| BlobError::Aead(idx))?;
            writer.write_all(&pt)?;
        }
        writer.flush()?;

        self.pointer.zeroize_key();
        self.finished = true;
        self._slot_guard = None;
        Ok(())
    }
}

/// Per-handle manager enforcing [`MAX_CONCURRENT_PULLS`] (`8`) with RAII slot release and cancellation.
#[derive(Default)]
pub struct PullManager {
    active: Arc<Mutex<BTreeSet<[u8; 32]>>>,
}

impl PullManager {
    /// Return the number of currently active blob pulls.
    pub fn active_count(&self) -> usize {
        self.active.lock().map(|g| g.len()).unwrap_or(0)
    }

    fn acquire_slot(&self, blob_hash: [u8; 32]) -> Result<PullSlotGuard, BlobError> {
        let mut guard = self.active.lock().expect("pull manager lock");
        if guard.contains(&blob_hash) {
            return Err(BlobError::PullAlreadyActive);
        }
        if guard.len() >= MAX_CONCURRENT_PULLS {
            return Err(BlobError::TooManyConcurrentPulls);
        }
        guard.insert(blob_hash);
        Ok(PullSlotGuard {
            blob_hash,
            active: Arc::clone(&self.active),
        })
    }

    /// Acquire a pull slot and start a fresh [`BlobPuller`] for `pointer`.
    pub fn start_pull(&mut self, pointer: BlobPointer) -> Result<BlobPuller, BlobError> {
        let _ = pointer.validate()?;
        let slot = self.acquire_slot(pointer.blob_hash)?;
        let mut puller = BlobPuller::start(pointer)?;
        puller._slot_guard = Some(slot);
        Ok(puller)
    }

    /// Acquire a pull slot and resume a [`BlobPuller`] from `checkpoint_bytes` against `store`.
    pub fn resume_pull<S: ChunkStore>(
        &mut self,
        expected_pointer: &BlobPointer,
        checkpoint_bytes: &[u8],
        store: &S,
    ) -> Result<BlobPuller, BlobError> {
        let _ = expected_pointer.validate()?;
        // Check capacity and duplicate slot BEFORE re-verifying stored chunks.
        let slot = self.acquire_slot(expected_pointer.blob_hash)?;
        let mut puller =
            BlobPuller::resume_from_progress(expected_pointer, checkpoint_bytes, store)?;
        puller._slot_guard = Some(slot);
        Ok(puller)
    }

    /// Cancel an active pull, zeroizing its key, releasing its slot, and deleting stored chunks.
    pub fn cancel_pull<S: ChunkStore>(
        &mut self,
        mut puller: BlobPuller,
        store: &S,
    ) -> Result<(), BlobError> {
        let blob_hash = puller.pointer.blob_hash;
        puller.pointer.zeroize_key();
        puller.finished = true;
        puller._slot_guard = None;
        store.delete_blob(&blob_hash)
    }

    /// Finish an active pull, streaming verified plaintext into `writer`.
    pub fn finish_pull<S: ChunkStore, W: Write>(
        &mut self,
        puller: &mut BlobPuller,
        store: &S,
        writer: &mut W,
    ) -> Result<(), BlobError> {
        puller.finish(store, writer)
    }
}
