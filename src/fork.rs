//! Frontier head comparison, deterministic commit selection, and bounded snapshot ring buffer.

use crate::handle::{HandleError, WireFrame};
use crate::limits::MAX_FORK_SNAPSHOTS;
use crate::storage::EncryptedRedbStorage;
use openmls::prelude::{
    MlsMessageIn, ProtocolMessage,
    tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize},
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeroize::Zeroize;

/// Result of comparing local and remote causal frontier heads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForkComparison {
    /// Local and remote frontiers match exactly.
    Identical,
    /// Local and remote frontiers have diverged.
    Divergent {
        /// Canonical sorted local heads.
        local_heads: Vec<[u8; 32]>,
        /// Canonical sorted remote heads.
        remote_heads: Vec<[u8; 32]>,
    },
}

/// Compare two frontier head slices deterministically as sets.
pub fn compare_frontier_heads(
    local_heads: &[[u8; 32]],
    remote_heads: &[[u8; 32]],
) -> ForkComparison {
    let local_set: BTreeSet<[u8; 32]> = local_heads.iter().copied().collect();
    let remote_set: BTreeSet<[u8; 32]> = remote_heads.iter().copied().collect();
    if local_set == remote_set {
        ForkComparison::Identical
    } else {
        ForkComparison::Divergent {
            local_heads: local_set.into_iter().collect(),
            remote_heads: remote_set.into_iter().collect(),
        }
    }
}

/// Winner selected by [`select_winning_commit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitChoice {
    /// The first candidate commit wins.
    First,
    /// The second candidate commit wins.
    Second,
}

/// Extract `(confirmation_tag_bytes, sha256(wire_frame_bytes))` for deterministic fork choice.
///
/// Lexicographically smallest `confirmation_tag` wins, tie-broken by `SHA-256(wire_frame_bytes)`.
pub fn commit_sort_key(wire_frame_bytes: &[u8]) -> Result<(Vec<u8>, [u8; 32]), HandleError> {
    let wire = WireFrame::decode_bounded(wire_frame_bytes)?;
    let mls_bytes = match wire {
        WireFrame::Mls(b) => b,
        WireFrame::RevocationCommit { commit, .. } => commit,
    };
    let msg_in = MlsMessageIn::tls_deserialize_exact(&mls_bytes)
        .map_err(|e| HandleError::TlsCodec(e.to_string()))?;
    let proto = msg_in
        .try_into_protocol_message()
        .map_err(|e| HandleError::OpenMls(format!("try_into_protocol_message: {e:?}")))?;
    let tag_bytes = match proto {
        ProtocolMessage::PublicMessage(pm) => pm
            .confirmation_tag()
            .map(|t| t.tls_serialize_detached())
            .transpose()
            .map_err(|e| HandleError::TlsCodec(e.to_string()))?
            .unwrap_or_default(),
        ProtocolMessage::PrivateMessage(_) => Vec::new(),
    };
    let hash: [u8; 32] = Sha256::digest(wire_frame_bytes).into();
    Ok((tag_bytes, hash))
}

/// Deterministically select the winning Commit between two competing Commits at the same epoch.
pub fn select_winning_commit(a: &[u8], b: &[u8]) -> Result<CommitChoice, HandleError> {
    let ka = commit_sort_key(a)?;
    let kb = commit_sort_key(b)?;
    if ka <= kb {
        Ok(CommitChoice::First)
    } else {
        Ok(CommitChoice::Second)
    }
}

/// Group-scoped pre-commit snapshot of persisted MLS state for fast-path fork rollback.
///
/// Secret key material in `group_values` is zeroized on drop.
#[derive(Clone, Debug)]
pub struct EpochRollbackSnapshot {
    /// Group identifier.
    pub group_id: Vec<u8>,
    /// Epoch number captured before the commit was merged.
    pub epoch: u64,
    group_values: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Drop for EpochRollbackSnapshot {
    fn drop(&mut self) {
        for v in self.group_values.values_mut() {
            v.zeroize();
        }
    }
}

impl EpochRollbackSnapshot {
    /// Capture all persisted MLS key-value entries for `group_id` at `epoch`.
    pub fn capture(
        storage: &EncryptedRedbStorage,
        group_id: &[u8],
        epoch: u64,
    ) -> Result<Self, HandleError> {
        let group_values = storage.snapshot_group_mls_state(group_id)?;
        Ok(Self {
            group_id: group_id.to_vec(),
            epoch,
            group_values,
        })
    }

    /// Restore the captured MLS key-value entries for `self.group_id` inside an active transaction.
    pub fn restore_into(&self, storage: &EncryptedRedbStorage) -> Result<(), HandleError> {
        storage.restore_group_mls_state(&self.group_id, &self.group_values)?;
        Ok(())
    }
}

/// Bounded ring buffer of epoch snapshots for fork recovery.
#[derive(Clone, Debug)]
pub struct ForkSnapshotRing<T> {
    capacity: usize,
    entries: VecDeque<(u64, T)>,
}

impl<T> Default for ForkSnapshotRing<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> ForkSnapshotRing<T> {
    /// Create a [`ForkSnapshotRing`] with capacity [`MAX_FORK_SNAPSHOTS`].
    pub fn new() -> Self {
        Self::with_capacity(MAX_FORK_SNAPSHOTS)
    }

    /// Create a [`ForkSnapshotRing`] with an explicit bounded capacity (1..=[`MAX_FORK_SNAPSHOTS`]).
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.clamp(1, MAX_FORK_SNAPSHOTS),
            entries: VecDeque::with_capacity(capacity.clamp(1, MAX_FORK_SNAPSHOTS)),
        }
    }

    /// Push a snapshot for `epoch`, evicting the oldest entry if full.
    pub fn push(&mut self, epoch: u64, state: T) {
        if let Some(existing) = self.entries.iter_mut().find(|(e, _)| *e == epoch) {
            existing.1 = state;
            return;
        }
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back((epoch, state));
    }

    /// Return the most recent `(epoch, &T)` snapshot, if any.
    pub fn latest(&self) -> Option<(u64, &T)> {
        self.entries.back().map(|(e, s)| (*e, s))
    }

    /// Look up a snapshot by `epoch`.
    pub fn get(&self, epoch: u64) -> Option<&T> {
        self.entries
            .iter()
            .find_map(|(e, s)| if *e == epoch { Some(s) } else { None })
    }

    /// Remove and return the snapshot for `epoch`, if present.
    pub fn remove(&mut self, epoch: u64) -> Option<T> {
        let idx = self.entries.iter().position(|(e, _)| *e == epoch)?;
        self.entries.remove(idx).map(|(_, s)| s)
    }

    /// Alias for [`ForkSnapshotRing::remove`] when rolling back to a retained snapshot.
    pub fn take(&mut self, epoch: u64) -> Option<T> {
        self.remove(epoch)
    }

    /// Iterate over retained `(epoch, &T)` snapshots from oldest to newest.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &T)> {
        self.entries.iter().map(|(e, s)| (*e, s))
    }

    /// Return the number of retained snapshots.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` when no snapshots are retained.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
