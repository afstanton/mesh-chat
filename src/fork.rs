//! Frontier head comparison and bounded snapshot ring buffer.

use crate::limits::MAX_FORK_SNAPSHOTS;
use std::collections::{BTreeSet, VecDeque};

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
