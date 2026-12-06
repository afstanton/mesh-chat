//! Unified causal DAG history with live-verified and backfilled provenance.

use crate::envelope::{Channel, Envelope, EnvelopeError, SyncControl};
use crate::limits::{
    MAX_CIPHERTEXT_CACHE_ENTRIES, MAX_HISTORY_RECORDS, MAX_PENDING_BYTES_PER_GROUP,
    MAX_PENDING_PER_GROUP, MAX_PENDING_PER_SENDER, MAX_REPLAY_BATCH_RECORDS,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use thiserror::Error;

/// Provenance of a record stored in [`CausalHistory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordProvenance {
    /// Received and authenticated inside an active MLS epoch.
    LiveMlsVerified,
    /// Imported via historical backfill without live MLS ciphertext verification.
    BackfilledUnverified,
}

/// Wrapper certifying that an [`Envelope`] was authenticated by the caller's MLS layer.
///
/// The MLS layer must verify that `author_persona` and `author_device_leaf_pk` match the
/// authenticated MLS leaf credential before constructing [`VerifiedLiveEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedLiveEnvelope(Envelope);

impl VerifiedLiveEnvelope {
    /// Construct a [`VerifiedLiveEnvelope`] after MLS ciphertext and sender-credential verification.
    pub fn from_authenticated_mls(envelope: Envelope) -> Self {
        Self(envelope)
    }

    /// Borrow the underlying [`Envelope`].
    pub fn envelope(&self) -> &Envelope {
        &self.0
    }

    /// Unwrap into the underlying [`Envelope`].
    pub fn into_inner(self) -> Envelope {
        self.0
    }
}

/// Envelope paired with its [`RecordProvenance`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEnvelope {
    /// Validated causal envelope.
    pub envelope: Envelope,
    /// Provenance tag distinguishing live vs. backfilled records.
    pub provenance: RecordProvenance,
}

/// Serializable snapshot of a [`CausalHistory`] for atomic vault persistence.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedCausalHistory {
    /// Confirmed pre-join or pruned parent IDs.
    pub pruned_parents: Vec<[u8; 32]>,
    /// Delivered envelopes in deterministic causal release order.
    pub released: Vec<(Envelope, RecordProvenance)>,
    /// Unattached pending envelopes awaiting missing parents.
    pub pending: Vec<(Envelope, RecordProvenance)>,
}

/// Summary of a [`CausalHistory::import_backfilled`] operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryBackfillSummary {
    /// Newly accepted backfilled records.
    pub accepted: usize,
    /// Records skipped because they were already present.
    pub deduplicated: usize,
    /// Late-arriving parent records that satisfied pruned or waiting links.
    pub attached_late_parents: usize,
}

/// Errors returned by [`CausalHistory`] operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DagError {
    /// Envelope validation or artifact signature verification failed.
    #[error("envelope validation failed: {0}")]
    Envelope(#[from] EnvelopeError),
    /// Envelope `group_id` does not match this history's `group_id`.
    #[error("envelope group_id does not match history group_id")]
    GroupMismatch,
    /// Control-plane envelopes cannot be stored in durable history.
    #[error("control envelopes cannot be stored in durable history")]
    ControlNotAllowed,
    /// Backfill batch exceeded [`MAX_REPLAY_BATCH_RECORDS`].
    #[error("backfill batch too large: {actual} > max {max}")]
    BatchTooLarge {
        /// Actual record count in batch.
        actual: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Per-sender pending buffer ceiling exceeded.
    #[error("pending buffer full for sender (limit {limit})")]
    SenderPendingFull {
        /// Configured ceiling.
        limit: usize,
    },
    /// Per-group pending buffer ceiling exceeded.
    #[error("pending buffer full for group (limit {limit})")]
    GroupPendingFull {
        /// Configured ceiling.
        limit: usize,
    },
    /// Per-group pending byte ceiling exceeded.
    #[error("pending byte buffer full for group (limit {limit})")]
    GroupPendingBytesFull {
        /// Configured byte ceiling.
        limit: usize,
    },
}

/// Unified causal DAG store for a single group.
#[derive(Clone, Debug)]
pub struct CausalHistory {
    group_id: Vec<u8>,
    pruned_parents: BTreeSet<[u8; 32]>,
    records: BTreeMap<[u8; 32], StoredEnvelope>,
    released: Vec<[u8; 32]>,
    released_set: BTreeSet<[u8; 32]>,
    pending: BTreeMap<[u8; 32], StoredEnvelope>,
    pending_order: VecDeque<[u8; 32]>,
    pending_bytes: usize,
    pending_by_sender: BTreeMap<[u8; 32], usize>,
    waiting_on: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    referenced_as_parent: BTreeSet<[u8; 32]>,
    heads: BTreeSet<[u8; 32]>,
}

impl CausalHistory {
    /// Create a new [`CausalHistory`] for `group_id` with an optional set of `pruned_parents`.
    pub fn new(group_id: Vec<u8>, pruned_parents: BTreeSet<[u8; 32]>) -> Self {
        Self {
            group_id,
            pruned_parents,
            records: BTreeMap::new(),
            released: Vec::new(),
            released_set: BTreeSet::new(),
            pending: BTreeMap::new(),
            pending_order: VecDeque::new(),
            pending_bytes: 0,
            pending_by_sender: BTreeMap::new(),
            waiting_on: BTreeMap::new(),
            referenced_as_parent: BTreeSet::new(),
            heads: BTreeSet::new(),
        }
    }

    /// Return this history's group identifier.
    pub fn group_id(&self) -> &[u8] {
        &self.group_id
    }

    /// Export a deterministic [`PersistedCausalHistory`] snapshot for vault storage.
    pub fn export_persisted(&self) -> PersistedCausalHistory {
        let released = self
            .released
            .iter()
            .filter_map(|id| {
                self.records
                    .get(id)
                    .map(|s| (s.envelope.clone(), s.provenance))
            })
            .collect();
        let pending = self
            .pending
            .values()
            .map(|s| (s.envelope.clone(), s.provenance))
            .collect();
        PersistedCausalHistory {
            pruned_parents: self.pruned_parents.iter().copied().collect(),
            released,
            pending,
        }
    }

    /// Restore a [`CausalHistory`] from a [`PersistedCausalHistory`] snapshot.
    pub fn from_persisted(
        group_id: Vec<u8>,
        state: PersistedCausalHistory,
    ) -> Result<Self, DagError> {
        let mut hist = Self::new(group_id, state.pruned_parents.into_iter().collect());
        for (env, provenance) in state.released {
            hist.validate_for_group(&env)?;
            let msg_id = env.msg_id;
            for parent in &env.parents {
                hist.heads.remove(parent);
                hist.referenced_as_parent.insert(*parent);
            }
            if !hist.referenced_as_parent.contains(&msg_id) {
                hist.heads.insert(msg_id);
            }
            hist.pruned_parents.remove(&msg_id);
            hist.released_set.insert(msg_id);
            hist.released.push(msg_id);
            hist.records.insert(
                msg_id,
                StoredEnvelope {
                    envelope: env,
                    provenance,
                },
            );
        }
        for (env, provenance) in state.pending {
            hist.validate_for_group(&env)?;
            hist.insert_pending_unchecked(StoredEnvelope {
                envelope: env,
                provenance,
            });
        }
        Ok(hist)
    }

    fn validate_for_group(&self, env: &Envelope) -> Result<(), DagError> {
        if matches!(env.channel, Channel::Control) {
            return Err(DagError::ControlNotAllowed);
        }
        if env.group_id != self.group_id {
            return Err(DagError::GroupMismatch);
        }
        env.validate()?;
        if matches!(env.channel, Channel::AppState(_)) {
            env.decode_app_artifact(&self.group_id)?;
        }
        Ok(())
    }

    fn parent_satisfied(&self, parent_id: &[u8; 32]) -> bool {
        self.released_set.contains(parent_id) || self.pruned_parents.contains(parent_id)
    }

    fn all_parents_satisfied(&self, env: &Envelope) -> bool {
        env.parents.iter().all(|p| self.parent_satisfied(p))
    }

    fn release_ready_from(&mut self, seed_ids: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
        let mut queue: BTreeSet<[u8; 32]> = seed_ids.into_iter().collect();
        let mut newly_released = Vec::new();

        while let Some(msg_id) = queue.pop_first() {
            if self.released_set.contains(&msg_id) {
                continue;
            }
            let Some(stored) = self.pending.get(&msg_id) else {
                continue;
            };
            if !self.all_parents_satisfied(&stored.envelope) {
                continue;
            }

            let stored = self.pending.remove(&msg_id).expect("checked above");
            self.pending_order.retain(|id| *id != msg_id);
            self.pending_bytes = self
                .pending_bytes
                .saturating_sub(stored.envelope.body.len());
            let sender = stored.envelope.author_persona;
            if let Some(count) = self.pending_by_sender.get_mut(&sender) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.pending_by_sender.remove(&sender);
                }
            }

            for parent in &stored.envelope.parents {
                self.heads.remove(parent);
                self.referenced_as_parent.insert(*parent);
            }
            if !self.referenced_as_parent.contains(&msg_id) {
                self.heads.insert(msg_id);
            }
            self.pruned_parents.remove(&msg_id);
            self.released_set.insert(msg_id);
            self.released.push(msg_id);
            self.records.insert(msg_id, stored);
            newly_released.push(msg_id);

            if let Some(children) = self.waiting_on.remove(&msg_id) {
                queue.extend(children);
            }
        }

        newly_released
    }

    fn insert_pending_unchecked(&mut self, stored: StoredEnvelope) {
        let msg_id = stored.envelope.msg_id;
        let sender = stored.envelope.author_persona;
        self.pending_bytes += stored.envelope.body.len();
        for &parent in &stored.envelope.parents {
            if !self.parent_satisfied(&parent) {
                self.waiting_on.entry(parent).or_default().insert(msg_id);
            }
        }
        *self.pending_by_sender.entry(sender).or_insert(0) += 1;
        self.pending_order.push_back(msg_id);
        self.pending.insert(msg_id, stored);
    }

    fn remove_pending_entry(&mut self, msg_id: &[u8; 32]) -> bool {
        let Some(stored) = self.pending.remove(msg_id) else {
            return false;
        };
        self.pending_order.retain(|id| id != msg_id);
        self.pending_bytes = self
            .pending_bytes
            .saturating_sub(stored.envelope.body.len());
        let sender = stored.envelope.author_persona;
        if let Some(count) = self.pending_by_sender.get_mut(&sender) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.pending_by_sender.remove(&sender);
            }
        }
        for parent in &stored.envelope.parents {
            if let Some(waiters) = self.waiting_on.get_mut(parent) {
                waiters.remove(msg_id);
                if waiters.is_empty() {
                    self.waiting_on.remove(parent);
                }
            }
        }
        true
    }

    /// Evict all pending entries whose epoch is strictly less than `min_epoch`.
    pub fn evict_older_than_epoch(&mut self, min_epoch: u64) -> usize {
        let stale: Vec<[u8; 32]> = self
            .pending
            .iter()
            .filter(|(_, s)| s.envelope.epoch < min_epoch)
            .map(|(id, _)| *id)
            .collect();
        let count = stale.len();
        for id in stale {
            self.remove_pending_entry(&id);
        }
        count
    }

    /// Evict the oldest pending entry authored by `sender`, returning `true` if one was removed.
    pub fn evict_oldest_for_sender(&mut self, sender: &[u8; 32]) -> bool {
        let target = self
            .pending_order
            .iter()
            .find(|id| {
                self.pending
                    .get(*id)
                    .is_some_and(|s| &s.envelope.author_persona == sender)
            })
            .copied();
        if let Some(id) = target {
            self.remove_pending_entry(&id)
        } else {
            false
        }
    }

    /// Evict the oldest pending entry from the sender holding the most pending slots.
    pub fn evict_oldest_from_heaviest_sender(&mut self) -> bool {
        let Some((&heaviest, _)) = self
            .pending_by_sender
            .iter()
            .max_by(|(k1, c1), (k2, c2)| c1.cmp(c2).then_with(|| k1.cmp(k2)))
        else {
            return false;
        };
        self.evict_oldest_for_sender(&heaviest)
    }

    /// Validate and insert a live MLS-verified [`VerifiedLiveEnvelope`], returning newly released IDs.
    ///
    /// If the same `msg_id` was previously imported as [`RecordProvenance::BackfilledUnverified`],
    /// its provenance is upgraded to [`RecordProvenance::LiveMlsVerified`] without emitting a
    /// duplicate release ID.
    pub fn insert_live(
        &mut self,
        verified: VerifiedLiveEnvelope,
    ) -> Result<Vec<[u8; 32]>, DagError> {
        let env = verified.into_inner();
        self.validate_for_group(&env)?;

        if let Some(stored) = self.records.get_mut(&env.msg_id) {
            stored.provenance = RecordProvenance::LiveMlsVerified;
            return Ok(Vec::new());
        }
        if let Some(stored) = self.pending.get_mut(&env.msg_id) {
            stored.provenance = RecordProvenance::LiveMlsVerified;
            return Ok(Vec::new());
        }

        if !self.all_parents_satisfied(&env) {
            if self.pending.len() >= MAX_PENDING_PER_GROUP {
                return Err(DagError::GroupPendingFull {
                    limit: MAX_PENDING_PER_GROUP,
                });
            }
            if self.pending_bytes + env.body.len() > MAX_PENDING_BYTES_PER_GROUP {
                return Err(DagError::GroupPendingBytesFull {
                    limit: MAX_PENDING_BYTES_PER_GROUP,
                });
            }
            let sender_count = self
                .pending_by_sender
                .get(&env.author_persona)
                .copied()
                .unwrap_or(0);
            if sender_count >= MAX_PENDING_PER_SENDER {
                return Err(DagError::SenderPendingFull {
                    limit: MAX_PENDING_PER_SENDER,
                });
            }
        }

        let msg_id = env.msg_id;
        self.insert_pending_unchecked(StoredEnvelope {
            envelope: env,
            provenance: RecordProvenance::LiveMlsVerified,
        });
        Ok(self.release_ready_from(vec![msg_id]))
    }

    /// Validate and import a bounded batch of backfilled historical envelopes atomically.
    ///
    /// Existing [`RecordProvenance::LiveMlsVerified`] records are never overwritten.
    pub fn import_backfilled(
        &mut self,
        records: Vec<Envelope>,
    ) -> Result<HistoryBackfillSummary, DagError> {
        self.import_backfilled_with_limit(records, MAX_REPLAY_BATCH_RECORDS)
    }

    /// Validate and import a verified historical backfill page up to [`MAX_HISTORY_RECORDS`].
    ///
    /// Existing [`RecordProvenance::LiveMlsVerified`] records are never overwritten.
    pub fn import_history_page(
        &mut self,
        records: Vec<Envelope>,
    ) -> Result<HistoryBackfillSummary, DagError> {
        self.import_backfilled_with_limit(records, MAX_HISTORY_RECORDS)
    }

    fn import_backfilled_with_limit(
        &mut self,
        records: Vec<Envelope>,
        max_records: usize,
    ) -> Result<HistoryBackfillSummary, DagError> {
        if records.len() > max_records {
            return Err(DagError::BatchTooLarge {
                actual: records.len(),
                max: max_records,
            });
        }

        for env in &records {
            self.validate_for_group(env)?;
        }

        let mut summary = HistoryBackfillSummary::default();
        let mut seen_in_batch = BTreeSet::new();
        let mut accepted = Vec::new();
        for env in records {
            if self.records.contains_key(&env.msg_id)
                || self.pending.contains_key(&env.msg_id)
                || !seen_in_batch.insert(env.msg_id)
            {
                summary.deduplicated += 1;
                continue;
            }
            accepted.push(env);
        }

        // Pre-flight capacity check before mutating any state.
        let mut sim_released = BTreeSet::new();
        let mut sim_pending: Vec<&Envelope> = accepted.iter().collect();
        loop {
            let mut progressed = false;
            let mut next_pending = Vec::new();
            for env in sim_pending {
                if env
                    .parents
                    .iter()
                    .all(|p| self.parent_satisfied(p) || sim_released.contains(p))
                {
                    sim_released.insert(env.msg_id);
                    progressed = true;
                } else {
                    next_pending.push(env);
                }
            }
            sim_pending = next_pending;
            if !progressed {
                break;
            }
        }

        if self.pending.len() + sim_pending.len() > MAX_PENDING_PER_GROUP {
            return Err(DagError::GroupPendingFull {
                limit: MAX_PENDING_PER_GROUP,
            });
        }
        let added_pending_bytes: usize = sim_pending.iter().map(|e| e.body.len()).sum();
        if self.pending_bytes + added_pending_bytes > MAX_PENDING_BYTES_PER_GROUP {
            return Err(DagError::GroupPendingBytesFull {
                limit: MAX_PENDING_BYTES_PER_GROUP,
            });
        }
        let mut added_by_sender: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        for env in &sim_pending {
            let added = added_by_sender.entry(env.author_persona).or_insert(0);
            *added += 1;
            let existing = self
                .pending_by_sender
                .get(&env.author_persona)
                .copied()
                .unwrap_or(0);
            if existing + *added > MAX_PENDING_PER_SENDER {
                return Err(DagError::SenderPendingFull {
                    limit: MAX_PENDING_PER_SENDER,
                });
            }
        }

        let pre_existing_pruned = self.pruned_parents.clone();
        let mut seed_ids = Vec::with_capacity(accepted.len());
        for env in accepted {
            let msg_id = env.msg_id;
            if pre_existing_pruned.contains(&msg_id) || self.waiting_on.contains_key(&msg_id) {
                summary.attached_late_parents += 1;
            }
            self.insert_pending_unchecked(StoredEnvelope {
                envelope: env,
                provenance: RecordProvenance::BackfilledUnverified,
            });
            seed_ids.push(msg_id);
            summary.accepted += 1;
        }

        self.release_ready_from(seed_ids);
        Ok(summary)
    }

    /// Return the current causal frontier heads in canonical sorted order.
    pub fn frontier(&self) -> Vec<[u8; 32]> {
        self.heads.iter().copied().collect()
    }

    /// Return all unsatisfied parent IDs currently awaited by pending records.
    pub fn missing_parents(&self) -> Vec<[u8; 32]> {
        self.waiting_on
            .keys()
            .copied()
            .filter(|id| !self.parent_satisfied(id))
            .collect()
    }

    /// Look up a released or pending record by `msg_id`.
    pub fn get(&self, msg_id: &[u8; 32]) -> Option<&StoredEnvelope> {
        self.records
            .get(msg_id)
            .or_else(|| self.pending.get(msg_id))
    }

    /// Return released message IDs in deterministic causal release order.
    pub fn released_order(&self) -> &[[u8; 32]] {
        &self.released
    }

    /// Return pending `(Envelope, RecordProvenance)` pairs in deterministic message ID order.
    pub fn pending_entries(&self) -> Vec<(Envelope, RecordProvenance)> {
        self.pending
            .values()
            .map(|s| (s.envelope.clone(), s.provenance))
            .collect()
    }

    /// Return the number of unattached pending records.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Return the total payload bytes currently held in pending records.
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    /// Return `true` if `msg_id` has been causally released and delivered.
    pub fn contains_delivered(&self, msg_id: &[u8; 32]) -> bool {
        self.released_set.contains(msg_id)
    }

    /// Return the set of all delivered message IDs.
    pub fn delivered_ids(&self) -> BTreeSet<[u8; 32]> {
        self.released_set.clone()
    }

    /// Return the set of parent message IDs currently marked as pruned/pre-join.
    pub fn pruned_parents(&self) -> &BTreeSet<[u8; 32]> {
        &self.pruned_parents
    }

    /// Mark a confirmed pre-join `parent_id` as pruned and cascade any newly unblocked records.
    pub fn prune_pre_join_parent(&mut self, parent_id: [u8; 32]) -> Vec<Envelope> {
        if self.released_set.contains(&parent_id) {
            return Vec::new();
        }
        self.pruned_parents.insert(parent_id);
        let seed_ids: Vec<[u8; 32]> = self
            .waiting_on
            .remove(&parent_id)
            .map(|s| s.into_iter().collect())
            .unwrap_or_default();
        if seed_ids.is_empty() {
            return Vec::new();
        }
        let released = self.release_ready_from(seed_ids);
        released
            .into_iter()
            .filter_map(|id| self.records.get(&id).map(|s| s.envelope.clone()))
            .collect()
    }

    /// Build a bounded [`SyncControl::ReplayBatch`] for authorized historical backfill export.
    ///
    /// Checks `pre_join_frontier` before looking up stored records so pre-join plaintext is
    /// never returned. Ordinary peer sync should forward original MLS ciphertexts instead of
    /// calling this backfill exporter.
    pub fn build_replay_batch(
        &self,
        requested_ids: &[[u8; 32]],
        pre_join_frontier: &BTreeSet<[u8; 32]>,
    ) -> SyncControl {
        let mut records = Vec::new();
        let mut pre_join_ids = Vec::new();
        let mut unavailable_ids = Vec::new();

        for id in requested_ids {
            if pre_join_frontier.contains(id) {
                pre_join_ids.push(*id);
            } else if let Some(stored) = self.records.get(id) {
                if records.len() < MAX_REPLAY_BATCH_RECORDS {
                    records.push(stored.envelope.clone());
                } else {
                    unavailable_ids.push(*id);
                }
            } else if self.pruned_parents.contains(id) {
                pre_join_ids.push(*id);
            } else {
                unavailable_ids.push(*id);
            }
        }

        SyncControl::ReplayBatch {
            records,
            pre_join_ids,
            unavailable_ids,
        }
    }
}

/// Bounded FIFO cache of verbatim MLS ciphertext frames keyed by `msg_id`.
#[derive(Clone, Debug, Default)]
pub struct CiphertextCache {
    order: VecDeque<[u8; 32]>,
    entries: BTreeMap<[u8; 32], (u64, Vec<u8>)>,
}

impl CiphertextCache {
    /// Create an empty [`CiphertextCache`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or refresh `(epoch, frame_bytes)` for `msg_id`, evicting oldest if at capacity.
    pub fn insert(&mut self, msg_id: [u8; 32], epoch: u64, frame_bytes: Vec<u8>) {
        if let Some(entry) = self.entries.get_mut(&msg_id) {
            *entry = (epoch, frame_bytes);
            return;
        }
        if self.entries.len() >= MAX_CIPHERTEXT_CACHE_ENTRIES
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(msg_id);
        self.entries.insert(msg_id, (epoch, frame_bytes));
    }

    /// Look up `(epoch, &frame_bytes)` for `msg_id`.
    pub fn get(&self, msg_id: &[u8; 32]) -> Option<(u64, &[u8])> {
        self.entries
            .get(msg_id)
            .map(|(epoch, bytes)| (*epoch, bytes.as_slice()))
    }

    /// Return the number of cached ciphertext frames.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` if no ciphertext frames are cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
