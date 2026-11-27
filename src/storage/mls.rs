//! `openmls_traits::storage::StorageProvider<1>` and `OpenMlsProvider` backed by
//! [`EncryptedRedbStorage`].

use openmls_rust_crypto::RustCrypto;
use openmls_traits::OpenMlsProvider;
use openmls_traits::storage::{CURRENT_VERSION, Entity, StorageProvider, traits};
use serde::Serialize;

use crate::storage::vault::{EncryptedRedbStorage, StorageError, TABLE_MLS_KV};

const KEY_PACKAGE_LABEL: &[u8] = b"KeyPackage";
const PSK_LABEL: &[u8] = b"Psk";
const ENCRYPTION_KEY_PAIR_LABEL: &[u8] = b"EncryptionKeyPair";
const SIGNATURE_KEY_PAIR_LABEL: &[u8] = b"SignatureKeyPair";
const EPOCH_KEY_PAIRS_LABEL: &[u8] = b"EpochKeyPairs";

const TREE_LABEL: &[u8] = b"Tree";
const GROUP_CONTEXT_LABEL: &[u8] = b"GroupContext";
const INTERIM_TRANSCRIPT_HASH_LABEL: &[u8] = b"InterimTranscriptHash";
const CONFIRMATION_TAG_LABEL: &[u8] = b"ConfirmationTag";

const JOIN_CONFIG_LABEL: &[u8] = b"MlsGroupJoinConfig";
const OWN_LEAF_NODES_LABEL: &[u8] = b"OwnLeafNodes";
const GROUP_STATE_LABEL: &[u8] = b"GroupState";
const QUEUED_PROPOSAL_LABEL: &[u8] = b"QueuedProposal";
const PROPOSAL_QUEUE_REFS_LABEL: &[u8] = b"ProposalQueueRefs";
const OWN_LEAF_NODE_INDEX_LABEL: &[u8] = b"OwnLeafNodeIndex";
const EPOCH_SECRETS_LABEL: &[u8] = b"EpochSecrets";
const RESUMPTION_PSK_STORE_LABEL: &[u8] = b"ResumptionPsk";
const MESSAGE_SECRETS_LABEL: &[u8] = b"MessageSecrets";
const GROUP_EPOCH_KEY_LIST_LABEL: &[u8] = b"GroupEpochKeyList";

const PER_GROUP_SINGLE_LABELS: [&[u8]; 13] = [
    TREE_LABEL,
    GROUP_CONTEXT_LABEL,
    INTERIM_TRANSCRIPT_HASH_LABEL,
    CONFIRMATION_TAG_LABEL,
    JOIN_CONFIG_LABEL,
    OWN_LEAF_NODES_LABEL,
    GROUP_STATE_LABEL,
    PROPOSAL_QUEUE_REFS_LABEL,
    OWN_LEAF_NODE_INDEX_LABEL,
    EPOCH_SECRETS_LABEL,
    RESUMPTION_PSK_STORE_LABEL,
    MESSAGE_SECRETS_LABEL,
    GROUP_EPOCH_KEY_LIST_LABEL,
];

fn build_key_from_vec<const V: u16>(label: &[u8], key: Vec<u8>) -> Vec<u8> {
    let mut key_out = label.to_vec();
    key_out.extend_from_slice(&key);
    key_out.extend_from_slice(&u16::to_be_bytes(V));
    key_out
}

#[cfg(any(test, feature = "test-support"))]
fn build_key<const V: u16, K: Serialize>(label: &[u8], key: K) -> Result<Vec<u8>, StorageError> {
    let bytes = serde_json::to_vec(&key).map_err(|e| StorageError::Serialization(e.to_string()))?;
    Ok(build_key_from_vec::<V>(label, bytes))
}

fn epoch_key_pairs_id(
    group_id: &impl traits::GroupId<CURRENT_VERSION>,
    epoch: &impl traits::EpochKey<CURRENT_VERSION>,
    leaf_index: u32,
) -> Result<Vec<u8>, StorageError> {
    let mut key =
        serde_json::to_vec(group_id).map_err(|e| StorageError::Serialization(e.to_string()))?;
    key.extend_from_slice(
        &serde_json::to_vec(epoch).map_err(|e| StorageError::Serialization(e.to_string()))?,
    );
    key.extend_from_slice(
        &serde_json::to_vec(&leaf_index).map_err(|e| StorageError::Serialization(e.to_string()))?,
    );
    Ok(key)
}

impl EncryptedRedbStorage {
    fn mls_write<const VERSION: u16>(
        &self,
        label: &[u8],
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<(), StorageError> {
        let storage_key = build_key_from_vec::<VERSION>(label, key.to_vec());
        self.write_record(TABLE_MLS_KV, storage_key, value)
    }

    fn mls_read<const VERSION: u16, V: Entity<VERSION>>(
        &self,
        label: &[u8],
        key: &[u8],
    ) -> Result<Option<V>, StorageError> {
        let storage_key = build_key_from_vec::<VERSION>(label, key.to_vec());
        match self.read_record(TABLE_MLS_KV, &storage_key)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| StorageError::Serialization(e.to_string())),
            None => Ok(None),
        }
    }

    fn mls_append<const VERSION: u16>(
        &self,
        label: &[u8],
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<(), StorageError> {
        let storage_key = build_key_from_vec::<VERSION>(label, key.to_vec());
        let mut list: Vec<Vec<u8>> = match self.read_record(TABLE_MLS_KV, &storage_key)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| StorageError::Serialization(e.to_string()))?,
            None => Vec::new(),
        };
        list.push(value);
        let encoded =
            serde_json::to_vec(&list).map_err(|e| StorageError::Serialization(e.to_string()))?;
        self.write_record(TABLE_MLS_KV, storage_key, encoded)
    }

    fn mls_remove_item<const VERSION: u16>(
        &self,
        label: &[u8],
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<(), StorageError> {
        let storage_key = build_key_from_vec::<VERSION>(label, key.to_vec());
        let mut list: Vec<Vec<u8>> = match self.read_record(TABLE_MLS_KV, &storage_key)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| StorageError::Serialization(e.to_string()))?,
            None => Vec::new(),
        };
        if let Some(pos) = list.iter().position(|item| item == &value) {
            list.remove(pos);
        }
        let encoded =
            serde_json::to_vec(&list).map_err(|e| StorageError::Serialization(e.to_string()))?;
        self.write_record(TABLE_MLS_KV, storage_key, encoded)
    }

    fn mls_read_list<const VERSION: u16, V: Entity<VERSION>>(
        &self,
        label: &[u8],
        key: &[u8],
    ) -> Result<Vec<V>, StorageError> {
        let storage_key = build_key_from_vec::<VERSION>(label, key.to_vec());
        let list: Vec<Vec<u8>> = match self.read_record(TABLE_MLS_KV, &storage_key)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| StorageError::Serialization(e.to_string()))?,
            None => Vec::new(),
        };
        list.iter()
            .map(|b| serde_json::from_slice(b))
            .collect::<Result<Vec<V>, _>>()
            .map_err(|e| StorageError::Serialization(e.to_string()))
    }

    fn mls_delete<const VERSION: u16>(&self, label: &[u8], key: &[u8]) -> Result<(), StorageError> {
        let storage_key = build_key_from_vec::<VERSION>(label, key.to_vec());
        self.delete_record(TABLE_MLS_KV, storage_key)
    }

    /// Raw storage key for a `GroupState` entry (test-only tamper hook).
    #[cfg(any(test, feature = "test-support"))]
    pub fn raw_group_state_key<GroupId: traits::GroupId<CURRENT_VERSION>>(
        group_id: &GroupId,
    ) -> Result<Vec<u8>, StorageError> {
        build_key::<CURRENT_VERSION, _>(GROUP_STATE_LABEL, group_id)
    }

    fn collect_group_mls_keys(&self, group_id: &[u8]) -> Result<Vec<Vec<u8>>, StorageError> {
        let gid = openmls::prelude::GroupId::from_slice(group_id);
        let gid_json = to_json(&gid)?;
        let mut keys = Vec::new();
        for label in PER_GROUP_SINGLE_LABELS {
            keys.push(build_key_from_vec::<CURRENT_VERSION>(
                label,
                gid_json.clone(),
            ));
        }

        let prop_refs_key =
            build_key_from_vec::<CURRENT_VERSION>(PROPOSAL_QUEUE_REFS_LABEL, gid_json.clone());
        if let Some(bytes) = self.read_record(TABLE_MLS_KV, &prop_refs_key)? {
            let refs: Vec<Vec<u8>> = serde_json::from_slice(&bytes)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            for r_bytes in refs {
                let r_val: serde_json::Value = serde_json::from_slice(&r_bytes)
                    .map_err(|e| StorageError::Serialization(e.to_string()))?;
                let qp_key = to_json(&(&gid, r_val))?;
                keys.push(build_key_from_vec::<CURRENT_VERSION>(
                    QUEUED_PROPOSAL_LABEL,
                    qp_key,
                ));
            }
        }

        let ek_list_key =
            build_key_from_vec::<CURRENT_VERSION>(GROUP_EPOCH_KEY_LIST_LABEL, gid_json);
        if let Some(bytes) = self.read_record(TABLE_MLS_KV, &ek_list_key)? {
            let ek_keys: Vec<Vec<u8>> = serde_json::from_slice(&bytes)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            for ek_raw in ek_keys {
                keys.push(build_key_from_vec::<CURRENT_VERSION>(
                    EPOCH_KEY_PAIRS_LABEL,
                    ek_raw,
                ));
            }
        }

        Ok(keys)
    }

    /// Snapshot all persisted OpenMLS key-value entries belonging to `group_id`.
    pub fn snapshot_group_mls_state(
        &self,
        group_id: &[u8],
    ) -> Result<std::collections::BTreeMap<Vec<u8>, Vec<u8>>, StorageError> {
        let mut out = std::collections::BTreeMap::new();
        for storage_key in self.collect_group_mls_keys(group_id)? {
            if let Some(val) = self.read_record(TABLE_MLS_KV, &storage_key)? {
                out.insert(storage_key, val);
            }
        }
        Ok(out)
    }

    /// Replace all persisted OpenMLS key-value entries for `group_id` with `entries` inside an active transaction.
    pub fn restore_group_mls_state(
        &self,
        group_id: &[u8],
        entries: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Result<(), StorageError> {
        for storage_key in self.collect_group_mls_keys(group_id)? {
            if self.read_record(TABLE_MLS_KV, &storage_key)?.is_some() {
                self.delete_record(TABLE_MLS_KV, storage_key)?;
            }
        }
        for (k, v) in entries {
            self.write_record(TABLE_MLS_KV, k.clone(), v.clone())?;
        }
        Ok(())
    }
}

fn to_json<T: Serialize>(v: &T) -> Result<Vec<u8>, StorageError> {
    serde_json::to_vec(v).map_err(|e| StorageError::Serialization(e.to_string()))
}

impl StorageProvider<CURRENT_VERSION> for EncryptedRedbStorage {
    type Error = StorageError;

    fn queue_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Self::Error> {
        let key = to_json(&(group_id, proposal_ref))?;
        let value = to_json(proposal)?;
        self.mls_write::<CURRENT_VERSION>(QUEUED_PROPOSAL_LABEL, &key, value)?;

        let key = to_json(group_id)?;
        let value = to_json(proposal_ref)?;
        self.mls_append::<CURRENT_VERSION>(PROPOSAL_QUEUE_REFS_LABEL, &key, value)
    }

    fn write_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(TREE_LABEL, &to_json(group_id)?, to_json(tree)?)
    }

    fn write_interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(
            INTERIM_TRANSCRIPT_HASH_LABEL,
            &to_json(group_id)?,
            to_json(interim_transcript_hash)?,
        )
    }

    fn write_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(
            GROUP_CONTEXT_LABEL,
            &to_json(group_id)?,
            to_json(group_context)?,
        )
    }

    fn write_confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(
            CONFIRMATION_TAG_LABEL,
            &to_json(group_id)?,
            to_json(confirmation_tag)?,
        )
    }

    fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(
            SIGNATURE_KEY_PAIR_LABEL,
            &to_json(public_key)?,
            to_json(signature_key_pair)?,
        )
    }

    fn queued_proposal_refs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        self.mls_read_list(PROPOSAL_QUEUE_REFS_LABEL, &to_json(group_id)?)
    }

    fn queued_proposals<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        let refs: Vec<ProposalRef> =
            self.mls_read_list(PROPOSAL_QUEUE_REFS_LABEL, &to_json(group_id)?)?;
        let mut out = Vec::with_capacity(refs.len());
        for r in refs {
            let key = to_json(&(group_id, &r))?;
            if let Some(p) = self.mls_read(QUEUED_PROPOSAL_LABEL, &key)? {
                out.push((r, p));
            }
        }
        Ok(out)
    }

    fn tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::Error> {
        self.mls_read(TREE_LABEL, &to_json(group_id)?)
    }

    fn group_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::Error> {
        self.mls_read(GROUP_CONTEXT_LABEL, &to_json(group_id)?)
    }

    fn interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::Error> {
        self.mls_read(INTERIM_TRANSCRIPT_HASH_LABEL, &to_json(group_id)?)
    }

    fn confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::Error> {
        self.mls_read(CONFIRMATION_TAG_LABEL, &to_json(group_id)?)
    }

    fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Self::Error> {
        self.mls_read(SIGNATURE_KEY_PAIR_LABEL, &to_json(public_key)?)
    }

    fn write_key_package<
        HashReference: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(
            KEY_PACKAGE_LABEL,
            &to_json(hash_ref)?,
            to_json(key_package)?,
        )
    }

    fn write_psk<
        PskId: traits::PskId<CURRENT_VERSION>,
        PskBundle: traits::PskBundle<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(PSK_LABEL, &to_json(psk_id)?, to_json(psk)?)
    }

    fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(
            ENCRYPTION_KEY_PAIR_LABEL,
            &to_json(public_key)?,
            to_json(key_pair)?,
        )
    }

    fn key_package<
        KeyPackageRef: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Self::Error> {
        self.mls_read(KEY_PACKAGE_LABEL, &to_json(hash_ref)?)
    }

    fn psk<PskBundle: traits::PskBundle<CURRENT_VERSION>, PskId: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Self::Error> {
        self.mls_read(PSK_LABEL, &to_json(psk_id)?)
    }

    fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Self::Error> {
        self.mls_read(ENCRYPTION_KEY_PAIR_LABEL, &to_json(public_key)?)
    }

    fn delete_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(SIGNATURE_KEY_PAIR_LABEL, &to_json(public_key)?)
    }

    fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(ENCRYPTION_KEY_PAIR_LABEL, &to_json(public_key)?)
    }

    fn delete_key_package<KeyPackageRef: traits::HashReference<CURRENT_VERSION>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(KEY_PACKAGE_LABEL, &to_json(hash_ref)?)
    }

    fn delete_psk<PskKey: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskKey,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(PSK_LABEL, &to_json(psk_id)?)
    }

    fn group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Self::Error> {
        self.mls_read(GROUP_STATE_LABEL, &to_json(group_id)?)
    }

    fn write_group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(
            GROUP_STATE_LABEL,
            &to_json(group_id)?,
            to_json(group_state)?,
        )
    }

    fn delete_group_state<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(GROUP_STATE_LABEL, &to_json(group_id)?)
    }

    fn message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Self::Error> {
        self.mls_read(MESSAGE_SECRETS_LABEL, &to_json(group_id)?)
    }

    fn write_message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(
            MESSAGE_SECRETS_LABEL,
            &to_json(group_id)?,
            to_json(message_secrets)?,
        )
    }

    fn delete_message_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(MESSAGE_SECRETS_LABEL, &to_json(group_id)?)
    }

    fn resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Self::Error> {
        self.mls_read(RESUMPTION_PSK_STORE_LABEL, &to_json(group_id)?)
    }

    fn write_resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(
            RESUMPTION_PSK_STORE_LABEL,
            &to_json(group_id)?,
            to_json(resumption_psk_store)?,
        )
    }

    fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(RESUMPTION_PSK_STORE_LABEL, &to_json(group_id)?)
    }

    fn own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Self::Error> {
        self.mls_read(OWN_LEAF_NODE_INDEX_LABEL, &to_json(group_id)?)
    }

    fn write_own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(
            OWN_LEAF_NODE_INDEX_LABEL,
            &to_json(group_id)?,
            to_json(own_leaf_index)?,
        )
    }

    fn delete_own_leaf_index<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(OWN_LEAF_NODE_INDEX_LABEL, &to_json(group_id)?)
    }

    fn group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Self::Error> {
        self.mls_read(EPOCH_SECRETS_LABEL, &to_json(group_id)?)
    }

    fn write_group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(
            EPOCH_SECRETS_LABEL,
            &to_json(group_id)?,
            to_json(group_epoch_secrets)?,
        )
    }

    fn delete_group_epoch_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(EPOCH_SECRETS_LABEL, &to_json(group_id)?)
    }

    fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        let key = epoch_key_pairs_id(group_id, epoch, leaf_index)?;
        let gid_json = to_json(group_id)?;
        let list_key =
            build_key_from_vec::<CURRENT_VERSION>(GROUP_EPOCH_KEY_LIST_LABEL, gid_json.clone());
        let mut tracked: Vec<Vec<u8>> = match self.read_record(TABLE_MLS_KV, &list_key)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| StorageError::Serialization(e.to_string()))?,
            None => Vec::new(),
        };
        if !tracked.contains(&key) {
            tracked.push(key.clone());
            self.mls_write::<CURRENT_VERSION>(
                GROUP_EPOCH_KEY_LIST_LABEL,
                &gid_json,
                to_json(&tracked)?,
            )?;
        }
        self.mls_write::<CURRENT_VERSION>(EPOCH_KEY_PAIRS_LABEL, &key, to_json(&key_pairs)?)
    }

    fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        let key = epoch_key_pairs_id(group_id, epoch, leaf_index)?;
        let storage_key = build_key_from_vec::<CURRENT_VERSION>(EPOCH_KEY_PAIRS_LABEL, key);
        match self.read_record(TABLE_MLS_KV, &storage_key)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| StorageError::Serialization(e.to_string())),
            None => Ok(Vec::new()),
        }
    }

    fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        let key = epoch_key_pairs_id(group_id, epoch, leaf_index)?;
        let gid_json = to_json(group_id)?;
        self.mls_remove_item::<CURRENT_VERSION>(
            GROUP_EPOCH_KEY_LIST_LABEL,
            &gid_json,
            key.clone(),
        )?;
        self.mls_delete::<CURRENT_VERSION>(EPOCH_KEY_PAIRS_LABEL, &key)
    }

    fn clear_proposal_queue<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let proposal_refs: Vec<ProposalRef> =
            self.mls_read_list(PROPOSAL_QUEUE_REFS_LABEL, &to_json(group_id)?)?;
        for proposal_ref in proposal_refs {
            let key = to_json(&(group_id, proposal_ref))?;
            self.mls_delete::<CURRENT_VERSION>(QUEUED_PROPOSAL_LABEL, &key)?;
        }
        self.mls_delete::<CURRENT_VERSION>(PROPOSAL_QUEUE_REFS_LABEL, &to_json(group_id)?)
    }

    fn mls_group_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Self::Error> {
        self.mls_read(JOIN_CONFIG_LABEL, &to_json(group_id)?)
    }

    fn write_mls_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Self::Error> {
        self.mls_write::<CURRENT_VERSION>(JOIN_CONFIG_LABEL, &to_json(group_id)?, to_json(config)?)
    }

    fn own_leaf_nodes<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        self.mls_read_list(OWN_LEAF_NODES_LABEL, &to_json(group_id)?)
    }

    fn append_own_leaf_node<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Self::Error> {
        self.mls_append::<CURRENT_VERSION>(
            OWN_LEAF_NODES_LABEL,
            &to_json(group_id)?,
            to_json(leaf_node)?,
        )
    }

    fn delete_own_leaf_nodes<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(OWN_LEAF_NODES_LABEL, &to_json(group_id)?)
    }

    fn delete_group_config<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(JOIN_CONFIG_LABEL, &to_json(group_id)?)
    }

    fn delete_tree<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(TREE_LABEL, &to_json(group_id)?)
    }

    fn delete_confirmation_tag<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(CONFIRMATION_TAG_LABEL, &to_json(group_id)?)
    }

    fn delete_context<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(GROUP_CONTEXT_LABEL, &to_json(group_id)?)
    }

    fn delete_interim_transcript_hash<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.mls_delete::<CURRENT_VERSION>(INTERIM_TRANSCRIPT_HASH_LABEL, &to_json(group_id)?)
    }

    fn remove_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Self::Error> {
        self.mls_remove_item::<CURRENT_VERSION>(
            PROPOSAL_QUEUE_REFS_LABEL,
            &to_json(group_id)?,
            to_json(proposal_ref)?,
        )?;
        let key = to_json(&(group_id, proposal_ref))?;
        self.mls_delete::<CURRENT_VERSION>(QUEUED_PROPOSAL_LABEL, &key)
    }
}

/// `OpenMlsProvider` pairing `RustCrypto` with [`EncryptedRedbStorage`].
pub struct EncryptedOpenMlsProvider {
    crypto: RustCrypto,
    storage: EncryptedRedbStorage,
}

impl EncryptedOpenMlsProvider {
    /// Construct a new [`EncryptedOpenMlsProvider`] wrapping `storage`.
    pub fn new(storage: EncryptedRedbStorage) -> Self {
        Self {
            crypto: RustCrypto::default(),
            storage,
        }
    }

    /// Borrow the underlying [`EncryptedRedbStorage`] mutably (for compaction).
    pub fn storage_mut(&mut self) -> &mut EncryptedRedbStorage {
        &mut self.storage
    }
}

impl OpenMlsProvider for EncryptedOpenMlsProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = EncryptedRedbStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}
