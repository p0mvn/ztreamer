//! Recovery frontiers over the same canonical records as the ordinary trees.
//! A sparse checkpoint bounds replay. Completed sections are stored only once.

use heed::{RoTxn, RwTxn};
use prost::Message;
use zakura_recovery_primitives::{
    Leaf, Pool, PoolSectionRoots, RecoveryFrontier, SectionLevel, SectionRoot, TreeState,
    encode_section_roots,
};
use ztreamer_chain::codec::{CompactBlockRecord, RecordHeader};

use super::{BlockId, Index, IndexError, IndexSnapshot, tables::HeightDb};

const STRIDE: u32 = 128;
const POOLS: [Pool; 3] = [Pool::Sapling, Pool::Orchard, Pool::Ironwood];
const LEVEL: SectionLevel = SectionLevel::PRODUCTION;

/// The three recovery trees at one block, in Sapling, Orchard and Ironwood order.
#[derive(Clone, Debug)]
pub struct RecoveryState {
    /// Block that ends this prefix.
    pub block: BlockId,
    /// Frontiers, including empty pools.
    pub trees: [RecoveryFrontier; 3],
}

impl RecoveryState {
    /// Extend with one block from the pinned volatile head.
    pub fn extend(&mut self, block: &CompactBlockRecord) -> Result<(), IndexError> {
        if self.block.height.checked_add(1) != Some(block.height)
            || self.block.hash != block.previous_hash
        {
            return Err(IndexError::Continuity { height: block.height });
        }
        self.add(block, &mut vec![])
    }

    fn add(
        &mut self,
        block: &CompactBlockRecord,
        sections: &mut Vec<Completed>,
    ) -> Result<(), IndexError> {
        for tx in &block.transactions {
            for out in &tx.sapling_outputs {
                self.push(
                    0,
                    Leaf::sapling(&out.cmu, &out.ephemeral_key, &out.ciphertext),
                    sections,
                )?;
            }
            for a in &tx.orchard_actions {
                self.push(
                    1,
                    Leaf::orchard(&a.commitment, &a.nullifier, &a.ephemeral_key, &a.ciphertext),
                    sections,
                )?;
            }
            for a in &tx.ironwood_actions {
                self.push(2, Leaf::ironwood(&a.commitment, &a.nullifier), sections)?;
            }
        }
        let sizes = block.end_tree_sizes;
        if self.trees.each_ref().map(RecoveryFrontier::notes)
            != [sizes.sapling, sizes.orchard, sizes.ironwood].map(u64::from)
        {
            return Err(IndexError::Continuity { height: block.height });
        }
        self.block = BlockId::new(block.height, block.hash);
        Ok(())
    }

    fn push(
        &mut self,
        index: usize,
        leaf: Leaf,
        sections: &mut Vec<Completed>,
    ) -> Result<(), IndexError> {
        let tree = &mut self.trees[index];
        tree.append(&leaf).ok_or(IndexError::Overflow)?;
        if tree.notes().is_multiple_of(LEVEL.notes()) {
            sections.push(Completed {
                pool: index as u32,
                root: tree.section_root(LEVEL).ok_or(IndexError::Metadata)?.to_vec(),
            });
        }
        Ok(())
    }

    fn encode(&self) -> Vec<u8> {
        Checkpoint {
            hash: self.block.hash.0.to_vec(),
            frontiers: self.trees.iter().map(RecoveryFrontier::to_bytes).collect(),
        }
        .encode_to_vec()
    }

    fn decode(height: u32, bytes: &[u8]) -> Result<Self, IndexError> {
        let row = Checkpoint::decode(bytes).map_err(|_| IndexError::Metadata)?;
        let hash =
            zakura_chain::block::Hash(row.hash.try_into().map_err(|_| IndexError::Metadata)?);
        let mut trees = POOLS.map(RecoveryFrontier::new);
        if row.frontiers.len() != trees.len() {
            return Err(IndexError::Metadata);
        }
        for ((tree, pool), raw) in trees.iter_mut().zip(POOLS).zip(row.frontiers) {
            *tree = RecoveryFrontier::from_bytes(pool, &raw).ok_or(IndexError::Metadata)?;
        }
        Ok(Self { block: BlockId::new(height, hash), trees })
    }
}

#[derive(Message)]
struct Checkpoint {
    #[prost(bytes, tag = "1")]
    hash: Vec<u8>,
    #[prost(bytes, repeated, tag = "2")]
    frontiers: Vec<Vec<u8>>,
}

#[derive(Message)]
struct Completed {
    #[prost(uint32, tag = "1")]
    pool: u32,
    #[prost(bytes, tag = "2")]
    root: Vec<u8>,
}

#[derive(Message)]
struct Sections {
    #[prost(message, repeated, tag = "1")]
    entries: Vec<Completed>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct RecoveryTables {
    pub(super) checkpoints: HeightDb,
    pub(super) sections: HeightDb,
}

impl RecoveryTables {
    pub(super) fn rewind(&self, txn: &mut RwTxn<'_>, ancestor: u32) -> Result<(), IndexError> {
        if let Some(start) = ancestor.checked_add(1) {
            self.checkpoints.delete_range(txn, &(start..))?;
            self.sections.delete_range(txn, &(start..))?;
        }
        Ok(())
    }

    pub(super) fn state(
        &self,
        txn: &RoTxn<'_>,
        snapshot: &IndexSnapshot<'_>,
        height: u32,
    ) -> Result<Option<RecoveryState>, IndexError> {
        if self.checkpoints.last(txn)?.is_none_or(|(last, _)| last < height) {
            return Ok(None);
        }
        let (start, bytes) = self
            .checkpoints
            .get_lower_than_or_equal_to(txn, &height)?
            .ok_or(IndexError::Metadata)?;
        let mut state = RecoveryState::decode(start, bytes)?;
        if snapshot.block::<RecordHeader>(start)?.hash != state.block.hash {
            return Err(IndexError::Metadata);
        }
        for h in (start..height).map(|n| n + 1) {
            state.extend(&snapshot.block(h)?)?;
        }
        Ok(Some(state))
    }

    pub(super) fn file(
        &self,
        txn: &RoTxn<'_>,
        network: &str,
        state: &RecoveryState,
    ) -> Result<Vec<u8>, IndexError> {
        let mut roots = POOLS.map(|_| Vec::new());
        for row in self.sections.range(txn, &(..=state.block.height))? {
            let (end_height, bytes) = row?;
            for entry in Sections::decode(bytes).map_err(|_| IndexError::Metadata)?.entries {
                roots.get_mut(entry.pool as usize).ok_or(IndexError::Metadata)?.push(SectionRoot {
                    end_height,
                    root: entry.root.try_into().map_err(|_| IndexError::Metadata)?,
                });
            }
        }
        let mut pools = vec![];
        for ((pool, tree), mut sections) in POOLS.into_iter().zip(&state.trees).zip(roots) {
            let Some(root) = tree.root() else { continue };
            if !tree.notes().is_multiple_of(LEVEL.notes()) {
                sections.push(SectionRoot {
                    end_height: state.block.height,
                    root: tree.section_root(LEVEL).ok_or(IndexError::Metadata)?,
                });
            }
            pools.push(PoolSectionRoots {
                pool,
                tree: TreeState {
                    height: state.block.height,
                    block_hash: state.block.hash.0,
                    notes: tree.notes(),
                    root,
                },
                sections,
            });
        }
        encode_section_roots(network, LEVEL, &pools).map_err(|_| IndexError::Metadata)
    }
}

/// Hash outside the write transaction. Check both ends again before publishing.
pub(super) fn extend(index: &Index) -> Result<bool, IndexError> {
    let snapshot = index.latest()?;
    let Some(tip) = snapshot.state().durable_tip() else { return Ok(false) };
    let tables = index.tables.recovery;
    let previous = snapshot.last_recovery()?;
    if previous == Some(tip.height) {
        return Ok(false);
    }
    let start = previous.map_or(0, |h| h + 1);
    let end = tip.height.min(start.saturating_add(STRIDE - 1));
    let mut state = match previous {
        Some(h) => snapshot.recovery_state(h)?.ok_or(IndexError::Metadata)?,
        None => RecoveryState { block: tip, trees: POOLS.map(RecoveryFrontier::new) },
    };
    let mut rows = Vec::new();
    let mut checkpoints = Vec::new();
    for h in start..=end {
        let block = snapshot.block(h)?;
        let mut entries = vec![];
        state.add(&block, &mut entries)?;
        if !entries.is_empty() {
            rows.push((h, Sections { entries }.encode_to_vec()));
        }
        if h.is_multiple_of(STRIDE) || h == end {
            checkpoints.push((h, state.encode()));
        }
    }
    drop(snapshot);
    let mut txn = index.env.write_txn()?;
    let current = index.tables.metadata.get_state(&txn)?;
    if tables.checkpoints.last(&txn)?.map(|(h, _)| h) != previous
        || current.durable_tip().is_none_or(|t| t.height < end)
        || index.tables.read::<RecordHeader>(&txn, current, end)?.hash != state.block.hash
    {
        return Ok(true);
    }
    if let Some(h) = previous.filter(|h| !h.is_multiple_of(STRIDE)) {
        tables.checkpoints.delete(&mut txn, &h)?;
    }
    for (height, bytes) in rows {
        tables.sections.put(&mut txn, &height, &bytes)?;
    }
    for (height, bytes) in checkpoints {
        tables.checkpoints.put(&mut txn, &height, &bytes)?;
    }
    txn.commit()?;
    Ok(true)
}
