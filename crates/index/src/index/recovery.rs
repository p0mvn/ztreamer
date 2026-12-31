//! Recovery frontiers over the same canonical records as the ordinary trees.
//!
//! Sparse checkpoints at [`CHECKPOINT_STRIDE`] bound replay cost, while batch extension reads up
//! to [`MAX_BATCH_BLOCKS`], [`MAX_COMMITMENTS`], or [`MAX_INPUT_BYTES`] in one snapshot, drops
//! the LMDB read transaction before hashing, and commits all checkpoints and completed sections
//! in one write transaction.

use prost::Message;
use zakura_chain::block;
use zakura_recovery_primitives::{
    Leaf, Pool, PoolSectionRoots, RecoveryFrontier, SectionLevel, SectionRoot, TreeState,
    encode_section_roots,
};
use ztreamer_chain::codec::{
    CompactBlockRecord, RANGE_SIZE, RangeDecoder, RecordHeader, RecordTreeMeta, TreeSizes,
};

use super::{
    BlockId, Index, IndexError, IndexSnapshot, TreeError,
    tables::{SealedRange, range_start},
};

/// Spacing between retained on-disk recovery checkpoints, in blocks.
const CHECKPOINT_STRIDE: u32 = 128;

/// Maximum note commitments processed by one recovery extension batch.
const MAX_COMMITMENTS: u64 = 1 << 21;

/// Maximum encoded bytes read by one recovery extension batch (at least one range or block).
const MAX_INPUT_BYTES: usize = 128 << 20;

/// Maximum blocks processed by one recovery extension batch.
const MAX_BATCH_BLOCKS: u32 = 50 * RANGE_SIZE;

const POOLS: [Pool; 3] = [Pool::Sapling, Pool::Orchard, Pool::Ironwood];
const LEVEL: SectionLevel = SectionLevel::PRODUCTION;

/// Summary of one committed recovery extension batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryExtension {
    /// First block height processed in this batch.
    pub start_height: u32,
    /// Last block height processed in this batch. Checkpoints now reach this height.
    pub end_height: u32,
    /// Number of blocks processed in this batch.
    pub blocks: u32,
    /// Number of completed section roots written in this batch.
    pub sections: u64,
}

/// The three recovery trees at one block, in Sapling, Orchard and Ironwood order.
#[derive(Clone, Debug)]
pub struct RecoveryState {
    /// Block that ends this prefix.
    pub block: BlockId,
    /// Frontiers, including empty pools.
    pub trees: [RecoveryFrontier; 3],
}

impl RecoveryState {
    /// Extends this state with one consecutive block without recording completed sections.
    ///
    /// Leaves `self` unchanged if `block` does not link onto `self.block`, overflows a tree, or
    /// fails the end-tree-size check.
    pub fn extend(&mut self, block: &CompactBlockRecord) -> Result<(), IndexError> {
        if self.block.height.checked_add(1) != Some(block.height)
            || self.block.hash != block.previous_hash
        {
            return Err(IndexError::Continuity { height: block.height });
        }
        let mut next = self.clone();
        next.add(block, None)?;
        *self = next;
        Ok(())
    }

    fn empty() -> Self {
        Self {
            block: BlockId::new(0, block::Hash([0; 32])),
            trees: POOLS.map(RecoveryFrontier::new),
        }
    }

    fn add(
        &mut self,
        block: &CompactBlockRecord,
        mut sections: Option<&mut Vec<Completed>>,
    ) -> Result<(), IndexError> {
        for tx in &block.transactions {
            for out in &tx.sapling_outputs {
                self.push(
                    0,
                    Leaf::sapling(&out.cmu, &out.ephemeral_key, &out.ciphertext),
                    sections.as_deref_mut(),
                )?;
            }
            for a in &tx.orchard_actions {
                self.push(
                    1,
                    Leaf::orchard(&a.commitment, &a.nullifier, &a.ephemeral_key, &a.ciphertext),
                    sections.as_deref_mut(),
                )?;
            }
            for a in tx.ironwood_outputs() {
                self.push(2, Leaf::ironwood(&a.commitment, &a.nullifier), sections.as_deref_mut())?;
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
        sections: Option<&mut Vec<Completed>>,
    ) -> Result<(), IndexError> {
        let tree = &mut self.trees[index];
        tree.append(&leaf).ok_or(IndexError::Overflow)?;
        if let Some(entries) = sections
            && tree.notes().is_multiple_of(LEVEL.notes())
        {
            entries.push(Completed {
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
        let hash = block::Hash(row.hash.try_into().map_err(|_| IndexError::Metadata)?);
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

/// Owned batch of canonical inputs read under one LMDB snapshot so hashing runs without a read
/// transaction.
struct RecoveryRead {
    previous: Option<u32>,
    first: u32,
    state: Option<RecoveryState>,
    sealed: Vec<(Vec<u8>, usize, usize)>,
    mutable: Vec<CompactBlockRecord>,
}

impl RecoveryRead {
    fn read(snapshot: &IndexSnapshot<'_>) -> Result<Option<Self>, IndexError> {
        let index_state = snapshot.state();
        let Some(tip) = index_state.durable_tip() else {
            return Ok(None);
        };
        let previous = snapshot.last_recovery()?;
        if previous.is_some_and(|height| height >= tip.height) {
            return Ok(None);
        }
        let first = previous.map_or(0, |height| height + 1);
        let start_state = previous
            .map(|height| state(snapshot, height)?.ok_or(IndexError::Metadata))
            .transpose()?;
        let start_sizes = previous
            .map(|height| snapshot.block::<RecordTreeMeta>(height))
            .transpose()?
            .map_or_else(TreeSizes::default, |record| record.end_tree_sizes);

        let mut read =
            Self { previous, first, state: start_state, sealed: Vec::new(), mutable: Vec::new() };
        let last = tip.height.min(first.saturating_add(MAX_BATCH_BLOCKS - 1));
        let mut remaining = MAX_INPUT_BYTES;
        let fits = |height, sizes: TreeSizes| {
            let added = sizes.checked_sub(start_sizes).ok_or(TreeError::Sizes { height })?;
            Ok::<_, TreeError>(added.total() <= MAX_COMMITMENTS)
        };

        let mut height = first;
        while height <= last && index_state.sealed_through().is_some_and(|sealed| height <= sealed)
        {
            let start = range_start(height);
            let blob =
                snapshot.sealed_range_bytes(start)?.ok_or(IndexError::Coverage { height })?;
            let range = SealedRange::new_trusted(start, blob)?;
            let range_end = range.end().min(last);
            let end_meta: RecordTreeMeta = range.read(range_end)?;
            if (!fits(end_meta.height, end_meta.end_tree_sizes)? || blob.len() > remaining)
                && height != first
            {
                return Ok(Some(read));
            }
            remaining = remaining.saturating_sub(blob.len());
            read.sealed.push((
                blob.to_vec(),
                (height - start) as usize,
                (range_end - start) as usize,
            ));
            if range_end == last {
                return Ok(Some(read));
            }
            height = range_end + 1;
        }
        for height in height..=last {
            let bytes = snapshot.mutable_bytes(height)?;
            if bytes.len() > remaining && height != first {
                break;
            }
            let record = CompactBlockRecord::decode(bytes)?;
            if !fits(height, record.end_tree_sizes)? && height != first {
                break;
            }
            remaining = remaining.saturating_sub(bytes.len());
            read.mutable.push(record);
        }
        Ok(Some(read))
    }

    fn compute(self) -> Result<RecoveryBatch, IndexError> {
        let Self { previous, first, state, sealed, mutable } = self;
        let mut started = state.is_some();
        let mut state = state.unwrap_or_else(RecoveryState::empty);
        let mut section_rows = Vec::new();
        let mut checkpoints = Vec::new();
        let mut sections = 0u64;
        let mut end_height = first;

        let mut process = |block: &CompactBlockRecord| -> Result<(), IndexError> {
            if started
                && (state.block.height.checked_add(1) != Some(block.height)
                    || state.block.hash != block.previous_hash)
            {
                return Err(IndexError::Continuity { height: block.height });
            }
            let mut entries = Vec::new();
            state.add(block, Some(&mut entries))?;
            started = true;
            end_height = block.height;
            if !entries.is_empty() {
                sections += entries.len() as u64;
                section_rows.push((block.height, Sections { entries }.encode_to_vec()));
            }
            if block.height.is_multiple_of(CHECKPOINT_STRIDE) {
                checkpoints.push((block.height, state.encode()));
            }
            Ok(())
        };

        for (blob, from, to) in sealed {
            let decoder = RangeDecoder::new_trusted(&blob)?;
            for index in from..=to {
                let block = decoder.record(index)?;
                process(&block)?;
            }
        }
        for block in &mutable {
            process(block)?;
        }
        if checkpoints.last().is_none_or(|(height, _)| *height != end_height) {
            checkpoints.push((end_height, state.encode()));
        }

        Ok(RecoveryBatch {
            previous,
            first,
            end_height,
            end_hash: state.block.hash,
            sections,
            section_rows,
            checkpoints,
        })
    }
}

struct RecoveryBatch {
    previous: Option<u32>,
    first: u32,
    end_height: u32,
    end_hash: block::Hash,
    sections: u64,
    section_rows: Vec<(u32, Vec<u8>)>,
    checkpoints: Vec<(u32, Vec<u8>)>,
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

/// Loads recovery trees at `height` by replaying from the nearest checkpoint with `read_blocks`.
/// Returns `None` while checkpoints have not reached `height`.
pub(crate) fn state(
    snapshot: &IndexSnapshot<'_>,
    height: u32,
) -> Result<Option<RecoveryState>, IndexError> {
    if snapshot.last_recovery()?.is_none_or(|last| last < height) {
        return Ok(None);
    }
    let (start, bytes) =
        snapshot.recovery_checkpoint_at_or_below(height)?.ok_or(IndexError::Metadata)?;
    let mut state = RecoveryState::decode(start, bytes)?;
    if snapshot.block::<RecordHeader>(start)?.hash != state.block.hash {
        return Err(IndexError::Metadata);
    }
    if start < height {
        let mut replay_error = None;
        snapshot.read_blocks(start + 1, height, |block: CompactBlockRecord| {
            if let Err(error) = state.extend(&block) {
                replay_error = Some(error);
                return false;
            }
            true
        })?;
        if let Some(error) = replay_error {
            return Err(error);
        }
    }
    Ok(Some(state))
}

/// Encodes the versioned section-roots file for `state` from stored completed sections.
pub(crate) fn file(
    snapshot: &IndexSnapshot<'_>,
    network: &str,
    state: &RecoveryState,
) -> Result<Vec<u8>, IndexError> {
    let mut roots = POOLS.map(|_| Vec::new());
    for (end_height, bytes) in snapshot.recovery_section_rows_through(state.block.height)? {
        for entry in Sections::decode(bytes).map_err(|_| IndexError::Metadata)?.entries {
            roots.get_mut(entry.pool as usize).ok_or(IndexError::Metadata)?.push(SectionRoot {
                end_height,
                root: entry.root.try_into().map_err(|_| IndexError::Metadata)?,
            });
        }
    }
    let mut pools = Vec::new();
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

/// Reads a bounded batch, drops the LMDB reader before hashing, and verifies both ends before
/// publishing checkpoints and completed sections.
pub(crate) fn extend(index: &Index) -> Result<Option<RecoveryExtension>, IndexError> {
    let Some(read) = RecoveryRead::read(&index.latest()?)? else {
        return Ok(None);
    };
    let batch = read.compute()?;
    let mut txn = index.env.write_txn()?;
    let current = index.tables.metadata.get_state(&txn)?;
    if index.tables.recovery_checkpoints.last(&txn)?.map(|(height, _)| height) != batch.previous
        || current.durable_tip().is_none_or(|tip| tip.height < batch.end_height)
        || index.tables.hash_to_height.get(&txn, &batch.end_hash)? != Some(batch.end_height)
    {
        return Err(TreeError::Moved.into());
    }
    if let Some(height) = batch.previous.filter(|height| !height.is_multiple_of(CHECKPOINT_STRIDE))
    {
        index.tables.recovery_checkpoints.delete(&mut txn, height)?;
    }
    for (height, bytes) in batch.section_rows {
        index.tables.recovery_sections.put(&mut txn, height, &bytes)?;
    }
    for (height, bytes) in batch.checkpoints {
        index.tables.recovery_checkpoints.put(&mut txn, height, &bytes)?;
    }
    txn.commit()?;
    Ok(Some(RecoveryExtension {
        start_height: batch.first,
        end_height: batch.end_height,
        blocks: batch.end_height - batch.first + 1,
        sections: batch.sections,
    }))
}
