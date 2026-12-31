//! The serving snapshot: the view of the index that ztreamer serves, and its readiness.
//!
//! [`HeadFollower`](super::HeadFollower) publishes one [`ServingSnapshot`] after each change of
//! the index or of the head source. The readers of the index serve at its generation.

use std::{sync::Arc, time::Instant};

use ztreamer_chain::{
    codec::CompactBlockRecord,
    types::{IronwoodBlockPayloads, IronwoodTxPayloads},
};
use ztreamer_index::index::{BlockId, IndexState};

/// Owned volatile blocks above the durable index tip together with their `(4, 1)` Ironwood
/// opaque payloads and completeness status.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VolatileHead {
    /// Connected volatile compact blocks immediately above the durable tip.
    pub blocks: Vec<CompactBlockRecord>,
    /// Uncompressed `(4, 1)` Ironwood opaque payloads for blocks in [`Self::blocks`], sorted by
    /// height.
    pub ironwood_payloads: Vec<IronwoodBlockPayloads>,
    /// `true` iff every block in [`Self::blocks`] came from a payload-complete parser.
    pub ironwood_payloads_complete: bool,
}

/// Shared, reference-counted slice of the volatile head captured by range streams that actually
/// span heights above the durable tip.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VolatileSlice {
    blocks: Arc<[CompactBlockRecord]>,
    ironwood_payloads: Arc<[IronwoodBlockPayloads]>,
    ironwood_payloads_complete: bool,
}

impl VolatileSlice {
    /// The block of the volatile head at `height`, if present.
    pub fn block(&self, height: u32) -> Option<&CompactBlockRecord> {
        self.blocks
            .binary_search_by_key(&height, |block| block.height)
            .ok()
            .map(|index| &self.blocks[index])
    }

    /// The `(4, 1)` Ironwood opaque payloads of the volatile head block at `height`, if any.
    pub fn ironwood_payloads(&self, height: u32) -> Option<&[IronwoodTxPayloads]> {
        self.ironwood_payloads
            .binary_search_by_key(&height, |block| block.height)
            .ok()
            .map(|index| self.ironwood_payloads[index].entries.as_slice())
    }

    /// `true` iff every volatile block in this slice came from a payload-complete parser.
    pub const fn ironwood_payloads_complete(&self) -> bool {
        self.ironwood_payloads_complete
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServingSnapshot {
    pub generation: u64,
    /// Monotonic counter incremented whenever deep reorg recovery runs.
    pub deep_reorg_epoch: u64,
    pub durable_tip: Option<BlockId>,
    /// Last durable height through which `ironwood_payloads` coverage is verified complete at the
    /// active payload width, cached at snapshot publication so async RPC handlers never open LMDB
    /// read transactions or race index generations.
    pub durable_ironwood_payloads_through: Option<u32>,
    pub visible_tip: Option<BlockId>,
    pub volatile_head: Arc<[CompactBlockRecord]>,
    /// Uncompressed `(4, 1)` Ironwood opaque payloads for blocks in `volatile_head`, sorted by
    /// height. Empty when no volatile block carries `(4, 1)` payloads.
    pub volatile_ironwood_payloads: Arc<[IronwoodBlockPayloads]>,
    /// `true` iff every block in `volatile_head` came from a payload-complete parser.
    pub volatile_ironwood_payloads_complete: bool,
    pub ready: bool,
    pub tip_fresh: bool,
    pub last_source_success: Option<Instant>,
    pub source_error: Option<Arc<str>>,
}

impl From<IndexState> for ServingSnapshot {
    fn from(state: IndexState) -> Self {
        Self {
            generation: state.generation(),
            deep_reorg_epoch: 0,
            durable_tip: state.durable_tip(),
            durable_ironwood_payloads_through: None,
            visible_tip: state.durable_tip(),
            volatile_head: Arc::default(),
            volatile_ironwood_payloads: Arc::default(),
            volatile_ironwood_payloads_complete: true,
            ready: true,
            tip_fresh: false,
            last_source_success: None,
            source_error: None,
        }
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("volatile head does not connect to the durable index")]
pub struct SnapshotError;

/// A [`ServingSnapshot`] refuses reads while deep reorg recovery runs.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("deep reorg recovery is active")]
pub struct RecoveryActive;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Readiness {
    pub historical: bool,
    pub tip: bool,
    pub recovering: bool,
    pub source_error: Option<Arc<str>>,
}

impl ServingSnapshot {
    /// Returns the generation of the snapshot. Refuses with [`RecoveryActive`] while deep reorg
    /// recovery runs.
    pub const fn ready_generation(&self) -> Result<u64, RecoveryActive> {
        if self.ready { Ok(self.generation) } else { Err(RecoveryActive) }
    }

    /// The readiness that the snapshot gives.
    pub fn readiness(&self) -> Readiness {
        Readiness {
            historical: self.durable_tip.is_some(),
            tip: self.ready && self.tip_fresh,
            recovering: !self.ready,
            source_error: self.source_error.clone(),
        }
    }

    pub(crate) fn with_volatile(
        state: IndexState,
        durable_ironwood_payloads_through: Option<u32>,
        volatile: VolatileHead,
        deep_reorg_epoch: u64,
    ) -> Result<Self, SnapshotError> {
        let mut expected_height = state.durable_tip().map_or(0, |tip| tip.height.saturating_add(1));
        let mut previous_hash = state.durable_tip().map(|tip| tip.hash);
        for block in &volatile.blocks {
            if block.height != expected_height
                || previous_hash.is_some_and(|hash| block.previous_hash != hash)
            {
                return Err(SnapshotError);
            }
            expected_height = expected_height.checked_add(1).ok_or(SnapshotError)?;
            previous_hash = Some(block.hash);
        }
        let payloads_complete = volatile.ironwood_payloads_complete
            && IronwoodBlockPayloads::cover(&volatile.blocks, &volatile.ironwood_payloads);
        let visible_tip = volatile
            .blocks
            .last()
            .map(|block| BlockId::new(block.height, block.hash))
            .or(state.durable_tip());
        Ok(Self {
            generation: state.generation(),
            deep_reorg_epoch,
            durable_tip: state.durable_tip(),
            durable_ironwood_payloads_through,
            visible_tip,
            volatile_head: volatile.blocks.into(),
            volatile_ironwood_payloads: volatile.ironwood_payloads.into(),
            volatile_ironwood_payloads_complete: payloads_complete,
            ready: true,
            tip_fresh: true,
            last_source_success: Some(Instant::now()),
            source_error: None,
        })
    }

    /// Returns a reference-counted handle to the volatile head blocks, cloning the volatile
    /// payload `Arc` only when `include_payloads` is set so non-payload streams do not retain
    /// volatile payload memory across head updates.
    pub fn volatile_slice(&self, include_payloads: bool) -> VolatileSlice {
        VolatileSlice {
            blocks: Arc::clone(&self.volatile_head),
            ironwood_payloads: if include_payloads {
                Arc::clone(&self.volatile_ironwood_payloads)
            } else {
                Arc::default()
            },
            ironwood_payloads_complete: self.volatile_ironwood_payloads_complete,
        }
    }

    /// The block of the volatile head at `height`, if the volatile head has one.
    pub fn volatile(&self, height: u32) -> Option<&CompactBlockRecord> {
        self.volatile_head
            .binary_search_by_key(&height, |block| block.height)
            .ok()
            .map(|index| &self.volatile_head[index])
    }

    /// The `(4, 1)` Ironwood opaque payloads of the volatile head block at `height`, if any.
    pub fn volatile_ironwood_payloads(&self, height: u32) -> Option<&[IronwoodTxPayloads]> {
        self.volatile_ironwood_payloads
            .binary_search_by_key(&height, |block| block.height)
            .ok()
            .map(|index| self.volatile_ironwood_payloads[index].entries.as_slice())
    }
}
