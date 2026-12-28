//! Bounded LRU caches and single-flight coalescing for recovery tree states and section-root
//! files.

use std::{
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use lru::LruCache;
use prost::bytes::Bytes;
use tonic::Status;
use zakura_chain::block;
use ztreamer_index::index::BlockId;
use ztreamer_protocol::recovery;
use ztreamer_sync::head::ServingSnapshot;

use super::{CacheConfig, FinalizedHeights, SingleFlight, finalized_height};
use crate::{compact::BlockKey, metrics::CacheMetrics};

/// Default byte budget for cached serialized recovery section-root files (16 MiB).
pub(crate) const DEFAULT_RECOVERY_SECTIONS_CACHE_BYTES: usize = 16 * 1024 * 1024;

/// Default entry capacity for cached recovery tree states.
pub(crate) const DEFAULT_RECOVERY_TREE_STATE_CACHE_ENTRIES: usize = 256;

/// Estimated per-entry overhead (key + LRU pointers + metadata) for logical byte accounting.
const SECTION_ENTRY_OVERHEAD_BYTES: usize = 128;

/// Single-flight key for a `GetRecoveryTreeState` miss inside one snapshot view.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct RecoveryTreeFlightKey {
    pub(crate) key: BlockKey,
    pub(crate) generation: u64,
    pub(crate) visible_tip: Option<BlockId>,
}

/// Bounded in-memory caches and single-flight coalescers for `GetRecoveryTreeState` and
/// `GetRecoverySectionRoots`.
#[derive(Debug)]
pub(crate) struct RecoveryCache {
    sections_max_bytes: usize,
    sections: Mutex<SectionLru>,
    section_flights: SingleFlight<(block::Hash, u64, Option<u32>), Result<Bytes, Status>>,
    section_metrics: CacheMetrics,
    tree_states_max_entries: usize,
    tree_states: Mutex<LruCache<block::Hash, CachedRecoveryTreeState>>,
    finalized_heights: FinalizedHeights,
    tree_state_flights:
        SingleFlight<RecoveryTreeFlightKey, Result<Arc<recovery::TreeState>, Status>>,
    tree_state_metrics: CacheMetrics,
}

impl RecoveryCache {
    /// Creates an empty recovery cache bounded by `sections_max_bytes` and
    /// `tree_states_max_entries`. Setting a bound to `0` disables storage for that cache.
    pub(crate) fn new(sections_max_bytes: usize, tree_states_max_entries: usize) -> Self {
        Self {
            sections_max_bytes,
            sections: Mutex::new(SectionLru { map: LruCache::unbounded(), bytes: 0 }),
            section_flights: SingleFlight::default(),
            section_metrics: CacheMetrics::new("recovery_sections"),
            tree_states_max_entries,
            tree_states: Mutex::new(LruCache::unbounded()),
            finalized_heights: FinalizedHeights::new(tree_states_max_entries),
            tree_state_flights: SingleFlight::default(),
            tree_state_metrics: CacheMetrics::new("recovery_tree_state"),
        }
    }

    /// Derives recovery cache limits from `config` so [`CacheConfig::disabled`] also disables
    /// recovery caching without adding public struct fields.
    pub(crate) fn from_config(config: CacheConfig) -> Self {
        let sections_bytes =
            if config.tx_cache_bytes == 0 { 0 } else { DEFAULT_RECOVERY_SECTIONS_CACHE_BYTES };
        let tree_state_entries = if config.tree_state_entries == 0 {
            0
        } else {
            DEFAULT_RECOVERY_TREE_STATE_CACHE_ENTRIES
        };
        Self::new(sections_bytes, tree_state_entries)
    }

    /// Returns cached section-root bytes for `hash` if present, finalized under `finalized_max`,
    /// and matching `deep_reorg_epoch`.
    pub(crate) fn get_sections(
        &self,
        hash: &block::Hash,
        finalized_max: Option<u32>,
        deep_reorg_epoch: u64,
    ) -> Option<Bytes> {
        if self.sections_max_bytes == 0 {
            return None;
        }
        let mut stale = None;
        let result = {
            let mut lru = self.lock_sections();
            let hit = lru.map.get(hash).cloned();
            match hit {
                Some(entry)
                    if entry.deep_reorg_epoch == deep_reorg_epoch
                        && finalized_max.is_some_and(|max| entry.height <= max) =>
                {
                    Some(entry.bytes)
                }
                Some(entry) if entry.deep_reorg_epoch < deep_reorg_epoch => {
                    if let Some(removed) = lru.map.pop(hash) {
                        lru.bytes = lru.bytes.saturating_sub(removed.accounted_bytes());
                        self.section_metrics.set_bytes(lru.bytes);
                        self.section_metrics.evictions(1);
                        stale = Some(removed);
                    }
                    None
                }
                _ => None,
            }
        };
        drop(stale);
        if result.is_some() {
            self.section_metrics.hit();
        }
        result
    }

    /// Returns cached section-root bytes for `hash`, or runs `compute` under single-flight
    /// coalescing and caches the result.
    pub(crate) async fn get_or_compute_sections<F, Fut>(
        &self,
        hash: block::Hash,
        finalized_max: Option<u32>,
        deep_reorg_epoch: u64,
        compute: F,
    ) -> Result<Bytes, Status>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(u32, Bytes), Status>>,
    {
        if let Some(hit) = self.get_sections(&hash, finalized_max, deep_reorg_epoch) {
            return Ok(hit);
        }
        if self.sections_max_bytes == 0 {
            return compute().await.map(|(_, bytes)| bytes);
        }
        self.section_metrics.miss();
        self.section_flights
            .run((hash, deep_reorg_epoch, finalized_max), || async {
                if let Some(hit) = self.get_sections(&hash, finalized_max, deep_reorg_epoch) {
                    return Ok(hit);
                }
                let (height, bytes) = compute().await?;
                self.insert_sections(hash, height, deep_reorg_epoch, bytes.clone());
                Ok(bytes)
            })
            .await
            .map_err(|_| {
                Status::unavailable("too many concurrent recovery requests; retry shortly")
            })?
    }

    /// Returns a cached recovery tree state for a finalized `height` in `snapshot`, if present.
    pub(crate) fn get_tree_state_by_finalized_height(
        &self,
        height: u32,
        snapshot: &ServingSnapshot,
    ) -> Option<Arc<recovery::TreeState>> {
        if self.tree_states_max_entries == 0 {
            return None;
        }
        let hash = self.finalized_heights.get(height, snapshot)?;
        self.get_tree_state_verified(&hash)
    }

    /// Returns a cached recovery tree state for `hash` only after the caller has already verified
    /// `hash` is canonical in the active snapshot (volatile head or LMDB lookup).
    pub(crate) fn get_tree_state_verified(
        &self,
        hash: &block::Hash,
    ) -> Option<Arc<recovery::TreeState>> {
        if self.tree_states_max_entries == 0 {
            return None;
        }
        let hit = self.lock_tree_states().get(hash).map(|entry| Arc::clone(&entry.state));
        if hit.is_some() {
            self.tree_state_metrics.hit();
        }
        hit
    }

    /// Returns a cached recovery tree state for `hash` without opening LMDB, only when the cached
    /// block is finalized in `snapshot` and from the same `deep_reorg_epoch`.
    pub(crate) fn get_finalized_tree_state_by_hash(
        &self,
        hash: &block::Hash,
        snapshot: &ServingSnapshot,
    ) -> Option<Arc<recovery::TreeState>> {
        if self.tree_states_max_entries == 0 || !snapshot.ready {
            return None;
        }
        let mut stale = None;
        let hit = {
            let mut lru = self.lock_tree_states();
            let entry = lru.get(hash).cloned();
            match entry {
                Some(entry)
                    if entry.deep_reorg_epoch == snapshot.deep_reorg_epoch
                        && finalized_height(snapshot).is_some_and(|max| entry.height <= max) =>
                {
                    Some(entry.state)
                }
                Some(entry) if entry.deep_reorg_epoch < snapshot.deep_reorg_epoch => {
                    stale = lru.pop(hash);
                    if stale.is_some() {
                        self.tree_state_metrics.evictions(1);
                    }
                    None
                }
                _ => None,
            }
        };
        drop(stale);
        if hit.is_some() {
            self.tree_state_metrics.hit();
        }
        hit
    }

    /// Stores a recovery tree state for `(height, hash)` and records the height mapping when
    /// finalized in `snapshot`.
    pub(crate) fn insert_tree_state(
        &self,
        height: u32,
        hash: block::Hash,
        state: Arc<recovery::TreeState>,
        snapshot: &ServingSnapshot,
    ) {
        if self.tree_states_max_entries == 0 {
            return;
        }
        let mut dropped = Vec::new();
        let evictions = {
            let mut lru = self.lock_tree_states();
            if lru
                .peek(&hash)
                .is_some_and(|existing| snapshot.deep_reorg_epoch < existing.deep_reorg_epoch)
            {
                return;
            }
            if let Some(previous) = lru.pop(&hash) {
                dropped.push(previous);
            }
            let mut evictions = 0u64;
            while lru.len() >= self.tree_states_max_entries {
                let Some((_, evicted)) = lru.pop_lru() else {
                    break;
                };
                evictions += 1;
                dropped.push(evicted);
            }
            lru.put(
                hash,
                CachedRecoveryTreeState {
                    height,
                    deep_reorg_epoch: snapshot.deep_reorg_epoch,
                    state,
                },
            );
            evictions
        };
        drop(dropped);
        self.tree_state_metrics.evictions(evictions);
        self.finalized_heights.insert(height, hash, snapshot);
    }

    /// Records a finalized `height -> hash` mapping for an already-cached recovery tree state.
    pub(crate) fn record_finalized_tree_state(
        &self,
        height: u32,
        hash: block::Hash,
        snapshot: &ServingSnapshot,
    ) {
        if self.tree_states_max_entries > 0 {
            self.finalized_heights.insert(height, hash, snapshot);
        }
    }

    /// Coalesces concurrent recovery tree-state misses for the same `flight_key`.
    pub(crate) async fn get_or_compute_tree_state<F, Fut>(
        &self,
        flight_key: RecoveryTreeFlightKey,
        compute: F,
    ) -> Result<Arc<recovery::TreeState>, Status>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Arc<recovery::TreeState>, Status>>,
    {
        if self.tree_states_max_entries == 0 {
            return compute().await;
        }
        self.tree_state_metrics.miss();
        self.tree_state_flights.run(flight_key, compute).await.map_err(|_| {
            Status::unavailable("too many concurrent recovery requests; retry shortly")
        })?
    }

    fn insert_sections(&self, hash: block::Hash, height: u32, deep_reorg_epoch: u64, bytes: Bytes) {
        if self.sections_max_bytes == 0 {
            return;
        }
        let entry = CachedSections { height, deep_reorg_epoch, bytes };
        let cost = entry.accounted_bytes();
        if cost > self.sections_max_bytes {
            return;
        }
        let mut dropped = Vec::new();
        let (total_bytes, evictions) = {
            let mut lru = self.lock_sections();
            if lru
                .map
                .peek(&hash)
                .is_some_and(|existing| deep_reorg_epoch < existing.deep_reorg_epoch)
            {
                return;
            }
            if let Some(previous) = lru.map.pop(&hash) {
                lru.bytes = lru.bytes.saturating_sub(previous.accounted_bytes());
                dropped.push(previous);
            }
            let mut evictions = 0u64;
            while lru.bytes.saturating_add(cost) > self.sections_max_bytes {
                let Some((_, evicted)) = lru.map.pop_lru() else {
                    break;
                };
                lru.bytes = lru.bytes.saturating_sub(evicted.accounted_bytes());
                evictions += 1;
                dropped.push(evicted);
            }
            lru.bytes = lru.bytes.saturating_add(cost);
            lru.map.put(hash, entry);
            (lru.bytes, evictions)
        };
        drop(dropped);
        self.section_metrics.set_bytes(total_bytes);
        self.section_metrics.evictions(evictions);
    }

    fn lock_sections(&self) -> MutexGuard<'_, SectionLru> {
        self.sections.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_tree_states(&self) -> MutexGuard<'_, LruCache<block::Hash, CachedRecoveryTreeState>> {
        self.tree_states.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
struct SectionLru {
    map: LruCache<block::Hash, CachedSections>,
    bytes: usize,
}

#[derive(Clone, Debug)]
struct CachedSections {
    height: u32,
    deep_reorg_epoch: u64,
    bytes: Bytes,
}

impl CachedSections {
    const fn accounted_bytes(&self) -> usize {
        self.bytes.len().saturating_add(SECTION_ENTRY_OVERHEAD_BYTES)
    }
}

#[derive(Clone, Debug)]
struct CachedRecoveryTreeState {
    height: u32,
    deep_reorg_epoch: u64,
    state: Arc<recovery::TreeState>,
}
