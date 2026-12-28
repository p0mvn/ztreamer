//! Recovery queries use one canonical snapshot and never call the backend.

use std::sync::Arc;

use prost::bytes::Bytes;
use tonic::Status;
use zakura_chain::block::Hash;
use ztreamer_chain::codec::RecordHeader;
use ztreamer_index::index::{BlockId, RecoveryState, SEAL_DEPTH};
use ztreamer_protocol::{
    RpcStream,
    recovery::{self, block::Selector},
};

use super::{
    BlockKey, CompactService,
    cache::RecoveryTreeFlightKey,
    ensure_ready, ensure_tip_ready,
    work_limit::{WorkClass, WorkPermit},
};

/// Chunk size emitted by `GetRecoverySectionRoots` streams.
const SECTION_CHUNK_BYTES: usize = 64 * 1024;

impl CompactService {
    /// Answers `GetRecoveryTreeState` from cache or a single canonical LMDB snapshot.
    pub async fn recovery_tree_state(
        &self,
        request: recovery::Block,
    ) -> Result<recovery::TreeState, Status> {
        let snapshot = self.snapshot();
        ensure_ready(&snapshot)?;
        let key = match request.selector {
            Some(Selector::Height(height)) => BlockKey::Height(height),
            Some(Selector::Hash(hash)) => BlockKey::Hash(parse_hash(hash)?),
            None => return Err(Status::invalid_argument("select a height or block hash")),
        };

        if let Some(cached) = self.cached_tree_state(key, &snapshot) {
            return Ok((*cached).clone());
        }

        let volatile_target = match key {
            BlockKey::Height(height) => snapshot.volatile(height),
            BlockKey::Hash(hash) => snapshot.volatile_head.iter().find(|r| r.hash == hash),
        }
        .map(|record| (record.height, record.hash));
        if let Some((_, hash)) = volatile_target {
            ensure_tip_ready(&snapshot)?;
            if let Some(cached) = self.recovery_cache.get_tree_state_verified(&hash) {
                return Ok((*cached).clone());
            }
        }

        let flight_key = RecoveryTreeFlightKey {
            key,
            generation: snapshot.generation,
            visible_tip: snapshot.visible_tip,
        };
        let state = self
            .recovery_cache
            .get_or_compute_tree_state(flight_key, || async {
                if let Some(cached) = self.cached_tree_state(key, &snapshot) {
                    return Ok(cached);
                }
                if let Some((_, hash)) = volatile_target
                    && let Some(cached) = self.recovery_cache.get_tree_state_verified(&hash)
                {
                    return Ok(cached);
                }
                let permit = self.work_limit(WorkClass::Recovery).admit().await?;
                let index = Arc::clone(&self.index);
                let cache = Arc::clone(&self.recovery_cache);
                let network = Arc::clone(&self.recovery_network);
                let snapshot = snapshot.clone();
                permit
                    .into_spawn_blocking(move || {
                        let reader = index.snapshot(snapshot.generation)?;
                        if let Some((target_height, target_hash)) = volatile_target {
                            let base =
                                snapshot.durable_tip.ok_or_else(behind)?.height.min(target_height);
                            let mut state = reader.recovery_state(base)?.ok_or_else(behind)?;
                            for record in snapshot
                                .volatile_head
                                .iter()
                                .take_while(|record| record.height <= target_height)
                            {
                                state.extend(record)?;
                            }
                            if state.block != BlockId::new(target_height, target_hash) {
                                return Err(Status::aborted("canonical recovery block changed"));
                            }
                            let built = Arc::new(format_tree_state(&network, state));
                            cache.insert_tree_state(
                                target_height,
                                target_hash,
                                Arc::clone(&built),
                                &snapshot,
                            );
                            return Ok(built);
                        }

                        let target = match key {
                            BlockKey::Height(height) => reader.block::<RecordHeader>(height)?,
                            BlockKey::Hash(hash) => {
                                reader.block_by_hash::<RecordHeader>(hash)?.ok_or_else(|| {
                                    Status::not_found("block is not in the indexed canonical chain")
                                })?
                            }
                        };
                        if let Some(cached) = cache.get_tree_state_verified(&target.hash) {
                            cache.record_finalized_tree_state(
                                target.height,
                                target.hash,
                                &snapshot,
                            );
                            return Ok(cached);
                        }
                        let state = reader.recovery_state(target.height)?.ok_or_else(behind)?;
                        if state.block != BlockId::new(target.height, target.hash) {
                            return Err(Status::aborted("canonical recovery block changed"));
                        }
                        let built = Arc::new(format_tree_state(&network, state));
                        cache.insert_tree_state(
                            target.height,
                            target.hash,
                            Arc::clone(&built),
                            &snapshot,
                        );
                        Ok(built)
                    })
                    .await
                    .map_err(|error| Status::unavailable(format!("LMDB reader failed: {error}")))?
            })
            .await?;
        Ok((*state).clone())
    }

    /// Answers `GetRecoverySectionRoots`, holding the
    /// [`WorkLimits::recovery`](crate::WorkLimits::recovery) permit for the lifetime of the
    /// returned stream.
    pub async fn recovery_section_roots(
        &self,
        request: recovery::SectionRequest,
    ) -> Result<RpcStream<recovery::SectionChunk>, Status> {
        let snapshot = self.snapshot();
        ensure_tip_ready(&snapshot)?;
        let hash = parse_hash(request.hash)?;
        if snapshot.volatile_head.iter().any(|record| record.hash == hash) {
            return Err(Status::failed_precondition("recovery sections need a finalized block"));
        }
        let finalized_max = snapshot.visible_tip.and_then(|tip| tip.height.checked_sub(SEAL_DEPTH));
        let permit = self.work_limit(WorkClass::Recovery).admit().await?;
        let index = Arc::clone(&self.index);
        let network = Arc::clone(&self.recovery_network);
        let generation = snapshot.generation;
        let bytes = self
            .recovery_cache
            .get_or_compute_sections(hash, finalized_max, snapshot.deep_reorg_epoch, || async {
                permit
                    .spawn_blocking(move || {
                        let reader = index.snapshot(generation)?;
                        let target =
                            reader.block_by_hash::<RecordHeader>(hash)?.ok_or_else(|| {
                                Status::not_found("block is not in the indexed canonical chain")
                            })?;
                        if finalized_max.is_none_or(|max| target.height > max) {
                            return Err(Status::failed_precondition(
                                "recovery sections need a finalized block",
                            ));
                        }
                        let encoded = reader
                            .recovery_sections(&network, target.height)?
                            .ok_or_else(behind)?;
                        Ok::<_, Status>((target.height, Bytes::from(encoded)))
                    })
                    .await
                    .map_err(|error| Status::unavailable(format!("LMDB reader failed: {error}")))?
            })
            .await?;
        Ok(section_chunks(bytes, permit))
    }

    fn cached_tree_state(
        &self,
        key: BlockKey,
        snapshot: &ztreamer_sync::head::ServingSnapshot,
    ) -> Option<Arc<recovery::TreeState>> {
        match key {
            BlockKey::Height(height) => {
                self.recovery_cache.get_tree_state_by_finalized_height(height, snapshot)
            }
            BlockKey::Hash(hash) => {
                self.recovery_cache.get_finalized_tree_state_by_hash(&hash, snapshot)
            }
        }
    }
}

fn parse_hash(hash: Vec<u8>) -> Result<Hash, Status> {
    hash.try_into().map(Hash).map_err(|_| Status::invalid_argument("expected a 32-byte block hash"))
}

fn behind() -> Status {
    Status::unavailable("recovery index is catching up")
}

fn format_tree_state(network: &str, state: RecoveryState) -> recovery::TreeState {
    let [sapling, orchard, ironwood] = state.trees.map(|tree| {
        Some(recovery::PoolState {
            notes: tree.notes(),
            root: tree.root().map(|root| root.to_vec()),
            frontier: tree.to_bytes(),
        })
    });
    recovery::TreeState {
        network: network.to_owned(),
        height: state.block.height,
        hash: state.block.hash.0.to_vec(),
        sapling,
        orchard,
        ironwood,
    }
}

fn section_chunks(bytes: Bytes, permit: WorkPermit) -> RpcStream<recovery::SectionChunk> {
    let mut offset = 0usize;
    let mut permit = Some(permit);
    let stream = tokio_stream::iter(std::iter::from_fn(move || {
        if offset >= bytes.len() {
            permit.take();
            return None;
        }
        let end = bytes.len().min(offset + SECTION_CHUNK_BYTES);
        let chunk = bytes.slice(offset..end);
        offset = end;
        Some(Ok(recovery::SectionChunk { data: chunk }))
    }));
    Box::pin(stream)
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroUsize, task::Poll};

    use tokio_stream::StreamExt;
    use tonic::Request;
    use ztreamer_chain::test_utils::mixed_records;
    use ztreamer_protocol::recovery::recovery_server::Recovery as _;

    use super::*;
    use crate::{CacheConfig, WorkLimits, test_utils::EphemeralService};

    #[tokio::test]
    async fn sections_are_finalized_and_volatile_roots_follow_the_pinned_tip() {
        let blocks = mixed_records(140);
        let mut ctx = EphemeralService::with_records(&blocks[..130], None).await;
        while ctx.index.extend_recovery().unwrap().is_some() {}
        let mut snapshot = ctx.service.snapshot();
        snapshot.tip_fresh = true;
        snapshot.visible_tip = Some(BlockId::new(139, blocks[139].hash));
        snapshot.volatile_head = Arc::from(&blocks[130..]);
        ctx.service.snapshots = Arc::new(tokio::sync::watch::channel(snapshot).1);
        let sections = |h: usize| {
            ctx.service.get_recovery_section_roots(Request::new(recovery::SectionRequest {
                hash: blocks[h].hash.0.to_vec(),
            }))
        };
        assert_eq!(sections(40).await.err().unwrap().code(), tonic::Code::FailedPrecondition);
        let mut stream = sections(39).await.unwrap().into_inner();
        let file = stream.next().await.unwrap().unwrap().data;
        assert_eq!(
            file.as_ref(),
            ctx.index.latest().unwrap().recovery_sections("Mainnet", 39).unwrap().unwrap()
        );
        assert!(stream.next().await.is_none());
        let state = ctx
            .service
            .get_recovery_tree_state(Request::new(recovery::Block {
                selector: Some(Selector::Height(139)),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(state.hash, blocks[139].hash.0);
        assert_eq!(state.ironwood.unwrap().notes, u64::from(blocks[139].end_tree_sizes.ironwood));
    }

    #[tokio::test]
    async fn queries_require_local_coverage_and_match_by_hash_and_height() {
        let blocks = mixed_records(140);
        let ctx = EphemeralService::with_records(&blocks, None).await;
        let read = |selector| {
            ctx.service
                .get_recovery_tree_state(Request::new(recovery::Block { selector: Some(selector) }))
        };
        assert_eq!(read(Selector::Height(25)).await.unwrap_err().code(), tonic::Code::Unavailable);
        while ctx.index.extend_recovery().unwrap().is_some() {}
        let hash = blocks[25].hash.0.to_vec();
        let state = read(Selector::Height(25)).await.unwrap().into_inner();
        assert_eq!(state, read(Selector::Hash(hash)).await.unwrap().into_inner());
        assert_eq!(state.sapling.unwrap().notes, u64::from(blocks[25].end_tree_sizes.sapling));
        assert_eq!(
            read(Selector::Hash(vec![0; 31])).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    #[tokio::test]
    async fn section_stream_holds_recovery_permit_until_dropped() {
        let blocks = mixed_records(140);
        let mut ctx = EphemeralService::with_records(&blocks, None).await;
        while ctx.index.extend_recovery().unwrap().is_some() {}
        let mut snapshot = ctx.service.snapshot();
        snapshot.tip_fresh = true;
        ctx.service.snapshots = Arc::new(tokio::sync::watch::channel(snapshot).1);
        let service =
            ctx.service.with_work_limits(WorkLimits::default().with_recovery(NonZeroUsize::new(1)));

        let stream = service
            .recovery_section_roots(recovery::SectionRequest { hash: blocks[20].hash.0.to_vec() })
            .await
            .unwrap();

        let waiting = service.work_limit(WorkClass::Recovery).admit();
        tokio::pin!(waiting);
        assert!(
            std::future::poll_fn(|cx| {
                Poll::Ready(std::future::Future::poll(waiting.as_mut(), cx).is_pending())
            })
            .await,
            "active section stream must keep holding the recovery work permit"
        );

        drop(stream);
        let next = tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
            .await
            .expect("dropping the stream frees the recovery permit")
            .unwrap();
        drop(next);
    }

    #[tokio::test]
    async fn section_chunks_splits_multi_chunk_payload_zero_copy() {
        let payload: Vec<u8> =
            (0..(SECTION_CHUNK_BYTES * 2 + 17)).map(|i| (i % 251) as u8).collect();
        let mut stream = section_chunks(Bytes::from(payload.clone()), WorkPermit::unlimited());
        let mut chunks = Vec::new();
        while let Some(chunk) = stream.next().await {
            chunks.push(chunk.unwrap().data);
        }
        assert_eq!(
            chunks.iter().map(Bytes::len).collect::<Vec<_>>(),
            vec![SECTION_CHUNK_BYTES, SECTION_CHUNK_BYTES, 17]
        );
        let reassembled: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
        assert_eq!(reassembled, payload);
    }

    #[tokio::test]
    async fn recovery_cache_reuses_entries_and_works_when_disabled() {
        let blocks = mixed_records(140);
        let mut ctx = EphemeralService::with_records(&blocks, None).await;
        while ctx.index.extend_recovery().unwrap().is_some() {}
        let mut snapshot = ctx.service.snapshot();
        snapshot.tip_fresh = true;
        ctx.service.snapshots = Arc::new(tokio::sync::watch::channel(snapshot).1);

        let expected_sections =
            ctx.index.latest().unwrap().recovery_sections("Mainnet", 20).unwrap().unwrap();
        let hash = blocks[20].hash.0.to_vec();

        // Warm both caches and verify repeated requests return identical answers.
        let first_state = ctx
            .service
            .recovery_tree_state(recovery::Block { selector: Some(Selector::Height(20)) })
            .await
            .unwrap();
        let second_state = ctx
            .service
            .recovery_tree_state(recovery::Block { selector: Some(Selector::Height(20)) })
            .await
            .unwrap();
        assert_eq!(first_state, second_state);
        assert_eq!(
            first_state,
            ctx.service
                .recovery_tree_state(recovery::Block {
                    selector: Some(Selector::Hash(hash.clone()))
                })
                .await
                .unwrap()
        );

        for _ in 0..2 {
            let mut stream = ctx
                .service
                .recovery_section_roots(recovery::SectionRequest { hash: hash.clone() })
                .await
                .unwrap();
            let file = stream.next().await.unwrap().unwrap().data;
            assert_eq!(file.as_ref(), expected_sections);
            assert!(stream.next().await.is_none());
        }

        // Disabled cache configuration still serves correct answers.
        let disabled = ctx.service.with_cache_config(CacheConfig::disabled());
        let state = disabled
            .recovery_tree_state(recovery::Block { selector: Some(Selector::Height(20)) })
            .await
            .unwrap();
        assert_eq!(state, first_state);
        let mut stream =
            disabled.recovery_section_roots(recovery::SectionRequest { hash }).await.unwrap();
        assert_eq!(stream.next().await.unwrap().unwrap().data.as_ref(), expected_sections);
        assert!(stream.next().await.is_none());
    }
}
