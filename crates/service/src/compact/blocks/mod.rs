//! Block and block-range requests, served from the volatile head and the compact index. A
//! block request by height above the visible tip is served from the node.

mod frames;
mod node;
mod projected;
mod range;

use std::{sync::Arc, time::Duration};

use prost::Message as _;
use tokio_stream::StreamExt;
use tonic::{Request, Response, Status};
use zakura_chain::block;
use ztreamer_backend::{BlockHandle, StateBackend};
use ztreamer_chain::codec::{EncodedBlockRecord, ProtobufBlockRecord, StoredBlock};
use ztreamer_index::index::IndexError;
use ztreamer_protocol::{EncodedCompactBlock, EncodedRangeFrames, proto};
use ztreamer_sync::head::ServingSnapshot;

use self::{
    frames::RangeFrameCursor,
    node::node_block,
    projected::ProjectedRangeCursor,
    range::{RangeCursor, range_heights},
};
use super::{
    BlockKey, CompactService, RpcStream, ensure_ready,
    idle::{StreamTimeouts, idle_guarded_stream},
    reorganized,
    work_limit::{WorkClass, WorkPermit},
};
use crate::project::{
    PoolSelection, TransparentOverlay, WireProjector, add_transparent_txs, project_block,
};

/// Default no-progress idle timeout for `GetBlockRange` and `GetBlockRangeNullifiers` streams.
pub const DEFAULT_RANGE_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) const RANGE_STREAM_IDLE_TIMEOUT_MESSAGE: &str =
    "block range stream timed out waiting for client progress";

impl CompactService {
    /// Returns a decoded block, optionally projected to nullifiers.
    ///
    /// Full `GetBlock` responses (`nullifiers == false`) overlay legacy transparent inputs and
    /// outputs (`vin`/`vout`) on demand from the node's full block, and post-quantum transparent
    /// inputs and outputs (`pqVin`/`pqVout`) when `pq_compact_support` is enabled at or above NU8.
    pub async fn block(
        &self,
        request: proto::BlockId,
        nullifiers: bool,
    ) -> Result<proto::CompactBlock, Status> {
        let key = BlockKey::try_from(request)?;
        let permit = self.work_limit(WorkClass::UnaryBlock).admit().await?;
        let (record, full) = self.block_as::<ProtobufBlockRecord>(key, &permit).await?;
        let block = project_block(record.0, PoolSelection::ALL_SHIELDED, nullifiers);
        if nullifiers {
            return Ok(block);
        }
        let overlay =
            TransparentOverlay { legacy: true, pq: self.pq_compact_active_at(block.height as u32) };
        let full = match full {
            Some(full) => full,
            None => full_block_for(self.backend.as_ref(), &block).await?,
        };
        overlay_transparent(block, full, overlay, permit).await
    }

    /// Answers `GetBlock`, or `GetBlockNullifiers` when `nullifiers` is set.
    ///
    /// Indexed nullifier requests stay on the encoded compact index fast path without fetching
    /// full blocks; above-tip requests still fetch from the node.
    pub async fn encoded_block(
        &self,
        request: proto::BlockId,
        nullifiers: bool,
    ) -> Result<EncodedCompactBlock, Status> {
        if !nullifiers {
            return self.block(request, false).await.map(Into::into);
        }
        let key = BlockKey::try_from(request)?;
        let permit = self.work_limit(WorkClass::UnaryBlock).admit().await?;
        let (record, _) = self.block_as::<EncodedBlockRecord>(key, &permit).await?;
        WireProjector::new(PoolSelection::ALL_SHIELDED, true).project_block(&record.block)
    }

    /// The block that `key` names, as `T`, plus the full block handle when it was fetched from the
    /// node above the visible tip.
    ///
    /// A height above the visible tip comes from the node, as lightwalletd serves a block that
    /// is not in its cache. A stale head source does not stop this: the block comes from the
    /// best chain of the node, not from the head that the service follows. Every other request,
    /// a hash included, comes from the volatile head or the index.
    async fn block_as<T: StoredBlock + Send + 'static>(
        &self,
        key: BlockKey,
        permit: &WorkPermit,
    ) -> Result<(T, Option<BlockHandle>), Status> {
        let snapshot = self.snapshot();
        ensure_ready(&snapshot)?;
        match key {
            BlockKey::Height(height)
                if snapshot.visible_tip.is_none_or(|tip| height > tip.height) =>
            {
                let (record, full) = node_block(self.backend.as_ref(), height, permit).await?;
                Ok((T::from_record(&record), Some(full)))
            }
            key => Ok((self.indexed_record_as(&snapshot, key, permit).await?, None)),
        }
    }

    /// Answers uncompressed `GetBlockRange` (`nullifiers = false`) or `GetBlockRangeNullifiers`
    /// (`nullifiers = true`) with pre-framed, pre-batched gRPC chunks, bypassing per-block `Bytes`
    /// allocations and tonic's `ProstEncoder`. Falls back to the standard path when transparent or
    /// PQ overlays require full blocks from the node.
    pub(crate) async fn encoded_range_frames(
        &self,
        request: Request<proto::BlockRange>,
        nullifiers: bool,
    ) -> Result<EncodedRangeFrames, Status> {
        let pools = PoolSelection::from_range_request(
            &request.get_ref().pool_types,
            nullifiers,
            self.pq_compact_support,
            self.effective_ironwood_payload_support(&self.snapshot()),
        )?;
        let (start, end) = range_heights(request.get_ref())?;
        if self.range_needs_full_blocks(pools, start, end) {
            return Ok(EncodedRangeFrames::Fallback(request));
        }
        let pools = if nullifiers {
            pools
        } else {
            pools.upgrade_pre_ironwood(self.range_has_ironwood(start, end))
        };
        let admitted = self.admit_range(request.get_ref()).await?;
        let stream = RangeFrameCursor::into_stream(
            Arc::clone(&self.index),
            admitted,
            pools,
            nullifiers,
            self.nu9_activation_height(),
            self.range_stream_idle_timeout,
        );
        Ok(EncodedRangeFrames::Frames(Response::new(stream)))
    }

    /// Answers `GetBlockRange`, or `GetBlockRangeNullifiers` when `nullifiers` is set.
    pub async fn encoded_range(
        &self,
        request: proto::BlockRange,
        nullifiers: bool,
    ) -> Result<RpcStream<EncodedCompactBlock>, Status> {
        let pools = PoolSelection::from_range_request(
            &request.pool_types,
            nullifiers,
            self.pq_compact_support,
            self.effective_ironwood_payload_support(&self.snapshot()),
        )?;
        let (start, end) = range_heights(&request)?;
        if self.range_needs_full_blocks(pools, start, end) {
            return Ok(Box::pin(
                self.range(request, nullifiers).await?.map(|block| block.map(Into::into)),
            ));
        }
        self.shielded_encoded_range(request, pools, nullifiers, start, end).await
    }

    async fn shielded_encoded_range(
        &self,
        request: proto::BlockRange,
        pools: PoolSelection,
        nullifiers: bool,
        start: u32,
        end: u32,
    ) -> Result<RpcStream<EncodedCompactBlock>, Status> {
        let pools = if nullifiers {
            pools
        } else {
            pools.upgrade_pre_ironwood(self.range_has_ironwood(start, end))
        };
        if !nullifiers && pools.is_all() {
            let (stream, permit) =
                self.range_as(request, |record: EncodedBlockRecord| Ok(record.block)).await?;
            return Ok(self.guard_range_stream(stream, permit));
        }
        let (stream, permit) =
            self.projected_encoded_range_stream(request, pools, nullifiers).await?;
        Ok(self.guard_range_stream(stream, permit))
    }

    /// Streams decoded blocks with the requested pool/nullifier projection.
    pub async fn range(
        &self,
        request: proto::BlockRange,
        nullifiers: bool,
    ) -> Result<RpcStream<proto::CompactBlock>, Status> {
        let pools = PoolSelection::from_range_request(
            &request.pool_types,
            nullifiers,
            self.pq_compact_support,
            self.effective_ironwood_payload_support(&self.snapshot()),
        )?;
        let (start, end) = range_heights(&request)?;
        if !self.range_needs_full_blocks(pools, start, end) {
            let encoded =
                self.shielded_encoded_range(request, pools, nullifiers, start, end).await?;
            return Ok(Box::pin(encoded.map(|block| {
                block.and_then(|encoded| {
                    proto::CompactBlock::decode(encoded.to_bytes()).map_err(|error| {
                        Status::internal(format!("failed to decode compact block: {error}"))
                    })
                })
            })));
        }
        let (blocks, permit) = if pools.ironwood_opaque_payloads && !nullifiers {
            let (encoded, permit) =
                self.projected_encoded_range_stream(request, pools, false).await?;
            let decoded: RpcStream<proto::CompactBlock> = Box::pin(encoded.map(|block| {
                block.and_then(|encoded| {
                    proto::CompactBlock::decode(encoded.to_bytes()).map_err(|error| {
                        Status::internal(format!("failed to decode compact block: {error}"))
                    })
                })
            }));
            (decoded, permit)
        } else {
            self.range_as(request, move |record: ProtobufBlockRecord| {
                Ok(project_block(record.0, pools, nullifiers))
            })
            .await?
        };
        let backend = Arc::clone(&self.backend);
        let nu8 = self.nu8_activation_height();
        let mut failed = false;
        let overlay_permit = permit.clone();
        // Transparent and PQ compact data is deliberately fetched on demand, outside the compact
        // index. Obviously this is extremely slow. Transparent scanning is not a recommended use
        // case.
        let overlaid = blocks
            .then(move |block| {
                let backend = Arc::clone(&backend);
                let permit = overlay_permit.clone();
                async move {
                    let block = block?;
                    let overlay = pools.transparent_overlay(
                        nu8.is_some_and(|height| (block.height as u32) >= height),
                    );
                    if overlay.is_empty() {
                        return Ok(block);
                    }
                    let full = full_block_for(backend.as_ref(), &block).await?;
                    overlay_transparent(block, full, overlay, permit).await
                }
            })
            // A failed fetch does not stop the next fetch. Stop the stream at its first
            // error, as the index stream does.
            .map_while(move |block| {
                if failed {
                    return None;
                }
                failed = block.is_err();
                Some(block)
            });
        Ok(self.guard_range_stream(overlaid, permit))
    }

    fn guard_range_stream<T, S>(&self, stream: S, permit: WorkPermit) -> RpcStream<T>
    where
        T: Send + 'static,
        S: tokio_stream::Stream<Item = Result<T, Status>> + Send + 'static,
    {
        idle_guarded_stream(
            stream,
            permit,
            StreamTimeouts {
                idle: self.range_stream_idle_timeout,
                max_duration: None,
                message: RANGE_STREAM_IDLE_TIMEOUT_MESSAGE,
            },
        )
    }

    fn pq_compact_active_at(&self, height: u32) -> bool {
        self.pq_compact_support && self.nu8_activation_height().is_some_and(|nu8| height >= nu8)
    }

    /// Returns `true` when the requested range reaches or exceeds the network's NU6.3 (Ironwood)
    /// activation height (`start.max(end) >= nu6_3`).
    ///
    /// When this returns `false`, the entire requested range is strictly below `Nu6_3` (or `Nu6_3`
    /// is unscheduled on this network), so a consensus-valid index holds no Ironwood actions in
    /// the range and `[Sapling, Orchard]` can safely upgrade to every shielded pool.
    fn range_has_ironwood(&self, start: u32, end: u32) -> bool {
        self.ironwood_activation_height().is_some_and(|nu6_3| start.max(end) >= nu6_3)
    }

    fn range_needs_full_blocks(&self, pools: PoolSelection, start: u32, end: u32) -> bool {
        pools.transparent
            || (pools.pq_transparent
                && self.nu8_activation_height().is_some_and(|nu8| start.max(end) >= nu8))
    }

    /// Validates range endpoints, readiness, and tip freshness, then acquires a shared
    /// [`WorkClass::Ranges`] admission permit.
    async fn admit_range(&self, request: &proto::BlockRange) -> Result<AdmittedRange, Status> {
        let (start, end) = range_heights(request)?;
        let snapshot = self.snapshot();
        ensure_ready(&snapshot)?;
        let visible_tip =
            snapshot.visible_tip.ok_or_else(|| Status::unavailable("compact index is empty"))?;
        if start > visible_tip.height || end > visible_tip.height {
            return Err(Status::out_of_range(format!(
                "range exceeds compact tip {}",
                visible_tip.height
            )));
        }
        if !snapshot.tip_fresh
            && snapshot
                .durable_tip
                .is_none_or(|durable| start > durable.height || end > durable.height)
        {
            return Err(Status::unavailable("canonical head source is stale"));
        }
        let permit = self.work_limit(WorkClass::Ranges).admit().await?;
        Ok(AdmittedRange { start, end, snapshot, permit })
    }

    /// Streams wire-projected encoded compact blocks, reading borrowed LMDB slices directly into
    /// one byte-bounded chunk [`Bytes`] slab with a reusable [`WireProjector`].
    async fn projected_encoded_range_stream(
        &self,
        request: proto::BlockRange,
        pools: PoolSelection,
        nullifiers: bool,
    ) -> Result<(RpcStream<EncodedCompactBlock>, WorkPermit), Status> {
        let admitted = self.admit_range(&request).await?;
        Ok(ProjectedRangeCursor::into_stream_and_permit(
            Arc::clone(&self.index),
            admitted,
            pools,
            nullifiers,
            self.nu9_activation_height(),
        ))
    }

    async fn range_as<T: StoredBlock + Send + 'static, B: Send + 'static>(
        &self,
        request: proto::BlockRange,
        project: impl Fn(T) -> Result<B, Status> + Send + 'static,
    ) -> Result<(RpcStream<B>, WorkPermit), Status> {
        let AdmittedRange { start, end, snapshot, permit } = self.admit_range(&request).await?;
        let durable_tip = snapshot.durable_tip.map(|tip| tip.height);
        let volatile = durable_tip
            .is_none_or(|tip| start.max(end) > tip)
            .then(|| snapshot.volatile_slice(false));
        let index = Arc::clone(&self.index);
        let mut cursor = RangeCursor::new(start, end, durable_tip);
        let mut records = Vec::<T>::new().into_iter();
        let stream: RpcStream<B> = Box::pin(tokio_stream::iter(std::iter::from_fn(move || {
            loop {
                if let Some(record) = records.next() {
                    cursor.record_last(record.hash(), record.previous_hash());
                    let block = project(record);
                    if block.is_err() {
                        records = Vec::new().into_iter();
                        cursor.stop();
                    }
                    return Some(block);
                }
                let (height, chunk_end, durable) = cursor.next_chunk()?;
                let mut chunk = Vec::with_capacity(64);
                let result = if durable {
                    index.latest().and_then(|index_snapshot| {
                        index_snapshot.read_blocks(height, chunk_end, |record| {
                            chunk.push(record);
                            true
                        })
                    })
                } else {
                    let Some(volatile) = &volatile else {
                        return Some(Err(
                            cursor.map_read_error(IndexError::Coverage { height }, false)
                        ));
                    };
                    let ascending = cursor.ascending();
                    (0..=height.abs_diff(chunk_end)).try_for_each(|offset| {
                        let height = if ascending { height + offset } else { height - offset };
                        chunk.push(T::from_record(
                            volatile.block(height).ok_or(IndexError::Coverage { height })?,
                        ));
                        Ok(())
                    })
                };
                if let Err(error) = result {
                    return Some(Err(cursor.map_read_error(error, durable)));
                }
                if let Some(first) = chunk.first()
                    && let Err(status) =
                        cursor.check_continuity(first.height(), first.hash(), first.previous_hash())
                {
                    return Some(Err(status));
                }
                cursor.advance(chunk_end);
                records = chunk.into_iter();
            }
        })));
        Ok((stream, permit))
    }
}

/// A validated block-range request together with its serving snapshot and `Ranges` work permit.
pub(crate) struct AdmittedRange {
    pub(crate) start: u32,
    pub(crate) end: u32,
    pub(crate) snapshot: ServingSnapshot,
    pub(crate) permit: WorkPermit,
}

/// Returns `true` when durable `(4, 1)` Ironwood opaque payload coverage reaches
/// `required_through`, either via the verified LMDB watermark or because `required_through` is
/// strictly below a scheduled NU9 activation height.
pub(crate) const fn durable_ironwood_payloads_covered(
    nu9_activation: Option<u32>,
    through: Option<u32>,
    required_through: u32,
) -> bool {
    if let Some(through) = through
        && through >= required_through
    {
        return true;
    }
    matches!(nu9_activation, Some(activation) if required_through < activation)
}

async fn full_block_for(
    backend: &dyn StateBackend,
    block: &proto::CompactBlock,
) -> Result<BlockHandle, Status> {
    let hash = block::Hash(
        block
            .hash
            .as_slice()
            .try_into()
            .map_err(|_| Status::internal("invalid compact block hash"))?,
    );
    backend.block(hash).await?.ok_or_else(|| reorganized(block.height as u32))
}

async fn overlay_transparent(
    mut block: proto::CompactBlock,
    full: BlockHandle,
    overlay: TransparentOverlay,
    permit: WorkPermit,
) -> Result<proto::CompactBlock, Status> {
    permit
        .into_spawn_blocking(move || {
            add_transparent_txs(&mut block, full.view().transactions(), overlay)?;
            Ok::<_, Status>(block)
        })
        .await
        .map_err(|error| Status::internal(format!("transparent overlay failed: {error}")))?
}

#[cfg(test)]
mod tests;
