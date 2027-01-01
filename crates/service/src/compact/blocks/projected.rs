//! Byte-bounded slab cursor for wire-projected `EncodedCompactBlock` streams (used when response
//! compression is negotiated or when a transparent overlay consumes a projected stream).

use std::{ops::Range, sync::Arc};

use prost::bytes::Bytes;
use tonic::Status;
use ztreamer_chain::codec::{RecordHeader, StoredBlock as _};
use ztreamer_index::index::{Index, IndexError};
use ztreamer_protocol::EncodedCompactBlock;
use ztreamer_sync::head::VolatileSlice;

use super::{
    AdmittedRange,
    range::{
        INITIAL_SLAB_BYTES_PER_BLOCK, RangeCursor, next_slab_bytes_per_block, slab_capacity_hint,
    },
};
use crate::{
    compact::{RpcStream, work_limit::WorkPermit},
    project::{PoolSelection, WireProjector},
};

/// Byte target for one encoded range chunk slab before yielding to transport backpressure.
///
/// Always includes at least one block, capping buffered payload memory far below a 64-block dense
/// chunk.
const ENCODED_RANGE_CHUNK_TARGET_BYTES: usize = 256 * 1024;

/// Cursor that projects durable and volatile self-contained compact blocks (including `(4, 1)`
/// Ironwood opaque payload splicing) into one byte-bounded [`Bytes`] slab per chunk.
pub(crate) struct ProjectedRangeCursor {
    index: Arc<Index>,
    volatile: Option<VolatileSlice>,
    include_payloads: bool,
    cursor: RangeCursor,
    projector: WireProjector,
    chunk_slab: Bytes,
    slices: Vec<Range<usize>>,
    slice_index: usize,
    prev_bytes_per_block: usize,
    pending_error: Option<Status>,
    volatile_compact: Vec<u8>,
    volatile_payloads: Vec<u8>,
}

impl ProjectedRangeCursor {
    /// Opens an unguarded [`RpcStream<EncodedCompactBlock>`] along with its admitted
    /// [`WorkPermit`], ready for the caller to wrap in `idle_guarded_stream`.
    pub(crate) fn into_stream_and_permit(
        index: Arc<Index>,
        admitted: AdmittedRange,
        pools: PoolSelection,
        nullifiers: bool,
    ) -> (RpcStream<EncodedCompactBlock>, WorkPermit) {
        let durable_tip = admitted.snapshot.durable_tip;
        let include_payloads = pools.ironwood_opaque_payloads && !nullifiers;
        let volatile = durable_tip
            .is_none_or(|tip| admitted.start.max(admitted.end) > tip.height)
            .then(|| admitted.snapshot.volatile_slice());
        let cursor = Self {
            index,
            volatile,
            include_payloads,
            cursor: RangeCursor::new(admitted.start, admitted.end, durable_tip),
            projector: WireProjector::new(pools, nullifiers),
            chunk_slab: Bytes::new(),
            slices: Vec::with_capacity(64),
            slice_index: 0,
            prev_bytes_per_block: INITIAL_SLAB_BYTES_PER_BLOCK,
            pending_error: None,
            volatile_compact: Vec::new(),
            volatile_payloads: Vec::new(),
        };
        (Box::pin(tokio_stream::iter(cursor)), admitted.permit)
    }

    fn load_durable_chunk(
        &mut self,
        height: u32,
        chunk_end: u32,
        slab: &mut Vec<u8>,
    ) -> (Option<RecordHeader>, Option<RecordHeader>, Option<Status>) {
        let mut chunk_first = None;
        let mut chunk_last = None;
        let mut status_failure = None;
        let include_payloads = self.include_payloads;
        let index = Arc::clone(&self.index);
        let result = index.latest().and_then(|index_snapshot| {
            self.cursor.check_durable_anchor(&index_snapshot)?;
            index_snapshot.read_encoded_blocks(height, chunk_end, |record| {
                chunk_first.get_or_insert(record.header);
                let offset = slab.len();
                if include_payloads {
                    if let Err(status) = self.projector.project_into_with_ironwood_payloads(
                        record.payload,
                        record.ironwood_payloads,
                        slab,
                    ) {
                        status_failure = Some(status);
                        return Ok(false);
                    }
                } else {
                    self.projector.project_into(record.payload, slab)?;
                }
                chunk_last = Some(record.header);
                self.slices.push(offset..slab.len());
                Ok(slab.len() < ENCODED_RANGE_CHUNK_TARGET_BYTES)
            })
        });
        if let Err(error) = result {
            return (chunk_first, chunk_last, Some(self.cursor.map_read_error(error, true)));
        }
        (chunk_first, chunk_last, status_failure)
    }

    fn load_volatile_chunk(
        &mut self,
        height: u32,
        chunk_end: u32,
        slab: &mut Vec<u8>,
    ) -> (Option<RecordHeader>, Option<RecordHeader>, Option<Status>) {
        let Some(volatile) = self.volatile.clone() else {
            return (
                None,
                None,
                Some(self.cursor.map_read_error(IndexError::Coverage { height }, false)),
            );
        };
        let mut chunk_first = None;
        let mut chunk_last = None;
        let ascending = self.cursor.ascending();
        for offset in 0..=height.abs_diff(chunk_end) {
            let h = if ascending { height + offset } else { height - offset };
            let Some(record) = volatile.block(h) else {
                return (
                    chunk_first,
                    chunk_last,
                    Some(self.cursor.map_read_error(IndexError::Coverage { height: h }, false)),
                );
            };
            let header = RecordHeader::from_record(record);
            chunk_first.get_or_insert(header);
            record.encode_wire_parts(
                self.include_payloads,
                &mut self.volatile_compact,
                &mut self.volatile_payloads,
            );
            let start_offset = slab.len();
            if self.include_payloads {
                if let Err(status) = self.projector.project_into_with_ironwood_payloads(
                    &self.volatile_compact,
                    &self.volatile_payloads,
                    slab,
                ) {
                    return (chunk_first, chunk_last, Some(status));
                }
            } else if let Err(error) = self.projector.project_into(&self.volatile_compact, slab) {
                return (
                    chunk_first,
                    chunk_last,
                    Some(self.cursor.map_read_error(IndexError::from(error), false)),
                );
            }
            chunk_last = Some(header);
            self.slices.push(start_offset..slab.len());
            if slab.len() >= ENCODED_RANGE_CHUNK_TARGET_BYTES {
                break;
            }
        }
        (chunk_first, chunk_last, None)
    }
}

impl Iterator for ProjectedRangeCursor {
    type Item = Result<EncodedCompactBlock, Status>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(range) = self.slices.get(self.slice_index).cloned() {
                self.slice_index += 1;
                return Some(Ok(EncodedCompactBlock::from_encoded(self.chunk_slab.slice(range))));
            }
            if let Some(status) = self.pending_error.take() {
                return Some(Err(status));
            }
            self.chunk_slab = Bytes::new();
            let (height, chunk_end, durable) = self.cursor.next_chunk()?;
            let block_count = height.abs_diff(chunk_end) as usize + 1;
            let mut slab =
                Vec::with_capacity(slab_capacity_hint(block_count, self.prev_bytes_per_block));
            self.slices.clear();
            self.slice_index = 0;

            let (chunk_first, chunk_last, chunk_error) = if durable {
                self.load_durable_chunk(height, chunk_end, &mut slab)
            } else {
                self.load_volatile_chunk(height, chunk_end, &mut slab)
            };
            if let Some(first) = chunk_first
                && let Err(status) =
                    self.cursor.check_continuity(first.height, first.hash, first.previous_hash)
            {
                self.slices.clear();
                return Some(Err(status));
            }
            if let Some(status) = chunk_error {
                self.cursor.stop();
                // Deliver any blocks projected cleanly before the error, then the error itself,
                // matching `RangeFrameCursor`.
                if self.slices.is_empty() {
                    return Some(Err(status));
                }
                self.pending_error = Some(status);
                self.chunk_slab = Bytes::from(slab);
                continue;
            }
            if let Some(header) = chunk_last {
                self.cursor.record_last(header.hash, header.previous_hash);
                self.cursor.advance(header.height);
            } else {
                self.cursor.advance(chunk_end);
            }
            self.prev_bytes_per_block = next_slab_bytes_per_block(slab.len(), self.slices.len());
            self.chunk_slab = Bytes::from(slab);
        }
    }
}
