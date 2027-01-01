//! Pre-framed uncompressed range cursor for `GetBlockRange` and `GetBlockRangeNullifiers`.

use std::{sync::Arc, time::Duration};

use tonic::Status;
use ztreamer_index::index::{Index, IndexError};
use ztreamer_protocol::{EncodedBlockBatcher, EncodedBlockFrame, EncodedBlockFrameStream};
use ztreamer_sync::head::VolatileSlice;

use super::{AdmittedRange, RANGE_STREAM_IDLE_TIMEOUT_MESSAGE, range::RangeCursor};
use crate::{
    compact::idle::{StreamTimeouts, idle_guarded_stream},
    project::{PoolSelection, WireProjector},
};

/// Chunked cursor that reads durable and volatile self-contained compact blocks, projects them
/// into reusable scratch buffers (including single-pass zero-decode `(4, 1)` Ironwood opaque
/// payload splicing when selected), and batches them directly into uncompressed gRPC
/// [`EncodedBlockFrame`] chunks.
pub(crate) struct RangeFrameCursor {
    index: Arc<Index>,
    // Retained only when the requested range touches heights above `durable_tip`, so historical
    // streams never pin volatile head blocks across transport backpressure.
    volatile: Option<VolatileSlice>,
    cursor: RangeCursor,
    pools: PoolSelection,
    nullifiers: bool,
    projector: WireProjector,
    batcher: EncodedBlockBatcher,
    pending_error: Option<Status>,
    done: bool,
    scratch: Vec<u8>,
    volatile_compact: Vec<u8>,
    volatile_payloads: Vec<u8>,
}

impl RangeFrameCursor {
    /// Opens an idle-guarded [`EncodedBlockFrameStream`] backed by a new cursor over the admitted
    /// range.
    pub(crate) fn into_stream(
        index: Arc<Index>,
        admitted: AdmittedRange,
        pools: PoolSelection,
        nullifiers: bool,
        idle_timeout: Duration,
    ) -> EncodedBlockFrameStream {
        let durable_tip = admitted.snapshot.durable_tip;
        let volatile = durable_tip
            .is_none_or(|tip| admitted.start.max(admitted.end) > tip.height)
            .then(|| admitted.snapshot.volatile_slice());
        let cursor = Self {
            index,
            volatile,
            cursor: RangeCursor::new(admitted.start, admitted.end, durable_tip),
            pools,
            nullifiers,
            projector: WireProjector::new(pools, nullifiers),
            batcher: EncodedBlockBatcher::new(),
            pending_error: None,
            done: false,
            scratch: Vec::new(),
            volatile_compact: Vec::new(),
            volatile_payloads: Vec::new(),
        };
        idle_guarded_stream(
            tokio_stream::iter(cursor),
            admitted.permit,
            StreamTimeouts {
                idle: idle_timeout,
                max_duration: None,
                message: RANGE_STREAM_IDLE_TIMEOUT_MESSAGE,
            },
        )
    }

    const fn include_ironwood_payloads(&self) -> bool {
        self.pools.ironwood_opaque_payloads && !self.nullifiers
    }

    fn push_raw_payload(&mut self, payload: &[u8]) -> Result<(), Status> {
        if !self.nullifiers && self.pools.is_all() {
            return self.batcher.push_payload(payload);
        }
        self.scratch.clear();
        let passthrough = self
            .projector
            .project_fields(payload, &mut self.scratch)
            .map_err(|error| Status::from(IndexError::from(error)))?;
        if passthrough {
            self.batcher.push_payload(payload)
        } else {
            self.batcher.push_payload(&self.scratch)
        }
    }

    fn push_payload_with_ironwood(
        &mut self,
        payload: &[u8],
        ironwood_tail: &[u8],
    ) -> Result<(), Status> {
        self.scratch.clear();
        self.projector.project_into_with_ironwood_payloads(
            payload,
            ironwood_tail,
            &mut self.scratch,
        )?;
        self.batcher.push_payload(&self.scratch)
    }

    fn push_durable_chunk(&mut self, height: u32, chunk_end: u32) -> (Option<u32>, Option<Status>) {
        let mut last_height = None;
        let mut chunk_error = None;
        let mut checked_first = false;
        let include_payloads = self.include_ironwood_payloads();
        let index = Arc::clone(&self.index);
        let result = index.latest().and_then(|index_snapshot| {
            self.cursor.check_durable_anchor(&index_snapshot)?;
            index_snapshot.read_encoded_blocks(height, chunk_end, |raw| {
                if !checked_first {
                    checked_first = true;
                    if let Err(status) = self.cursor.check_continuity(
                        raw.header.height,
                        raw.header.hash,
                        raw.header.previous_hash,
                    ) {
                        chunk_error = Some(status);
                        return Ok(false);
                    }
                }
                self.cursor.record_last(raw.header.hash, raw.header.previous_hash);
                let push_result = if include_payloads {
                    self.push_payload_with_ironwood(raw.payload, raw.ironwood_payloads)
                } else {
                    self.push_raw_payload(raw.payload)
                };
                if let Err(status) = push_result {
                    chunk_error = Some(status);
                    return Ok(false);
                }
                last_height = Some(raw.header.height);
                // Yield as soon as a frame is ready so transport backpressure, cancellation, and
                // `max_encoding_message_size` bound buffered bytes instead of queueing 64 dense
                // blocks upfront.
                Ok(!self.batcher.has_ready_frame())
            })
        });
        if let Err(error) = result {
            return (last_height, Some(self.cursor.map_read_error(error, true)));
        }
        (last_height, chunk_error)
    }

    fn push_volatile_chunk(
        &mut self,
        height: u32,
        chunk_end: u32,
    ) -> (Option<u32>, Option<Status>) {
        let mut last_height = None;
        let mut checked_first = false;
        let include_payloads = self.include_ironwood_payloads();
        let Some(volatile) = self.volatile.clone() else {
            return (
                last_height,
                Some(self.cursor.map_read_error(IndexError::Coverage { height }, false)),
            );
        };
        let ascending = self.cursor.ascending();
        for offset in 0..=height.abs_diff(chunk_end) {
            let h = if ascending { height + offset } else { height - offset };
            let Some(record) = volatile.block(h) else {
                return (
                    last_height,
                    Some(self.cursor.map_read_error(IndexError::Coverage { height: h }, false)),
                );
            };
            if !checked_first {
                checked_first = true;
                if let Err(status) =
                    self.cursor.check_continuity(record.height, record.hash, record.previous_hash)
                {
                    return (last_height, Some(status));
                }
            }
            self.cursor.record_last(record.hash, record.previous_hash);
            let mut compact = std::mem::take(&mut self.volatile_compact);
            let mut payloads = std::mem::take(&mut self.volatile_payloads);
            record.encode_wire_parts(include_payloads, &mut compact, &mut payloads);
            let push_result = if include_payloads {
                self.push_payload_with_ironwood(&compact, &payloads)
            } else {
                self.push_raw_payload(&compact)
            };
            self.volatile_compact = compact;
            self.volatile_payloads = payloads;
            if let Err(status) = push_result {
                return (last_height, Some(status));
            }
            last_height = Some(h);
            if self.batcher.has_ready_frame() {
                break;
            }
        }
        (last_height, None)
    }
}

impl Iterator for RangeFrameCursor {
    type Item = Result<EncodedBlockFrame, Status>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(frame) = self.batcher.pop_frame() {
                return Some(Ok(frame));
            }
            if let Some(status) = self.pending_error.take() {
                self.done = true;
                return Some(Err(status));
            }
            if self.done {
                return None;
            }
            let Some((height, chunk_end, durable)) = self.cursor.next_chunk() else {
                self.batcher.flush();
                self.done = true;
                return self.batcher.pop_frame().map(Ok);
            };
            let (last_height, chunk_error) = if durable {
                self.push_durable_chunk(height, chunk_end)
            } else {
                self.push_volatile_chunk(height, chunk_end)
            };
            if let Some(status) = chunk_error {
                self.cursor.stop();
                self.batcher.flush();
                self.pending_error = Some(status);
            } else if let Some(last_height) = last_height {
                self.cursor.advance(last_height);
            } else {
                self.cursor.advance(chunk_end);
            }
        }
    }
}
