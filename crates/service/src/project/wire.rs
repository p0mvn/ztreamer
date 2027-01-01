//! Wire-level projection of encoded compact blocks without decoding into Prost structs.

use prost::encoding::{encode_varint, encoded_len_varint, key_len};
use tonic::Status;
use ztreamer_chain::{codec::CodecError, types::IRONWOOD_OPAQUE_PAYLOAD_BYTES};
use ztreamer_index::index::IndexError;
use ztreamer_protocol::EncodedCompactBlock;

use super::{
    PoolSelection,
    fields::{WireField, WireFields},
};

// Field numbers in `compact_formats.proto`.
const BLOCK_VTX: u64 = 7;
const BLOCK_CHAIN_METADATA: u64 = 8;
const BLOCK_IRONWOOD_OPAQUE_PAYLOADS_INCLUDED: u64 = 9;
const TX_SPENDS: u64 = 4;
const TX_OUTPUTS: u64 = 5;
const TX_ACTIONS: u64 = 6;
const TX_IRONWOOD_ACTIONS: u64 = 9;
const TX_ORCHARD_SPEND_NULLIFIERS: u64 = 12;
const TX_IRONWOOD_BUNDLE_VARIANT: u64 = 13;
const TX_JOIN_SPLITS: u64 = 14;
const RECORD_NULLIFIER: u64 = 1;
const RECORD_OUTPUT: u64 = 2;
const OUTPUT_PAYLOAD: u64 = 4;
const ACTION_NULLIFIER: u64 = 1;
const EMPTY_CHAIN_METADATA: [u8; 2] = [((BLOCK_CHAIN_METADATA as u8) << 3) | 2, 0];
const IRONWOOD_OPAQUE_PAYLOADS_INCLUDED_TRUE: [u8; 2] =
    [(BLOCK_IRONWOOD_OPAQUE_PAYLOADS_INCLUDED as u8) << 3, 1];

type PayloadChunks<'a> = std::slice::Iter<'a, [u8; IRONWOOD_OPAQUE_PAYLOAD_BYTES]>;

/// Stateful wire-level projector for encoded compact blocks.
///
/// Reuses internal transaction and JoinSplit scratch buffers across a stream of blocks so
/// hot-path filtering, nullifier projection, and opaque payload splicing avoid per-transaction
/// allocations.
#[derive(Debug)]
pub(crate) struct WireProjector {
    pools: PoolSelection,
    nullifiers: bool,
    tx_buf: Vec<u8>,
    record_buf: Vec<u8>,
}

impl WireProjector {
    /// Creates a wire projector for the selected pools and nullifier mode.
    pub(crate) const fn new(pools: PoolSelection, nullifiers: bool) -> Self {
        Self { pools, nullifiers, tx_buf: Vec::new(), record_buf: Vec::new() }
    }

    /// Projects an encoded compact block as [`super::project_block`] does, without decoding.
    ///
    /// Copies each kept field verbatim and skips each dropped field. For a canonical shielded
    /// index record with `chain_metadata` present, the output bytes match the Prost encoding of
    /// [`super::project_block`]. Does not add transparent data.
    pub(crate) fn project_block(
        &mut self,
        block: &EncodedCompactBlock,
    ) -> Result<EncodedCompactBlock, Status> {
        let raw = block.to_bytes();
        let mut projected = Vec::new();
        let passthrough = self
            .project_fields(&raw, &mut projected)
            .map_err(|error| Status::from(IndexError::from(error)))?;
        if passthrough {
            return Ok(EncodedCompactBlock::from_encoded(raw));
        }
        Ok(EncodedCompactBlock::from_encoded(projected.into()))
    }

    /// Appends the wire projection of one encoded compact block `block` to `out`, reusing the
    /// internal scratch buffers.
    ///
    /// On error, `out` is truncated back to its length before the call.
    pub(crate) fn project_into(
        &mut self,
        block: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CodecError> {
        let start_len = out.len();
        match self.project_fields(block, out) {
            Ok(true) => {
                out.extend_from_slice(block);
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(error) => {
                out.truncate(start_len);
                Err(error)
            }
        }
    }

    /// Projects `block` into `out` in one pass. Returns `Ok(true)` when `block` is a passthrough
    /// (nothing was written to `out`, and the caller may copy or slice `block` directly).
    pub(crate) fn project_fields(
        &mut self,
        block: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<bool, CodecError> {
        let mut modified = false;
        let mut pending_start = 0;
        let mut pending_end = 0;
        let mut fields = WireFields::new(block);
        while let Some(field) = fields.next() {
            let field = field?;
            let field_end = block.len() - fields.remaining();
            match field.number {
                BLOCK_VTX => match self.project_transaction_inner(field.len_value()?, None)? {
                    TxProjection::Passthrough => pending_end = field_end,
                    TxProjection::Dropped => {
                        out.extend_from_slice(&block[pending_start..pending_end]);
                        modified = true;
                        pending_start = field_end;
                        pending_end = field_end;
                    }
                    TxProjection::Projected => {
                        out.extend_from_slice(&block[pending_start..pending_end]);
                        WireField::write_len(BLOCK_VTX, &self.tx_buf, out);
                        modified = true;
                        pending_start = field_end;
                        pending_end = field_end;
                    }
                },
                BLOCK_CHAIN_METADATA if self.nullifiers && field.bytes != EMPTY_CHAIN_METADATA => {
                    let _ = field.len_value()?;
                    out.extend_from_slice(&block[pending_start..pending_end]);
                    out.extend_from_slice(&EMPTY_CHAIN_METADATA);
                    modified = true;
                    pending_start = field_end;
                    pending_end = field_end;
                }
                _ => pending_end = field_end,
            }
        }
        if !modified {
            return Ok(true);
        }
        out.extend_from_slice(&block[pending_start..pending_end]);
        Ok(false)
    }

    /// Projects `block` into `out` in a single pass while splicing contiguous `1,690`-byte
    /// `(4, 1)` Ironwood opaque payloads from `payload_tail` directly into each
    /// `CompactIronwoodOutput.opaquePayload` and appending `ironwoodOpaquePayloadsIncluded = true`
    /// only after exact payload exhaustion.
    ///
    /// On error, `out` is truncated back to its length before the call.
    pub(crate) fn project_into_with_ironwood_payloads(
        &mut self,
        block: &[u8],
        payload_tail: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Status> {
        let start_len = out.len();
        let result = self.project_fields_with_ironwood_payloads(block, payload_tail, out);
        if result.is_err() {
            out.truncate(start_len);
        }
        result.map_err(|error| Status::from(IndexError::from(error)))
    }

    fn project_fields_with_ironwood_payloads(
        &mut self,
        block: &[u8],
        payload_tail: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CodecError> {
        debug_assert!(!self.nullifiers, "opaque payloads are never attached on nullifier streams");
        let (chunks, remainder) = payload_tail.as_chunks::<IRONWOOD_OPAQUE_PAYLOAD_BYTES>();
        if !remainder.is_empty() {
            return Err(CodecError::InvalidRecord);
        }
        let mut payload_chunks = chunks.iter();
        for field in WireFields::new(block) {
            let field = field?;
            match field.number {
                BLOCK_IRONWOOD_OPAQUE_PAYLOADS_INCLUDED => {}
                BLOCK_VTX => match self
                    .project_transaction_inner(field.len_value()?, Some(&mut payload_chunks))?
                {
                    TxProjection::Passthrough => out.extend_from_slice(field.bytes),
                    TxProjection::Dropped => {}
                    TxProjection::Projected => {
                        WireField::write_len(BLOCK_VTX, &self.tx_buf, out);
                    }
                },
                _ => out.extend_from_slice(field.bytes),
            }
        }
        // Fail closed unless every payload slot in the record tail was consumed by an output.
        if payload_chunks.next().is_some() {
            return Err(CodecError::InvalidRecord);
        }
        out.extend_from_slice(&IRONWOOD_OPAQUE_PAYLOADS_INCLUDED_TRUE);
        Ok(())
    }

    fn project_transaction_inner(
        &mut self,
        transaction: &[u8],
        mut payload_chunks: Option<&mut PayloadChunks<'_>>,
    ) -> Result<TxProjection, CodecError> {
        let mut kept_shielded = false;
        let mut modified = false;
        let mut saw_variant_1 = false;
        let mut saw_join_splits = false;
        let mut fields = WireFields::new(transaction);
        while let Some(field) = fields.next() {
            let field = field?;
            let field_start = transaction.len() - fields.remaining() - field.bytes.len();
            let keep = match field.number {
                TX_SPENDS => self.pools.sapling,
                TX_OUTPUTS => self.pools.sapling && !self.nullifiers,
                TX_ACTIONS | TX_ORCHARD_SPEND_NULLIFIERS => self.pools.orchard,
                TX_IRONWOOD_ACTIONS => self.pools.ironwood,
                TX_JOIN_SPLITS => {
                    saw_join_splits = true;
                    self.pools.ironwood || payload_chunks.is_some()
                }
                TX_IRONWOOD_BUNDLE_VARIANT => {
                    let variant = field.varint_value()?;
                    if variant > 1 {
                        return Err(CodecError::InvalidRecord);
                    }
                    if variant == 1 {
                        saw_variant_1 = true;
                    }
                    let keep_variant =
                        variant == 1 && (self.pools.ironwood || payload_chunks.is_some());
                    if !keep_variant {
                        ensure_tx_buf(&mut self.tx_buf, &mut modified, transaction, field_start);
                    } else if modified {
                        self.tx_buf.extend_from_slice(field.bytes);
                    }
                    continue;
                }
                _ => {
                    if modified {
                        self.tx_buf.extend_from_slice(field.bytes);
                    }
                    continue;
                }
            };
            if !keep {
                ensure_tx_buf(&mut self.tx_buf, &mut modified, transaction, field_start);
                continue;
            }
            kept_shielded = true;
            if !(self.nullifiers || (field.number == TX_JOIN_SPLITS && payload_chunks.is_some()))
                || matches!(field.number, TX_SPENDS | TX_ORCHARD_SPEND_NULLIFIERS)
            {
                if modified {
                    self.tx_buf.extend_from_slice(field.bytes);
                }
                continue;
            }

            ensure_tx_buf(&mut self.tx_buf, &mut modified, transaction, field_start);
            let value = field.len_value()?;
            if field.number == TX_JOIN_SPLITS {
                rewrite_join_split(
                    value,
                    self.pools.ironwood,
                    self.nullifiers,
                    payload_chunks.as_deref_mut(),
                    &mut self.record_buf,
                )?;
                WireField::write_len(TX_JOIN_SPLITS, &self.record_buf, &mut self.tx_buf);
            } else {
                WireField::write_len(
                    field.number,
                    extract_action_nullifier(value)?,
                    &mut self.tx_buf,
                );
            }
        }
        // Non-payload modes rely on stored blocks already passing canonical validation at ingest/
        // import; payload-splicing mode re-verifies variant/JoinSplit equivalence before consuming
        // tail chunks.
        if payload_chunks.is_some() && saw_variant_1 != saw_join_splits {
            return Err(CodecError::InvalidRecord);
        }
        // As in `project_block`, a nullifier projection keeps each transaction.
        if !kept_shielded && !self.nullifiers {
            Ok(TxProjection::Dropped)
        } else if modified {
            Ok(TxProjection::Projected)
        } else {
            Ok(TxProjection::Passthrough)
        }
    }
}

enum TxProjection {
    Passthrough,
    Dropped,
    Projected,
}

fn ensure_tx_buf(
    tx_buf: &mut Vec<u8>,
    modified: &mut bool,
    transaction: &[u8],
    field_start: usize,
) {
    if !*modified {
        tx_buf.clear();
        tx_buf.extend_from_slice(&transaction[..field_start]);
        *modified = true;
    }
}

fn rewrite_join_split(
    record: &[u8],
    keep_ironwood: bool,
    nullifiers: bool,
    mut payload_chunks: Option<&mut PayloadChunks<'_>>,
    record_buf: &mut Vec<u8>,
) -> Result<(), CodecError> {
    record_buf.clear();
    for part in WireFields::new(record) {
        let part = part?;
        match part.number {
            RECORD_NULLIFIER if keep_ironwood => {
                let _ = part.len_value()?;
                record_buf.extend_from_slice(part.bytes);
            }
            RECORD_OUTPUT if !nullifiers => {
                let compact = if keep_ironwood { part.len_value()? } else { &[] };
                let payload = payload_chunks
                    .as_deref_mut()
                    .and_then(Iterator::next)
                    .ok_or(CodecError::InvalidRecord)?;
                write_output(compact, payload, record_buf);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Appends one `CompactIronwoodOutput` carrying its selected compact fields followed by its
/// `1,690`-byte `opaquePayload` field.
fn write_output(compact: &[u8], payload: &[u8], out: &mut Vec<u8>) {
    let len = compact.len()
        + key_len(OUTPUT_PAYLOAD as u32)
        + encoded_len_varint(payload.len() as u64)
        + payload.len();
    encode_varint((RECORD_OUTPUT << 3) | 2, out);
    encode_varint(len as u64, out);
    out.extend_from_slice(compact);
    WireField::write_len(OUTPUT_PAYLOAD, payload, out);
}

/// Extracts the encoded `nullifier` field (tag + length + bytes) from one Orchard or legacy
/// Ironwood action without allocating. If the singular field appears more than once on the wire,
/// the last occurrence wins, matching Prost decoding semantics.
fn extract_action_nullifier(action: &[u8]) -> Result<&[u8], CodecError> {
    let mut nullifier: &[u8] = &[];
    for field in WireFields::new(action) {
        let field = field?;
        if field.number == ACTION_NULLIFIER {
            let value = field.len_value()?;
            if value.len() != 32 {
                return Err(CodecError::InvalidRecord);
            }
            nullifier = field.bytes;
        }
    }
    Ok(nullifier)
}
