//! Wire-level projection of encoded compact blocks without decoding into Prost structs.

use tonic::Status;
use ztreamer_chain::{
    codec::CodecError,
    types::{IRONWOOD_OPAQUE_PAYLOAD_BYTES, IronwoodTxPayloadsRef},
};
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
const TX_INDEX: u64 = 1;
const TX_SPENDS: u64 = 4;
const TX_OUTPUTS: u64 = 5;
const TX_ACTIONS: u64 = 6;
const TX_IRONWOOD_ACTIONS: u64 = 9;
const TX_ORCHARD_SPEND_NULLIFIERS: u64 = 12;
const TX_JOIN_SPLITS: u64 = 16;
const RECORD_NULLIFIER: u64 = 1;
const RECORD_OUTPUT: u64 = 2;
const OUTPUT_PAYLOAD: u64 = 4;
const TX_IRONWOOD_BUNDLE_VARIANT: u64 = 15;
const ACTION_NULLIFIER: u64 = 1;
const EMPTY_CHAIN_METADATA: [u8; 2] = [((BLOCK_CHAIN_METADATA as u8) << 3) | 2, 0];
const IRONWOOD_OPAQUE_PAYLOADS_INCLUDED_TRUE: [u8; 2] =
    [(BLOCK_IRONWOOD_OPAQUE_PAYLOADS_INCLUDED as u8) << 3, 1];

/// Stateful wire-level projector for encoded compact blocks.
///
/// Reuses one internal transaction scratch buffer across a stream of blocks so hot-path filtering
/// and nullifier projection avoid per-transaction allocations.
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
    /// Copies each kept field verbatim and skips each dropped field. For a shielded index record
    /// encoded by Prost with `chain_metadata` present, the output bytes match the Prost encoding
    /// of [`super::project_block`]. Does not add transparent data.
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
    /// internal transaction scratch buffer.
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
                BLOCK_VTX => match self.project_transaction(field.value)? {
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

    /// Projects `block` into `out` while splicing borrowed `(4, 1)` Ironwood opaque payloads into
    /// matching variant-1 transactions and appending `ironwoodOpaquePayloadsIncluded = true` without
    /// decoding the block into Prost structs.
    ///
    /// On error, `out` is truncated back to its length before the call.
    pub(crate) fn project_into_with_ironwood_payloads(
        &mut self,
        height: u32,
        block: &[u8],
        payloads: &[IronwoodTxPayloadsRef<'_>],
        out: &mut Vec<u8>,
    ) -> Result<(), Status> {
        let start_len = out.len();
        let result = self.project_fields_with_ironwood_payloads(height, block, payloads, out);
        if result.is_err() {
            out.truncate(start_len);
        }
        result
    }

    fn project_fields_with_ironwood_payloads(
        &mut self,
        height: u32,
        block: &[u8],
        payloads: &[IronwoodTxPayloadsRef<'_>],
        out: &mut Vec<u8>,
    ) -> Result<(), Status> {
        debug_assert!(!self.nullifiers, "opaque payloads are never attached on nullifier streams");
        validate_payload_order(height, payloads)?;
        let mut next_payload = 0usize;
        for field in WireFields::new(block) {
            let field = field.map_err(|error| Status::from(IndexError::from(error)))?;
            match field.number {
                BLOCK_IRONWOOD_OPAQUE_PAYLOADS_INCLUDED => {}
                BLOCK_VTX => {
                    let meta = inspect_tx_ironwood(field.value)
                        .map_err(|error| Status::from(IndexError::from(error)))?;
                    let matched = match_tx_payload(height, meta, payloads, &mut next_payload)?;
                    match self
                        .project_transaction_inner(field.value, matched)
                        .map_err(|error| Status::from(IndexError::from(error)))?
                    {
                        TxProjection::Passthrough => out.extend_from_slice(field.bytes),
                        TxProjection::Dropped => {}
                        TxProjection::Projected => {
                            WireField::write_len(BLOCK_VTX, &self.tx_buf, out);
                        }
                    }
                }
                _ => out.extend_from_slice(field.bytes),
            }
        }
        if next_payload != payloads.len() {
            return Err(Status::internal(format!(
                "block {height}: {} unmatched ironwood_payloads row(s)",
                payloads.len() - next_payload
            )));
        }
        out.extend_from_slice(&IRONWOOD_OPAQUE_PAYLOADS_INCLUDED_TRUE);
        Ok(())
    }

    /// Projects one encoded compact transaction. Only when a field is dropped or rewritten are
    /// bytes written into `self.tx_buf`.
    fn project_transaction(&mut self, transaction: &[u8]) -> Result<TxProjection, CodecError> {
        self.project_transaction_inner(transaction, None)
    }

    fn project_transaction_inner(
        &mut self,
        transaction: &[u8],
        payload: Option<IronwoodTxPayloadsRef<'_>>,
    ) -> Result<TxProjection, CodecError> {
        let mut kept_shielded = false;
        let mut modified = false;
        let mut chunks =
            payload.map(|entry| entry.raw_bytes.chunks_exact(IRONWOOD_OPAQUE_PAYLOAD_BYTES));
        let mut fields = WireFields::new(transaction);
        while let Some(field) = fields.next() {
            let field = field?;
            let keep = match field.number {
                TX_SPENDS => self.pools.sapling,
                TX_OUTPUTS => self.pools.sapling && !self.nullifiers,
                TX_ACTIONS | TX_ORCHARD_SPEND_NULLIFIERS => self.pools.orchard,
                TX_IRONWOOD_ACTIONS => self.pools.ironwood,
                TX_JOIN_SPLITS => self.pools.ironwood || chunks.is_some(),
                TX_IRONWOOD_BUNDLE_VARIANT => {
                    let field_start = transaction.len() - fields.remaining() - field.bytes.len();
                    let keep_variant = self.pools.ironwood || chunks.is_some();
                    if !keep_variant {
                        if !modified {
                            self.tx_buf.clear();
                            self.tx_buf.extend_from_slice(&transaction[..field_start]);
                            modified = true;
                        }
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
            let field_start = transaction.len() - fields.remaining() - field.bytes.len();
            if !keep {
                if !modified {
                    self.tx_buf.clear();
                    self.tx_buf.extend_from_slice(&transaction[..field_start]);
                    modified = true;
                }
                continue;
            }
            kept_shielded = true;
            if !(self.nullifiers || field.number == TX_JOIN_SPLITS && chunks.is_some())
                || matches!(field.number, TX_SPENDS | TX_ORCHARD_SPEND_NULLIFIERS)
            {
                if modified {
                    self.tx_buf.extend_from_slice(field.bytes);
                }
                continue;
            }

            if !modified {
                self.tx_buf.clear();
                self.tx_buf.extend_from_slice(&transaction[..field_start]);
                modified = true;
            }
            if field.number == TX_JOIN_SPLITS {
                self.record_buf.clear();
                for part in WireFields::new(field.value) {
                    let part = part?;
                    match part.number {
                        RECORD_NULLIFIER if self.pools.ironwood => {
                            self.record_buf.extend_from_slice(part.bytes)
                        }
                        RECORD_OUTPUT if !self.nullifiers => {
                            let bytes = chunks
                                .as_mut()
                                .and_then(Iterator::next)
                                .ok_or(CodecError::InvalidRecord)?;
                            let compact = if self.pools.ironwood { part.value } else { &[] };
                            let len = compact.len()
                                + prost::encoding::key_len(OUTPUT_PAYLOAD as u32)
                                + prost::encoding::encoded_len_varint(bytes.len() as u64)
                                + bytes.len();
                            prost::encoding::encode_varint(
                                RECORD_OUTPUT << 3 | 2,
                                &mut self.record_buf,
                            );
                            prost::encoding::encode_varint(len as u64, &mut self.record_buf);
                            self.record_buf.extend_from_slice(compact);
                            WireField::write_len(OUTPUT_PAYLOAD, bytes, &mut self.record_buf);
                        }
                        _ => {}
                    }
                }
                WireField::write_len(TX_JOIN_SPLITS, &self.record_buf, &mut self.tx_buf);
            } else {
                WireField::write_len(
                    field.number,
                    extract_action_nullifier(field.value)?,
                    &mut self.tx_buf,
                );
            }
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

#[derive(Clone, Copy)]
struct TxIronwoodMeta {
    tx_index: u64,
    join_split_outputs: usize,
    bundle_variant: u32,
}

fn validate_payload_order(
    height: u32,
    payloads: &[IronwoodTxPayloadsRef<'_>],
) -> Result<(), Status> {
    let mut prev_index: Option<u64> = None;
    for entry in payloads {
        if prev_index.is_some_and(|prev| entry.tx_index <= prev) {
            return Err(Status::internal(format!(
                "block {height}: ironwood_payloads tx_index {} is not strictly increasing",
                entry.tx_index
            )));
        }
        prev_index = Some(entry.tx_index);
    }
    Ok(())
}

fn inspect_tx_ironwood(transaction: &[u8]) -> Result<TxIronwoodMeta, CodecError> {
    let mut tx_index = 0u64;
    let mut join_split_outputs = 0usize;
    let mut bundle_variant = 0u32;
    for field in WireFields::new(transaction) {
        let field = field?;
        match field.number {
            TX_INDEX => tx_index = field.varint_value()?,
            TX_JOIN_SPLITS => {
                for part in WireFields::new(field.value) {
                    if part?.number == RECORD_OUTPUT {
                        join_split_outputs += 1;
                    }
                }
            }
            TX_IRONWOOD_BUNDLE_VARIANT => {
                bundle_variant =
                    u32::try_from(field.varint_value()?).map_err(|_| CodecError::InvalidRecord)?;
            }
            _ => {}
        }
    }
    Ok(TxIronwoodMeta { tx_index, join_split_outputs, bundle_variant })
}

fn match_tx_payload<'a>(
    height: u32,
    meta: TxIronwoodMeta,
    payloads: &[IronwoodTxPayloadsRef<'a>],
    next_payload: &mut usize,
) -> Result<Option<IronwoodTxPayloadsRef<'a>>, Status> {
    let entry =
        payloads.get(*next_payload).copied().filter(|entry| entry.tx_index == meta.tx_index);
    if meta.bundle_variant == 1 {
        let entry = entry.ok_or_else(|| {
            Status::internal(format!(
                "block {height} tx {}: missing ironwood_payloads row for variant-1 bundle",
                meta.tx_index
            ))
        })?;
        if entry.action_count as usize != meta.join_split_outputs {
            return Err(Status::internal(format!(
                "block {height} tx {}: ironwood payload action_count {} != JoinSplit output count {}",
                meta.tx_index, entry.action_count, meta.join_split_outputs
            )));
        }
        let len = usize::from(entry.payload_len);
        let expected_len = (entry.action_count as usize).checked_mul(len);
        if len != IRONWOOD_OPAQUE_PAYLOAD_BYTES
            || entry.action_count == 0
            || expected_len != Some(entry.raw_bytes.len())
        {
            return Err(Status::internal(format!(
                "block {height} tx {}: corrupt ironwood payload entry",
                meta.tx_index
            )));
        }
        *next_payload += 1;
        return Ok(Some(entry));
    }
    if entry.is_some() {
        return Err(Status::internal(format!(
            "block {height} tx {}: unexpected ironwood_payloads row for variant {}",
            meta.tx_index, meta.bundle_variant
        )));
    }
    Ok(None)
}

/// Extracts the encoded `nullifier` field (tag + length + bytes) from one Orchard or Ironwood
/// action without allocating. If the singular field appears more than once on the wire, the last
/// occurrence wins, matching Prost decoding semantics.
fn extract_action_nullifier(action: &[u8]) -> Result<&[u8], CodecError> {
    let mut nullifier: &[u8] = &[];
    for field in WireFields::new(action) {
        let field = field?;
        if field.number == ACTION_NULLIFIER {
            nullifier = field.bytes;
        }
    }
    Ok(nullifier)
}
