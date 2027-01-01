//! Lossless conversion between index records and the compact-block protobuf schema.

use prost::encoding::{WireType, encode_key, encode_varint, encoded_len_varint, key_len};
use zakura_chain::{block, transaction};
use ztreamer_protocol::{compact_bytes, proto};

use crate::{
    codec::{CodecError, CompactBlockRecord, TreeSizes},
    epk_shift,
    types::{
        CompactIronwoodBundle, CompactIronwoodOutput, CompactJoinSplit, CompactSaplingOutput,
        CompactShieldedAction, CompactTransaction, IRONWOOD_OPAQUE_PAYLOAD_BYTES,
        IronwoodOpaquePayload,
    },
};

/// Encoded protobuf bytes of a 32-byte `bytes` field whose tag is in `1..=15`:
/// 1-byte key + 1-byte length (32) + 32 bytes.
const BYTES_32_FIELD_LEN: usize = 34;
/// Encoded protobuf bytes of a 52-byte `bytes` field whose tag is in `1..=15`:
/// 1-byte key + 1-byte length (52) + 52 bytes.
const BYTES_52_FIELD_LEN: usize = 54;
/// `CompactSaplingSpend` body: `nf` (tag 1, 32 bytes).
const SAPLING_SPEND_BODY_LEN: usize = BYTES_32_FIELD_LEN;
/// `CompactTx.spends` element (tag 4, 1-byte length 34).
const SAPLING_SPEND_FIELD_LEN: usize = 1 + 1 + SAPLING_SPEND_BODY_LEN;
/// `CompactSaplingOutput` body: `cmu` (32) + `ephemeral_key` (32) + `ciphertext` (52).
const SAPLING_OUTPUT_BODY_LEN: usize = 2 * BYTES_32_FIELD_LEN + BYTES_52_FIELD_LEN;
/// `CompactTx.outputs` element (tag 5, 1-byte length 122).
const SAPLING_OUTPUT_FIELD_LEN: usize = 1 + 1 + SAPLING_OUTPUT_BODY_LEN;
/// `CompactOrchardAction` body without `ephemeral_key_shifted`:
/// `nullifier` (32) + `cmx` (32) + `ephemeral_key` (32) + `ciphertext` (52) = 156 bytes.
const ACTION_BASE_BODY_LEN: usize = 3 * BYTES_32_FIELD_LEN + BYTES_52_FIELD_LEN;
/// `CompactOrchardAction` body with `ephemeral_key_shifted` (32 bytes) = 190 bytes.
const ACTION_SHIFTED_BODY_LEN: usize = ACTION_BASE_BODY_LEN + BYTES_32_FIELD_LEN;
/// `CompactTx.actions` / `ironwood_actions` element without `ephemeral_key_shifted`
/// (1-byte key + 2-byte length varint for 156 + 156 bytes).
pub(crate) const ACTION_BASE_FIELD_LEN: usize = 1 + 2 + ACTION_BASE_BODY_LEN;
/// `CompactTx.actions` / `ironwood_actions` element with `ephemeral_key_shifted`
/// (1-byte key + 2-byte length varint for 190 + 190 bytes).
pub(crate) const ACTION_SHIFTED_FIELD_LEN: usize = 1 + 2 + ACTION_SHIFTED_BODY_LEN;
/// Stored `CompactIronwoodOutput` body (without response-only `opaque_payload`):
/// `cmx` (32) + `ephemeral_key` (32) + `ciphertext` (52) = 122 bytes.
const IRONWOOD_OUTPUT_BODY_LEN: usize = 2 * BYTES_32_FIELD_LEN + BYTES_52_FIELD_LEN;
/// `CompactIronwoodJoinSplit.outputs` element (tag 2, 1-byte length 122 + 122 bytes).
pub(crate) const IRONWOOD_OUTPUT_FIELD_LEN: usize = 1 + 1 + IRONWOOD_OUTPUT_BODY_LEN;
/// `CompactTx.ironwood_join_splits` tag (`14`) key length in bytes.
const JOIN_SPLIT_KEY_LEN: usize = 1;

// Compile-time checks for the single-byte and two-byte varint length assumptions below.
const _: () = assert!(
    SAPLING_SPEND_BODY_LEN < 128 && SAPLING_OUTPUT_BODY_LEN < 128 && IRONWOOD_OUTPUT_BODY_LEN < 128
);
const _: () = assert!(
    encoded_len_varint(ACTION_BASE_BODY_LEN as u64) == 2
        && encoded_len_varint(ACTION_SHIFTED_BODY_LEN as u64) == 2
);
const _: () = assert!(key_len(14) == JOIN_SPLIT_KEY_LEN);

// Wire-format changes here must also update `ProtoLayout` (guarded by
// `direct_encode_matches_prost_byte_for_byte_across_block_shapes` in `codec/tests.rs`).
pub(crate) fn to_proto(record: &CompactBlockRecord) -> proto::CompactBlock {
    proto::CompactBlock {
        height: record.height.into(),
        hash: record.hash.0.to_vec(),
        prev_hash: record.previous_hash.0.to_vec(),
        time: record.time,
        header: Vec::new(),
        vtx: record.transactions.iter().map(transaction).collect(),
        chain_metadata: Some(proto::ChainMetadata {
            sapling_commitment_tree_size: record.end_tree_sizes.sapling,
            orchard_commitment_tree_size: record.end_tree_sizes.orchard,
            ironwood_commitment_tree_size: record.end_tree_sizes.ironwood,
        }),
        ironwood_opaque_payloads_included: false,
    }
}

pub(crate) fn from_proto(
    block: compact_bytes::CompactBlock,
    payload_tail: &[u8],
) -> Result<CompactBlockRecord, CodecError> {
    if block.ironwood_opaque_payloads_included {
        return Err(CodecError::InvalidRecord);
    }
    let trees = block.chain_metadata.ok_or(CodecError::InvalidRecord)?;
    let (chunks, remainder) = payload_tail.as_chunks::<IRONWOOD_OPAQUE_PAYLOAD_BYTES>();
    if !remainder.is_empty() {
        return Err(CodecError::InvalidRecord);
    }
    let mut payloads = chunks.iter();
    let transactions = block
        .vtx
        .into_iter()
        .map(|tx| {
            if tx.ironwood_bundle_variant != u32::from(!tx.ironwood_join_splits.is_empty())
                || (!tx.ironwood_actions.is_empty() && !tx.ironwood_join_splits.is_empty())
            {
                return Err(CodecError::InvalidRecord);
            }
            let ironwood = if tx.ironwood_bundle_variant == 1 {
                let bundle = CompactIronwoodBundle::JoinSplits(
                    tx.ironwood_join_splits
                        .into_iter()
                        .map(|record| decode_join_split(record, &mut payloads))
                        .collect::<Result<_, _>>()?,
                );
                bundle.check()?;
                Some(bundle)
            } else {
                CompactIronwoodBundle::legacy(
                    tx.ironwood_actions.into_iter().map(decode_action).collect::<Result<_, _>>()?,
                )
            };
            Ok(CompactTransaction {
                index: tx.index,
                txid: transaction::Hash(array(tx.txid)?),
                fee: tx.fee,
                sapling_spends: tx
                    .spends
                    .into_iter()
                    .map(|spend| array(spend.nf))
                    .collect::<Result<_, _>>()?,
                sapling_outputs: tx
                    .outputs
                    .into_iter()
                    .map(|output| {
                        Ok(CompactSaplingOutput {
                            cmu: array(output.cmu)?,
                            ephemeral_key: array(output.ephemeral_key)?,
                            ciphertext: array(output.ciphertext)?,
                        })
                    })
                    .collect::<Result<_, CodecError>>()?,
                orchard_spend_nullifiers: tx
                    .orchard_spend_nullifiers
                    .into_iter()
                    .map(array)
                    .collect::<Result<_, _>>()?,
                orchard_actions: tx
                    .actions
                    .into_iter()
                    .map(decode_action)
                    .collect::<Result<_, _>>()?,
                ironwood,
            })
        })
        .collect::<Result<Vec<_>, CodecError>>()?;
    if payloads.next().is_some() {
        return Err(CodecError::InvalidRecord);
    }
    Ok(CompactBlockRecord {
        height: block.height.try_into().map_err(|_| CodecError::InvalidRecord)?,
        hash: block::Hash(array(block.hash)?),
        previous_hash: block::Hash(array(block.prev_hash)?),
        time: block.time,
        transactions,
        end_tree_sizes: TreeSizes {
            sapling: trees.sapling_commitment_tree_size,
            orchard: trees.orchard_commitment_tree_size,
            ironwood: trees.ironwood_commitment_tree_size,
        },
    })
}

/// Selects which transactions [`ProtoLayout`] includes when measuring and encoding a block.
#[derive(Clone, Copy)]
pub(crate) enum TxFilter {
    /// Include every transaction in the record (used for storage after `CompactBlockRecord::check`).
    All,
    /// Skip transactions without shielded data (used for `EncodedBlockRecord::from_record`).
    ShieldedOnly,
}

/// Precomputed protobuf wire lengths bound to a [`CompactBlockRecord`] and [`TxFilter`] for
/// direct, two-pass (measure then encode) serialization without intermediate `prost` allocations.
pub(crate) struct ProtoLayout<'a> {
    record: &'a CompactBlockRecord,
    filter: TxFilter,
    payload_len: usize,
    meta_len: usize,
}

impl<'a> ProtoLayout<'a> {
    /// Computes the exact protobuf byte length of `record` under `filter` without allocating
    /// intermediate protobuf messages or field vectors.
    pub(crate) fn measure(record: &'a CompactBlockRecord, filter: TxFilter) -> Self {
        let meta_len = chain_metadata_len(record.end_tree_sizes);
        // Every counted item is already resident in memory inside `record.transactions` (multi-byte
        // elements), so exact protobuf byte sums cannot overflow `usize`. Storage callers enforce
        // `MAX_RECORD_BYTES` on `payload_len()` before allocating.
        let tx_len: usize = selected_transactions(record, filter)
            .map(|tx| len_delimited_field_len(transaction_len(tx)))
            .sum();
        let payload_len = u64_field_len(u64::from(record.height))
            + BYTES_32_FIELD_LEN
            + BYTES_32_FIELD_LEN
            + u32_field_len(record.time)
            + tx_len
            + len_delimited_field_len(meta_len);
        Self { record, filter, payload_len, meta_len }
    }

    /// Exact encoded protobuf byte length of the `CompactBlock` payload.
    pub(crate) const fn payload_len(&self) -> usize {
        self.payload_len
    }

    /// Encodes the bound record's `CompactBlock` protobuf payload directly into `bytes`.
    pub(crate) fn encode_into(&self, bytes: &mut Vec<u8>) {
        let start = bytes.len();
        put_u64_field(bytes, 2, u64::from(self.record.height));
        put_fixed_bytes::<3, _>(bytes, &self.record.hash.0);
        put_fixed_bytes::<4, _>(bytes, &self.record.previous_hash.0);
        put_u32_field(bytes, 5, self.record.time);
        for tx in selected_transactions(self.record, self.filter) {
            encode_transaction(bytes, tx, transaction_len(tx));
        }
        encode_chain_metadata(bytes, self.record.end_tree_sizes, self.meta_len);
        debug_assert_eq!(bytes.len() - start, self.payload_len);
    }
}

// Wire-format changes here must also update `ProtoLayout` (guarded by
// `direct_encode_matches_prost_byte_for_byte_across_block_shapes` in `codec/tests.rs`).
pub(crate) fn transaction(tx: &CompactTransaction) -> proto::CompactTx {
    proto::CompactTx {
        index: tx.index,
        txid: tx.txid.0.to_vec(),
        fee: tx.fee,
        spends: tx
            .sapling_spends
            .iter()
            .map(|nf| proto::CompactSaplingSpend { nf: nf.to_vec() })
            .collect(),
        outputs: tx
            .sapling_outputs
            .iter()
            .map(|output| proto::CompactSaplingOutput {
                cmu: output.cmu.to_vec(),
                ephemeral_key: output.ephemeral_key.to_vec(),
                ciphertext: output.ciphertext.to_vec(),
            })
            .collect(),
        orchard_spend_nullifiers: tx
            .orchard_spend_nullifiers
            .iter()
            .map(|nf| nf.to_vec())
            .collect(),
        actions: tx.orchard_actions.iter().map(action).collect(),
        ironwood_actions: tx.legacy_ironwood_actions().iter().map(action).collect(),
        ironwood_bundle_variant: tx.ironwood_bundle_variant(),
        ironwood_join_splits: tx.ironwood_join_splits().iter().map(join_split).collect(),
        ..Default::default()
    }
}

fn join_split(record: &CompactJoinSplit) -> proto::CompactIronwoodJoinSplit {
    proto::CompactIronwoodJoinSplit {
        nullifiers: record.nullifiers.iter().map(|nf| nf.to_vec()).collect(),
        outputs: record
            .outputs
            .iter()
            .map(|output| proto::CompactIronwoodOutput {
                cmx: output.commitment.to_vec(),
                ephemeral_key: output.ephemeral_key.to_vec(),
                ciphertext: output.ciphertext.to_vec(),
                opaque_payload: Vec::new(),
            })
            .collect(),
    }
}

fn decode_join_split<'a>(
    record: compact_bytes::CompactIronwoodJoinSplit,
    payloads: &mut std::slice::Iter<'a, [u8; IRONWOOD_OPAQUE_PAYLOAD_BYTES]>,
) -> Result<CompactJoinSplit, CodecError> {
    let nullifiers = record.nullifiers.into_iter().map(array).collect::<Result<_, _>>()?;
    let outputs = record
        .outputs
        .into_iter()
        .map(|output| {
            if !output.opaque_payload.is_empty() {
                return Err(CodecError::InvalidRecord);
            }
            let payload = payloads.next().ok_or(CodecError::InvalidRecord)?;
            Ok(CompactIronwoodOutput {
                commitment: array(output.cmx)?,
                ephemeral_key: array(output.ephemeral_key)?,
                ciphertext: array(output.ciphertext)?,
                opaque_payload: IronwoodOpaquePayload::new(*payload),
            })
        })
        .collect::<Result<_, CodecError>>()?;
    Ok(CompactJoinSplit { nullifiers, outputs })
}

fn action(action: &CompactShieldedAction) -> proto::CompactOrchardAction {
    proto::CompactOrchardAction {
        nullifier: action.nullifier.to_vec(),
        cmx: action.commitment.to_vec(),
        ephemeral_key: action.ephemeral_key.to_vec(),
        ciphertext: action.ciphertext.to_vec(),
        ephemeral_key_shifted: action.ephemeral_key_shifted.map(Vec::from).unwrap_or_default(),
    }
}

fn decode_action(
    action: compact_bytes::CompactOrchardAction,
) -> Result<CompactShieldedAction, CodecError> {
    Ok(CompactShieldedAction {
        nullifier: array(action.nullifier)?,
        commitment: array(action.cmx)?,
        ephemeral_key: array(action.ephemeral_key)?,
        ephemeral_key_shifted: optional_array(action.ephemeral_key_shifted)?,
        ciphertext: array(action.ciphertext)?,
    })
}

/// Empty bytes are `None`. Plain builds (`!epk_shift::ENABLED`) reject non-empty shifted keys so
/// version 5 records cannot carry field 5 or exceed `ACTION_SIZE_BOUND`.
fn optional_array<const N: usize>(bytes: impl AsRef<[u8]>) -> Result<Option<[u8; N]>, CodecError> {
    let bytes = bytes.as_ref();
    if bytes.is_empty() {
        return Ok(None);
    }
    if !epk_shift::ENABLED {
        return Err(CodecError::InvalidRecord);
    }
    Ok(Some(array(bytes)?))
}

fn array<const N: usize>(bytes: impl AsRef<[u8]>) -> Result<[u8; N], CodecError> {
    bytes.as_ref().try_into().map_err(|_| CodecError::InvalidRecord)
}

fn selected_transactions(
    record: &CompactBlockRecord,
    filter: TxFilter,
) -> impl Iterator<Item = &CompactTransaction> {
    record.transactions.iter().filter(move |tx| matches!(filter, TxFilter::All) || tx.has_payload())
}

const fn chain_metadata_len(trees: TreeSizes) -> usize {
    u32_field_len(trees.sapling) + u32_field_len(trees.orchard) + u32_field_len(trees.ironwood)
}

fn transaction_len(tx: &CompactTransaction) -> usize {
    u64_field_len(tx.index)
        + BYTES_32_FIELD_LEN
        + u32_field_len(tx.fee)
        + tx.sapling_spends.len() * SAPLING_SPEND_FIELD_LEN
        + tx.sapling_outputs.len() * SAPLING_OUTPUT_FIELD_LEN
        + tx.orchard_spend_nullifiers.len() * BYTES_32_FIELD_LEN
        + actions_len(&tx.orchard_actions)
        + actions_len(tx.legacy_ironwood_actions())
        + u32_field_len(tx.ironwood_bundle_variant())
        + join_splits_len(tx.ironwood_join_splits())
}

fn actions_len(actions: &[CompactShieldedAction]) -> usize {
    actions
        .iter()
        .map(|action| {
            if action.ephemeral_key_shifted.is_some() {
                ACTION_SHIFTED_FIELD_LEN
            } else {
                ACTION_BASE_FIELD_LEN
            }
        })
        .sum()
}

const fn join_split_body_len(record: &CompactJoinSplit) -> usize {
    record.nullifiers.len() * BYTES_32_FIELD_LEN + record.outputs.len() * IRONWOOD_OUTPUT_FIELD_LEN
}

fn join_splits_len(records: &[CompactJoinSplit]) -> usize {
    records
        .iter()
        .map(|record| {
            let body = join_split_body_len(record);
            JOIN_SPLIT_KEY_LEN + encoded_len_varint(body as u64) + body
        })
        .sum()
}

const fn len_delimited_field_len(payload_len: usize) -> usize {
    1 + encoded_len_varint(payload_len as u64) + payload_len
}

const fn u32_field_len(value: u32) -> usize {
    if value == 0 { 0 } else { 1 + encoded_len_varint(value as u64) }
}

const fn u64_field_len(value: u64) -> usize {
    if value == 0 { 0 } else { 1 + encoded_len_varint(value) }
}

fn put_u32_field(bytes: &mut Vec<u8>, tag: u32, value: u32) {
    if value != 0 {
        encode_key(tag, WireType::Varint, bytes);
        encode_varint(u64::from(value), bytes);
    }
}

fn put_u64_field(bytes: &mut Vec<u8>, tag: u32, value: u64) {
    if value != 0 {
        encode_key(tag, WireType::Varint, bytes);
        encode_varint(value, bytes);
    }
}

#[inline]
fn put_fixed_bytes<const TAG: u8, const N: usize>(bytes: &mut Vec<u8>, value: &[u8; N]) {
    const {
        assert!(TAG > 0 && TAG < 16 && N < 128);
    }
    bytes.extend_from_slice(&[(TAG << 3) | 2, N as u8]);
    bytes.extend_from_slice(value);
}

fn encode_sapling_spend(bytes: &mut Vec<u8>, nf: &[u8; 32]) {
    const {
        assert!(SAPLING_SPEND_BODY_LEN < 128);
    }
    bytes.extend_from_slice(&[(4 << 3) | 2, SAPLING_SPEND_BODY_LEN as u8]);
    put_fixed_bytes::<1, _>(bytes, nf);
}

fn encode_sapling_output(bytes: &mut Vec<u8>, output: &CompactSaplingOutput) {
    const {
        assert!(SAPLING_OUTPUT_BODY_LEN < 128);
    }
    bytes.extend_from_slice(&[(5 << 3) | 2, SAPLING_OUTPUT_BODY_LEN as u8]);
    put_fixed_bytes::<1, _>(bytes, &output.cmu);
    put_fixed_bytes::<2, _>(bytes, &output.ephemeral_key);
    put_fixed_bytes::<3, _>(bytes, &output.ciphertext);
}

fn encode_action(bytes: &mut Vec<u8>, tag: u32, action: &CompactShieldedAction) {
    let body_len = if action.ephemeral_key_shifted.is_some() {
        ACTION_SHIFTED_BODY_LEN
    } else {
        ACTION_BASE_BODY_LEN
    };
    encode_key(tag, WireType::LengthDelimited, bytes);
    encode_varint(body_len as u64, bytes);
    put_fixed_bytes::<1, _>(bytes, &action.nullifier);
    put_fixed_bytes::<2, _>(bytes, &action.commitment);
    put_fixed_bytes::<3, _>(bytes, &action.ephemeral_key);
    put_fixed_bytes::<4, _>(bytes, &action.ciphertext);
    if let Some(epk) = &action.ephemeral_key_shifted {
        put_fixed_bytes::<5, _>(bytes, epk);
    }
}

fn encode_join_split(bytes: &mut Vec<u8>, record: &CompactJoinSplit) {
    const {
        assert!(IRONWOOD_OUTPUT_BODY_LEN < 128);
    }
    let body_len = join_split_body_len(record);
    encode_key(14, WireType::LengthDelimited, bytes);
    encode_varint(body_len as u64, bytes);
    for nf in &record.nullifiers {
        put_fixed_bytes::<1, _>(bytes, nf);
    }
    for output in &record.outputs {
        bytes.extend_from_slice(&[(2 << 3) | 2, IRONWOOD_OUTPUT_BODY_LEN as u8]);
        put_fixed_bytes::<1, _>(bytes, &output.commitment);
        put_fixed_bytes::<2, _>(bytes, &output.ephemeral_key);
        put_fixed_bytes::<3, _>(bytes, &output.ciphertext);
    }
}

fn encode_transaction(bytes: &mut Vec<u8>, tx: &CompactTransaction, tx_len: usize) {
    encode_key(7, WireType::LengthDelimited, bytes);
    encode_varint(tx_len as u64, bytes);
    put_u64_field(bytes, 1, tx.index);
    put_fixed_bytes::<2, _>(bytes, &tx.txid.0);
    put_u32_field(bytes, 3, tx.fee);
    for nf in &tx.sapling_spends {
        encode_sapling_spend(bytes, nf);
    }
    for output in &tx.sapling_outputs {
        encode_sapling_output(bytes, output);
    }
    for action in &tx.orchard_actions {
        encode_action(bytes, 6, action);
    }
    for action in tx.legacy_ironwood_actions() {
        encode_action(bytes, 9, action);
    }
    for nf in &tx.orchard_spend_nullifiers {
        put_fixed_bytes::<12, _>(bytes, nf);
    }
    put_u32_field(bytes, 13, tx.ironwood_bundle_variant());
    for record in tx.ironwood_join_splits() {
        encode_join_split(bytes, record);
    }
}

fn encode_chain_metadata(bytes: &mut Vec<u8>, trees: TreeSizes, meta_len: usize) {
    encode_key(8, WireType::LengthDelimited, bytes);
    encode_varint(meta_len as u64, bytes);
    put_u32_field(bytes, 1, trees.sapling);
    put_u32_field(bytes, 2, trees.orchard);
    put_u32_field(bytes, 3, trees.ironwood);
}
