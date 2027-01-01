//! Versioned codecs for individual compact blocks and random-access 1,000-block ranges.

mod range;
mod reader;

use prost::{Message, bytes::Bytes};
use zakura_chain::block;
use ztreamer_protocol::{EncodedCompactBlock, compact_bytes, proto};

use self::reader::put_u32;
pub use self::{
    range::{
        LEGACY_RANGE_FORMAT_VERSION, MAX_RANGE_BLOB_BYTES, RANGE_ENVELOPE_BYTES,
        RANGE_FORMAT_VERSION, RANGE_SIZE, RangeDecoder, decode_range_record, encode_range,
        encode_range_from_bytes, is_supported_range_version,
    },
    reader::{Reader, put_bytes, put_count, take_bool},
};
use crate::{
    epk_shift,
    protobuf::{
        self, ACTION_BASE_FIELD_LEN, ACTION_SHIFTED_FIELD_LEN, IRONWOOD_OUTPUT_FIELD_LEN,
        ProtoLayout, TxFilter,
    },
    types::{CompactTransaction, IRONWOOD_OPAQUE_PAYLOAD_BYTES},
};

/// Legacy format version of pre-JoinSplit block records (73-byte envelope, no payload tail).
/// Builds with `epk-shift` use version 2; plain builds use 1. Supported for reading historical
/// sealed ranges (`range_version` 1/2) only.
pub(crate) const LEGACY_BLOCK_FORMAT_VERSION: u8 = if epk_shift::ENABLED { 2 } else { 1 };
/// Uniform format version of one self-contained block record (compact protobuf plus contiguous
/// Ironwood opaque payload tail). Builds with `epk-shift` use version 6; plain builds use 5
/// (versions 1–2 predated JoinSplits; 3–4 were reserved by an unmerged sidecar layout).
pub(crate) const BLOCK_FORMAT_VERSION: u8 = if epk_shift::ENABLED { 6 } else { 5 };
/// Maximum encoded size of the block envelope plus compact protobuf payload.
pub const MAX_RECORD_BYTES: usize = 2_000_000;
/// Maximum encoded size of the contiguous `(4, 1)` Ironwood opaque payload tail for one block.
pub const MAX_IRONWOOD_PAYLOAD_BYTES: usize = 2_000_000;
/// Maximum combined stored size of one self-contained block record (compact section plus payload
/// tail).
pub const MAX_INGEST_BLOCK_BYTES: usize = MAX_RECORD_BYTES + MAX_IRONWOOD_PAYLOAD_BYTES;

/// A conservative protobuf size of one Orchard or legacy Ironwood action: 160 bytes, plus 34 for
/// the tag, the length and the 32 bytes of a shifted ephemeral key.
const ACTION_SIZE_BOUND: u128 = if epk_shift::ENABLED { 194 } else { 160 };

const _: () = assert!(
    ACTION_SIZE_BOUND
        >= if epk_shift::ENABLED { ACTION_SHIFTED_FIELD_LEN } else { ACTION_BASE_FIELD_LEN }
            as u128
);

/// Fixed header of a legacy pre-JoinSplit block record (73 bytes):
/// `version (u8) | height (u32) | hash (32) | previous_hash (32) | compact_len (u32)`.
const LEGACY_PROTOBUF_ENVELOPE_BYTES: usize =
    1 + 2 * size_of::<u32>() + 2 * size_of::<block::Hash>();
/// Fixed header before the compact protobuf payload and contiguous Ironwood payload tail:
/// `version (u8) | height (u32) | hash (32) | previous_hash (32) | compact_len (u32) | payload_count (u32)`.
const PROTOBUF_ENVELOPE_BYTES: usize = 1 + 3 * size_of::<u32>() + 2 * size_of::<block::Hash>();

/// Owned record views: no LMDB transaction or mapped slice escapes a read call.
pub trait StoredBlock: Sized {
    fn decode(bytes: &[u8]) -> Result<Self, CodecError>;
    fn from_record(record: &CompactBlockRecord) -> Self;
    fn height(&self) -> u32;
    fn hash(&self) -> block::Hash;
    fn previous_hash(&self) -> block::Hash;
}

/// The height, hash, and previous hash of a stored block record, decoded from its envelope
/// without parsing the protobuf payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordHeader {
    pub height: u32,
    pub hash: block::Hash,
    pub previous_hash: block::Hash,
}

impl StoredBlock for RecordHeader {
    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        Ok(protobuf_envelope(bytes)?.header)
    }

    fn from_record(record: &CompactBlockRecord) -> Self {
        Self { height: record.height, hash: record.hash, previous_hash: record.previous_hash }
    }
    fn height(&self) -> u32 {
        self.height
    }
    fn hash(&self) -> block::Hash {
        self.hash
    }
    fn previous_hash(&self) -> block::Hash {
        self.previous_hash
    }
}

/// The header, timestamp, and ending note commitment tree sizes of a stored block record,
/// decoded without allocating or parsing the compact transaction list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordTreeMeta {
    /// Block height verified against both the record envelope and protobuf payload.
    pub height: u32,
    /// Block hash verified against both the record envelope and protobuf payload.
    pub hash: block::Hash,
    /// Parent block hash verified against both the record envelope and protobuf payload.
    pub previous_hash: block::Hash,
    /// Block header timestamp in seconds since the Unix epoch.
    pub time: u32,
    /// Cumulative note commitment counts at the end of this block.
    pub end_tree_sizes: TreeSizes,
}

#[derive(prost::Message)]
struct CompactBlockTreeMeta {
    #[prost(uint64, tag = "2")]
    height: u64,
    #[prost(bytes = "vec", tag = "3")]
    hash: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    prev_hash: Vec<u8>,
    #[prost(uint32, tag = "5")]
    time: u32,
    #[prost(message, optional, tag = "8")]
    chain_metadata: Option<proto::ChainMetadata>,
}

impl StoredBlock for RecordTreeMeta {
    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let EncodedBlockRef {
            header: RecordHeader { height, hash, previous_hash }, payload, ..
        } = protobuf_envelope(bytes)?;
        let meta = CompactBlockTreeMeta::decode(payload).map_err(|_| CodecError::InvalidRecord)?;
        if meta.height != u64::from(height)
            || meta.hash.as_slice() != hash.0
            || meta.prev_hash.as_slice() != previous_hash.0
        {
            return Err(CodecError::InvalidRecord);
        }
        let trees = meta.chain_metadata.ok_or(CodecError::InvalidRecord)?;
        Ok(Self {
            height,
            hash,
            previous_hash,
            time: meta.time,
            end_tree_sizes: TreeSizes {
                sapling: trees.sapling_commitment_tree_size,
                orchard: trees.orchard_commitment_tree_size,
                ironwood: trees.ironwood_commitment_tree_size,
            },
        })
    }

    fn from_record(record: &CompactBlockRecord) -> Self {
        Self {
            height: record.height,
            hash: record.hash,
            previous_hash: record.previous_hash,
            time: record.time,
            end_tree_sizes: record.end_tree_sizes,
        }
    }

    fn height(&self) -> u32 {
        self.height
    }
    fn hash(&self) -> block::Hash {
        self.hash
    }
    fn previous_hash(&self) -> block::Hash {
        self.previous_hash
    }
}

/// Borrowed view of a stored block record: its envelope header, canonical compact protobuf slice,
/// and contiguous `1,690`-byte Ironwood opaque payload tail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EncodedBlockRef<'a> {
    /// Block height, hash, and parent hash from the record envelope.
    pub header: RecordHeader,
    /// Raw protobuf `CompactBlock` payload, without a length prefix.
    pub payload: &'a [u8],
    /// Contiguous `payload_count * IRONWOOD_OPAQUE_PAYLOAD_BYTES` opaque payloads in transaction,
    /// JoinSplit, and output order.
    pub ironwood_payloads: &'a [u8],
}

impl<'a> EncodedBlockRef<'a> {
    /// Decodes the envelope framing of one stored block record without copying or validating the
    /// contents of its protobuf payload or opaque payload tail.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, CodecError> {
        protobuf_envelope(bytes)
    }
}

/// Metadata for continuity checks plus a response ready for Prost/Tonic to copy.
#[derive(Debug)]
pub struct EncodedBlockRecord {
    pub height: u32,
    pub hash: block::Hash,
    pub previous_hash: block::Hash,
    pub block: EncodedCompactBlock,
}

/// A decoded protobuf view for requests that need pool/nullifier projection.
#[derive(Debug)]
pub struct ProtobufBlockRecord(pub proto::CompactBlock);

impl StoredBlock for ProtobufBlockRecord {
    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let EncodedBlockRef {
            header: RecordHeader { height, hash, previous_hash }, payload, ..
        } = protobuf_envelope(bytes)?;
        let block = proto::CompactBlock::decode(payload).map_err(|_| CodecError::InvalidRecord)?;
        if block.height != u64::from(height)
            || block.hash != hash.0
            || block.prev_hash != previous_hash.0
            || block.chain_metadata.is_none()
        {
            return Err(CodecError::InvalidRecord);
        }
        Ok(Self(block))
    }

    fn from_record(record: &CompactBlockRecord) -> Self {
        Self(record.to_proto())
    }
    fn height(&self) -> u32 {
        self.0.height as u32
    }
    fn hash(&self) -> block::Hash {
        block::Hash(self.0.hash.as_slice().try_into().expect("decode checked the hash length"))
    }
    fn previous_hash(&self) -> block::Hash {
        block::Hash(
            self.0
                .prev_hash
                .as_slice()
                .try_into()
                .expect("decode checked the previous hash length"),
        )
    }
}

impl StoredBlock for EncodedBlockRecord {
    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let EncodedBlockRef {
            header: RecordHeader { height, hash, previous_hash }, payload, ..
        } = protobuf_envelope(bytes)?;
        Ok(Self {
            height,
            hash,
            previous_hash,
            block: EncodedCompactBlock::from_encoded(Bytes::copy_from_slice(payload)),
        })
    }

    fn from_record(record: &CompactBlockRecord) -> Self {
        let layout = ProtoLayout::measure(record, TxFilter::ShieldedOnly);
        let mut bytes = Vec::with_capacity(layout.payload_len());
        layout.encode_into(&mut bytes);
        Self {
            height: record.height,
            hash: record.hash,
            previous_hash: record.previous_hash,
            block: EncodedCompactBlock::from_encoded(Bytes::from(bytes)),
        }
    }

    fn height(&self) -> u32 {
        self.height
    }
    fn hash(&self) -> block::Hash {
        self.hash
    }
    fn previous_hash(&self) -> block::Hash {
        self.previous_hash
    }
}

impl StoredBlock for CompactBlockRecord {
    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        Self::decode(bytes)
    }
    fn from_record(record: &Self) -> Self {
        record.clone()
    }
    fn height(&self) -> u32 {
        self.height
    }
    fn hash(&self) -> block::Hash {
        self.hash
    }
    fn previous_hash(&self) -> block::Hash {
        self.previous_hash
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// The final index record, which gets stored in LMDB.
pub struct CompactBlockRecord {
    pub height: u32,
    pub hash: block::Hash,
    pub previous_hash: block::Hash,
    pub time: u32,
    pub transactions: Vec<CompactTransaction>,
    pub end_tree_sizes: TreeSizes,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
/// Cumulative tree sizes per pool, by number of note commitments.
pub struct TreeSizes {
    pub sapling: u32,
    pub orchard: u32,
    pub ironwood: u32,
}

impl TreeSizes {
    /// Returns `true` if each pool size is at least the size in `below`. The sizes of a chain do
    /// not decrease from one block to the next.
    pub const fn follows(self, below: Self) -> bool {
        self.sapling >= below.sapling
            && self.orchard >= below.orchard
            && self.ironwood >= below.ironwood
    }

    /// The note commitments in all three trees.
    pub const fn total(self) -> u64 {
        self.sapling as u64 + self.orchard as u64 + self.ironwood as u64
    }

    /// Adds `other` pool by pool. Returns `None` if a pool size overflows.
    pub fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            sapling: self.sapling.checked_add(other.sapling)?,
            orchard: self.orchard.checked_add(other.orchard)?,
            ironwood: self.ironwood.checked_add(other.ironwood)?,
        })
    }

    /// Subtracts `other` pool by pool. Returns `None` if a pool size underflows.
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        Some(Self {
            sapling: self.sapling.checked_sub(other.sapling)?,
            orchard: self.orchard.checked_sub(other.orchard)?,
            ironwood: self.ironwood.checked_sub(other.ironwood)?,
        })
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, Eq, PartialEq)]
pub enum CodecError {
    #[error("encoded value is truncated")]
    Truncated,
    #[error("unsupported {kind} format version {version}")]
    Version { kind: &'static str, version: u8 },
    #[error("encoded count, length, or offset is invalid")]
    Length,
    #[error("encoded value has trailing bytes")]
    TrailingBytes,
    #[error("encoded block record is invalid")]
    InvalidRecord,
    #[error("range must contain exactly {RANGE_SIZE} contiguous aligned blocks")]
    InvalidRange,
    #[error("range record index is outside 0..{RANGE_SIZE}")]
    RangeIndex,
}

impl CompactBlockRecord {
    /// The note commitments that the block adds to each tree: its Sapling outputs, its Orchard
    /// actions, and its Ironwood outputs. A count above `u32::MAX` saturates.
    pub fn additions(&self) -> TreeSizes {
        let count = |len: fn(&CompactTransaction) -> usize| {
            u32::try_from(self.transactions.iter().map(len).sum::<usize>()).unwrap_or(u32::MAX)
        };
        TreeSizes {
            sapling: count(|tx| tx.sapling_outputs.len()),
            orchard: count(|tx| tx.orchard_actions.len()),
            ironwood: count(|tx| tx.ironwood_outputs().count()),
        }
    }

    /// Total number of direct variant-1 Ironwood JoinSplit outputs (and opaque payloads) across
    /// all transactions in this block.
    pub fn ironwood_payload_count(&self) -> usize {
        self.transactions.iter().map(CompactTransaction::ironwood_join_split_output_count).sum()
    }

    /// Converts this record to a [`proto::CompactBlock`] without response-only inline opaque
    /// payloads (`ironwood_opaque_payloads_included` is `false`).
    pub fn to_proto(&self) -> proto::CompactBlock {
        protobuf::to_proto(self)
    }

    /// Encodes this record into its canonical self-contained storage bytes (envelope, compact
    /// protobuf payload, and contiguous Ironwood opaque payload tail).
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut bytes = Vec::new();
        self.encode_into(&mut bytes)?;
        Ok(bytes)
    }

    /// Checks the rules that a stored record must obey and that protobuf decoding alone does not
    /// enforce: each compact transaction must contain shielded data, every Ironwood bundle must
    /// satisfy its shape invariants, and plain builds must not carry `epk-shift` keys.
    pub fn check(&self) -> Result<(), CodecError> {
        for tx in &self.transactions {
            if !tx.has_payload() {
                return Err(CodecError::InvalidRecord);
            }
            if !epk_shift::ENABLED
                && (tx.orchard_actions.iter().any(|a| a.ephemeral_key_shifted.is_some())
                    || tx
                        .legacy_ironwood_actions()
                        .iter()
                        .any(|a| a.ephemeral_key_shifted.is_some()))
            {
                return Err(CodecError::InvalidRecord);
            }
            if let Some(bundle) = &tx.ironwood {
                bundle.check()?;
            }
        }
        Ok(())
    }

    /// Validates both structural invariants ([`Self::check`]) and the durable compact, payload,
    /// and combined record size ceilings without allocating an encoded buffer.
    pub fn check_record_bounds(&self) -> Result<(), CodecError> {
        self.check()?;
        let compact_len = ProtoLayout::measure(self, TxFilter::All).payload_len();
        self.check_section_lengths(compact_len)?;
        Ok(())
    }

    fn check_section_lengths(&self, compact_len: usize) -> Result<(u32, usize, usize), CodecError> {
        if compact_len.checked_add(PROTOBUF_ENVELOPE_BYTES).is_none_or(|n| n > MAX_RECORD_BYTES) {
            return Err(CodecError::Length);
        }
        let payload_count = self.ironwood_payload_count();
        let payload_count_u32 = u32::try_from(payload_count).map_err(|_| CodecError::Length)?;
        let payload_bytes = payload_count
            .checked_mul(IRONWOOD_OPAQUE_PAYLOAD_BYTES)
            .filter(|&n| n <= MAX_IRONWOOD_PAYLOAD_BYTES)
            .ok_or(CodecError::Length)?;
        let total = PROTOBUF_ENVELOPE_BYTES
            .checked_add(compact_len)
            .and_then(|n| n.checked_add(payload_bytes))
            .filter(|&n| n <= MAX_INGEST_BLOCK_BYTES)
            .ok_or(CodecError::Length)?;
        Ok((payload_count_u32, payload_bytes, total))
    }

    /// Appends the canonical storage encoding of this record matching `range_version` (`1`/`2`
    /// legacy pre-JoinSplit format or `3`/`4` self-contained JoinSplit format) to `bytes`.
    pub fn encode_for_range_version(
        &self,
        range_version: u8,
        bytes: &mut Vec<u8>,
    ) -> Result<(), CodecError> {
        if range_version == RANGE_FORMAT_VERSION {
            self.encode_into(bytes)
        } else if range_version == LEGACY_RANGE_FORMAT_VERSION {
            self.encode_legacy_into(bytes)
        } else {
            Err(CodecError::Version { kind: "range", version: range_version })
        }
    }

    fn encode_legacy_into(&self, bytes: &mut Vec<u8>) -> Result<(), CodecError> {
        self.check()?;
        if self.ironwood_payload_count() > 0
            || self.transactions.iter().any(|tx| tx.ironwood_bundle_variant() != 0)
        {
            return Err(CodecError::InvalidRecord);
        }
        let layout = ProtoLayout::measure(self, TxFilter::All);
        let compact_len = layout.payload_len();
        let total = LEGACY_PROTOBUF_ENVELOPE_BYTES
            .checked_add(compact_len)
            .filter(|&n| n <= MAX_RECORD_BYTES)
            .ok_or(CodecError::Length)?;
        bytes.reserve(total);
        bytes.push(LEGACY_BLOCK_FORMAT_VERSION);
        put_u32(bytes, self.height);
        bytes.extend_from_slice(&self.hash.0);
        bytes.extend_from_slice(&self.previous_hash.0);
        put_u32(bytes, compact_len as u32);
        layout.encode_into(bytes);
        Ok(())
    }

    /// Appends the canonical self-contained storage encoding of this record to `bytes`.
    pub fn encode_into(&self, bytes: &mut Vec<u8>) -> Result<(), CodecError> {
        self.check()?;
        let layout = ProtoLayout::measure(self, TxFilter::All);
        let compact_len = layout.payload_len();
        let (payload_count_u32, payload_bytes, total) = self.check_section_lengths(compact_len)?;
        bytes.reserve(total);
        bytes.push(BLOCK_FORMAT_VERSION);
        put_u32(bytes, self.height);
        bytes.extend_from_slice(&self.hash.0);
        bytes.extend_from_slice(&self.previous_hash.0);
        put_u32(bytes, compact_len as u32);
        put_u32(bytes, payload_count_u32);
        layout.encode_into(bytes);
        let tail_start = bytes.len();
        self.append_ironwood_payloads(bytes);
        debug_assert_eq!(bytes.len() - tail_start, payload_bytes);
        Ok(())
    }

    /// Encodes the shielded-only compact protobuf payload into `compact` and (when
    /// `include_payloads` is true) the contiguous `1,690`-byte Ironwood payload tail into
    /// `payloads`, clearing both buffers first so volatile serving reuses scratch memory.
    pub fn encode_wire_parts(
        &self,
        include_payloads: bool,
        compact: &mut Vec<u8>,
        payloads: &mut Vec<u8>,
    ) {
        compact.clear();
        let layout = ProtoLayout::measure(self, TxFilter::ShieldedOnly);
        compact.reserve(layout.payload_len());
        layout.encode_into(compact);
        payloads.clear();
        if include_payloads {
            payloads.reserve(self.ironwood_payload_count() * IRONWOOD_OPAQUE_PAYLOAD_BYTES);
            self.append_ironwood_payloads(payloads);
        }
    }

    fn append_ironwood_payloads(&self, bytes: &mut Vec<u8>) {
        for tx in &self.transactions {
            for split in tx.ironwood_join_splits() {
                for output in &split.outputs {
                    bytes.extend_from_slice(output.opaque_payload.as_bytes());
                }
            }
        }
    }

    /// An upper bound of the encoded size of a self-contained record with `transactions`
    /// (compact envelope + protobuf + contiguous Ironwood opaque payload tail).
    pub fn encoded_size_bound(transactions: &[CompactTransaction]) -> Result<usize, CodecError> {
        // Conservative protobuf sizes, including tags/lengths and maximum varints.
        // u128 keeps count arithmetic safe before enforcing each section ceiling.
        let compact_size = 192u128
            + transactions
                .iter()
                .map(|tx| {
                    64 + 36 * tx.sapling_spends.len() as u128
                        + 34 * tx.orchard_spend_nullifiers.len() as u128
                        + 128 * tx.sapling_outputs.len() as u128
                        + ACTION_SIZE_BOUND * tx.orchard_actions.len() as u128
                        + ACTION_SIZE_BOUND * tx.legacy_ironwood_actions().len() as u128
                        + tx.ironwood_join_splits()
                            .iter()
                            .map(|r| {
                                8 + 34 * r.nullifiers.len() as u128
                                    + IRONWOOD_OUTPUT_FIELD_LEN as u128 * r.outputs.len() as u128
                            })
                            .sum::<u128>()
                        + 6
                })
                .sum::<u128>();
        let compact = usize::try_from(compact_size)
            .ok()
            .filter(|&size| size <= MAX_RECORD_BYTES)
            .ok_or(CodecError::Length)?;
        let payload_count: u128 =
            transactions.iter().map(|tx| tx.ironwood_join_split_output_count() as u128).sum();
        let payload_size = payload_count * IRONWOOD_OPAQUE_PAYLOAD_BYTES as u128;
        let payloads = usize::try_from(payload_size)
            .ok()
            .filter(|&size| size <= MAX_IRONWOOD_PAYLOAD_BYTES)
            .ok_or(CodecError::Length)?;
        compact
            .checked_add(payloads)
            .filter(|&size| size <= MAX_INGEST_BLOCK_BYTES)
            .ok_or(CodecError::Length)
    }

    /// Decodes a self-contained storage record and validates envelope consistency, bundle shapes,
    /// and exact payload tail exhaustion. Decoding alone does not guarantee byte-for-byte
    /// canonical protobuf encoding (Prost ignores unknown fields); untrusted ranges must also
    /// compare [`Self::encode_into`] against the stored bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let EncodedBlockRef {
            header: RecordHeader { height, hash, previous_hash },
            payload,
            ironwood_payloads,
        } = protobuf_envelope(bytes)?;
        // Bytes fields share this owned buffer while decoding.
        let block = compact_bytes::CompactBlock::decode(Bytes::copy_from_slice(payload))
            .map_err(|_| CodecError::InvalidRecord)?;
        let record = protobuf::from_proto(block, ironwood_payloads)?;
        if record.height != height || record.hash != hash || record.previous_hash != previous_hash {
            return Err(CodecError::InvalidRecord);
        }
        Ok(record)
    }
}

pub(crate) fn block_format_version(bytes: &[u8]) -> Result<u8, CodecError> {
    bytes.first().copied().ok_or(CodecError::Truncated)
}

pub(crate) fn protobuf_envelope(bytes: &[u8]) -> Result<EncodedBlockRef<'_>, CodecError> {
    if bytes.len() > MAX_INGEST_BLOCK_BYTES {
        return Err(CodecError::Length);
    }
    let mut reader = Reader::new(bytes);
    let version = reader.u8()?;
    let height = reader.u32()?;
    let hash = block::Hash(reader.array()?);
    let previous_hash = block::Hash(reader.array()?);
    let compact_len = reader.count()?;
    if version == BLOCK_FORMAT_VERSION {
        if compact_len.checked_add(PROTOBUF_ENVELOPE_BYTES).is_none_or(|n| n > MAX_RECORD_BYTES) {
            return Err(CodecError::Length);
        }
        let payload_count = reader.count()?;
        let payload_bytes = payload_count
            .checked_mul(IRONWOOD_OPAQUE_PAYLOAD_BYTES)
            .filter(|&n| n <= MAX_IRONWOOD_PAYLOAD_BYTES)
            .ok_or(CodecError::Length)?;
        let payload = reader.take(compact_len)?;
        let ironwood_payloads = reader.take(payload_bytes)?;
        reader.finish().map_err(|_| CodecError::InvalidRecord)?;
        Ok(EncodedBlockRef {
            header: RecordHeader { height, hash, previous_hash },
            payload,
            ironwood_payloads,
        })
    } else if version == LEGACY_BLOCK_FORMAT_VERSION {
        if compact_len
            .checked_add(LEGACY_PROTOBUF_ENVELOPE_BYTES)
            .is_none_or(|n| n > MAX_RECORD_BYTES)
        {
            return Err(CodecError::Length);
        }
        let payload = reader.take(compact_len)?;
        reader.finish().map_err(|_| CodecError::InvalidRecord)?;
        Ok(EncodedBlockRef {
            header: RecordHeader { height, hash, previous_hash },
            payload,
            ironwood_payloads: &[],
        })
    } else {
        Err(CodecError::InvalidRecord)
    }
}

#[cfg(test)]
mod tests;
