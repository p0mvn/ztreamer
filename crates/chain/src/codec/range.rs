//! Random-access 1,000-block range codec.

use std::fmt;

use zakura_chain::block;

use super::{
    BLOCK_FORMAT_VERSION, CodecError, CompactBlockRecord, EncodedBlockRef,
    LEGACY_BLOCK_FORMAT_VERSION, MAX_INGEST_BLOCK_BYTES, RecordHeader, StoredBlock,
    block_format_version, protobuf_envelope,
    reader::{Reader, put_u32, set_u32},
};
use crate::epk_shift;

/// The number of blocks in a sealed range.
pub const RANGE_SIZE: u32 = 1_000;

/// Legacy format version of packed range blobs carrying pre-JoinSplit block records (versions 1
/// plain / 2 `epk-shift`). Accepted when reading or importing historical published ranges.
pub const LEGACY_RANGE_FORMAT_VERSION: u8 = if epk_shift::ENABLED { 2 } else { 1 };

/// Format version of packed range blobs carrying self-contained block records. Builds with
/// `epk-shift` use version 4; plain builds use 3 (versions 1 and 2 stored pre-JoinSplit records).
pub const RANGE_FORMAT_VERSION: u8 = if epk_shift::ENABLED { 4 } else { 3 };

/// Returns `true` if this build can decode and install a range blob with `version` (either the
/// current self-contained format or the matching legacy pre-JoinSplit format).
pub const fn is_supported_range_version(version: u8) -> bool {
    version == RANGE_FORMAT_VERSION || version == LEGACY_RANGE_FORMAT_VERSION
}

const fn expected_block_version(range_version: u8) -> u8 {
    if range_version == LEGACY_RANGE_FORMAT_VERSION {
        LEGACY_BLOCK_FORMAT_VERSION
    } else {
        BLOCK_FORMAT_VERSION
    }
}

/// The bytes of a range before its offset table: the format version, the first and the last
/// height, the previous hash of the first block, and the hash of the last block.
pub const RANGE_ENVELOPE_BYTES: usize = 1 + 2 * size_of::<u32>() + 2 * size_of::<block::Hash>();

/// Maximum valid byte length of one packed range blob: fixed envelope + offset table +
/// `RANGE_SIZE` length-prefixed records at [`MAX_INGEST_BLOCK_BYTES`] each.
pub const MAX_RANGE_BLOB_BYTES: u64 = RANGE_ENVELOPE_BYTES as u64
    + (RANGE_SIZE as u64 + 1) * size_of::<u32>() as u64
    + RANGE_SIZE as u64 * (size_of::<u32>() as u64 + MAX_INGEST_BLOCK_BYTES as u64);

/// A record that [`write_range`] can put into a range.
trait RangeRecord {
    /// The height, the hash, and the previous hash of the record.
    fn id(&self) -> Result<(u32, block::Hash, block::Hash), CodecError>;
    /// Writes the record encoding at the end of `bytes`.
    fn write_to(&self, bytes: &mut Vec<u8>) -> Result<(), CodecError>;
}

/// Packs [`RANGE_SIZE`] contiguous, aligned block records into one sealed range blob.
pub fn encode_range(records: &[CompactBlockRecord]) -> Result<Vec<u8>, CodecError> {
    // Allocate only the fixed envelope. Do not read every record to calculate the size.
    write_range(records, 0)
}

/// Puts encoded block records (as stored in `mutable_blocks`) into a range. It does not decode
/// the records. It reads only the envelope of each record to check the height sequence.
pub fn encode_range_from_bytes(parts: &[&[u8]]) -> Result<Vec<u8>, CodecError> {
    let body_len = parts.iter().try_fold(0usize, |len, part| {
        len.checked_add(size_of::<u32>() + part.len()).ok_or(CodecError::Length)
    })?;
    write_range(parts, body_len)
}

impl RangeRecord for CompactBlockRecord {
    fn id(&self) -> Result<(u32, block::Hash, block::Hash), CodecError> {
        Ok((self.height, self.hash, self.previous_hash))
    }

    fn write_to(&self, bytes: &mut Vec<u8>) -> Result<(), CodecError> {
        self.encode_into(bytes)
    }
}

/// The bytes of a `mutable_blocks` row. They are already the current record encoding.
impl RangeRecord for &[u8] {
    fn id(&self) -> Result<(u32, block::Hash, block::Hash), CodecError> {
        if block_format_version(self)? != BLOCK_FORMAT_VERSION {
            return Err(CodecError::InvalidRecord);
        }
        protobuf_envelope(self).map(|r| (r.header.height, r.header.hash, r.header.previous_hash))
    }

    fn write_to(&self, bytes: &mut Vec<u8>) -> Result<(), CodecError> {
        bytes.extend_from_slice(self);
        Ok(())
    }
}

/// Checks that `records` are one aligned range with a correct hash chain. Then it writes the
/// envelope, the offset table, and each record with its length, in one pass.
///
/// An aligned range holds exactly [`RANGE_SIZE`] blocks, and its first height is a multiple of
/// [`RANGE_SIZE`]. With `RANGE_SIZE = 1000`, the range that starts at 2,000 holds heights
/// 2,000 to 2,999 and no other heights. Each block must be the child of the block before it:
///
/// ```text
/// records[0]    height 2000  previous_hash = P (the parent of the range, outside it)
/// records[1]    height 2001  previous_hash = hash of records[0]
/// ...
/// records[999]  height 2999  previous_hash = hash of records[998], hash = H
/// ```
///
/// The range then stores P and H in its envelope. A reader can check that two ranges connect
/// without decoding a record. The checks below are in this order: the count, the start
/// height, then for each next record the height + 1 and the link to the previous hash.
///
/// The output bytes (all integers are big-endian `u32`):
///
/// ```text
/// version (u8) | first height | last height | P (32 bytes) | H (32 bytes)
/// offsets: RANGE_SIZE + 1 values. Each is a position in the body, from the body start.
///          offsets[i] is where record i starts. offsets[RANGE_SIZE] is the body length.
/// body:    for each record: length | record bytes
/// ```
///
/// The function writes an offset and a length before it knows them, so it writes zeros first
/// and sets the values after it writes each record. `body_len` is only the capacity hint for
/// the body. It can be zero.
fn write_range<R: RangeRecord>(records: &[R], body_len: usize) -> Result<Vec<u8>, CodecError> {
    if records.len() != RANGE_SIZE as usize {
        return Err(CodecError::InvalidRange);
    }
    let (first_height, mut last_hash, first_previous_hash) = records[0].id()?;
    // The range must start at a range boundary: 0, 1000, 2000, ...
    if !first_height.is_multiple_of(RANGE_SIZE) {
        return Err(CodecError::InvalidRange);
    }
    let mut last_height = first_height;
    // Each record must have the next height and point to the hash of the record before it.
    for record in &records[1..] {
        let (height, hash, previous_hash) = record.id()?;
        if last_height.checked_add(1) != Some(height) || previous_hash != last_hash {
            return Err(CodecError::InvalidRange);
        }
        (last_height, last_hash) = (height, hash);
    }

    // offset table size is (number of records + 1) * 4 bytes
    let offsets_len = records
        .len()
        .checked_add(1)
        .and_then(|len| len.checked_mul(size_of::<u32>()))
        .ok_or(CodecError::Length)?;
    let capacity = RANGE_ENVELOPE_BYTES
        .checked_add(offsets_len)
        .and_then(|len| len.checked_add(body_len))
        .ok_or(CodecError::Length)?;
    let mut bytes = Vec::with_capacity(capacity);
    bytes.push(RANGE_FORMAT_VERSION);
    put_u32(&mut bytes, first_height);
    put_u32(&mut bytes, last_height);
    bytes.extend_from_slice(&first_previous_hash.0);
    bytes.extend_from_slice(&last_hash.0);
    // reserve offset table
    let offsets_start = bytes.len();
    bytes.resize(offsets_start + offsets_len, 0);
    let body_start = bytes.len();

    // serialize directly into final buffer
    for (index, record) in records.iter().enumerate() {
        let offset = bytes.len() - body_start;
        set_u32(&mut bytes, offsets_start + index * size_of::<u32>(), offset)?;
        let length_offset = bytes.len();
        put_u32(&mut bytes, 0);
        let record_start = bytes.len();
        record.write_to(&mut bytes)?;
        // after serializing, backpatch the length field
        let record_len = bytes.len() - record_start;
        set_u32(&mut bytes, length_offset, record_len)?;
    }
    // write the 1001st offset to mark end of the body
    let final_offset = bytes.len() - body_start;
    set_u32(&mut bytes, offsets_start + records.len() * size_of::<u32>(), final_offset)?;
    Ok(bytes)
}

/// Validates a packed range blob and decodes the record at `index` (`0..RANGE_SIZE`).
pub fn decode_range_record(bytes: &[u8], index: usize) -> Result<CompactBlockRecord, CodecError> {
    RangeDecoder::new(bytes)?.record(index)
}

/// Parses a range envelope once, then decodes selected records without allocating an offset table.
///
/// When constructed with [`RangeDecoder::new_trusted`], interior entries of `offsets` are
/// unvalidated and may be out of order or out of bounds for `body`. Every accessor on
/// `RangeDecoder` MUST therefore slice `body` via `.get(..)` and never via unchecked indexing.
pub struct RangeDecoder<'a> {
    version: u8,
    start: u32,
    first_previous_hash: block::Hash,
    terminal_hash: block::Hash,
    /// `RANGE_SIZE + 1` big-endian `u32` offsets into `body`; interior entries are unvalidated
    /// under [`RangeDecoder::new_trusted`].
    offsets: &'a [u8],
    body: &'a [u8],
}

impl<'a> RangeDecoder<'a> {
    /// Reads the envelope and validates the full offset table of a range written by
    /// [`encode_range`].
    pub fn new(bytes: &'a [u8]) -> Result<Self, CodecError> {
        let decoder = Self::new_trusted(bytes)?;
        decoder
            .offsets
            .as_chunks::<{ size_of::<u32>() }>()
            .0
            .iter()
            .map(|chunk| u32::from_be_bytes(*chunk))
            .is_sorted()
            .then_some(decoder)
            .ok_or(CodecError::Length)
    }

    /// Reads the envelope and endpoint offsets of an already-validated range in O(1), without
    /// scanning interior entries in its offset table.
    ///
    /// # Trust contract
    ///
    /// Use this only for bytes this process wrote or already validated with [`Self::new`]; use
    /// [`Self::new`] for untrusted or newly imported bytes.
    ///
    /// Interior offsets (`1..RANGE_SIZE`) are unvalidated at construction time, so every accessor
    /// on `RangeDecoder` (such as [`Self::record_as`]) MUST slice `self.body` via `.get(..)` and
    /// never via unchecked indexing. Because interior offsets are checked lazily per read rather
    /// than upfront, a corrupted offset table under `new_trusted` is detected only when an
    /// affected record is read and may surface as [`CodecError::Length`], [`CodecError::Truncated`],
    /// [`CodecError::TrailingBytes`], [`CodecError::InvalidRecord`], or [`CodecError::InvalidRange`]
    /// depending on the mis-framed slice, whereas [`Self::new`] always rejects non-monotonic
    /// tables upfront with [`CodecError::Length`].
    pub fn new_trusted(bytes: &'a [u8]) -> Result<Self, CodecError> {
        if bytes.len() as u64 > MAX_RANGE_BLOB_BYTES {
            return Err(CodecError::Length);
        }
        let mut reader = Reader::new(bytes);
        let version = reader.u8()?;
        if !is_supported_range_version(version) {
            return Err(CodecError::Version { kind: "range", version });
        }
        let start = reader.u32()?;
        let end = reader.u32()?;
        let first_previous_hash = block::Hash(reader.array()?);
        let terminal_hash = block::Hash(reader.array()?);
        if !start.is_multiple_of(RANGE_SIZE) || start.checked_add(RANGE_SIZE - 1) != Some(end) {
            return Err(CodecError::InvalidRange);
        }

        let offsets = reader.take((RANGE_SIZE as usize + 1) * size_of::<u32>())?;
        let body = reader.take(reader.remaining())?;
        let decoder = Self { version, start, first_previous_hash, terminal_hash, offsets, body };
        if decoder.offset(0) != 0 || decoder.offset(RANGE_SIZE as usize) != body.len() {
            return Err(CodecError::Length);
        }
        Ok(decoder)
    }

    /// The range blob format version (`1`/`2` legacy pre-JoinSplit or `3`/`4` self-contained).
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// The first height of the range.
    pub const fn start(&self) -> u32 {
        self.start
    }

    /// Decodes record `index` of the range. Checks that its height is the range start plus
    /// `index`, and that the first and the last record agree with the hashes in the envelope.
    pub fn record(&self, index: usize) -> Result<CompactBlockRecord, CodecError> {
        self.record_as(index)
    }

    /// The record at `index` of the range, as `T`.
    pub fn record_as<T: StoredBlock>(&self, index: usize) -> Result<T, CodecError> {
        let record = T::decode(self.record_bytes(index)?)?;
        self.check_record(
            index,
            RecordHeader {
                height: record.height(),
                hash: record.hash(),
                previous_hash: record.previous_hash(),
            },
        )?;
        Ok(record)
    }

    /// Borrows the encoded record at `index` of the range without copying its protobuf payload.
    pub fn record_ref(&self, index: usize) -> Result<EncodedBlockRef<'a>, CodecError> {
        let record = EncodedBlockRef::decode(self.record_bytes(index)?)?;
        self.check_record(index, record.header)?;
        Ok(record)
    }

    /// Borrows the raw stored record bytes at `index` of the range without decoding them.
    pub fn record_bytes(&self, index: usize) -> Result<&'a [u8], CodecError> {
        if index >= RANGE_SIZE as usize {
            return Err(CodecError::RangeIndex);
        }
        let envelope =
            self.body.get(self.offset(index)..self.offset(index + 1)).ok_or(CodecError::Length)?;
        let mut envelope = Reader::new(envelope);
        let record_len = envelope.count()?;
        let bytes = envelope.take(record_len)?;
        envelope.finish()?;
        if block_format_version(bytes)? != expected_block_version(self.version) {
            return Err(CodecError::InvalidRecord);
        }
        Ok(bytes)
    }

    fn check_record(&self, index: usize, header: RecordHeader) -> Result<(), CodecError> {
        if self.start.checked_add(index as u32) != Some(header.height)
            || (index == 0 && header.previous_hash != self.first_previous_hash)
            || (index + 1 == RANGE_SIZE as usize && header.hash != self.terminal_hash)
        {
            return Err(CodecError::InvalidRange);
        }
        Ok(())
    }

    /// Reads offset table entry `index` (`0..=RANGE_SIZE`).
    ///
    /// Interior entries are unvalidated under [`Self::new_trusted`]: callers MUST slice
    /// `self.body` via `.get(..)` and never via unchecked indexing.
    fn offset(&self, index: usize) -> usize {
        let start = index * size_of::<u32>();
        u32::from_be_bytes(
            self.offsets[start..start + size_of::<u32>()]
                .try_into()
                .expect("offset table width was checked"),
        ) as usize
    }
}

impl fmt::Debug for RangeDecoder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RangeDecoder")
            .field("start", &self.start)
            .field("first_previous_hash", &self.first_previous_hash)
            .field("terminal_hash", &self.terminal_hash)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}
