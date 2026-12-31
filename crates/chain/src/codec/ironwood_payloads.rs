//! Uncompressed binary codec for the `ironwood_payloads` LMDB table.
//!
//! Each row is keyed by big-endian block height (`u32`) and stores ONLY blocks that contain at
//! least one v7 `(4, 1)` `IronwoodJoinSplit` transaction. No compression (no zstd) is applied.
//!
//! Wire layout (big-endian integers):
//! ```text
//! entry_count: u32
//! for each entry (strictly increasing `tx_index`):
//!     tx_index: u64
//!     action_count: u32
//!     payload_len: u16        // fixed IRONWOOD_OPAQUE_PAYLOAD_BYTES
//!     raw_bytes: [u8; action_count * IRONWOOD_OPAQUE_PAYLOAD_BYTES]
//! ```

use crate::{
    codec::{CodecError, MAX_RECORD_BYTES, Reader},
    types::{IRONWOOD_OPAQUE_PAYLOAD_BYTES, IronwoodTxPayloads, IronwoodTxPayloadsRef},
};

/// Returns the encoded byte size of `entries` for `ironwood_payloads`, or `0` when empty.
///
/// Returns [`CodecError::Length`] on arithmetic overflow or when the encoded sidecar exceeds
/// [`MAX_RECORD_BYTES`].
pub fn ironwood_payloads_encoded_size(entries: &[IronwoodTxPayloads]) -> Result<usize, CodecError> {
    if entries.is_empty() {
        return Ok(0);
    }
    const ENTRY_HEADER_BYTES: usize = size_of::<u64>() + size_of::<u32>() + size_of::<u16>();
    let mut total = size_of::<u32>();
    for entry in entries {
        total = total
            .checked_add(ENTRY_HEADER_BYTES)
            .and_then(|n| n.checked_add(entry.raw_bytes.len()))
            .ok_or(CodecError::Length)?;
    }
    if total > MAX_RECORD_BYTES {
        return Err(CodecError::Length);
    }
    Ok(total)
}

/// Encodes one block's non-empty `(4, 1)` `IronwoodJoinSplit` opaque payloads without compression.
///
/// Returns [`CodecError::InvalidRecord`] if `entries` is empty, `tx_index` values are not strictly
/// increasing, `action_count == 0`, `payload_len != IRONWOOD_OPAQUE_PAYLOAD_BYTES`, or
/// `raw_bytes.len()` does not equal `action_count * IRONWOOD_OPAQUE_PAYLOAD_BYTES`.
pub fn encode_ironwood_payloads(entries: &[IronwoodTxPayloads]) -> Result<Vec<u8>, CodecError> {
    if entries.is_empty() {
        return Err(CodecError::InvalidRecord);
    }
    let count = u32::try_from(entries.len()).map_err(|_| CodecError::Length)?;
    let mut total = size_of::<u32>();
    let mut prev_tx_index: Option<u64> = None;
    for entry in entries {
        if prev_tx_index.is_some_and(|prev| entry.tx_index <= prev) {
            return Err(CodecError::InvalidRecord);
        }
        prev_tx_index = Some(entry.tx_index);
        if entry.action_count == 0
            || usize::from(entry.payload_len) != IRONWOOD_OPAQUE_PAYLOAD_BYTES
        {
            return Err(CodecError::InvalidRecord);
        }
        let expected_len = (entry.action_count as usize)
            .checked_mul(usize::from(entry.payload_len))
            .ok_or(CodecError::Length)?;
        if entry.raw_bytes.len() != expected_len {
            return Err(CodecError::InvalidRecord);
        }
        total = total
            .checked_add(size_of::<u64>() + size_of::<u32>() + size_of::<u16>())
            .and_then(|n| n.checked_add(expected_len))
            .ok_or(CodecError::Length)?;
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&count.to_be_bytes());
    for entry in entries {
        out.extend_from_slice(&entry.tx_index.to_be_bytes());
        out.extend_from_slice(&entry.action_count.to_be_bytes());
        out.extend_from_slice(&entry.payload_len.to_be_bytes());
        out.extend_from_slice(&entry.raw_bytes);
    }
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

/// Decodes one block's uncompressed `ironwood_payloads` row into borrowed slices without copying
/// payload bytes.
pub fn decode_ironwood_payloads_borrowed(
    bytes: &[u8],
) -> Result<Vec<IronwoodTxPayloadsRef<'_>>, CodecError> {
    const MIN_ENTRY_BYTES: usize =
        size_of::<u64>() + size_of::<u32>() + size_of::<u16>() + IRONWOOD_OPAQUE_PAYLOAD_BYTES;

    let mut reader = Reader::new(bytes);
    let count = reader.count()?;
    if count == 0 {
        return Err(CodecError::InvalidRecord);
    }
    if count > reader.remaining() / MIN_ENTRY_BYTES {
        return Err(CodecError::Truncated);
    }
    let mut entries = Vec::with_capacity(count);
    let mut prev_tx_index: Option<u64> = None;
    for _ in 0..count {
        let tx_index = reader.u64()?;
        if prev_tx_index.is_some_and(|prev| tx_index <= prev) {
            return Err(CodecError::InvalidRecord);
        }
        prev_tx_index = Some(tx_index);
        let action_count = reader.u32()?;
        let payload_len = reader.u16()?;
        if action_count == 0 || usize::from(payload_len) != IRONWOOD_OPAQUE_PAYLOAD_BYTES {
            return Err(CodecError::InvalidRecord);
        }
        let byte_len = (action_count as usize)
            .checked_mul(usize::from(payload_len))
            .ok_or(CodecError::Length)?;
        let raw_bytes = reader.take(byte_len)?;
        entries.push(IronwoodTxPayloadsRef { tx_index, action_count, payload_len, raw_bytes });
    }
    reader.finish()?;
    Ok(entries)
}

/// Decodes one block's uncompressed `ironwood_payloads` row into owned entries.
pub fn decode_ironwood_payloads(bytes: &[u8]) -> Result<Vec<IronwoodTxPayloads>, CodecError> {
    decode_ironwood_payloads_borrowed(bytes).map(|entries| {
        entries
            .into_iter()
            .map(|entry| IronwoodTxPayloads {
                tx_index: entry.tx_index,
                action_count: entry.action_count,
                payload_len: entry.payload_len,
                raw_bytes: entry.raw_bytes.to_vec(),
            })
            .collect()
    })
}
