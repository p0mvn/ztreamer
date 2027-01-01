//! Bounds-checked byte reader and big-endian integer helpers for storage codecs.

use crate::codec::CodecError;

pub(crate) fn put_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn set_u32(bytes: &mut [u8], offset: usize, value: usize) -> Result<(), CodecError> {
    bytes[offset..offset + size_of::<u32>()]
        .copy_from_slice(&u32::try_from(value).map_err(|_| CodecError::Length)?.to_be_bytes());
    Ok(())
}

/// Writes `count` as a big-endian `u32`.
pub fn put_count(bytes: &mut Vec<u8>, count: usize) {
    let count = u32::try_from(count).expect("range metadata lists are far below u32::MAX items");
    bytes.extend_from_slice(&count.to_be_bytes());
}

/// Writes the length of `value` with [`put_count`], then `value`.
pub fn put_bytes(bytes: &mut Vec<u8>, value: &[u8]) {
    put_count(bytes, value.len());
    bytes.extend_from_slice(value);
}

/// Reads a flag byte: 0 or 1. Another value is [`CodecError::InvalidRecord`].
pub fn take_bool(reader: &mut Reader<'_>) -> Result<bool, CodecError> {
    match reader.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(CodecError::InvalidRecord),
    }
}

/// A cursor over an encoded value. Every read is bounds-checked; a short value is
/// [`CodecError::Truncated`].
#[derive(Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    /// Creates a cursor positioned at the start of `bytes`.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    /// Reads and advances by `len` bytes.
    pub fn take(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        let end = self.offset.checked_add(len).ok_or(CodecError::Length)?;
        let value = self.bytes.get(self.offset..end).ok_or(CodecError::Truncated)?;
        self.offset = end;
        Ok(value)
    }

    /// Reads a fixed-size byte array of length `N`.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        Ok(self.take(N)?.try_into().expect("length was checked"))
    }

    /// Reads one byte.
    pub fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.array::<1>()?[0])
    }

    /// Reads one big-endian `u16`.
    pub fn u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Reads one big-endian `u32`.
    pub fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Reads one big-endian `u64`.
    pub fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Reads a count or a length that [`put_count`] wrote: a big-endian `u32`.
    pub fn count(&mut self) -> Result<usize, CodecError> {
        Ok(self.u32()? as usize)
    }

    /// Reads a `u32` length and that many bytes.
    pub fn bytes(&mut self) -> Result<&'a [u8], CodecError> {
        let len = self.count()?;
        self.take(len)
    }

    /// Confirms that no unread bytes remain.
    pub const fn finish(self) -> Result<(), CodecError> {
        if self.remaining() == 0 { Ok(()) } else { Err(CodecError::TrailingBytes) }
    }
}
