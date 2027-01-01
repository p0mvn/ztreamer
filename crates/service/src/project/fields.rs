//! [`WireFields`]: the fields of an encoded protobuf message, read without a decode.

use prost::encoding::{decode_varint, encode_varint};
use ztreamer_chain::codec::CodecError;

/// Maximum legal protobuf field number (`2^29 - 1`).
const MAX_PROTOBUF_FIELD_NUMBER: u64 = (1 << 29) - 1;

/// The fields of an encoded protobuf message, in their encoded order. Groups are not supported.
///
/// The iterator gives an error for a truncated or malformed field, and then stops.
pub(crate) struct WireFields<'a>(&'a [u8]);

impl<'a> WireFields<'a> {
    pub(crate) const fn new(message: &'a [u8]) -> Self {
        Self(message)
    }

    /// The number of unread bytes remaining in the message.
    pub(crate) const fn remaining(&self) -> usize {
        self.0.len()
    }

    fn read(&mut self) -> Result<WireField<'a>, CodecError> {
        let message = self.0;
        let mut rest = message;
        let key = decode_varint(&mut rest).map_err(|_| CodecError::InvalidRecord)?;
        let number = key >> 3;
        if number == 0 || number > MAX_PROTOBUF_FIELD_NUMBER {
            return Err(CodecError::InvalidRecord);
        }
        let wire_type = (key & 7) as u8;
        let (value, skip) = match wire_type {
            0 => {
                decode_varint(&mut rest).map_err(|_| CodecError::InvalidRecord)?;
                (&[][..], 0)
            }
            1 => (&[][..], 8),
            2 => {
                let len = decode_varint(&mut rest).map_err(|_| CodecError::InvalidRecord)?;
                let len = usize::try_from(len).map_err(|_| CodecError::Length)?;
                (rest.get(..len).ok_or(CodecError::Truncated)?, len)
            }
            5 => (&[][..], 4),
            _ => return Err(CodecError::InvalidRecord),
        };
        rest = rest.get(skip..).ok_or(CodecError::Truncated)?;
        self.0 = rest;
        Ok(WireField { number, wire_type, bytes: &message[..message.len() - rest.len()], value })
    }
}

impl<'a> Iterator for WireFields<'a> {
    type Item = Result<WireField<'a>, CodecError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let field = self.read();
        if field.is_err() {
            self.0 = &[];
        }
        Some(field)
    }
}

/// One field of an encoded protobuf message.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WireField<'a> {
    /// The protobuf field number (`1..=536_870_911`).
    pub(crate) number: u64,
    /// The 3-bit protobuf wire type (`0`, `1`, `2`, or `5`).
    pub(crate) wire_type: u8,
    /// The whole field: its key and its value.
    pub(crate) bytes: &'a [u8],
    /// The value of a length-delimited field. Empty for each other wire type.
    pub(crate) value: &'a [u8],
}

impl<'a> WireField<'a> {
    /// Decodes the varint payload of a wire-type-0 field directly from [`Self::bytes`].
    pub(crate) fn varint_value(&self) -> Result<u64, CodecError> {
        if self.wire_type != 0 {
            return Err(CodecError::InvalidRecord);
        }
        let mut rest = self.bytes;
        let _ = decode_varint(&mut rest).map_err(|_| CodecError::InvalidRecord)?;
        decode_varint(&mut rest).map_err(|_| CodecError::InvalidRecord)
    }

    /// Returns the payload slice of a wire-type-2 (length-delimited) field.
    pub(crate) const fn len_value(&self) -> Result<&'a [u8], CodecError> {
        if self.wire_type != 2 {
            return Err(CodecError::InvalidRecord);
        }
        Ok(self.value)
    }

    /// Writes a length-delimited field with `number` and `value` at the end of `out`.
    pub(crate) fn write_len(number: u64, value: &[u8], out: &mut Vec<u8>) {
        encode_varint((number << 3) | 2, out);
        encode_varint(value.len() as u64, out);
        out.extend_from_slice(value);
    }
}
