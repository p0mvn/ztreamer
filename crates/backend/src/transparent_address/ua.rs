//! ZIP 316 Revision 2 `tu` Unified Address codec and single-PQ-receiver lookup rule.

use blake2b_simd::{OUTBYTES, Params as Blake2bParams};
use zakura_chain::parameters::Network;

use super::{PQ_FORMAT_0, PQ_SCHEME_BONSAI, ParseTransparentAddressError, PqLock};

/// Bech32m checksum constant (BIP 350).
const BECH32M_CONST: u32 = 0x2bc8_30a3;
/// Bech32/Bech32m character set.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// Bech32m checksum length in characters.
const CHECKSUM_LEN: usize = 6;
/// Maximum input string length accepted before running Bech32m / F4Jumble (DoS bound).
const MAX_UA_LOOKUP_LEN: usize = 256;
/// ZIP 316 Revision 2 minimum F4Jumble message length (22-byte minimum item + 16-byte padding).
const MIN_F4JUMBLE_LEN: usize = 38;
/// ZIP 316 HRP padding length in bytes.
const HRP_PADDING_LEN: usize = 16;
/// Maximum valid ZIP 316 typecode and item length value.
const MAX_TYPECODE: u32 = 0x0200_0000;

/// Provisional ZIP 316 receiver typecode for format-0 PQ transparent outputs (1-byte scheme +
/// 32-byte commitment, matching `zakura-core/common#812`).
const PQ_FORMAT_0_TYPECODE: u32 = 0x04;
/// Encoded length of a format-0 PQ receiver: 1-byte scheme + 32-byte commitment.
const PQ_RECEIVER_LEN: usize = 33;
/// Start of ZIP 316 metadata item typecodes (`0xC0..=0xFC`).
const METADATA_TYPECODE_MIN: u32 = 0xC0;
/// End of ZIP 316 metadata item typecodes (`0xC0..=0xFC`).
const METADATA_TYPECODE_MAX: u32 = 0xFC;
/// ZIP 316 Revision 2 Address Expiry Height metadata item (4-byte LE `u32`).
const METADATA_EXPIRY_HEIGHT: u32 = 0xE0;
/// ZIP 316 Revision 2 Address Expiry Time metadata item (8-byte LE `u64`).
const METADATA_EXPIRY_TIME: u32 = 0xE1;
/// Start of unknown ZIP 316 Revision 2 MUST-understand metadata typecodes (`0xE2..=0xFC`).
const UNKNOWN_MUST_UNDERSTAND_MIN: u32 = 0xE2;

/// Returns the canonical ZIP 316 Revision 2 transparent-UA HRP for `network`.
pub(crate) fn canonical_pq_hrp(network: &Network) -> &'static str {
    match network {
        Network::Mainnet => "tu",
        Network::Testnet(params) if params.is_regtest() => "turegtest",
        Network::Testnet(_) => "tutest",
    }
}

/// Parses a Revision 2 `tu` Unified Address applying the PQ lookup rule (decisions D1, D2, D8):
///
/// - refuses strings over 256 characters before decoding;
/// - accepts only `tu`, `tutest`, or `turegtest`;
/// - verifies Bech32m checksum, strict 5→8-bit padding, F4Jumble⁻¹, and 16-byte HRP padding;
/// - requires strictly ascending canonical CompactSize TLV items with exact consumption;
/// - requires **exactly one** data item, which must be a defined PQ receiver (`0x04`, 33 bytes:
///   1-byte scheme + 32-byte commitment);
/// - validates and ignores Address Expiry (`0xE0` = 4B, `0xE1` = 8B), rejects other
///   MUST-understand items (`0xE2..=0xFC`), and ignores unknown SHOULD-understand items
///   (`0xC0..=0xDF`).
pub(crate) fn parse_pq_tu_lookup(
    address: &str,
    network: &Network,
) -> Result<Option<(&'static str, PqLock)>, ParseTransparentAddressError> {
    if address.len() > MAX_UA_LOOKUP_LEN || !address.is_ascii() {
        return Ok(None);
    }
    let has_lower = address.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = address.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Ok(None);
    }
    let canonical = address.to_ascii_lowercase();
    let Some((hrp, data)) = canonical.rsplit_once('1') else {
        return Ok(None);
    };
    let Some(known_hrp) = parse_known_tu_hrp(hrp) else {
        return Ok(None);
    };
    let Some(mut decoded) = decode_bech32m_bytes(known_hrp, data) else {
        return Ok(None);
    };
    if decoded.len() < MIN_F4JUMBLE_LEN {
        return Ok(None);
    }
    f4jumble_inv(&mut decoded);
    let padding = hrp_padding(known_hrp);
    if !decoded.ends_with(&padding) {
        return Ok(None);
    }
    let raw_items = &decoded[..decoded.len() - HRP_PADDING_LEN];
    let Some(lock) = parse_single_pq_items(raw_items) else {
        return Ok(None);
    };
    if known_hrp != canonical_pq_hrp(network) {
        return Err(ParseTransparentAddressError::WrongNetwork { hrp: known_hrp.to_owned() });
    }
    Ok(Some((known_hrp, lock)))
}

/// Encodes `(hrp, lock)` as the canonical lowercase, metadata-free single-receiver Revision 2 `tu`
/// Unified Address string.
pub(crate) fn encode_pq_tu_canonical(hrp: &str, lock: PqLock) -> String {
    let typecode = typecode_for_lock(lock);
    let mut raw = Vec::with_capacity(2 + PQ_RECEIVER_LEN + HRP_PADDING_LEN);
    raw.push(typecode as u8);
    raw.push(PQ_RECEIVER_LEN as u8);
    raw.push(lock.scheme);
    raw.extend_from_slice(&lock.commitment);
    raw.extend_from_slice(&hrp_padding(hrp));
    f4jumble(&mut raw);
    encode_bech32m_bytes(hrp, &raw)
}

const fn typecode_for_lock(lock: PqLock) -> u32 {
    match (lock.format, lock.scheme) {
        (PQ_FORMAT_0, PQ_SCHEME_BONSAI) => PQ_FORMAT_0_TYPECODE,
        _ => unreachable!(),
    }
}

fn parse_known_tu_hrp(hrp: &str) -> Option<&'static str> {
    match hrp {
        "tu" => Some("tu"),
        "tutest" => Some("tutest"),
        "turegtest" => Some("turegtest"),
        _ => None,
    }
}

fn hrp_padding(hrp: &str) -> [u8; HRP_PADDING_LEN] {
    let mut pad = [0u8; HRP_PADDING_LEN];
    pad[..hrp.len()].copy_from_slice(hrp.as_bytes());
    pad
}

fn parse_single_pq_items(mut bytes: &[u8]) -> Option<PqLock> {
    if bytes.is_empty() {
        return None;
    }
    let mut previous_typecode: Option<u32> = None;
    let mut pq_lock: Option<PqLock> = None;

    while !bytes.is_empty() {
        let typecode = read_compact_size(&mut bytes)?;
        if typecode > MAX_TYPECODE {
            return None;
        }
        if previous_typecode.is_some_and(|prev| typecode <= prev) {
            return None;
        }
        previous_typecode = Some(typecode);

        let len = usize::try_from(read_compact_size(&mut bytes)?).ok()?;
        if len > MAX_TYPECODE as usize || len > bytes.len() {
            return None;
        }
        let (value, rest) = bytes.split_at(len);
        bytes = rest;

        match typecode {
            METADATA_EXPIRY_HEIGHT => {
                if value.len() != 4 {
                    return None;
                }
            }
            METADATA_EXPIRY_TIME => {
                if value.len() != 8 {
                    return None;
                }
            }
            // Unknown MUST-understand metadata items reject the entire container.
            UNKNOWN_MUST_UNDERSTAND_MIN..=METADATA_TYPECODE_MAX => return None,
            // Unknown SHOULD-understand metadata items are ignored.
            METADATA_TYPECODE_MIN..METADATA_EXPIRY_HEIGHT => {}
            // Data item: lookup rule (D1) allows exactly one data item, and it must be a PQ receiver.
            PQ_FORMAT_0_TYPECODE => {
                let (&scheme, commitment) = value.split_first()?;
                let commitment: [u8; 32] = commitment.try_into().ok()?;
                pq_lock = Some(PqLock::new(PQ_FORMAT_0, scheme, commitment)?);
            }
            // Any other receiver (known or unknown) fails D1.
            _ => return None,
        }
    }

    pq_lock
}

fn read_compact_size(bytes: &mut &[u8]) -> Option<u32> {
    let (&first, rest) = bytes.split_first()?;
    *bytes = rest;
    let value = match first {
        0..=252 => u32::from(first),
        253 => {
            let (raw, rest) = bytes.split_at_checked(2)?;
            *bytes = rest;
            let value = u16::from_le_bytes(raw.try_into().ok()?);
            if value < 253 {
                return None;
            }
            u32::from(value)
        }
        254 => {
            let (raw, rest) = bytes.split_at_checked(4)?;
            *bytes = rest;
            let value = u32::from_le_bytes(raw.try_into().ok()?);
            if value <= u32::from(u16::MAX) {
                return None;
            }
            value
        }
        // Values > u32::MAX exceed MAX_TYPECODE (0x0200_0000).
        255 => return None,
    };
    Some(value)
}

pub(crate) fn f4jumble(message: &mut [u8]) {
    let left_len = OUTBYTES.min(message.len() / 2);
    let (left, right) = message.split_at_mut(left_len);
    g_round(0, left, right);
    h_round(0, left, right);
    g_round(1, left, right);
    h_round(1, left, right);
}

pub(crate) fn f4jumble_inv(message: &mut [u8]) {
    let left_len = OUTBYTES.min(message.len() / 2);
    let (left, right) = message.split_at_mut(left_len);
    h_round(1, left, right);
    g_round(1, left, right);
    h_round(0, left, right);
    g_round(0, left, right);
}

fn h_round(round: u8, left: &mut [u8], right: &[u8]) {
    let mut personal = *b"UA_F4Jumble_H\0\0\0";
    personal[13] = round;
    let hash = Blake2bParams::new().hash_length(left.len()).personal(&personal).hash(right);
    xor_in_place(left, hash.as_bytes());
}

fn g_round(round: u8, left: &[u8], right: &mut [u8]) {
    let chunks = right.len().div_ceil(OUTBYTES);
    for chunk in 0..chunks {
        let mut personal = *b"UA_F4Jumble_G\0\0\0";
        personal[13] = round;
        let [lo, hi] = (chunk as u16).to_le_bytes();
        personal[14] = lo;
        personal[15] = hi;
        let hash = Blake2bParams::new().hash_length(OUTBYTES).personal(&personal).hash(left);
        xor_in_place(&mut right[chunk * OUTBYTES..], hash.as_bytes());
    }
}

fn xor_in_place(target: &mut [u8], source: &[u8]) {
    for (dst, &src) in target.iter_mut().zip(source) {
        *dst ^= src;
    }
}

pub(crate) fn encode_bech32m_bytes(hrp: &str, bytes: &[u8]) -> String {
    let words = convert_bits_8to5(bytes);
    let chk =
        polymod(hrp_expand(hrp).chain(words.iter().copied()).chain(std::iter::repeat_n(0, 6)))
            ^ BECH32M_CONST;
    let checksum = (0..CHECKSUM_LEN).map(|i| ((chk >> (5 * (CHECKSUM_LEN - 1 - i))) & 0x1f) as u8);
    let mut out = String::with_capacity(hrp.len() + 1 + words.len() + CHECKSUM_LEN);
    out.push_str(hrp);
    out.push('1');
    for value in words.into_iter().chain(checksum) {
        out.push(CHARSET[usize::from(value)] as char);
    }
    out
}

fn decode_bech32m_bytes(hrp: &str, data: &str) -> Option<Vec<u8>> {
    if data.len() <= CHECKSUM_LEN {
        return None;
    }
    let values: Vec<u8> = data
        .bytes()
        .map(|byte| CHARSET.iter().position(|&c| c == byte).map(|i| i as u8))
        .collect::<Option<_>>()?;
    if polymod(hrp_expand(hrp).chain(values.iter().copied())) != BECH32M_CONST {
        return None;
    }
    convert_bits_5to8(&values[..values.len() - CHECKSUM_LEN])
}

fn convert_bits_5to8(words: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(words.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &word in words {
        acc = (acc << 5) | u32::from(word);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    let mask = (1u32 << bits) - 1;
    (bits < 5 && (acc & mask) == 0).then_some(out)
}

fn convert_bits_8to5(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 0x1f) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 0x1f) as u8);
    }
    out
}

fn polymod(values: impl IntoIterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    values.into_iter().fold(1u32, |chk, value| {
        let top = chk >> 25;
        let shifted = ((chk & 0x01ff_ffff) << 5) ^ u32::from(value);
        GEN.iter().enumerate().fold(shifted, |acc, (index, &generator)| {
            if (top >> index) & 1 != 0 { acc ^ generator } else { acc }
        })
    })
}

fn hrp_expand(hrp: &str) -> impl Iterator<Item = u8> + '_ {
    hrp.bytes().map(|b| b >> 5).chain(std::iter::once(0)).chain(hrp.bytes().map(|b| b & 0x1f))
}
