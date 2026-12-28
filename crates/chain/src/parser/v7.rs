//! Selective parser for ZIP 248 v7 transaction bundle maps.
//!
//! A v7 transaction carries three length-framed maps keyed by `(bundleType, bundleVariant)`:
//! `mValuePoolDeltas`, `mEffectBundles`, and `mAuthBundles`. This parser checks ZIP 248's
//! structural map rules, extracts the shielded wallet-scanning fields from the Sapling `(2, 0)`,
//! Orchard `(3, 0)`, Ironwood `(4, 0)`, and NU9 recovery (variant 1) bundles, and extracts the explicit fee delta
//! from the fee bundle `(5, 0)` for non-coinbase transactions.
//!
//! Unknown variants of those three shielded pools or the fee bundle fail closed so a future
//! variant cannot silently drop commitments, corrupt pool tree sizes, or misreport fees.
//! Transparent bundles (including post-quantum transparent inputs and outputs, whether in bundle
//! `(7, 0)` or inside `(0, 0)`), coinbase `(1, 0)`, and other unrecognised bundle types are
//! skipped by their declared lengths.
//!
//! This parser assumes upstream consensus validation for bundle-level semantics it does not inspect
//! (such as value balance, shielded deltas without effects, authorizing payload contents, Orchard
//! flag bits, and coinbase spend rules). The bundle-local rules enforced on understood shielded
//! bundles (`require_auth` and non-empty effects) track Zakura's v7 codec.

use crate::{
    Digest,
    epk_shift::shifted_ephemeral_key,
    types::{CompactSaplingOutput, CompactShieldedAction, CompactTransaction, v7_compact_fee},
};

use super::{
    COMPACT_CIPHERTEXT_BYTES, MAX_TRANSACTION_BYTES, TransactionParseError, reader::Reader,
};

const BUNDLE_TYPE_COINBASE: u32 = 1;
const BUNDLE_TYPE_SAPLING: u32 = 2;
const BUNDLE_TYPE_ORCHARD: u32 = 3;
const BUNDLE_TYPE_IRONWOOD: u32 = 4;
const BUNDLE_TYPE_FEE: u32 = 5;
const BUNDLE_VARIANT_0: u32 = 0;
const RECOVERY_VARIANT: u32 = 1;

/// Minimum encoded bytes per `mValuePoolDeltas` entry: type (1) + variant (1) + i64 delta (8).
const MIN_DELTA_ENTRY_BYTES: usize = 10;
/// Minimum encoded bytes per `mEffectBundles` / `mAuthBundles` entry: type (1) + variant (1) + len (1).
const MIN_BUNDLE_ENTRY_BYTES: usize = 3;

type BundleId = (u32, u32);
type DeltaEntry = (BundleId, usize);

struct BundleEntry<'a> {
    bundle: BundleId,
    payload: &'a [u8],
    offset: usize,
    payload_offset: usize,
}

/// Parses the three ZIP 248 bundle maps of a v7 transaction and fills `compact` with any Sapling,
/// Orchard, or Ironwood scanning data present in `mEffectBundles`.
pub(crate) fn parse_v7_bundles(
    reader: &mut Reader<'_>,
    compact: &mut CompactTransaction,
) -> Result<(), TransactionParseError> {
    let (deltas, fee_delta) = read_delta_map(reader)?;
    let effects = read_bundle_map(reader)?;
    let auths = read_bundle_map(reader)?;

    check_variant_consistency(&deltas, &effects, &auths)?;
    check_auth_requires_effect(&effects, &auths)?;

    let is_coinbase = effects.binary_search_by_key(&BUNDLE_TYPE_COINBASE, |e| e.bundle.0).is_ok();
    compact.fee = fee_delta.map_or(0, |delta| v7_compact_fee(delta, is_coinbase));

    if let Some(output) =
        effects.iter().find(|e| e.bundle == (BUNDLE_TYPE_IRONWOOD, RECOVERY_VARIANT))
    {
        let invalid = || TransactionParseError::InvalidV7Bundle {
            offset: output.offset,
            reason: "expected one Ironwood payment or a transfer from one closed pool",
        };
        if effects.len() != auths.len() || auths.iter().any(|a| a.payload.is_empty()) {
            return Err(invalid());
        }
        match effects.as_slice() {
            [_] => {}
            [source, _]
                if matches!(
                    source.bundle,
                    (BUNDLE_TYPE_SAPLING | BUNDLE_TYPE_ORCHARD, RECOVERY_VARIANT)
                ) && source.payload.len() == 96
                    && output.payload.first() == Some(&2) =>
            {
                let [_, a, b] = source.payload.as_chunks::<32>().0 else { return Err(invalid()) };
                if a == b {
                    return Err(invalid());
                }
                // A withdrawal has no source outputs. Encoding Orchard nullifiers as
                // Actions would append two nonexistent commitments to the frozen tree.
                if source.bundle.0 == BUNDLE_TYPE_SAPLING {
                    compact.sapling_spends.extend([*a, *b]);
                } else {
                    compact.orchard_spend_nullifiers.extend([*a, *b]);
                }
            }
            _ => return Err(invalid()),
        }
        compact.ironwood_actions = parse_recovery(output)?;
        return Ok(());
    }

    for entry in &effects {
        match entry.bundle {
            (BUNDLE_TYPE_SAPLING, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle, entry.offset)?;
                (compact.sapling_spends, compact.sapling_outputs) =
                    parse_v7_sapling_effects(entry.payload, entry.offset, entry.payload_offset)?;
            }
            (BUNDLE_TYPE_ORCHARD, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle, entry.offset)?;
                compact.orchard_actions =
                    parse_v7_orchard_effects(entry.payload, entry.offset, entry.payload_offset)?;
            }
            (BUNDLE_TYPE_IRONWOOD, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle, entry.offset)?;
                compact.ironwood_actions =
                    parse_v7_orchard_effects(entry.payload, entry.offset, entry.payload_offset)?;
            }
            (BUNDLE_TYPE_SAPLING | BUNDLE_TYPE_ORCHARD | BUNDLE_TYPE_IRONWOOD, _) => {
                return Err(TransactionParseError::InvalidV7Bundle {
                    offset: entry.offset,
                    reason: "unsupported v7 shielded bundle variant",
                });
            }
            _ => {}
        }
    }

    Ok(())
}

fn read_bundle_id(reader: &mut Reader<'_>) -> Result<BundleId, TransactionParseError> {
    // ZIP 248 encodes bundle type and variant as CompactSize u32 values (Zakura's codec caps them
    // further via CompactSizeMessage at 2 MiB; u32::MAX is strictly more permissive without risk).
    let bundle_type =
        u32::try_from(reader.compact_size(u32::MAX as usize)?).expect("bound checked");
    let bundle_variant =
        u32::try_from(reader.compact_size(u32::MAX as usize)?).expect("bound checked");
    Ok((bundle_type, bundle_variant))
}

fn read_delta_map(
    reader: &mut Reader<'_>,
) -> Result<(Vec<DeltaEntry>, Option<i64>), TransactionParseError> {
    let count = reader.count()?;
    reader.ensure_items(count, MIN_DELTA_ENTRY_BYTES)?;
    let mut previous_type: Option<u32> = None;
    let mut fee_delta = None;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = reader.offset();
        let bundle = read_bundle_id(reader)?;
        ensure_increasing_type(previous_type, bundle.0, offset)?;
        previous_type = Some(bundle.0);
        let value = reader.i64()?;
        if value == 0 {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset,
                reason: "a zero value pool delta must be omitted",
            });
        }
        if bundle.0 == BUNDLE_TYPE_FEE {
            if bundle.1 != BUNDLE_VARIANT_0 {
                return Err(TransactionParseError::InvalidV7Bundle {
                    offset,
                    reason: "unsupported v7 fee bundle variant",
                });
            }
            fee_delta = Some(value);
        }
        entries.push((bundle, offset));
    }
    Ok((entries, fee_delta))
}

fn read_bundle_map<'a>(
    reader: &mut Reader<'a>,
) -> Result<Vec<BundleEntry<'a>>, TransactionParseError> {
    let count = reader.count()?;
    reader.ensure_items(count, MIN_BUNDLE_ENTRY_BYTES)?;
    let mut previous_type: Option<u32> = None;
    (0..count)
        .map(|_| {
            let offset = reader.offset();
            let bundle = read_bundle_id(reader)?;
            ensure_increasing_type(previous_type, bundle.0, offset)?;
            previous_type = Some(bundle.0);
            let len = reader.compact_size(MAX_TRANSACTION_BYTES)?;
            let payload_offset = reader.offset();
            let payload = reader.take(len)?;
            Ok(BundleEntry { bundle, payload, offset, payload_offset })
        })
        .collect()
}

const fn ensure_increasing_type(
    previous: Option<u32>,
    current: u32,
    offset: usize,
) -> Result<(), TransactionParseError> {
    if let Some(previous) = previous
        && current <= previous
    {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "v7 map entries must be in strictly increasing bundle type order",
        });
    }
    Ok(())
}

fn check_variant_consistency(
    deltas: &[DeltaEntry],
    effects: &[BundleEntry<'_>],
    auths: &[BundleEntry<'_>],
) -> Result<(), TransactionParseError> {
    let mut all: Vec<DeltaEntry> = deltas
        .iter()
        .copied()
        .chain(effects.iter().map(|entry| (entry.bundle, entry.offset)))
        .chain(auths.iter().map(|entry| (entry.bundle, entry.offset)))
        .collect();
    all.sort_unstable_by_key(|&(bundle, _)| bundle);
    for pair in all.windows(2) {
        if pair[0].0.0 == pair[1].0.0 && pair[0].0.1 != pair[1].0.1 {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset: pair[1].1,
                reason: "v7 entries for one bundle type must use the same variant",
            });
        }
    }
    Ok(())
}

fn check_auth_requires_effect(
    effects: &[BundleEntry<'_>],
    auths: &[BundleEntry<'_>],
) -> Result<(), TransactionParseError> {
    auths.iter().try_for_each(|auth| {
        effects.binary_search_by_key(&auth.bundle.0, |effect| effect.bundle.0).map(|_| ()).map_err(
            |_| TransactionParseError::InvalidV7Bundle {
                offset: auth.offset,
                reason: "v7 authorizing data needs effecting data",
            },
        )
    })
}

fn require_auth(
    auths: &[BundleEntry<'_>],
    bundle: BundleId,
    offset: usize,
) -> Result<(), TransactionParseError> {
    auths.binary_search_by_key(&bundle.0, |auth| auth.bundle.0).map(|_| ()).map_err(|_| {
        TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "v7 shielded bundle needs authorizing data",
        }
    })
}

fn parse_v7_sapling_effects(
    payload: &[u8],
    offset: usize,
    payload_offset: usize,
) -> Result<(Vec<Digest>, Vec<CompactSaplingOutput>), TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let (spends, outputs) = sub.sapling_prefixes()?;
    sub.finish()?;
    if spends.is_empty() && outputs.is_empty() {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "an empty v7 Sapling bundle must be omitted",
        });
    }
    Ok((spends, outputs))
}

fn parse_v7_orchard_effects(
    payload: &[u8],
    offset: usize,
    payload_offset: usize,
) -> Result<Vec<CompactShieldedAction>, TransactionParseError> {
    let mut sub = Reader::with_base(payload, payload_offset);
    let actions = sub.action_prefixes()?;
    if actions.is_empty() {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "an empty v7 Orchard-protocol bundle must be omitted",
        });
    }
    // Single-byte flags field follows the action descriptions in ZIP 248.
    sub.skip(1)?;
    sub.finish()?;
    Ok(actions)
}

// The recovery proof pairs each nullifier with a new output, including padding.
// Unlike ordinary actions there is no value commitment or randomized key.
fn parse_recovery(
    entry: &BundleEntry<'_>,
) -> Result<Vec<CompactShieldedAction>, TransactionParseError> {
    let mut reader = Reader::with_base(entry.payload, entry.payload_offset);
    let [count] = reader.array()?;
    if !matches!(count, 2 | 5) {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset: entry.offset,
            reason: "unsupported recovery pair count",
        });
    }
    reader.skip(32)?;
    let mut actions = Vec::with_capacity(count.into());
    for _ in 0..count {
        let nullifier = reader.array()?;
        let commitment = reader.array()?;
        let ephemeral_key = reader.array()?;
        let ciphertext = reader.array()?;
        reader.skip(580 - COMPACT_CIPHERTEXT_BYTES + 80)?;
        actions.push(CompactShieldedAction {
            nullifier,
            commitment,
            ephemeral_key_shifted: shifted_ephemeral_key(&ephemeral_key),
            ephemeral_key,
            ciphertext,
        });
    }
    // Each pair has a payload, but all pair records come first.
    reader.skip(usize::from(count) * 1_600)?;
    reader.finish()?;
    Ok(actions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_transaction;
    use zcash_primitives::transaction::v7::Envelope;

    #[test]
    fn compact_recovery_preserves_pair_order() {
        // Signed two- and five-pair fixtures from Zakura's V7 JoinSplit tests.
        for (fee, wire) in [
            (64_000, &include_bytes!("recovery-2.bin")[..]),
            (80_000, &include_bytes!("recovery-5.bin")[..]),
        ] {
            let id = super::super::txid::txid_from_slice(wire).unwrap();
            let envelope = Envelope::read(wire).unwrap();
            let pairs = envelope.recovery_bundles().unwrap().unwrap().joinsplit();
            assert_eq!(&id.0, envelope.txid(|_| None).unwrap().as_ref());
            let tx = parse_transaction(wire, id, 1).unwrap();
            assert_eq!(tx.ironwood_actions.len(), pairs.pairs().count());
            assert_eq!(tx.fee, fee);
            for (action, pair) in tx.ironwood_actions.iter().zip(pairs.pairs()) {
                assert_eq!(action.nullifier, pair.nullifier);
                assert_eq!(action.commitment, pair.cmx);
                assert_eq!(action.ephemeral_key, pair.epk);
                assert_eq!(action.ephemeral_key_shifted, shifted_ephemeral_key(&pair.epk));
                assert_eq!(action.ciphertext, pair.enc_ciphertext[..COMPACT_CIPHERTEXT_BYTES]);
            }
            for index in [18, 39, 43] {
                let mut changed = wire.to_vec();
                changed[index] = 3;
                assert!(parse_transaction(&changed, id, 1).is_err());
            }
            assert!(parse_transaction(&wire[..wire.len() - 1], id, 1).is_err());
        }
    }
}
