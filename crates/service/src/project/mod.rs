//! Compact index record projection, shielded-pool filtering, and protobuf response construction.

mod fields;
mod transparent;
mod wire;

use std::collections::HashSet;

use tonic::Status;
use zakura_chain::{
    serialization::{BytesInDisplayOrder as _, ZcashDeserialize as _},
    transaction,
};
use ztreamer_chain::{
    parser::parse_transaction_with_payloads,
    types::{CompactShieldedAction, CompactTransaction, IronwoodTxPayloads},
};
use ztreamer_protocol::proto;

use self::transparent::{legacy_transparent_io, pq_transparent_io};
pub(crate) use self::{
    transparent::{TransparentOverlay, add_transparent_txs},
    wire::WireProjector,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PoolSelection {
    pub(crate) transparent: bool,
    pub(crate) pq_transparent: bool,
    pub(crate) sapling: bool,
    pub(crate) orchard: bool,
    pub(crate) ironwood: bool,
    pub(crate) ironwood_opaque_payloads: bool,
}

impl PoolSelection {
    /// Every shielded pool, without transparent or opaque payload data.
    pub(crate) const ALL_SHIELDED: Self = Self {
        transparent: false,
        pq_transparent: false,
        sapling: true,
        orchard: true,
        ironwood: true,
        ironwood_opaque_payloads: false,
    };

    const NONE: Self = Self {
        transparent: false,
        pq_transparent: false,
        sapling: false,
        orchard: false,
        ironwood: false,
        ironwood_opaque_payloads: false,
    };

    pub(crate) const fn is_all(self) -> bool {
        !self.transparent
            && !self.pq_transparent
            && !self.ironwood_opaque_payloads
            && self.sapling
            && self.orchard
            && self.ironwood
    }

    /// Upgrades a `[Sapling, Orchard]` selection to [`Self::ALL_SHIELDED`] when `ironwood_active`
    /// is `false`.
    ///
    /// Callers must pass `ironwood_active = false` only when the entire requested range is
    /// strictly below `Nu6_3` (or `Nu6_3` is unscheduled on the network), where a consensus-valid
    /// index holds no Ironwood actions.
    pub(crate) const fn upgrade_pre_ironwood(self, ironwood_active: bool) -> Self {
        if !ironwood_active
            && !self.transparent
            && !self.pq_transparent
            && !self.ironwood_opaque_payloads
            && self.sapling
            && self.orchard
        {
            Self::ALL_SHIELDED
        } else {
            self
        }
    }

    pub(crate) const fn needs_transparent(self) -> bool {
        self.transparent || self.pq_transparent
    }

    /// Which transparent fields need to be overlaid from a full block. `pq_active` is `true` only
    /// at heights where NU8 (v7 transactions) is active.
    pub(crate) const fn transparent_overlay(self, pq_active: bool) -> TransparentOverlay {
        TransparentOverlay { legacy: self.transparent, pq: self.pq_transparent && pq_active }
    }

    pub(crate) fn from_range_request(
        pool_types: &[i32],
        nullifiers: bool,
        pq_compact_support: bool,
        ironwood_payload_support: bool,
    ) -> Result<Self, Status> {
        if nullifiers {
            Self::from_nullifiers_request(pool_types)
        } else {
            Self::from_mempool_request(pool_types, pq_compact_support, ironwood_payload_support)
        }
    }

    /// Empty means every shielded pool, for compatibility with legacy clients.
    pub(crate) fn from_mempool_request(
        pool_types: &[i32],
        pq_compact_support: bool,
        ironwood_payload_support: bool,
    ) -> Result<Self, Status> {
        if pool_types.is_empty() {
            return Ok(Self::ALL_SHIELDED);
        }

        let mut selection = Self::NONE;
        for &pool_type in pool_types {
            match proto::PoolType::try_from(pool_type) {
                Ok(proto::PoolType::Sapling) => selection.sapling = true,
                Ok(proto::PoolType::Orchard) => selection.orchard = true,
                Ok(proto::PoolType::Ironwood) => selection.ironwood = true,
                Ok(proto::PoolType::Transparent) => selection.transparent = true,
                Ok(proto::PoolType::PqTransparent) => selection.pq_transparent = true,
                Ok(proto::PoolType::IronwoodOpaquePayloads) => {
                    selection.ironwood_opaque_payloads = true;
                }
                Ok(proto::PoolType::Invalid) | Err(_) => {
                    return Err(Status::invalid_argument(format!("invalid pool type {pool_type}")));
                }
            }
        }
        if selection.pq_transparent && !pq_compact_support {
            return Err(Status::unimplemented(
                "PoolType.PQ_TRANSPARENT is not supported by this server (pqCompactSupport is false)",
            ));
        }
        if selection.ironwood_opaque_payloads && !ironwood_payload_support {
            return Err(Status::unimplemented(
                "PoolType.IRONWOOD_OPAQUE_PAYLOADS is not supported by this server (ironwoodJoinSplitPayloadSupport is false)",
            ));
        }
        Ok(selection)
    }

    /// Strips `TRANSPARENT`, `PQ_TRANSPARENT`, and `IRONWOOD_OPAQUE_PAYLOADS`, then defaults to
    /// every shielded pool if none remain, per `GetBlockRangeNullifiers`.
    pub(crate) fn from_nullifiers_request(pool_types: &[i32]) -> Result<Self, Status> {
        let mut selection = Self::NONE;
        let mut any_shielded = false;
        for &pool_type in pool_types {
            match proto::PoolType::try_from(pool_type) {
                Ok(proto::PoolType::Sapling) => {
                    selection.sapling = true;
                    any_shielded = true;
                }
                Ok(proto::PoolType::Orchard) => {
                    selection.orchard = true;
                    any_shielded = true;
                }
                Ok(proto::PoolType::Ironwood) => {
                    selection.ironwood = true;
                    any_shielded = true;
                }
                Ok(
                    proto::PoolType::Transparent
                    | proto::PoolType::PqTransparent
                    | proto::PoolType::IronwoodOpaquePayloads,
                ) => {}
                Ok(proto::PoolType::Invalid) | Err(_) => {
                    return Err(Status::invalid_argument(format!("invalid pool type {pool_type}")));
                }
            }
        }
        if !any_shielded {
            return Ok(Self::ALL_SHIELDED);
        }
        Ok(selection)
    }
}

/// Attaches decoded `(4, 1)` `IronwoodJoinSplit` opaque payloads onto matching `CompactTx` entries
/// by `tx_index`, verifying complete consumption, strictly increasing indices, variant match,
/// action-count equality, and exact `IRONWOOD_OPAQUE_PAYLOAD_BYTES` entry sizing.
pub(crate) fn attach_ironwood_payloads(
    block: &mut proto::CompactBlock,
    payloads: &[IronwoodTxPayloads],
) -> Result<(), Status> {
    let mut prev_index: Option<u64> = None;
    for entry in payloads {
        if prev_index.is_some_and(|prev| entry.tx_index <= prev) {
            return Err(Status::internal(format!(
                "block {}: ironwood_payloads tx_index {} is not strictly increasing",
                block.height, entry.tx_index
            )));
        }
        prev_index = Some(entry.tx_index);
    }
    let mut next = 0usize;
    for tx in &mut block.vtx {
        let entry = payloads.get(next).filter(|entry| entry.tx_index == tx.index);
        if tx.ironwood_bundle_variant == 1 {
            let entry = entry.ok_or_else(|| {
                Status::internal(format!(
                    "block {} tx {}: missing ironwood_payloads row for variant-1 bundle",
                    block.height, tx.index
                ))
            })?;
            if entry.action_count as usize != tx.ironwood_actions.len() {
                return Err(Status::internal(format!(
                    "block {} tx {}: ironwood payload action_count {} != ironwoodActions len {}",
                    block.height,
                    tx.index,
                    entry.action_count,
                    tx.ironwood_actions.len()
                )));
            }
            tx.ironwood_opaque_payloads = entry.try_to_vec_of_bytes().map_err(|error| {
                Status::internal(format!(
                    "block {} tx {}: corrupt ironwood payload entry: {error}",
                    block.height, tx.index
                ))
            })?;
            next += 1;
        } else if entry.is_some() {
            return Err(Status::internal(format!(
                "block {} tx {}: unexpected ironwood_payloads row for variant {}",
                block.height, tx.index, tx.ironwood_bundle_variant
            )));
        }
    }
    if next != payloads.len() {
        return Err(Status::internal(format!(
            "block {}: {} unmatched ironwood_payloads row(s)",
            block.height,
            payloads.len() - next
        )));
    }
    Ok(())
}

/// Project in place: discarded pools need no second record/object graph.
pub(crate) fn project_block(
    mut block: proto::CompactBlock,
    pools: PoolSelection,
    nullifiers: bool,
) -> proto::CompactBlock {
    for tx in &mut block.vtx {
        if !pools.sapling {
            tx.spends.clear();
        }
        if !pools.sapling || nullifiers {
            tx.outputs.clear();
        }
        if !pools.orchard {
            tx.actions.clear();
            tx.orchard_spend_nullifiers.clear();
        }
        if !pools.ironwood {
            tx.ironwood_actions.clear();
            tx.ironwood_spend_nullifiers.clear();
        }
        if !pools.ironwood_opaque_payloads || nullifiers {
            tx.ironwood_opaque_payloads.clear();
        }
        if nullifiers || (!pools.ironwood && !pools.ironwood_opaque_payloads) {
            tx.ironwood_bundle_variant = 0;
        }
        if nullifiers {
            for action in tx.actions.iter_mut().chain(&mut tx.ironwood_actions) {
                action.cmx.clear();
                action.ephemeral_key.clear();
                action.ephemeral_key_shifted.clear();
                action.ciphertext.clear();
            }
        }
    }
    if nullifiers {
        block.chain_metadata = Some(proto::ChainMetadata::default());
    } else {
        block.vtx.retain(|tx| {
            !tx.spends.is_empty()
                || !tx.outputs.is_empty()
                || !tx.orchard_spend_nullifiers.is_empty()
                || !tx.ironwood_spend_nullifiers.is_empty()
                || !tx.actions.is_empty()
                || !tx.ironwood_actions.is_empty()
                || !tx.ironwood_opaque_payloads.is_empty()
        });
    }
    block
}

#[cfg(test)]
pub(crate) fn compact_mempool_txs(
    transactions: &[(Vec<u8>, transaction::Hash)],
    pools: PoolSelection,
    exclude_txid_suffixes: &[Vec<u8>],
) -> Result<Vec<proto::CompactTx>, Status> {
    compact_mempool_tx_bytes(transactions, pools, exclude_txid_suffixes)
}

pub(crate) fn compact_mempool_tx_slices(
    transactions: &[(&[u8], transaction::Hash)],
    pools: PoolSelection,
    exclude_txid_suffixes: &[Vec<u8>],
) -> Result<Vec<proto::CompactTx>, Status> {
    compact_mempool_tx_bytes(transactions, pools, exclude_txid_suffixes)
}

fn compact_mempool_tx_bytes<B: AsRef<[u8]>>(
    transactions: &[(B, transaction::Hash)],
    pools: PoolSelection,
    exclude_txid_suffixes: &[Vec<u8>],
) -> Result<Vec<proto::CompactTx>, Status> {
    let excluded =
        excluded_txids(transactions.iter().map(|(_, txid)| *txid), exclude_txid_suffixes);
    let mut compact = Vec::with_capacity(transactions.len().saturating_sub(excluded.len()));
    for (bytes, txid) in transactions {
        if excluded.contains(txid) {
            continue;
        }
        let bytes = bytes.as_ref();
        let (parsed, ironwood_payloads) = parse_transaction_with_payloads(bytes, *txid, 0)
            .map_err(|error| {
                Status::internal(format!("mempool transaction {txid} is unparsable: {error}"))
            })?;
        let mut compact_tx = convert_transaction(&parsed, pools);
        if pools.ironwood_opaque_payloads
            && let Some(payloads) = ironwood_payloads
        {
            let compact_tx = compact_tx.get_or_insert_with(|| proto::CompactTx {
                txid: txid.0.to_vec(),
                fee: parsed.fee,
                ironwood_bundle_variant: parsed.ironwood_bundle_variant,
                ..Default::default()
            });
            compact_tx.ironwood_opaque_payloads =
                payloads.try_to_vec_of_bytes().map_err(|error| {
                    Status::internal(format!(
                        "mempool tx {txid} has invalid opaque payload: {error}"
                    ))
                })?;
            compact_tx.ironwood_bundle_variant = parsed.ironwood_bundle_variant;
        }
        if pools.needs_transparent() {
            let transaction = transaction::Transaction::zcash_deserialize(bytes)
                .map_err(|error| Status::internal(error.to_string()))?;
            let (vin, vout) = if pools.transparent {
                legacy_transparent_io(&transaction)
            } else {
                (Vec::new(), Vec::new())
            };
            let (pq_vin, pq_vout) = if pools.pq_transparent {
                pq_transparent_io(&transaction)?
            } else {
                (Vec::new(), Vec::new())
            };
            if !vin.is_empty() || !vout.is_empty() || !pq_vin.is_empty() || !pq_vout.is_empty() {
                let compact_tx = compact_tx.get_or_insert_with(|| proto::CompactTx {
                    txid: txid.0.to_vec(),
                    fee: parsed.fee,
                    ..Default::default()
                });
                compact_tx.vin = vin;
                compact_tx.vout = vout;
                compact_tx.pq_vin = pq_vin;
                compact_tx.pq_vout = pq_vout;
            }
        }
        if let Some(transaction) = compact_tx {
            compact.push(transaction);
        }
    }
    Ok(compact)
}

pub(crate) fn excluded_txids(
    txids: impl Iterator<Item = transaction::Hash>,
    suffixes: &[Vec<u8>],
) -> HashSet<transaction::Hash> {
    let mut excluded = HashSet::new();
    if suffixes.is_empty() {
        return excluded;
    }
    // A suffix in protocol order is a prefix in display order. After the sort, the txids
    // that match a prefix are adjacent.
    let mut displayed: Vec<_> = txids.map(|txid| txid.bytes_in_display_order()).collect();
    displayed.sort_unstable();
    for suffix in suffixes.iter().filter(|suffix| suffix.len() <= 32) {
        let prefix: Vec<_> = suffix.iter().rev().copied().collect();
        let start = displayed.partition_point(|txid| txid.as_slice() < prefix.as_slice());
        if let Some(txid) = displayed.get(start).filter(|txid| txid.starts_with(&prefix))
            && !displayed.get(start + 1).is_some_and(|next| next.starts_with(&prefix))
        {
            excluded.insert(transaction::Hash::from_bytes_in_display_order(txid));
        }
    }
    excluded
}

fn convert_transaction(
    transaction: &CompactTransaction,
    pools: PoolSelection,
) -> Option<proto::CompactTx> {
    let spends = if pools.sapling {
        transaction
            .sapling_spends
            .iter()
            .map(|nullifier| proto::CompactSaplingSpend { nf: nullifier.to_vec() })
            .collect()
    } else {
        Vec::new()
    };
    let outputs = if pools.sapling {
        transaction
            .sapling_outputs
            .iter()
            .map(|output| proto::CompactSaplingOutput {
                cmu: output.cmu.to_vec(),
                ephemeral_key: output.ephemeral_key.to_vec(),
                ciphertext: output.ciphertext.to_vec(),
            })
            .collect()
    } else {
        Vec::new()
    };
    let orchard_spend_nullifiers = if pools.orchard {
        transaction.orchard_spend_nullifiers.iter().map(|nf| nf.to_vec()).collect()
    } else {
        Vec::new()
    };
    let ironwood_spend_nullifiers = if pools.ironwood {
        transaction.ironwood_spend_nullifiers.iter().map(|nf| nf.to_vec()).collect()
    } else {
        Vec::new()
    };
    let actions =
        if pools.orchard { convert_actions(&transaction.orchard_actions) } else { Vec::new() };
    let ironwood_actions =
        if pools.ironwood { convert_actions(&transaction.ironwood_actions) } else { Vec::new() };

    (!spends.is_empty()
        || !outputs.is_empty()
        || !orchard_spend_nullifiers.is_empty()
        || !ironwood_spend_nullifiers.is_empty()
        || !actions.is_empty()
        || !ironwood_actions.is_empty())
    .then(|| proto::CompactTx {
        index: transaction.index,
        txid: transaction.txid.0.to_vec(),
        fee: transaction.fee,
        spends,
        outputs,
        actions,
        orchard_spend_nullifiers,
        ironwood_spend_nullifiers,
        ironwood_actions,
        ironwood_bundle_variant: if pools.ironwood || pools.ironwood_opaque_payloads {
            transaction.ironwood_bundle_variant
        } else {
            0
        },
        ..Default::default()
    })
}

fn convert_actions(actions: &[CompactShieldedAction]) -> Vec<proto::CompactOrchardAction> {
    actions
        .iter()
        .map(|action| proto::CompactOrchardAction {
            nullifier: action.nullifier.to_vec(),
            cmx: action.commitment.to_vec(),
            ephemeral_key: action.ephemeral_key.to_vec(),
            ciphertext: action.ciphertext.to_vec(),
            ephemeral_key_shifted: action.ephemeral_key_shifted.map(Vec::from).unwrap_or_default(),
        })
        .collect()
}

#[cfg(test)]
mod tests;
