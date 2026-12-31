//! Project NU9 withdrawals, key switches and payments into compact blocks.
use crate::{
    epk_shift::shifted_ephemeral_key,
    parser::{COMPACT_CIPHERTEXT_BYTES, MAX_TRANSACTION_BYTES, TransactionParseError},
    types::{
        CompactShieldedAction, CompactTransaction, IRONWOOD_OPAQUE_PAYLOAD_BYTES,
        IronwoodTxPayloads,
    },
};

// Common checks the operation, including record dimensions and payload order.
// Proof verification belongs to the node.
pub(crate) fn parse(
    bytes: &[u8],
    offset: usize,
    compact: &mut CompactTransaction,
) -> Result<Option<IronwoodTxPayloads>, TransactionParseError> {
    use zcash_primitives::transaction::{
        Transaction,
        v7::{Envelope, pq_shielded::Operation},
    };
    if bytes.len() > MAX_TRANSACTION_BYTES {
        return Err(TransactionParseError::TooLarge);
    }
    let invalid = || TransactionParseError::InvalidV7Bundle {
        offset,
        reason: "invalid NU9 PQ shielded operation",
    };
    let envelope = Envelope::read(bytes).map_err(|_| invalid())?;
    let tx = Transaction::from_v7_envelope_with_pq_shielded(envelope).map_err(|_| invalid())?;
    let ironwood = match tx.pq_shielded().ok_or_else(invalid)? {
        Operation::SaplingWithdrawal { withdrawal, .. } => {
            compact.sapling_spends.extend(withdrawal.statement().nullifiers);
            return Ok(None);
        }
        Operation::KeySwitch { ironwood, orchard } => {
            if let Some(source) = orchard {
                compact.orchard_spend_nullifiers.extend(
                    source
                        .spends()
                        .iter()
                        .flat_map(|spend| &spend.nullifiers)
                        .map(|nf| nf.to_bytes()),
                );
            }
            ironwood
        }
        // Common decodes the transparent coins. Only encrypted outputs add tree leaves.
        Operation::Payment { ironwood, .. } => ironwood,
    };
    // The pairing starts over for each JoinSplit. The remaining inputs spend
    // notes without creating any new leaves in the commitment tree.
    for record in ironwood.joinsplits() {
        compact
            .ironwood_spend_nullifiers
            .extend(record.nullifiers.iter().skip(record.outputs.len()).map(|nf| nf.to_bytes()));
    }
    compact.ironwood_bundle_variant = super::PQ_SHIELDED_VARIANT;
    let output_count = ironwood.outputs().count();
    let mut raw_bytes = Vec::with_capacity(output_count * IRONWOOD_OPAQUE_PAYLOAD_BYTES);
    for item in ironwood.outputs() {
        let output = item.output;
        let ephemeral_key = output.ephemeral_key().0;
        compact.ironwood_actions.push(CompactShieldedAction {
            nullifier: item.rho.to_bytes(),
            commitment: output.cmx().to_bytes(),
            ephemeral_key_shifted: shifted_ephemeral_key(&ephemeral_key),
            ephemeral_key,
            ciphertext: output.enc_ciphertext()[..COMPACT_CIPHERTEXT_BYTES]
                .try_into()
                .expect("encrypted note contains compact prefix"),
        });
        let payload = item.payload.as_bytes();
        if payload.len() != IRONWOOD_OPAQUE_PAYLOAD_BYTES {
            return Err(invalid());
        }
        raw_bytes.extend_from_slice(payload);
    }
    if compact.ironwood_actions.is_empty() {
        return Ok(None);
    }
    let action_count = u32::try_from(compact.ironwood_actions.len())
        .map_err(|_| TransactionParseError::LengthLimit { offset })?;
    let payload_len = u16::try_from(IRONWOOD_OPAQUE_PAYLOAD_BYTES)
        .expect("IRONWOOD_OPAQUE_PAYLOAD_BYTES fits in u16");
    Ok(Some(IronwoodTxPayloads { tx_index: compact.index, action_count, payload_len, raw_bytes }))
}
