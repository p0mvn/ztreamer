//! Project NU9 withdrawals, key switches and payments into compact blocks.

use crate::{
    parser::{COMPACT_CIPHERTEXT_BYTES, MAX_TRANSACTION_BYTES, TransactionParseError},
    types::{
        CompactIronwoodBundle, CompactIronwoodOutput, CompactJoinSplit, CompactTransaction,
        IronwoodOpaquePayload,
    },
};

// Common checks the operation, including record dimensions and payload order.
// Proof verification belongs to the node.
pub(crate) fn parse(
    bytes: &[u8],
    offset: usize,
    compact: &mut CompactTransaction,
) -> Result<(), TransactionParseError> {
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
            return Ok(());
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

    let mut payloads = ironwood.payloads().iter();
    let records: Vec<CompactJoinSplit> = ironwood
        .joinsplits()
        .iter()
        .map(|record| {
            let outputs = record
                .outputs
                .iter()
                .map(|output| {
                    let payload = payloads.next().ok_or_else(invalid)?;
                    let opaque_payload = IronwoodOpaquePayload::from_slice(payload.as_bytes())
                        .ok_or_else(invalid)?;
                    Ok(CompactIronwoodOutput {
                        commitment: output.cmx().to_bytes(),
                        ephemeral_key: output.ephemeral_key().0,
                        ciphertext: output.enc_ciphertext()[..COMPACT_CIPHERTEXT_BYTES]
                            .try_into()
                            .expect("encrypted note contains compact prefix"),
                        opaque_payload,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(CompactJoinSplit {
                nullifiers: record.nullifiers.iter().map(|nf| nf.to_bytes()).collect(),
                outputs,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if payloads.next().is_some() || records.is_empty() {
        return Err(invalid());
    }
    compact.ironwood = Some(CompactIronwoodBundle::JoinSplits(records));
    Ok(())
}
