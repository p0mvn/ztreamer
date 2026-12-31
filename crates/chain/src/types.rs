//! Compact block and transaction types produced by the parser and stored by the index.

use std::io;

use zakura_chain::{
    block::{self, Block, BlockRef},
    serialization::{SerializationError, ZcashSerialize as _},
    transaction,
};

use crate::codec::{CodecError, CompactBlockRecord, TreeSizes, ironwood_payloads_encoded_size};

/// Fixed byte length of each opaque payload entry in a v7 `(4, 1)` `IronwoodJoinSplit` bundle.
///
/// The protocol requires 1,690 bytes per encrypted output, including padding.
pub const IRONWOOD_OPAQUE_PAYLOAD_BYTES: usize =
    orchard::bundle::opaque_payloads::OPAQUE_PAYLOAD_LEN;

/// A 32-byte digest: a commitment, a nullifier or a key.
pub type Digest = [u8; 32];
/// The ephemeral public key of a shielded output.
pub type EphemeralKey = [u8; 32];
/// The first 52 bytes of a shielded output ciphertext, as the compact format keeps them.
pub type Ciphertext = [u8; 52];

/// Opaque per-output payloads for one v7 `(4, 1)` `IronwoodJoinSplit` transaction, stored
/// uncompressed in the `ironwood_payloads` LMDB table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IronwoodTxPayloads {
    /// Transaction index within the block (`CompactTx.index`).
    pub tx_index: u64,
    /// Number of outputs (and payload entries) in the `(4, 1)` bundle.
    pub action_count: u32,
    /// Fixed per-output payload length (`IRONWOOD_OPAQUE_PAYLOAD_BYTES`).
    pub payload_len: u16,
    /// Concatenated `action_count * IRONWOOD_OPAQUE_PAYLOAD_BYTES` raw payload bytes.
    pub raw_bytes: Vec<u8>,
}

/// Borrowed view of one v7 `(4, 1)` `IronwoodJoinSplit` transaction's opaque payloads, referencing
/// either an LMDB slice or an in-memory [`IronwoodTxPayloads`] without copying payload bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IronwoodTxPayloadsRef<'a> {
    /// Transaction index within the block (`CompactTx.index`).
    pub tx_index: u64,
    /// Number of outputs (and payload entries) in the `(4, 1)` bundle.
    pub action_count: u32,
    /// Fixed per-output payload length (`IRONWOOD_OPAQUE_PAYLOAD_BYTES`).
    pub payload_len: u16,
    /// Concatenated `action_count * IRONWOOD_OPAQUE_PAYLOAD_BYTES` raw payload bytes.
    pub raw_bytes: &'a [u8],
}

impl IronwoodTxPayloads {
    /// Borrows this entry without copying its payload bytes.
    pub fn as_ref(&self) -> IronwoodTxPayloadsRef<'_> {
        IronwoodTxPayloadsRef {
            tx_index: self.tx_index,
            action_count: self.action_count,
            payload_len: self.payload_len,
            raw_bytes: &self.raw_bytes,
        }
    }

    /// Expands this compact representation into `action_count` fixed-size per-output vectors,
    /// validating that `payload_len == IRONWOOD_OPAQUE_PAYLOAD_BYTES` and
    /// `raw_bytes.len() == action_count * IRONWOOD_OPAQUE_PAYLOAD_BYTES` without silent truncation.
    pub fn try_to_vec_of_bytes(&self) -> Result<Vec<Vec<u8>>, CodecError> {
        self.validate()?;
        Ok(self
            .raw_bytes
            .as_chunks::<IRONWOOD_OPAQUE_PAYLOAD_BYTES>()
            .0
            .iter()
            .map(|payload| payload.to_vec())
            .collect())
    }

    fn validate(&self) -> Result<(), CodecError> {
        let len = usize::from(self.payload_len);
        if len != IRONWOOD_OPAQUE_PAYLOAD_BYTES || self.action_count == 0 {
            return Err(CodecError::InvalidRecord);
        }
        let count = self.action_count as usize;
        let expected_len = count.checked_mul(len).ok_or(CodecError::Length)?;
        if self.raw_bytes.len() != expected_len {
            return Err(CodecError::InvalidRecord);
        }
        Ok(())
    }
}

/// All v7 `(4, 1)` `IronwoodJoinSplit` opaque payloads for one block, in strictly increasing
/// `tx_index` order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IronwoodBlockPayloads {
    /// Height of the block holding these payloads.
    pub height: u32,
    /// Non-empty list of `(4, 1)` transaction payloads in this block.
    pub entries: Vec<IronwoodTxPayloads>,
}

impl IronwoodBlockPayloads {
    /// A complete source must supply exactly one fixed-width payload per JoinSplit output.
    /// Compare in chain order so missing, duplicate and misplaced entries cannot cancel out.
    pub fn cover(blocks: &[CompactBlockRecord], rows: &[Self]) -> bool {
        if !rows.iter().is_sorted_by(|a, b| a.height < b.height)
            || rows.iter().any(|row| {
                row.entries.is_empty()
                    || row.entries.iter().any(|entry| entry.validate().is_err())
                    || !row.entries.iter().is_sorted_by(|a, b| a.tx_index < b.tx_index)
            })
        {
            return false;
        }
        let expected = blocks.iter().flat_map(|block| {
            block.transactions.iter().filter_map(move |tx| {
                let records = tx.ironwood_join_splits();
                (!records.is_empty()).then(|| {
                    let count = records.iter().map(|r| r.outputs.len()).sum::<usize>();
                    (block.height, tx.index, count)
                })
            })
        });
        let supplied = rows.iter().flat_map(|row| {
            row.entries
                .iter()
                .map(move |entry| (row.height, entry.tx_index, entry.action_count as usize))
        });
        expected.eq(supplied)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawIndexBlock {
    pub height: block::Height,
    pub hash: block::Hash,
    pub bytes: Vec<u8>,
    pub txids: Vec<transaction::Hash>,
}

/// Why [`RawIndexBlock::from_bytes`] refused a serialized block, or why
/// [`RawIndexBlock::try_from`] refused a decoded block.
#[derive(Debug, thiserror::Error)]
pub enum RawBlockError {
    /// The bytes are not a Zcash block.
    #[error("block could not be deserialized: {0}")]
    Deserialize(#[from] SerializationError),
    /// The block has no coinbase transaction with a height.
    #[error("coinbase height is missing")]
    CoinbaseHeight,
    /// The serialization of the block failed.
    #[error(transparent)]
    Serialize(io::Error),
}

/// Why [`RawIndexBlock::from_bytes_at_height`] gave no block.
#[derive(Debug, thiserror::Error)]
pub enum BlockAtHeightError {
    /// The bytes of the block at `height` do not decode.
    #[error("block at height {height} does not decode")]
    Decode { height: u32, source: RawBlockError },
    /// The block for height `expected` has the coinbase height `actual`.
    #[error("block for height {expected} is at height {actual}")]
    Height { expected: u32, actual: u32 },
}

impl RawIndexBlock {
    /// Decodes `bytes` with [`Self::from_bytes`], and refuses a block that is not at `height`.
    pub fn from_bytes_at_height(bytes: Vec<u8>, height: u32) -> Result<Self, BlockAtHeightError> {
        let block = Self::from_bytes(bytes)
            .map_err(|source| BlockAtHeightError::Decode { height, source })?;
        if block.height.0 != height {
            return Err(BlockAtHeightError::Height { expected: height, actual: block.height.0 });
        }
        Ok(block)
    }

    /// Decodes a serialized block, for example the result of `getblock` with verbosity 0 from a
    /// remote node.
    ///
    /// The height comes from the coinbase input, the hash from the header and the transaction
    /// ids from the transactions. `bytes` stays as it is. The compact parser examines it again
    /// and refuses trailing bytes.
    ///
    /// # Validation scope
    ///
    /// This constructor validates block size (`block::MAX_BLOCK_BYTES`), header version, Equihash
    /// solution length, coinbase deserialization and height, and transaction framing/structure
    /// (version groups, recognized consensus branch IDs, shielded value balances, Orchard/Ironwood
    /// flags and canonical proof lengths, plus full Zakura deserialization for coinbase and v7
    /// transactions). It is designed for trusted node sources and does **not** perform full
    /// consensus verification (such as elliptic-curve point decompression on non-coinbase v1–v6
    /// transactions, Groth16/Halo2 proof verification, or script execution).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, RawBlockError> {
        crate::parser::parse_raw_index_block(bytes)
    }
}

impl TryFrom<&Block> for RawIndexBlock {
    type Error = RawBlockError;

    /// Serializes a decoded block, for example a block from the embedded node.
    ///
    /// The height comes from the coinbase input, the hash from the header and the transaction
    /// ids from the transactions.
    fn try_from(block: &Block) -> Result<Self, RawBlockError> {
        Self::try_from(&**block)
    }
}

impl TryFrom<&BlockRef> for RawIndexBlock {
    type Error = RawBlockError;

    /// Serializes a borrowed block while its owner retains any memory reservation.
    fn try_from(block: &BlockRef) -> Result<Self, RawBlockError> {
        let hash = block.hash();
        let height = block.coinbase_height().ok_or(RawBlockError::CoinbaseHeight)?;
        let bytes = block.zcash_serialize_to_vec().map_err(RawBlockError::Serialize)?;
        let txids = block.transactions().map(|transaction| transaction.hash()).collect();
        Ok(Self { height, hash, bytes, txids })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactSaplingOutput {
    pub cmu: Digest,
    pub ephemeral_key: EphemeralKey,
    pub ciphertext: Ciphertext,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactShieldedAction {
    pub nullifier: Digest,
    pub commitment: Digest,
    pub ephemeral_key: EphemeralKey,
    /// `[2^64] * ephemeral_key`, from [`shifted_ephemeral_key`]. Always `None` in builds
    /// without the `epk-shift` feature.
    ///
    /// [`shifted_ephemeral_key`]: crate::epk_shift::shifted_ephemeral_key
    pub ephemeral_key_shifted: Option<EphemeralKey>,
    pub ciphertext: Ciphertext,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactIronwoodOutput {
    pub commitment: Digest,
    pub ephemeral_key: EphemeralKey,
    pub ciphertext: Ciphertext,
}

impl From<CompactShieldedAction> for CompactIronwoodOutput {
    fn from(action: CompactShieldedAction) -> Self {
        Self {
            commitment: action.commitment,
            ephemeral_key: action.ephemeral_key,
            ciphertext: action.ciphertext,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactJoinSplit {
    pub nullifiers: Vec<Digest>,
    pub outputs: Vec<CompactIronwoodOutput>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompactIronwoodBundle {
    Legacy(Vec<CompactShieldedAction>),
    JoinSplits(Vec<CompactJoinSplit>),
}

impl CompactIronwoodBundle {
    /// Payments can mix 2×2 and 5×5 records. A key switch contains only 10×2 records.
    pub(crate) fn check(&self) -> Result<(), CodecError> {
        use zcash_primitives::transaction::v7::ironwood_joinsplit::JoinSplitShape;
        match self {
            Self::Legacy(actions) if actions.is_empty() => Err(CodecError::InvalidRecord),
            Self::Legacy(_) => Ok(()),
            Self::JoinSplits(records) => {
                let first = records.first().ok_or(CodecError::InvalidRecord)?;
                let switch = first.nullifiers.len() > first.outputs.len();
                for record in records {
                    let shape = JoinSplitShape::from_dimensions(
                        record.nullifiers.len(),
                        record.outputs.len(),
                    )
                    .ok_or(CodecError::InvalidRecord)?;
                    if (shape == JoinSplitShape::KeySwitch10x2) != switch {
                        return Err(CodecError::InvalidRecord);
                    }
                }
                Ok(())
            }
        }
    }

    pub fn legacy(actions: Vec<CompactShieldedAction>) -> Option<Self> {
        (!actions.is_empty()).then_some(Self::Legacy(actions))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactTransaction {
    pub index: u64,
    pub txid: transaction::Hash,
    pub fee: u32,
    pub sapling_spends: Vec<Digest>,
    pub sapling_outputs: Vec<CompactSaplingOutput>,
    /// Orchard key-switch spends in wire order. These spends create no Orchard commitments.
    pub orchard_spend_nullifiers: Vec<Digest>,
    pub orchard_actions: Vec<CompactShieldedAction>,
    pub ironwood: Option<CompactIronwoodBundle>,
}

/// Converts a ZIP 248 v7 fee bundle delta (bundle type 5) into `CompactTx.fee`.
///
/// A non-coinbase v7 transaction records its fee as a negative delta; a coinbase transaction
/// records the fees collected by the block and pays no fee. Deltas that are not negative or
/// whose magnitude exceeds `u32::MAX` leave `fee` unset (`0`).
pub const fn v7_compact_fee(fee_delta: i64, is_coinbase: bool) -> u32 {
    if is_coinbase || fee_delta >= 0 {
        return 0;
    }
    match fee_delta.checked_neg() {
        Some(fee) if fee <= u32::MAX as i64 => fee as u32,
        _ => 0,
    }
}

impl CompactTransaction {
    pub fn legacy_ironwood_actions(&self) -> &[CompactShieldedAction] {
        match &self.ironwood {
            Some(CompactIronwoodBundle::Legacy(actions)) => actions,
            _ => &[],
        }
    }

    pub fn ironwood_join_splits(&self) -> &[CompactJoinSplit] {
        match &self.ironwood {
            Some(CompactIronwoodBundle::JoinSplits(records)) => records,
            _ => &[],
        }
    }

    /// Commitment and rho for each tree leaf. Output positions restart in each record.
    pub fn ironwood_outputs(&self) -> impl Iterator<Item = (&Digest, &Digest)> {
        self.legacy_ironwood_actions().iter().map(|a| (&a.commitment, &a.nullifier)).chain(
            self.ironwood_join_splits()
                .iter()
                .flat_map(|r| r.outputs.iter().map(|o| &o.commitment).zip(&r.nullifiers)),
        )
    }

    pub fn ironwood_bundle_variant(&self) -> u32 {
        u32::from(matches!(self.ironwood, Some(CompactIronwoodBundle::JoinSplits(_))))
    }

    /// Whether the transaction has any shielded spends or outputs, including unpaired spends.
    pub(crate) const fn has_payload(&self) -> bool {
        !self.sapling_spends.is_empty()
            || !self.sapling_outputs.is_empty()
            || !self.orchard_spend_nullifiers.is_empty()
            || self.ironwood.is_some()
            || !self.orchard_actions.is_empty()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Parser output that later gets converted into a
/// [`crate::codec::CompactBlockRecord`]
pub struct ParsedCompactBlock {
    pub height: u32,
    pub hash: block::Hash,
    pub previous_hash: block::Hash,
    pub time: u32,
    pub transactions: Vec<CompactTransaction>,
    pub sapling_additions: u32,
    pub orchard_additions: u32,
    pub ironwood_additions: u32,
    /// Per-transaction opaque payloads for v7 `(4, 1)` `IronwoodJoinSplit` transactions in this
    /// block. Empty for pre-NU9 blocks and variant-0 Ironwood bundles.
    pub ironwood_payloads: Vec<IronwoodTxPayloads>,
    /// `true` iff this block was parsed by a source that extracts all `(4, 1)` Ironwood opaque
    /// payloads.
    pub ironwood_payloads_complete: bool,
}

impl ParsedCompactBlock {
    /// The note commitments that the block adds to each pool.
    pub const fn additions(&self) -> TreeSizes {
        TreeSizes {
            sapling: self.sapling_additions,
            orchard: self.orchard_additions,
            ironwood: self.ironwood_additions,
        }
    }

    /// Conservative encoded byte bound for ingest and read-ahead accounting: the compact record
    /// upper bound plus the encoded `ironwood_payloads` sidecar byte length.
    pub fn ingest_size_bound(&self) -> Result<usize, CodecError> {
        CompactBlockRecord::encoded_size_bound(&self.transactions)?
            .checked_add(ironwood_payloads_encoded_size(&self.ironwood_payloads)?)
            .ok_or(CodecError::Length)
    }

    /// The record that the index stores for this block, after the tree sizes `before` the block.
    /// Returns `None` if a tree size overflows.
    pub fn into_record(self, before: TreeSizes) -> Option<CompactBlockRecord> {
        let end_tree_sizes = before.checked_add(self.additions())?;
        Some(CompactBlockRecord {
            height: self.height,
            hash: self.hash,
            previous_hash: self.previous_hash,
            time: self.time,
            transactions: self.transactions,
            end_tree_sizes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{mixed_records, parsed};

    #[test]
    fn a_parsed_block_becomes_its_record() {
        let records = mixed_records(10);
        let before = records[8].end_tree_sizes;

        let record = parsed(records[9].clone()).into_record(before).unwrap();

        assert_eq!(record, records[9]);
    }

    #[test]
    fn a_tree_size_overflow_gives_no_record() {
        let record = mixed_records(10).swap_remove(9);
        assert!(record.additions().sapling > 0);
        let before = TreeSizes { sapling: u32::MAX, ..TreeSizes::default() };

        assert!(parsed(record).into_record(before).is_none());
    }

    #[test]
    fn ingest_size_bound_includes_ironwood_payload_sidecars() {
        let record = mixed_records(10).swap_remove(9);
        let mut block = parsed(record.clone());
        let compact_bound = CompactBlockRecord::encoded_size_bound(&record.transactions).unwrap();
        assert_eq!(block.ingest_size_bound().unwrap(), compact_bound);

        let payload_len = u16::try_from(IRONWOOD_OPAQUE_PAYLOAD_BYTES).unwrap();
        let entry = IronwoodTxPayloads {
            tx_index: 1,
            action_count: 2,
            payload_len,
            raw_bytes: vec![0xab; 2 * IRONWOOD_OPAQUE_PAYLOAD_BYTES],
        };
        let encoded_len =
            crate::codec::encode_ironwood_payloads(std::slice::from_ref(&entry)).unwrap().len();
        block.ironwood_payloads.push(entry);
        assert_eq!(block.ingest_size_bound().unwrap(), compact_bound + encoded_len);

        block.ironwood_payloads = vec![IronwoodTxPayloads {
            tx_index: 1,
            action_count: 1,
            payload_len,
            raw_bytes: vec![0; crate::codec::MAX_RECORD_BYTES],
        }];
        assert_eq!(block.ingest_size_bound(), Err(CodecError::Length));
    }
}
