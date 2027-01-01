//! Compact block and transaction types produced by the parser and stored by the index.

use std::{fmt, io};

use zakura_chain::{
    block::{self, Block, BlockRef},
    serialization::{SerializationError, ZcashSerialize as _},
    transaction,
};
use zcash_primitives::transaction::v7::ironwood_joinsplit::JoinSplitShape;

use crate::codec::{CodecError, CompactBlockRecord, TreeSizes};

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

/// Fixed-width `1,690`-byte opaque payload bound to one v7 `(4, 1)` Ironwood JoinSplit output.
///
/// Storing the payload directly on [`CompactIronwoodOutput`] guarantees by construction that every
/// direct JoinSplit output carries its complete payload across parsing, storage, replication, and
/// serving.
#[derive(Clone, Eq, PartialEq)]
pub struct IronwoodOpaquePayload([u8; IRONWOOD_OPAQUE_PAYLOAD_BYTES]);

impl IronwoodOpaquePayload {
    /// Constructs a payload from a fixed-width array.
    pub const fn new(bytes: [u8; IRONWOOD_OPAQUE_PAYLOAD_BYTES]) -> Self {
        Self(bytes)
    }

    /// Constructs a payload filled with `byte`. Useful in deterministic fixtures and tests.
    pub const fn filled(byte: u8) -> Self {
        Self([byte; IRONWOOD_OPAQUE_PAYLOAD_BYTES])
    }

    /// Constructs a payload from `bytes`, returning `None` if its length is not
    /// [`IRONWOOD_OPAQUE_PAYLOAD_BYTES`].
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    /// Borrows the `1,690` raw payload bytes.
    pub const fn as_bytes(&self) -> &[u8; IRONWOOD_OPAQUE_PAYLOAD_BYTES] {
        &self.0
    }
}

impl fmt::Debug for IronwoodOpaquePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IronwoodOpaquePayload({} bytes, {:02x}{:02x}..{:02x}{:02x})",
            IRONWOOD_OPAQUE_PAYLOAD_BYTES,
            self.0[0],
            self.0[1],
            self.0[IRONWOOD_OPAQUE_PAYLOAD_BYTES - 2],
            self.0[IRONWOOD_OPAQUE_PAYLOAD_BYTES - 1],
        )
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

/// One compact encrypted output inside a v7 `(4, 1)` Ironwood JoinSplit together with its
/// fixed-width `1,690`-byte opaque payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactIronwoodOutput {
    /// Note commitment x-coordinate (`cmx`, 32 bytes).
    pub commitment: Digest,
    /// Ephemeral public key (32 bytes).
    pub ephemeral_key: EphemeralKey,
    /// First 52 bytes of `encCiphertext`.
    pub ciphertext: Ciphertext,
    /// Fixed-width `1,690`-byte opaque payload stored in the record tail and spliced on request.
    pub opaque_payload: IronwoodOpaquePayload,
}

/// One v7 `(4, 1)` Ironwood JoinSplit record preserving input nullifier and output boundaries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactJoinSplit {
    /// All input nullifiers of this JoinSplit in wire order (32 bytes each).
    pub nullifiers: Vec<Digest>,
    /// All encrypted outputs of this JoinSplit in wire order; output `i` uses `nullifiers[i]` as
    /// its `rho`.
    pub outputs: Vec<CompactIronwoodOutput>,
}

/// Ironwood shielded bundle carried by one [`CompactTransaction`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompactIronwoodBundle {
    /// Legacy variant-0 Ironwood action list (v6 and v7 `(4, 0)`).
    Legacy(Vec<CompactShieldedAction>),
    /// Direct v7 `(4, 1)` Hinoki JoinSplit records, each carrying its per-output opaque payloads.
    JoinSplits(Vec<CompactJoinSplit>),
}

impl CompactIronwoodBundle {
    /// Wraps a non-empty list of legacy variant-0 actions in `Some(Self::Legacy(..))`.
    pub fn legacy(actions: Vec<CompactShieldedAction>) -> Option<Self> {
        (!actions.is_empty()).then_some(Self::Legacy(actions))
    }

    /// Validates bundle-shape invariants: non-empty legacy action lists, and non-empty JoinSplit
    /// lists whose record dimensions match v7 consensus shapes without mixing payments (`2x2` /
    /// `5x5`) and key switches (`10x2`).
    pub(crate) fn check(&self) -> Result<(), CodecError> {
        match self {
            Self::Legacy(actions) if actions.is_empty() => Err(CodecError::InvalidRecord),
            Self::Legacy(_) => Ok(()),
            Self::JoinSplits(records) => {
                let first = records.first().ok_or(CodecError::InvalidRecord)?;
                let is_switch = first.nullifiers.len() > first.outputs.len();
                for record in records {
                    let shape = JoinSplitShape::from_dimensions(
                        record.nullifiers.len(),
                        record.outputs.len(),
                    )
                    .ok_or(CodecError::InvalidRecord)?;
                    if (shape == JoinSplitShape::KeySwitch10x2) != is_switch {
                        return Err(CodecError::InvalidRecord);
                    }
                }
                Ok(())
            }
        }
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
    /// Ironwood bundle, if present (`Legacy` for variant 0, `JoinSplits` for variant 1).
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
    /// Legacy variant-0 Ironwood actions, or an empty slice for absent or variant-1 bundles.
    pub fn legacy_ironwood_actions(&self) -> &[CompactShieldedAction] {
        match &self.ironwood {
            Some(CompactIronwoodBundle::Legacy(actions)) => actions,
            _ => &[],
        }
    }

    /// Direct variant-1 Ironwood JoinSplit records, or an empty slice for absent or legacy
    /// bundles.
    pub fn ironwood_join_splits(&self) -> &[CompactJoinSplit] {
        match &self.ironwood {
            Some(CompactIronwoodBundle::JoinSplits(records)) => records,
            _ => &[],
        }
    }

    /// Note commitment and `rho` for every Ironwood tree leaf in transaction order.
    ///
    /// Within each JoinSplit record, output `i` pairs with `nullifiers[i]` and indexing restarts
    /// at zero for the next record.
    pub fn ironwood_outputs(&self) -> impl Iterator<Item = (&Digest, &Digest)> {
        self.legacy_ironwood_actions().iter().map(|a| (&a.commitment, &a.nullifier)).chain(
            self.ironwood_join_splits()
                .iter()
                .flat_map(|r| r.outputs.iter().map(|o| &o.commitment).zip(&r.nullifiers)),
        )
    }

    /// Total number of direct variant-1 Ironwood JoinSplit outputs (and opaque payloads) in this
    /// transaction.
    pub fn ironwood_join_split_output_count(&self) -> usize {
        self.ironwood_join_splits().iter().map(|r| r.outputs.len()).sum()
    }

    /// ZIP 248 Ironwood bundle variant (`1` for direct JoinSplits, `0` otherwise).
    pub const fn ironwood_bundle_variant(&self) -> u32 {
        match self.ironwood {
            Some(CompactIronwoodBundle::JoinSplits(_)) => 1,
            _ => 0,
        }
    }

    /// Whether the transaction has any shielded spends or outputs, including unpaired spends.
    pub(crate) const fn has_payload(&self) -> bool {
        !self.sapling_spends.is_empty()
            || !self.sapling_outputs.is_empty()
            || !self.orchard_spend_nullifiers.is_empty()
            || !self.orchard_actions.is_empty()
            || self.ironwood.is_some()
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

    /// Conservative encoded byte bound for ingest and read-ahead accounting: the full
    /// self-contained stored record bound (compact protobuf envelope plus contiguous Ironwood
    /// payload tail).
    pub fn ingest_size_bound(&self) -> Result<usize, CodecError> {
        CompactBlockRecord::encoded_size_bound(&self.transactions)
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
    fn ingest_size_bound_accounts_for_inline_ironwood_payload_tail() {
        let record = mixed_records(10).swap_remove(9);
        let base_bound = parsed(record.clone()).ingest_size_bound().unwrap();

        let output = CompactIronwoodOutput {
            commitment: [1; 32],
            ephemeral_key: [2; 32],
            ciphertext: [3; 52],
            opaque_payload: IronwoodOpaquePayload::filled(0xab),
        };
        let split = CompactJoinSplit {
            nullifiers: vec![[4; 32], [5; 32]],
            outputs: vec![output.clone(), output],
        };
        let mut with_joinsplit = record;
        with_joinsplit.transactions.push(CompactTransaction {
            index: 99,
            txid: transaction::Hash([7; 32]),
            fee: 10_000,
            sapling_spends: Vec::new(),
            sapling_outputs: Vec::new(),
            orchard_spend_nullifiers: Vec::new(),
            orchard_actions: Vec::new(),
            ironwood: Some(CompactIronwoodBundle::JoinSplits(vec![split.clone()])),
        });
        let bound = parsed(with_joinsplit.clone()).ingest_size_bound().unwrap();
        assert!(bound >= base_bound + 2 * IRONWOOD_OPAQUE_PAYLOAD_BYTES);

        // Exceeding `MAX_IRONWOOD_PAYLOAD_BYTES` (2_000_000 B -> >1,183 outputs) fails sizing.
        let mut oversized = with_joinsplit;
        oversized.transactions.last_mut().unwrap().ironwood =
            Some(CompactIronwoodBundle::JoinSplits(vec![split; 600]));
        assert_eq!(parsed(oversized).ingest_size_bound(), Err(CodecError::Length));
    }
}
