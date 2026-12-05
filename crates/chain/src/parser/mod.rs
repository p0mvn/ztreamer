//! Selective parser for the wallet-scanning fields in Zcash transaction versions 1–7.

mod reader;
mod v7;

use zakura_chain::{block, transaction};

use crate::types::{CompactTransaction, ParsedCompactBlock, RawIndexBlock};

use self::reader::Reader;

const MAX_TRANSACTION_BYTES: usize = 2_000_000;
const MAX_VECTOR_ITEMS: usize = u16::MAX as usize;
const MAX_EQUIHASH_SOLUTION_BYTES: usize = 1_344;
const HEADER_PREFIX_BYTES: usize = 140;
const COMPACT_CIPHERTEXT_BYTES: usize = 52;

const OVERWINTER_GROUP_ID: u32 = 0x03c4_8270;
const SAPLING_GROUP_ID: u32 = 0x892f_2085;
const V5_GROUP_ID: u32 = 0x26a7_270a;
const V6_GROUP_ID: u32 = 0xd884_b698;
const V7_GROUP_ID: u32 = 0xffff_fff7;

/// Common v7 header fields after `V7_GROUP_ID`: `nConsensusBranchId` (4) + `nExpiryHeight` (4),
/// matching Zakura's NU8 v7 codec (`nLockTime` lives in the transparent bundle).
const V7_HEADER_COMMON_BYTES: usize = 8;

const BCTV14_JOINSPLIT_BYTES: usize = 1_802;
const GROTH16_JOINSPLIT_BYTES: usize = 1_698;

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum CompactParseError {
    #[error("block {height} has a truncated header")]
    TruncatedHeader { height: u32 },
    #[error("block {height} framing: {source}")]
    Framing {
        height: u32,
        #[source]
        source: TransactionParseError,
    },
    #[error("block {height} contains {transactions} transactions but Zakura supplied {txids} IDs")]
    TransactionCount { height: u32, transactions: usize, txids: usize },
    #[error("block {height} transaction {index}: {source}")]
    Transaction {
        height: u32,
        index: usize,
        #[source]
        source: TransactionParseError,
    },
    #[error("block {height} commitment count exceeds u32")]
    CommitmentCount { height: u32 },
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum TransactionParseError {
    #[error("transaction is larger than {MAX_TRANSACTION_BYTES} bytes")]
    TooLarge,
    #[error("truncated transaction at byte {offset}")]
    Truncated { offset: usize },
    #[error("non-canonical CompactSize at byte {offset}")]
    NonCanonicalCompactSize { offset: usize },
    #[error("count or length at byte {offset} exceeds its bound")]
    LengthLimit { offset: usize },
    #[error("unsupported transaction header {header:#010x}")]
    UnsupportedHeader { header: u32 },
    #[error("wrong version group ID {actual:#010x}, expected {expected:#010x}")]
    VersionGroup { actual: u32, expected: u32 },
    /// A ZIP 248 v7 bundle map or shielded bundle violated structural parsing rules, or a tracked
    /// shielded pool carried an unsupported bundle variant.
    #[error("invalid v7 bundle structure at byte {offset}: {reason}")]
    InvalidV7Bundle {
        /// Byte offset in the enclosing transaction or block input where the violation begins.
        offset: usize,
        /// Short description of the violated ZIP 248 structural or shielded-variant rule.
        reason: &'static str,
    },
    #[error("trailing bytes at byte {offset}")]
    TrailingBytes { offset: usize },
}

/// The compact transactions of one block, and the commitments that all its transactions add to
/// each pool.
struct BlockTransactions {
    height: u32,
    transactions: Vec<CompactTransaction>,
    sapling_additions: usize,
    orchard_additions: usize,
    ironwood_additions: usize,
}

impl BlockTransactions {
    const fn new(height: u32) -> Self {
        Self {
            height,
            transactions: Vec::new(),
            sapling_additions: 0,
            orchard_additions: 0,
            ironwood_additions: 0,
        }
    }

    /// Adds the commitments of `transaction`. Keeps `transaction` only if it has shielded data.
    fn push(&mut self, transaction: CompactTransaction) -> Result<(), CompactParseError> {
        let overflow = CompactParseError::CommitmentCount { height: self.height };
        self.sapling_additions = self
            .sapling_additions
            .checked_add(transaction.sapling_outputs.len())
            .ok_or(overflow)?;
        self.orchard_additions = self
            .orchard_additions
            .checked_add(transaction.orchard_actions.len())
            .ok_or(overflow)?;
        self.ironwood_additions = self
            .ironwood_additions
            .checked_add(transaction.ironwood_actions.len())
            .ok_or(overflow)?;
        if transaction.has_payload() {
            self.transactions.push(transaction);
        }
        Ok(())
    }

    /// The parsed block with these transactions.
    fn into_block(
        self,
        hash: block::Hash,
        previous_hash: block::Hash,
        time: u32,
    ) -> Result<ParsedCompactBlock, CompactParseError> {
        let height = self.height;
        let overflow = |_| CompactParseError::CommitmentCount { height };
        Ok(ParsedCompactBlock {
            height,
            hash,
            previous_hash,
            time,
            transactions: self.transactions,
            sapling_additions: self.sapling_additions.try_into().map_err(overflow)?,
            orchard_additions: self.orchard_additions.try_into().map_err(overflow)?,
            ironwood_additions: self.ironwood_additions.try_into().map_err(overflow)?,
        })
    }
}

pub fn parse_block(block: &RawIndexBlock) -> Result<ParsedCompactBlock, CompactParseError> {
    let height = block.height.0;
    let mut reader = Reader::new(&block.bytes);
    reader.skip(HEADER_PREFIX_BYTES).map_err(|_| CompactParseError::TruncatedHeader { height })?;
    let solution_bytes = reader
        .compact_size(MAX_EQUIHASH_SOLUTION_BYTES)
        .map_err(|source| CompactParseError::Framing { height, source })?;
    reader.skip(solution_bytes).map_err(|_| CompactParseError::TruncatedHeader { height })?;
    let transaction_count = reader
        .compact_size(MAX_VECTOR_ITEMS)
        .map_err(|source| CompactParseError::Framing { height, source })?;
    if transaction_count != block.txids.len() {
        return Err(CompactParseError::TransactionCount {
            height,
            transactions: transaction_count,
            txids: block.txids.len(),
        });
    }
    let previous_hash = block
        .bytes
        .get(4..36)
        .and_then(|bytes| bytes.try_into().ok())
        .map(block::Hash)
        .ok_or(CompactParseError::TruncatedHeader { height })?;
    let time = u32::from_le_bytes(
        block
            .bytes
            .get(100..104)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(CompactParseError::TruncatedHeader { height })?,
    );

    let mut transactions = BlockTransactions::new(height);
    for (index, txid) in block.txids.iter().enumerate() {
        let start = reader.offset();
        let compact = parse_transaction_from(&mut reader, *txid, index as u64)
            .map_err(|source| CompactParseError::Transaction { height, index, source })?;
        if reader.offset() - start > MAX_TRANSACTION_BYTES {
            return Err(CompactParseError::Transaction {
                height,
                index,
                source: TransactionParseError::TooLarge,
            });
        }
        transactions.push(compact)?;
    }
    reader.finish().map_err(|source| CompactParseError::Framing { height, source })?;
    transactions.into_block(block.hash, previous_hash, time)
}

/// Parses a block from its stored parts: the header fields the index keeps and each transaction's
/// raw bytes with its id. This is what a `FinalizedBlockSource` of the indexer
/// calls for every block it sends; it never deserializes the transactions beyond what the compact
/// format needs.
pub fn parse_stored_block<'a>(
    height: u32,
    hash: block::Hash,
    previous_hash: block::Hash,
    time: u32,
    transactions: impl IntoIterator<Item = (&'a [u8], transaction::Hash)>,
) -> Result<ParsedCompactBlock, CompactParseError> {
    let mut compact = BlockTransactions::new(height);
    for (index, (bytes, txid)) in transactions.into_iter().enumerate() {
        let transaction = parse_transaction(bytes, txid, index as u64)
            .map_err(|source| CompactParseError::Transaction { height, index, source })?;
        compact.push(transaction)?;
    }
    compact.into_block(hash, previous_hash, time)
}

pub fn parse_transaction(
    bytes: &[u8],
    txid: transaction::Hash,
    index: u64,
) -> Result<CompactTransaction, TransactionParseError> {
    if bytes.len() > MAX_TRANSACTION_BYTES {
        return Err(TransactionParseError::TooLarge);
    }

    let mut reader = Reader::new(bytes);
    let compact = parse_transaction_from(&mut reader, txid, index)?;
    reader.finish()?;
    Ok(compact)
}

fn parse_transaction_from(
    reader: &mut Reader<'_>,
    txid: transaction::Hash,
    index: u64,
) -> Result<CompactTransaction, TransactionParseError> {
    let header = reader.u32()?;
    let version = header & 0x7fff_ffff;
    let overwintered = header >> 31 != 0;
    let mut compact = CompactTransaction {
        index,
        txid,
        sapling_spends: Vec::new(),
        sapling_outputs: Vec::new(),
        orchard_actions: Vec::new(),
        ironwood_actions: Vec::new(),
    };

    match (version, overwintered) {
        (1, false) => {
            reader.transparent_bundle()?;
            reader.skip(4)?;
        }
        (2, false) => {
            reader.transparent_bundle()?;
            reader.skip(4)?;
            reader.joinsplits(BCTV14_JOINSPLIT_BYTES)?;
        }
        (3, true) => {
            reader.version_group(OVERWINTER_GROUP_ID)?;
            reader.transparent_bundle()?;
            reader.skip(8)?;
            reader.joinsplits(BCTV14_JOINSPLIT_BYTES)?;
        }
        (4, true) => {
            reader.version_group(SAPLING_GROUP_ID)?;
            reader.transparent_bundle()?;
            reader.skip(16)?;
            (compact.sapling_spends, compact.sapling_outputs) = reader.sapling_v4()?;
        }
        (5, true) => {
            reader.version_group(V5_GROUP_ID)?;
            reader.skip(12)?;
            reader.transparent_bundle()?;
            (compact.sapling_spends, compact.sapling_outputs) = reader.sapling_v5()?;
            compact.orchard_actions = reader.actions()?;
        }
        (6, true) => {
            reader.version_group(V6_GROUP_ID)?;
            reader.skip(12)?;
            reader.transparent_bundle()?;
            (compact.sapling_spends, compact.sapling_outputs) = reader.sapling_v5()?;
            compact.orchard_actions = reader.actions()?;
            compact.ironwood_actions = reader.actions()?;
        }
        (7, true) => {
            reader.version_group(V7_GROUP_ID)?;
            reader.skip(V7_HEADER_COMMON_BYTES)?;
            v7::parse_v7_bundles(reader, &mut compact)?;
        }
        _ => return Err(TransactionParseError::UnsupportedHeader { header }),
    }

    Ok(compact)
}

#[cfg(test)]
mod tests;
