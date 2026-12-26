use super::*;
use crate::{
    Digest,
    epk_shift::shifted_ephemeral_key,
    types::{CompactSaplingOutput, CompactShieldedAction},
};
use zakura_chain::{
    block::{Block, Height},
    parameters::NetworkUpgrade,
    serialization::{ZcashDeserialize as _, ZcashSerialize as _},
    transaction::{LockTime, Transaction},
};
use zakura_test::vectors::{
    BLOCK_MAINNET_949496_BYTES, BLOCK_MAINNET_1687106_BYTES, BLOCK_TESTNET_1842421_BYTES,
};

// Known-answer v7 vectors serialized by Zakura (`9dc9578e0`, `v7/tests/vectors.rs`).
const ZAKURA_V7_COINBASE_HEX: &str = concat!(
    "0700008020a387879230e142c1c62d0002000070d0aff6ffffffff0100902f50090000000002000026000190",
    "2f5009000000001976a914000102030405060708090a0b0c0d0e0f1011121388ac000001000fc1c62d00902f",
    "50090000000000000000",
);
const ZAKURA_V7_SAPLING_HEX: &str = concat!(
    "0700008020a387879230e14200000000030000e00bf1ffffffffff020040420f00000000000500e0b1ffffff",
    "ffffff020000460002c0270900000000001976a914000102030405060708090a0b0c0d0e0f1011121388ac60",
    "cc05000000000017a9141f202122232425262728292a2b2c2d2e2f3031328700000200c20253f428426ac6bc",
    "fa295c1e7ae66e7dc6632fc043db4af8013aecfcae5e0d54e2931503fd4666dad3d80d4af21b6439071e76f5",
    "9a87ca62606f346c7f95cc21a89336015c362c143165a6701b787fc6cc25c1c6809b329b24b58992d532dc45",
    "0499789f4c06545b2d31f7dbe864f19b3737130613441d97f6a87c4b3453352c83cb8649688f6cff47d2b6c4",
    "f131ac0005efb734f7fb036f319df87960483e3e8c389bf1d96fc04fc2288284cd482406727b3aa24f0e89cc",
    "229d1dc47cd444b38f00010200fd66025449f09cac000d4f1a5efd97c6c50be1e02c1bae71e81a6dbbb474ec",
    "3f7cd73c749bac26ce7db2d998a5b5b3f697f8fa5d28e76bc879e52dbbe5ca278873a849599d15ce608a9839",
    "d60827ae18f05bca1120c6266b1179a483bacc90430ce36f613d597e4491e22c966c3d24fa20e6ba5c01a0c3",
    "7d94965f6cea50c8784348294d789f6604fd9625619e674d5b5b47065c0f52b551e128f9574ddb3186ae0da0",
    "70491707211ac47d321d678f9ac8810eba17b3990f6876776f17b21c5086339a078a4f8a8ffef10776a55c5f",
    "cd9ddd2f3338d982465c105787b25b1fd65b9e89d3928934b9feea35d80e51309e74d2eb320f15d7fe18465b",
    "554b5dc3e5ade31bd6708a1ac42f41ec15004417d6bd65569726576220d1de9fac1df907f41e070857f1deeb",
    "def39b7c833e2d628b8b46fbcfeec1af310603e92a026f72bd988fbc7092b568f0823918ebb787361b733842",
    "34d1508627f4a0de041df79c7d3ab60af95c0b8c72125af9e6d38503f3dbd1bac8d49f17babeeb551ebf1078",
    "5d89917b3315189414ed0492b157f0f405a2493f6c4b4bb435e8170d43e034746059074401007641313d2477",
    "7b9350c5b0e3657fd02d90301fd0cecb2f666a1fb1195de61abcce5934d78f28f1c71f7725ed27d316f1695a",
    "74b20d9bfd5565f751205bf972020100d0177231ce1421728a1a7cd82e5557d85380b9f23b779c40dfd475ff",
    "d20c1e87d7132a231ce9e87c71ca3fdd99219a9c3bfb78bc7d8e34262d1436a044a9760e01009dbdca708e73",
    "ffce7d8bafa6f9f342eb2619115490a31e3cd87335534295d8d6a6f9bd9894937b3ac9e819d6e6e14c081468",
    "58dcb93ad5cb8e84506dc057c504",
);
const ZAKURA_V7_SAPLING_FIRST_NF: &str =
    "931503fd4666dad3d80d4af21b6439071e76f59a87ca62606f346c7f95cc21a8";

#[test]
fn selective_parser_matches_full_zakura_parse() {
    let mut saw_sapling = false;
    let mut saw_sapling_spend = false;
    let mut saw_orchard = false;

    for encoded_block in
        [&*BLOCK_MAINNET_949496_BYTES, &*BLOCK_MAINNET_1687106_BYTES, &*BLOCK_TESTNET_1842421_BYTES]
    {
        let block = Block::zcash_deserialize(encoded_block.as_slice()).unwrap();
        let height = block.coinbase_height().unwrap();
        let parsed =
            parse_block(&RawIndexBlock::from_bytes(encoded_block.to_vec()).unwrap()).unwrap();
        let transaction_bytes = block
            .transactions
            .iter()
            .map(|transaction| transaction.zcash_serialize_to_vec().unwrap())
            .collect::<Vec<_>>();
        let stored = parse_stored_block(
            height.0,
            block.hash(),
            block.header.previous_block_hash,
            u32::try_from(block.header.time.timestamp()).unwrap(),
            transaction_bytes
                .iter()
                .zip(&block.transactions)
                .map(|(bytes, transaction)| (bytes.as_slice(), transaction.hash())),
        )
        .unwrap();
        assert_eq!(stored, parsed);
        let expected_transactions = block
            .transactions
            .iter()
            .enumerate()
            .map(|(index, transaction)| reference(transaction, index as u64))
            .filter(CompactTransaction::has_payload)
            .collect::<Vec<_>>();
        assert_eq!(parsed.transactions, expected_transactions);
        for (index, transaction) in block.transactions.iter().enumerate() {
            let bytes = transaction.zcash_serialize_to_vec().unwrap();
            let actual = parse_transaction(&bytes, transaction.hash(), index as u64).unwrap();
            let expected = reference(transaction, index as u64);
            saw_sapling |= !expected.sapling_outputs.is_empty();
            saw_sapling_spend |= !expected.sapling_spends.is_empty();
            saw_orchard |= !expected.orchard_actions.is_empty();
            assert_eq!(actual, expected);
        }
    }

    assert!(saw_sapling && saw_sapling_spend && saw_orchard);
}

#[test]
fn v6_keeps_orchard_and_ironwood_separate() {
    let block = Block::zcash_deserialize(BLOCK_TESTNET_1842421_BYTES.as_slice()).unwrap();
    let shielded = block
        .transactions
        .iter()
        .find_map(|transaction| transaction.orchard_shielded_data().cloned())
        .unwrap();
    let transaction = Transaction::V6 {
        network_upgrade: NetworkUpgrade::Nu6_3,
        lock_time: LockTime::unlocked(),
        expiry_height: Height(1),
        inputs: Vec::new(),
        outputs: Vec::new(),
        sapling_shielded_data: None,
        orchard_shielded_data: Some(Box::new(shielded.clone())),
        ironwood_shielded_data: Some(shielded),
    };
    let bytes = transaction.zcash_serialize_to_vec().unwrap();
    let parsed = Transaction::zcash_deserialize(bytes.as_slice()).unwrap();
    assert_eq!(parse_transaction(&bytes, parsed.hash(), 0).unwrap(), reference(&parsed, 0));
}

#[test]
fn malformed_lengths_are_bounded() {
    let mut bytes = vec![1, 0, 0, 0, 0xff];
    bytes.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        parse_transaction(&bytes, zakura_chain::transaction::Hash([0; 32]), 0),
        Err(TransactionParseError::LengthLimit { .. })
    ));
}

#[test]
fn v7_matches_zakura_vectors_and_mixed_block_framing() {
    let coinbase_bytes = decode_hex(ZAKURA_V7_COINBASE_HEX);
    let coinbase = parse_transaction(&coinbase_bytes, transaction::Hash([1; 32]), 0).unwrap();
    assert!(!coinbase.has_payload());
    assert_eq!(coinbase.fee, 0);

    let sapling_bytes = decode_hex(ZAKURA_V7_SAPLING_HEX);
    let sapling = parse_transaction(&sapling_bytes, transaction::Hash([2; 32]), 1).unwrap();
    assert_eq!(sapling.fee, 20_000);
    assert_eq!(sapling.sapling_spends.len(), 2);
    assert!(sapling.sapling_outputs.is_empty());
    assert_eq!(sapling.sapling_spends[0], decode_digest(ZAKURA_V7_SAPLING_FIRST_NF));

    let v5_tx = sample_orchard_tx();
    let v5_bytes = v5_tx.zcash_serialize_to_vec().unwrap();
    let v5_expected = reference(&v5_tx, 2);

    let (all_shielded_bytes, sapling_expected, orchard_expected) = sample_all_shielded_v7(3);
    let pq_only = encode_v7_tx(
        &[((5, 0), 53_000), ((7, 0), 53_000)],
        &[((7, 0), &build_v7_pq_effect())],
        &[((7, 0), &[0x01, 0x00, 0x01, 0x51])],
    );

    let tx_list = [
        (coinbase_bytes.as_slice(), transaction::Hash([0x01; 32])),
        (sapling_bytes.as_slice(), transaction::Hash([0x02; 32])),
        (v5_bytes.as_slice(), v5_tx.hash()),
        (all_shielded_bytes.as_slice(), transaction::Hash([0x03; 32])),
        (pq_only.as_slice(), transaction::Hash([0x04; 32])),
    ];
    let previous_hash = block::Hash([0xaa; 32]);
    let hash = block::Hash([0xbb; 32]);
    let time = 1_700_000_123u32;
    let raw_block = RawIndexBlock {
        height: Height(42),
        hash,
        bytes: build_raw_block(previous_hash, time, &tx_list),
        txids: tx_list.iter().map(|(_, txid)| *txid).collect(),
    };

    let parsed = parse_block(&raw_block).unwrap();
    let stored = parse_stored_block(42, hash, previous_hash, time, tx_list).unwrap();
    assert_eq!(parsed, stored);
    assert_eq!(parsed.transactions.iter().map(|tx| tx.index).collect::<Vec<_>>(), vec![1, 2, 3]);
    assert_eq!(parsed.transactions[0].fee, 20_000);
    assert_eq!(parsed.transactions[1], v5_expected);
    assert_eq!(parsed.transactions[2].sapling_spends, sapling_expected.sapling_spends);
    assert_eq!(parsed.transactions[2].sapling_outputs, sapling_expected.sapling_outputs);
    assert_eq!(parsed.transactions[2].orchard_actions, orchard_expected.orchard_actions);
    assert_eq!(parsed.transactions[2].ironwood_actions, orchard_expected.orchard_actions);
    assert_eq!(parsed.sapling_additions, sapling_expected.sapling_outputs.len() as u32);
    assert_eq!(parsed.orchard_additions, (v5_expected.orchard_actions.len() * 2) as u32);
    assert_eq!(parsed.ironwood_additions, orchard_expected.orchard_actions.len() as u32);

    // Empty maps and unknown bundle types parse with no shielded payload.
    let txid = transaction::Hash([0x77; 32]);
    assert!(!parse_transaction(&encode_v7_tx(&[], &[], &[]), txid, 0).unwrap().has_payload());
    assert!(
        !parse_transaction(&encode_v7_tx(&[], &[((9, 0), &[0x01, 0x02])], &[]), txid, 0)
            .unwrap()
            .has_payload()
    );
}

#[test]
fn v7_rejects_malformed_bundle_maps() {
    let txid = transaction::Hash([0x11; 32]);
    let orchard_effect =
        build_v7_orchard_effect(&reference(&sample_orchard_tx(), 0).orchard_actions, 0x03);
    let sapling_effect = build_v7_sapling_effect(&sample_sapling_compact(0));

    let invalid_cases: &[(&str, Vec<u8>, &str)] = &[
        (
            "zero delta",
            encode_v7_tx(&[((7, 0), 0)], &[((7, 0), &[0, 0])], &[]),
            "a zero value pool delta must be omitted",
        ),
        (
            "unsorted bundle types",
            encode_v7_tx(&[], &[((7, 0), &[0]), ((0, 0), &[0])], &[]),
            "v7 map entries must be in strictly increasing bundle type order",
        ),
        (
            "duplicate type same variant",
            encode_v7_tx(&[], &[((7, 0), &[0]), ((7, 0), &[1])], &[]),
            "v7 map entries must be in strictly increasing bundle type order",
        ),
        (
            "duplicate type different variant",
            encode_v7_tx(&[], &[((7, 0), &[0]), ((7, 1), &[1])], &[]),
            "v7 map entries must be in strictly increasing bundle type order",
        ),
        (
            "variant mismatch delta vs effect",
            encode_v7_tx(&[((7, 1), 10)], &[((7, 0), &[0])], &[]),
            "v7 entries for one bundle type must use the same variant",
        ),
        (
            "variant mismatch effect vs auth",
            encode_v7_tx(&[], &[((7, 0), &[0])], &[((7, 1), &[0])]),
            "v7 entries for one bundle type must use the same variant",
        ),
        (
            "orphan auth without effect",
            encode_v7_tx(&[], &[], &[((7, 0), &[0])]),
            "v7 authorizing data needs effecting data",
        ),
        (
            "sapling missing auth",
            encode_v7_tx(&[], &[((2, 0), &sapling_effect)], &[]),
            "v7 shielded bundle needs authorizing data",
        ),
        (
            "orchard missing auth",
            encode_v7_tx(&[], &[((3, 0), &orchard_effect)], &[]),
            "v7 shielded bundle needs authorizing data",
        ),
        (
            "ironwood missing auth",
            encode_v7_tx(&[], &[((4, 0), &orchard_effect)], &[]),
            "v7 shielded bundle needs authorizing data",
        ),
        (
            "empty sapling bundle",
            encode_v7_tx(&[], &[((2, 0), &[0x00, 0x00])], &[((2, 0), &[0x01])]),
            "an empty v7 Sapling bundle must be omitted",
        ),
        (
            "empty orchard bundle",
            encode_v7_tx(&[], &[((3, 0), &[0x00, 0x03])], &[((3, 0), &[0x01])]),
            "an empty v7 Orchard-protocol bundle must be omitted",
        ),
        (
            "unsupported sapling variant",
            encode_v7_tx(&[], &[((2, 1), &[0x00])], &[((2, 1), &[0x01])]),
            "unsupported v7 shielded bundle variant",
        ),
        (
            "unsupported orchard variant",
            encode_v7_tx(&[], &[((3, 1), &[0x00])], &[((3, 1), &[0x01])]),
            "unsupported v7 shielded bundle variant",
        ),
        (
            "unsupported ironwood variant",
            encode_v7_tx(&[], &[((4, 2), &[0x00])], &[((4, 2), &[0x01])]),
            "unsupported v7 shielded bundle variant",
        ),
        (
            "unsupported fee variant",
            encode_v7_tx(&[((5, 1), -100)], &[], &[]),
            "unsupported v7 fee bundle variant",
        ),
    ];

    for (name, bytes, expected_reason) in invalid_cases {
        match parse_transaction(bytes, txid, 0) {
            Err(TransactionParseError::InvalidV7Bundle { reason, .. }) => {
                assert_eq!(reason, *expected_reason, "case {name}");
            }
            other => panic!("case {name}: expected InvalidV7Bundle, got {other:?}"),
        }
    }

    let mut bad_group = encode_v7_tx(&[], &[], &[]);
    bad_group[4..8].copy_from_slice(&V6_GROUP_ID.to_le_bytes());
    assert!(matches!(
        parse_transaction(&bad_group, txid, 0),
        Err(TransactionParseError::VersionGroup { actual: V6_GROUP_ID, expected: V7_GROUP_ID })
    ));
}

#[test]
fn v7_rejects_framing_bounds_and_reports_enclosing_offsets() {
    let txid = transaction::Hash([0x22; 32]);
    let orchard_effect =
        build_v7_orchard_effect(&reference(&sample_orchard_tx(), 0).orchard_actions, 0x03);
    let sapling_effect = build_v7_sapling_effect(&sample_sapling_compact(0));

    // Trailing bytes inside Sapling and Orchard payloads report enclosing transaction offsets.
    for (bundle_type, effect) in [(2, &sapling_effect), (3, &orchard_effect)] {
        let mut with_trailing = effect.clone();
        with_trailing.push(0x99);
        let tx =
            encode_v7_tx(&[], &[((bundle_type, 0), &with_trailing)], &[((bundle_type, 0), &[1])]);
        let expected_offset = 20 + compact_size_len(with_trailing.len()) + effect.len();
        assert!(matches!(
            parse_transaction(&tx, txid, 0),
            Err(TransactionParseError::TrailingBytes { offset }) if offset == expected_offset
        ));
    }

    // Missing Orchard flags byte reports enclosing transaction offset.
    let no_flags = &orchard_effect[..orchard_effect.len() - 1];
    let tx_no_flags = encode_v7_tx(&[], &[((3, 0), no_flags)], &[((3, 0), &[1])]);
    let expected_offset = 20 + compact_size_len(no_flags.len()) + no_flags.len();
    assert!(matches!(
        parse_transaction(&tx_no_flags, txid, 0),
        Err(TransactionParseError::Truncated { offset }) if offset == expected_offset
    ));

    // Trailing byte after transaction.
    let mut tx_trailing = encode_v7_tx(&[], &[], &[]);
    let end_offset = tx_trailing.len();
    tx_trailing.push(0);
    assert!(matches!(
        parse_transaction(&tx_trailing, txid, 0),
        Err(TransactionParseError::TrailingBytes { offset }) if offset == end_offset
    ));

    // Truncated payload, oversized map counts, non-canonical CompactSize ID, and >u32::MAX ID.
    let mut truncated = v7_header_prefix();
    truncated.extend_from_slice(&[0x00, 0x01, 0x07, 0x00, 0x10, 0xaa]);
    assert!(matches!(
        parse_transaction(&truncated, txid, 0),
        Err(TransactionParseError::Truncated { .. })
    ));

    let mut huge_deltas = v7_header_prefix();
    huge_deltas.extend_from_slice(&[0xfd, 0xff, 0xff]);
    assert!(matches!(
        parse_transaction(&huge_deltas, txid, 0),
        Err(TransactionParseError::Truncated { offset: 19 })
    ));

    let mut huge_effects = v7_header_prefix();
    huge_effects.extend_from_slice(&[0x00, 0xfd, 0xff, 0xff]);
    assert!(matches!(
        parse_transaction(&huge_effects, txid, 0),
        Err(TransactionParseError::Truncated { offset: 20 })
    ));

    let mut non_canonical = v7_header_prefix();
    non_canonical.extend_from_slice(&[0x00, 0x01, 0xfd, 0x07, 0x00, 0x00, 0x00, 0x00]);
    assert!(matches!(
        parse_transaction(&non_canonical, txid, 0),
        Err(TransactionParseError::NonCanonicalCompactSize { offset: 18 })
    ));

    let mut huge_id = v7_header_prefix();
    huge_id.extend_from_slice(&[0x00, 0x01, 0xff]);
    huge_id.extend_from_slice(&(u64::from(u32::MAX) + 1).to_le_bytes());
    huge_id.extend_from_slice(&[0x00, 0x00, 0x00]);
    assert!(matches!(
        parse_transaction(&huge_id, txid, 0),
        Err(TransactionParseError::LengthLimit { offset: 18 })
    ));
}

#[test]
fn v7_fee_extracts_negated_bundle_5_delta_and_leaves_coinbase_and_out_of_range_unset() {
    let txid = transaction::Hash([0x33; 32]);

    // Real Zakura v7 known-answer vectors: Sapling vector has fee delta -20_000, coinbase has 0.
    assert_eq!(parse_transaction(&decode_hex(ZAKURA_V7_SAPLING_HEX), txid, 1).unwrap().fee, 20_000);
    assert_eq!(parse_transaction(&decode_hex(ZAKURA_V7_COINBASE_HEX), txid, 0).unwrap().fee, 0);

    // Non-coinbase negative fee deltas inside 1..=u32::MAX map to their negated value.
    for fee in [1_u32, 2_500, 10_000, u32::MAX] {
        let tx = encode_v7_tx(&[((0, 0), i64::from(fee)), ((5, 0), -i64::from(fee))], &[], &[]);
        assert_eq!(parse_transaction(&tx, txid, 1).unwrap().fee, fee);
    }

    // Absent fee bundle leaves fee unset.
    assert_eq!(parse_transaction(&encode_v7_tx(&[], &[], &[]), txid, 1).unwrap().fee, 0);

    // Positive non-coinbase delta or magnitude exceeding u32::MAX leaves fee unset.
    for delta in [100_i64, -i64::from(u32::MAX) - 1, -(1_i64 << 40) - 1_000, i64::MIN] {
        let tx = encode_v7_tx(&[((5, 0), delta)], &[], &[]);
        assert_eq!(parse_transaction(&tx, txid, 1).unwrap().fee, 0, "delta {delta}");
    }

    // Coinbase transactions pay no fee regardless of fee-delta sign.
    for delta in [30_000_i64, -30_000] {
        let tx = encode_v7_tx(&[((1, 0), 100_000), ((5, 0), delta)], &[((1, 0), &[0u8; 4])], &[]);
        assert_eq!(parse_transaction(&tx, txid, 0).unwrap().fee, 0, "coinbase delta {delta}");
    }
}

fn sample_orchard_tx() -> std::sync::Arc<Transaction> {
    let block = Block::zcash_deserialize(BLOCK_TESTNET_1842421_BYTES.as_slice()).unwrap();
    block.transactions.into_iter().find(|tx| tx.orchard_actions().next().is_some()).unwrap()
}

fn sample_sapling_compact(index: u64) -> CompactTransaction {
    [&*BLOCK_MAINNET_949496_BYTES, &*BLOCK_MAINNET_1687106_BYTES, &*BLOCK_TESTNET_1842421_BYTES]
        .into_iter()
        .flat_map(|bytes| Block::zcash_deserialize(bytes.as_slice()).unwrap().transactions)
        .find(|tx| {
            tx.sapling_spends_per_anchor().next().is_some() && tx.sapling_outputs().next().is_some()
        })
        .map(|tx| reference(&tx, index))
        .unwrap()
}

fn sample_all_shielded_v7(index: u64) -> (Vec<u8>, CompactTransaction, CompactTransaction) {
    let sapling_expected = sample_sapling_compact(index);
    let sapling_effect = build_v7_sapling_effect(&sapling_expected);
    let orchard_expected = reference(&sample_orchard_tx(), index);
    let orchard_effect = build_v7_orchard_effect(&orchard_expected.orchard_actions, 0x03);
    let ironwood_effect = build_v7_orchard_effect(&orchard_expected.orchard_actions, 0x07);
    let pq_effect = build_v7_pq_effect();
    let bytes = encode_v7_tx(
        &[((2, 0), -1000), ((3, 0), 500), ((4, 0), 500), ((7, 0), 42)],
        &[
            ((0, 0), &[0, 0]),
            ((2, 0), &sapling_effect),
            ((3, 0), &orchard_effect),
            ((4, 0), &ironwood_effect),
            ((7, 0), &pq_effect),
            ((9, 0), &[0xca, 0xfe]),
        ],
        &[((2, 0), &[0xde]), ((3, 0), &[0xad]), ((4, 0), &[0xbe]), ((7, 0), &[0x01, 0x00, 0x01])],
    );
    (bytes, sapling_expected, orchard_expected)
}

fn compact_size_len(value: usize) -> usize {
    match value {
        0..=252 => 1,
        253..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn decode_hex(hex: &str) -> Vec<u8> {
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    chunks
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn decode_digest(hex: &str) -> Digest {
    decode_hex(hex).try_into().unwrap()
}

fn build_raw_block(
    previous_hash: block::Hash,
    time: u32,
    transactions: &[(&[u8], transaction::Hash)],
) -> Vec<u8> {
    let mut out = vec![0u8; HEADER_PREFIX_BYTES];
    out[0..4].copy_from_slice(&4u32.to_le_bytes());
    out[4..36].copy_from_slice(&previous_hash.0);
    out[100..104].copy_from_slice(&time.to_le_bytes());
    push_compact_size(&mut out, 0);
    push_compact_size(&mut out, transactions.len());
    for (tx, _) in transactions {
        out.extend_from_slice(tx);
    }
    out
}

fn v7_header_prefix() -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&(7u32 | (1 << 31)).to_le_bytes());
    out.extend_from_slice(&V7_GROUP_ID.to_le_bytes());
    out.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    out.extend_from_slice(&100u32.to_le_bytes());
    out
}

fn push_compact_size(out: &mut Vec<u8>, value: usize) {
    match value {
        0..=252 => out.push(value as u8),
        253..=0xffff => {
            out.push(253);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(254);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(255);
            out.extend_from_slice(&(value as u64).to_le_bytes());
        }
    }
}

fn encode_v7_tx(
    deltas: &[((u32, u32), i64)],
    effects: &[((u32, u32), &[u8])],
    auths: &[((u32, u32), &[u8])],
) -> Vec<u8> {
    let mut out = v7_header_prefix();
    push_compact_size(&mut out, deltas.len());
    for &((bundle_type, variant), value) in deltas {
        push_compact_size(&mut out, bundle_type as usize);
        push_compact_size(&mut out, variant as usize);
        out.extend_from_slice(&value.to_le_bytes());
    }
    for map in [effects, auths] {
        push_compact_size(&mut out, map.len());
        for &((bundle_type, variant), payload) in map {
            push_compact_size(&mut out, bundle_type as usize);
            push_compact_size(&mut out, variant as usize);
            push_compact_size(&mut out, payload.len());
            out.extend_from_slice(payload);
        }
    }
    out
}

fn build_v7_sapling_effect(compact: &CompactTransaction) -> Vec<u8> {
    let mut out = Vec::new();
    push_compact_size(&mut out, compact.sapling_spends.len());
    for nf in &compact.sapling_spends {
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(nf);
        out.extend_from_slice(&[0u8; 32]);
    }
    push_compact_size(&mut out, compact.sapling_outputs.len());
    for output in &compact.sapling_outputs {
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&output.cmu);
        out.extend_from_slice(&output.ephemeral_key);
        out.extend_from_slice(&output.ciphertext);
        out.extend_from_slice(&[0u8; 580 - COMPACT_CIPHERTEXT_BYTES + 80]);
    }
    out
}

fn build_v7_orchard_effect(actions: &[CompactShieldedAction], flags: u8) -> Vec<u8> {
    let mut out = Vec::new();
    push_compact_size(&mut out, actions.len());
    for action in actions {
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&action.nullifier);
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&action.commitment);
        out.extend_from_slice(&action.ephemeral_key);
        out.extend_from_slice(&action.ciphertext);
        out.extend_from_slice(&[0u8; 580 - COMPACT_CIPHERTEXT_BYTES + 80]);
    }
    out.push(flags);
    out
}

fn build_v7_pq_effect() -> Vec<u8> {
    let mut out = Vec::new();
    push_compact_size(&mut out, 1);
    out.extend_from_slice(&[0xaa; 32]);
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    push_compact_size(&mut out, 1);
    out.extend_from_slice(&100_000u64.to_le_bytes());
    out.push(0x00);
    out.push(0x01);
    out.extend_from_slice(&[0xbb; 32]);
    out
}

fn reference(transaction: &Transaction, index: u64) -> CompactTransaction {
    let sapling_spends =
        transaction.sapling_spends_per_anchor().map(|spend| spend.nullifier.into()).collect();
    let sapling_outputs = transaction
        .sapling_outputs()
        .map(|output| {
            let encrypted: [u8; 580] = output.enc_ciphertext.into();
            CompactSaplingOutput {
                cmu: output.cm_u.to_bytes(),
                ephemeral_key: (&output.ephemeral_key).into(),
                ciphertext: encrypted[..COMPACT_CIPHERTEXT_BYTES].try_into().unwrap(),
            }
        })
        .collect();
    let action = |action: &zakura_chain::orchard::Action| {
        let encrypted: [u8; 580] = action.enc_ciphertext.into();
        let ephemeral_key = (&action.ephemeral_key).into();
        CompactShieldedAction {
            nullifier: action.nullifier.into(),
            commitment: action.cm_x.into(),
            ephemeral_key_shifted: shifted_ephemeral_key(&ephemeral_key),
            ephemeral_key,
            ciphertext: encrypted[..COMPACT_CIPHERTEXT_BYTES].try_into().unwrap(),
        }
    };

    let fee = match transaction {
        Transaction::V7 { v7_fields, .. } => crate::types::v7_compact_fee(
            i64::from(v7_fields.value_deltas.fee),
            transaction.is_coinbase(),
        ),
        _ => 0,
    };

    CompactTransaction {
        index,
        txid: transaction.hash(),
        fee,
        sapling_spends,
        sapling_outputs,
        orchard_actions: transaction.orchard_actions().map(action).collect(),
        ironwood_actions: transaction.ironwood_actions().map(action).collect(),
    }
}

#[test]
fn compact_recovery_preserves_pair_order() {
    let hash = zakura_chain::transaction::Hash([0; 32]);
    for (count, wire) in
        [(2, &include_bytes!("recovery-2.bin")[..]), (5, &include_bytes!("recovery-5.bin")[..])]
    {
        let tx = parse_transaction(wire, hash, 1).unwrap();
        assert_eq!(tx.ironwood_actions.len(), count);
        assert_eq!(tx.fee, 800);
        for (i, action) in tx.ironwood_actions.iter().enumerate() {
            let base = u8::try_from(i * 10).unwrap();
            assert_eq!(action.nullifier, [base + 1; 32]);
            assert_eq!(action.commitment, [base + 2; 32]);
            assert_eq!(action.ephemeral_key, [base + 3; 32]);
            assert_eq!(action.ephemeral_key_shifted, shifted_ephemeral_key(&[base + 3; 32]));
            assert_eq!(action.ciphertext, [base + 4; COMPACT_CIPHERTEXT_BYTES]);
        }
        for index in [18, 39, 43, wire.len() - 5] {
            let mut changed = wire.to_vec();
            changed[index] ^= 3;
            assert!(parse_transaction(&changed, hash, 1).is_err());
        }
    }
}
