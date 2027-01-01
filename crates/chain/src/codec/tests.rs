use super::*;
use zakura_chain::transaction;

use crate::epk_shift;
use crate::test_utils::hash;
use crate::types::{
    CompactIronwoodBundle, CompactIronwoodOutput, CompactJoinSplit, CompactSaplingOutput,
    CompactShieldedAction, IronwoodOpaquePayload,
};

/// Each row: the operation, its two operands and the expected result.
#[test]
fn tree_sizes_add_and_subtract_pool_by_pool() {
    type Operation = fn(TreeSizes, TreeSizes) -> Option<TreeSizes>;
    let sizes = |sapling, orchard, ironwood| TreeSizes { sapling, orchard, ironwood };
    let (add, sub): (Operation, Operation) = (TreeSizes::checked_add, TreeSizes::checked_sub);
    let rows = [
        ("subtract", sub, sizes(5, 3, 1), sizes(2, 3, 0), Some(sizes(3, 0, 1))),
        (
            "add back the subtracted sizes",
            add,
            sizes(3, 0, 1),
            sizes(2, 3, 0),
            Some(sizes(5, 3, 1)),
        ),
        ("subtract a larger pool", sub, sizes(2, 3, 0), sizes(5, 3, 1), None),
        ("add", add, sizes(5, 6, u32::MAX - 1), sizes(1, 2, 1), Some(sizes(6, 8, u32::MAX))),
        ("add with overflow", add, sizes(5, 6, u32::MAX - 1), sizes(1, 2, 2), None),
    ];
    for (name, operation, left, right, expected) in rows {
        assert_eq!(operation(left, right), expected, "{name}");
    }
}

#[test]
fn rejects_transactions_without_shielded_data() {
    let record = CompactBlockRecord {
        height: 0,
        hash: block::Hash([0; 32]),
        previous_hash: block::Hash([0; 32]),
        time: 0,
        end_tree_sizes: TreeSizes::default(),
        transactions: vec![CompactTransaction {
            index: 0,
            txid: transaction::Hash([0; 32]),
            fee: 0,
            orchard_spend_nullifiers: Vec::new(),
            sapling_spends: vec![],
            sapling_outputs: vec![],
            orchard_actions: vec![],
            ironwood: None,
        }],
    };
    assert_eq!(record.encode(), Err(CodecError::InvalidRecord));
}

#[test]
fn size_bound_covers_header_extremes_and_large_single_pool_transactions() {
    for count in [0, 1, 127, 128, 1024] {
        for pool in 0..4 {
            let tx = CompactTransaction {
                index: u64::MAX,
                txid: transaction::Hash([0; 32]),
                fee: u32::MAX,
                orchard_spend_nullifiers: Vec::new(),
                sapling_spends: if pool == 0 { vec![[0; 32]; count] } else { vec![] },
                sapling_outputs: if pool == 1 {
                    vec![
                        CompactSaplingOutput {
                            cmu: [0; 32],
                            ephemeral_key: [0; 32],
                            ciphertext: [0; 52],
                        };
                        count
                    ]
                } else {
                    vec![]
                },
                orchard_actions: if pool == 2 { vec![action(0); count] } else { vec![] },
                ironwood: CompactIronwoodBundle::legacy(if pool == 3 {
                    vec![action(0); count]
                } else {
                    vec![]
                }),
            };
            let record = CompactBlockRecord {
                height: u32::MAX,
                hash: block::Hash([0; 32]),
                previous_hash: block::Hash([0; 32]),
                time: u32::MAX,
                transactions: if count == 0 { vec![] } else { vec![tx] },
                end_tree_sizes: TreeSizes {
                    sapling: u32::MAX,
                    orchard: u32::MAX,
                    ironwood: u32::MAX,
                },
            };
            let bytes = record.encode().unwrap();
            assert!(
                bytes.len()
                    <= CompactBlockRecord::encoded_size_bound(&record.transactions).unwrap()
            );
            assert_eq!(CompactBlockRecord::decode(&bytes).unwrap(), record);
        }
    }
}

#[test]
fn block_and_range_round_trip() {
    let transaction = CompactTransaction {
        index: 2,
        txid: transaction::Hash([3; 32]),
        fee: 20_000,
        orchard_spend_nullifiers: vec![[10; 32], [11; 32]],
        sapling_spends: vec![[4; 32]],
        sapling_outputs: vec![CompactSaplingOutput {
            cmu: [5; 32],
            ephemeral_key: [6; 32],
            ciphertext: [7; 52],
        }],
        orchard_actions: vec![action(8)],
        ironwood: CompactIronwoodBundle::legacy(vec![action(9)]),
    };
    let first = CompactBlockRecord {
        height: 0,
        hash: block::Hash([1; 32]),
        previous_hash: block::Hash([0; 32]),
        time: 10,
        transactions: vec![transaction],
        end_tree_sizes: TreeSizes { sapling: 1, orchard: 1, ironwood: 1 },
    };
    assert_eq!(first.additions(), TreeSizes { sapling: 1, orchard: 1, ironwood: 1 });
    let encoded_first = first.encode().unwrap();
    assert_eq!(
        EncodedBlockRecord::decode(&encoded_first).unwrap().block.encode_to_vec(),
        first.to_proto().encode_to_vec()
    );
    assert_eq!(RecordHeader::decode(&encoded_first).unwrap(), RecordHeader::from_record(&first));
    for len in 0..encoded_first.len() {
        assert!(CompactBlockRecord::decode(&encoded_first[..len]).is_err());
        assert!(EncodedBlockRecord::decode(&encoded_first[..len]).is_err());
        assert!(RecordHeader::decode(&encoded_first[..len]).is_err());
    }
    let mut mismatched = encoded_first.clone();
    mismatched[1] ^= 1;
    assert_eq!(CompactBlockRecord::decode(&mismatched), Err(CodecError::InvalidRecord));
    assert!(
        encoded_first.len() <= CompactBlockRecord::encoded_size_bound(&first.transactions).unwrap()
    );
    assert_eq!(CompactBlockRecord::decode(&encoded_first).unwrap(), first);
    assert_eq!(
        CompactBlockRecord::decode(&[encoded_first, vec![0]].concat()),
        Err(CodecError::InvalidRecord)
    );
    assert_eq!(
        CompactBlockRecord::decode(&vec![0; MAX_INGEST_BLOCK_BYTES + 1]),
        Err(CodecError::Length)
    );
    assert_eq!(CompactBlockRecord::decode(&[0xff; 81]), Err(CodecError::InvalidRecord));

    let mut records = vec![first];
    for height in 1..RANGE_SIZE {
        let previous_hash = records.last().unwrap().hash;
        records.push(CompactBlockRecord {
            height,
            hash: hash(height),
            previous_hash,
            time: height,
            transactions: Vec::new(),
            end_tree_sizes: TreeSizes::default(),
        });
    }
    let encoded = encode_range(&records).unwrap();
    let range = RangeDecoder::new(&encoded).unwrap();
    for (index, expected) in records.iter().enumerate() {
        assert_eq!(
            range.record_as::<RecordHeader>(index).unwrap(),
            RecordHeader::from_record(expected)
        );
        let encoded = range.record_as::<EncodedBlockRecord>(index).unwrap();
        assert_eq!(encoded.height, expected.height);
        assert_eq!(encoded.hash, expected.hash);
        assert_eq!(encoded.previous_hash, expected.previous_hash);
        let actual = encoded.block.into_decoded().unwrap();
        let expected = expected.to_proto();
        assert_eq!(actual, expected);
    }
    assert_eq!(decode_range_record(&encoded, 0).unwrap(), records[0]);
    assert_eq!(decode_range_record(&encoded, 537).unwrap(), records[537]);
    assert_eq!(decode_range_record(&encoded, 999).unwrap(), records[999]);

    // Stored record bytes give the same range.
    let stored: Vec<_> = records.iter().map(|r| r.encode().unwrap()).collect();
    let mut parts: Vec<_> = stored.iter().map(Vec::as_slice).collect();
    assert_eq!(encode_range_from_bytes(&parts).unwrap(), encoded);

    // Heights out of order.
    parts.swap(3, 4);
    assert_eq!(encode_range_from_bytes(&parts), Err(CodecError::InvalidRange));
    records.swap(3, 4);
    assert_eq!(encode_range(&records), Err(CodecError::InvalidRange));
    records.swap(3, 4);

    // Heights in order, but block 500 does not point to the hash of block 499.
    records[500].previous_hash = block::Hash([0xee; 32]);
    assert_eq!(encode_range(&records), Err(CodecError::InvalidRange));
    let stored: Vec<_> = records.iter().map(|r| r.encode().unwrap()).collect();
    let parts: Vec<_> = stored.iter().map(Vec::as_slice).collect();
    assert_eq!(encode_range_from_bytes(&parts), Err(CodecError::InvalidRange));
}

#[test]
fn shifted_keys_round_trip_and_other_lengths_are_refused() {
    let record = CompactBlockRecord {
        height: 4,
        hash: block::Hash([1; 32]),
        previous_hash: block::Hash([0; 32]),
        time: 10,
        transactions: vec![CompactTransaction {
            index: 0,
            txid: transaction::Hash([3; 32]),
            fee: 0,
            orchard_spend_nullifiers: Vec::new(),
            sapling_spends: Vec::new(),
            sapling_outputs: Vec::new(),
            orchard_actions: vec![CompactShieldedAction {
                ephemeral_key_shifted: Some([2; 32]),
                ..action(8)
            }],
            ironwood: CompactIronwoodBundle::legacy(vec![CompactShieldedAction {
                ephemeral_key_shifted: None,
                ..action(9)
            }]),
        }],
        end_tree_sizes: TreeSizes { sapling: 0, orchard: 1, ironwood: 1 },
    };

    let build_raw_with_shift = |len: usize| {
        let mut block = record.to_proto();
        block.vtx[0].actions[0].ephemeral_key_shifted = vec![2; len];
        let payload = block.encode_to_vec();
        let mut bytes = Vec::with_capacity(PROTOBUF_ENVELOPE_BYTES + payload.len());
        bytes.push(BLOCK_FORMAT_VERSION);
        bytes.extend_from_slice(&record.height.to_be_bytes());
        bytes.extend_from_slice(&record.hash.0);
        bytes.extend_from_slice(&record.previous_hash.0);
        bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&payload);
        bytes
    };

    if epk_shift::ENABLED {
        let encoded = record.encode().unwrap();
        assert_eq!(encoded[0], 6);
        assert_eq!(CompactBlockRecord::decode(&encoded).unwrap(), record);
        for len in [1, 31, 33] {
            assert_eq!(
                CompactBlockRecord::decode(&build_raw_with_shift(len)),
                Err(CodecError::InvalidRecord),
                "{len}"
            );
        }
    } else {
        // Plain builds reject shifted keys on both encode and decode, for Orchard and legacy
        // Ironwood actions alike.
        assert_eq!(record.encode(), Err(CodecError::InvalidRecord));
        assert_eq!(
            CompactBlockRecord::decode(&build_raw_with_shift(32)),
            Err(CodecError::InvalidRecord)
        );
        let legacy_iw_shifted = CompactBlockRecord {
            transactions: vec![CompactTransaction {
                orchard_actions: Vec::new(),
                ironwood: CompactIronwoodBundle::legacy(vec![CompactShieldedAction {
                    ephemeral_key_shifted: Some([4; 32]),
                    ..action(9)
                }]),
                ..record.transactions[0].clone()
            }],
            end_tree_sizes: TreeSizes { sapling: 0, orchard: 0, ironwood: 1 },
            ..record.clone()
        };
        assert_eq!(legacy_iw_shifted.encode(), Err(CodecError::InvalidRecord));
    }
}

#[test]
fn tree_sizes_total_sums_the_pools_without_overflow() {
    let sizes = TreeSizes { sapling: u32::MAX, orchard: u32::MAX, ironwood: 1 };

    assert_eq!(sizes.total(), 2 * u64::from(u32::MAX) + 1);
    assert!(sizes.follows(TreeSizes { ironwood: 1, ..TreeSizes::default() }));
}

#[test]
fn record_tree_meta_decodes_header_time_and_tree_sizes_without_transactions() {
    let record = CompactBlockRecord {
        height: 42,
        hash: hash(42),
        previous_hash: hash(41),
        time: 1_700_000_042,
        transactions: vec![CompactTransaction {
            index: 1,
            txid: transaction::Hash([7; 32]),
            fee: 10_000,
            orchard_spend_nullifiers: Vec::new(),
            sapling_spends: vec![[1; 32]],
            sapling_outputs: vec![CompactSaplingOutput {
                cmu: [2; 32],
                ephemeral_key: [3; 32],
                ciphertext: [4; 52],
            }],
            orchard_actions: vec![action(5)],
            ironwood: None,
        }],
        end_tree_sizes: TreeSizes { sapling: 101, orchard: 202, ironwood: 3 },
    };
    let encoded = record.encode().unwrap();
    let decoded = RecordTreeMeta::decode(&encoded).unwrap();
    assert_eq!(decoded, RecordTreeMeta::from_record(&record));
    assert_eq!(decoded.height, 42);
    assert_eq!(decoded.hash, hash(42));
    assert_eq!(decoded.previous_hash, hash(41));
    assert_eq!(decoded.time, 1_700_000_042);
    assert_eq!(decoded.end_tree_sizes, record.end_tree_sizes);

    let mut proto_block = record.to_proto();
    proto_block.chain_metadata = None;
    let payload = proto_block.encode_to_vec();
    let mut missing_meta = encoded[..PROTOBUF_ENVELOPE_BYTES - 2 * size_of::<u32>()].to_vec();
    missing_meta.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    missing_meta.extend_from_slice(&0u32.to_be_bytes());
    missing_meta.extend_from_slice(&payload);
    assert_eq!(RecordTreeMeta::decode(&missing_meta), Err(CodecError::InvalidRecord));

    // Envelope mismatches in height, hash, or prev_hash must be rejected.
    for mutating in [1usize, 5, 37] {
        let mut bad = encoded.clone();
        bad[mutating] ^= 1;
        assert_eq!(RecordTreeMeta::decode(&bad), Err(CodecError::InvalidRecord), "byte {mutating}");
    }
}

fn action(byte: u8) -> CompactShieldedAction {
    CompactShieldedAction {
        nullifier: [byte; 32],
        commitment: [byte; 32],
        ephemeral_key: [byte; 32],
        // Only builds with the feature store the key, and size their bounds for it.
        ephemeral_key_shifted: epk_shift::ENABLED.then_some([byte ^ 0x55; 32]),
        ciphertext: [byte; 52],
    }
}

fn assert_wire_matches_proto(record: &CompactBlockRecord, label: &str) {
    let expected = record.to_proto().encode_to_vec();
    let encoded = record.encode().unwrap();
    let env = protobuf_envelope(&encoded).unwrap();
    assert_eq!(env.payload, expected.as_slice(), "{label}: encode_into payload mismatch");
    assert_eq!(
        env.ironwood_payloads.len(),
        record.ironwood_payload_count() * IRONWOOD_OPAQUE_PAYLOAD_BYTES,
        "{label}: payload tail length mismatch"
    );
    assert_eq!(CompactBlockRecord::decode(&encoded).unwrap(), *record, "{label}: round-trip");

    let encoded_block = EncodedBlockRecord::from_record(record);
    assert_eq!(
        encoded_block.block.to_bytes().as_ref(),
        expected.as_slice(),
        "{label}: EncodedBlockRecord::from_record mismatch"
    );
}

#[test]
fn direct_encode_matches_prost_byte_for_byte_across_block_shapes() {
    // Empty block with all proto3 default-omitted scalar fields (height=0, time=0, trees=0).
    assert_wire_matches_proto(
        &CompactBlockRecord {
            height: 0,
            hash: block::Hash([0; 32]),
            previous_hash: block::Hash([0; 32]),
            time: 0,
            transactions: Vec::new(),
            end_tree_sizes: TreeSizes::default(),
        },
        "all-zero empty block",
    );

    // Header and ChainMetadata varint boundary values.
    for value in [0, 1, 127, 128, 16_383, 16_384, u32::MAX] {
        assert_wire_matches_proto(
            &CompactBlockRecord {
                height: value,
                hash: block::Hash([0x11; 32]),
                previous_hash: block::Hash([0x22; 32]),
                time: value,
                transactions: Vec::new(),
                end_tree_sizes: TreeSizes {
                    sapling: value,
                    orchard: value.wrapping_mul(3),
                    ironwood: value ^ 0x55aa_55aa,
                },
            },
            &format!("header boundary {value}"),
        );
    }

    // Individual pool shapes, coinbase (index=0, fee=0), max varints, shifted & unshifted keys.
    let shifted_zero = CompactShieldedAction {
        ephemeral_key_shifted: epk_shift::ENABLED.then_some([0; 32]),
        ..action(0x33)
    };
    let shifted_nonzero = CompactShieldedAction {
        ephemeral_key_shifted: epk_shift::ENABLED.then_some([0x77; 32]),
        ..action(0x44)
    };
    let unshifted = CompactShieldedAction { ephemeral_key_shifted: None, ..action(0x55) };
    let sapling_output =
        CompactSaplingOutput { cmu: [0x10; 32], ephemeral_key: [0x20; 32], ciphertext: [0x30; 52] };

    let shaped_txs = [
        (
            "coinbase sapling spend",
            CompactTransaction {
                index: 0,
                txid: transaction::Hash([0; 32]),
                fee: 0,
                orchard_spend_nullifiers: Vec::new(),
                sapling_spends: vec![[0xaa; 32]],
                sapling_outputs: Vec::new(),
                orchard_actions: Vec::new(),
                ironwood: None,
            },
        ),
        (
            "sapling outputs only",
            CompactTransaction {
                index: 1,
                txid: transaction::Hash([1; 32]),
                fee: 127,
                orchard_spend_nullifiers: Vec::new(),
                sapling_spends: Vec::new(),
                sapling_outputs: vec![sapling_output; 3],
                orchard_actions: Vec::new(),
                ironwood: None,
            },
        ),
        (
            "orchard mixed shifted",
            CompactTransaction {
                index: 128,
                txid: transaction::Hash([2; 32]),
                fee: 128,
                orchard_spend_nullifiers: Vec::new(),
                sapling_spends: Vec::new(),
                sapling_outputs: Vec::new(),
                orchard_actions: vec![unshifted, shifted_zero, shifted_nonzero],
                ironwood: None,
            },
        ),
        (
            "ironwood mixed shifted",
            CompactTransaction {
                index: u64::MAX,
                txid: transaction::Hash([3; 32]),
                fee: u32::MAX,
                orchard_spend_nullifiers: vec![[10; 32], [11; 32]],
                sapling_spends: Vec::new(),
                sapling_outputs: Vec::new(),
                orchard_actions: Vec::new(),
                ironwood: CompactIronwoodBundle::legacy(vec![
                    shifted_nonzero,
                    unshifted,
                    shifted_zero,
                ]),
            },
        ),
        (
            "all pools combined",
            CompactTransaction {
                index: 42,
                txid: transaction::Hash([4; 32]),
                fee: 10_000,
                orchard_spend_nullifiers: Vec::new(),
                sapling_spends: vec![[1; 32], [2; 32]],
                sapling_outputs: vec![sapling_output],
                orchard_actions: vec![unshifted, shifted_nonzero],
                ironwood: CompactIronwoodBundle::legacy(vec![shifted_zero, unshifted]),
            },
        ),
        (
            "direct ironwood joinsplit payment 2x2+5x5",
            crate::parser::parse_transaction(
                include_bytes!("../parser/v7/fixtures/mixed-payment.bin"),
                transaction::Hash([5; 32]),
                7,
            )
            .unwrap(),
        ),
        (
            "direct ironwood joinsplit orchard key switch 10x2",
            crate::parser::parse_transaction(
                include_bytes!("../parser/v7/fixtures/orchard-key-switch.bin"),
                transaction::Hash([6; 32]),
                8,
            )
            .unwrap(),
        ),
    ];
    for (name, tx) in &shaped_txs {
        assert_wire_matches_proto(
            &CompactBlockRecord {
                height: 2_500_000,
                hash: hash(2_500_000),
                previous_hash: hash(2_499_999),
                time: 1_700_000_000,
                transactions: vec![tx.clone()],
                end_tree_sizes: TreeSizes { sapling: 10, orchard: 20, ironwood: 30 },
            },
            name,
        );
    }

    // Many transactions in a single block.
    let many_txs: Vec<_> = (0u64..40)
        .map(|i| CompactTransaction {
            index: i,
            txid: transaction::Hash([i as u8; 32]),
            fee: if i % 3 == 0 { 0 } else { (i as u32) * 1_000 },
            orchard_spend_nullifiers: Vec::new(),
            sapling_spends: if i % 2 == 0 { vec![[i as u8; 32]] } else { Vec::new() },
            sapling_outputs: if i % 2 == 1 { vec![sapling_output] } else { Vec::new() },
            orchard_actions: if i % 4 == 0 { vec![shifted_nonzero] } else { Vec::new() },
            ironwood: CompactIronwoodBundle::legacy(if i % 5 == 0 {
                vec![unshifted]
            } else {
                Vec::new()
            }),
        })
        .collect();
    assert_wire_matches_proto(
        &CompactBlockRecord {
            height: 99,
            hash: hash(99),
            previous_hash: hash(98),
            time: 0,
            transactions: many_txs,
            end_tree_sizes: TreeSizes { sapling: 0, orchard: 500, ironwood: 0 },
        },
        "40-tx block",
    );

    // Mixed realistic fixture blocks.
    for record in crate::test_utils::mixed_records(20) {
        assert_wire_matches_proto(&record, &format!("mixed fixture height {}", record.height));
    }

    // EncodedBlockRecord::from_record skips unshielded txs identically to to_proto + retain.
    let with_unshielded = CompactBlockRecord {
        height: 7,
        hash: hash(7),
        previous_hash: hash(6),
        time: 123,
        transactions: vec![
            CompactTransaction {
                index: 0,
                txid: transaction::Hash([0xaa; 32]),
                fee: 0,
                orchard_spend_nullifiers: Vec::new(),
                sapling_spends: Vec::new(),
                sapling_outputs: Vec::new(),
                orchard_actions: Vec::new(),
                ironwood: None,
            },
            shaped_txs[4].1.clone(),
        ],
        end_tree_sizes: TreeSizes { sapling: 1, orchard: 2, ironwood: 3 },
    };
    let mut expected_filtered = with_unshielded.to_proto();
    expected_filtered.vtx.retain(|tx| {
        !tx.spends.is_empty()
            || !tx.outputs.is_empty()
            || !tx.actions.is_empty()
            || !tx.ironwood_actions.is_empty()
    });
    assert_eq!(
        EncodedBlockRecord::from_record(&with_unshielded).block.to_bytes().as_ref(),
        expected_filtered.encode_to_vec().as_slice()
    );
}

#[test]
fn direct_encode_matches_prost_on_generated_block_fuzz_matrix() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for case in 0..200u32 {
        let height = if next() % 5 == 0 { 0 } else { next() as u32 };
        let time = if next() % 5 == 0 { 0 } else { next() as u32 };
        let tx_count = match case % 8 {
            0 => 0,
            7 => 28 + (next() % 8) as usize,
            _ => (next() % 6) as usize,
        };
        let mut transactions = Vec::with_capacity(tx_count);
        for t in 0..tx_count {
            let mut spends = vec![[next() as u8; 32]; (next() % 4) as usize];
            let outputs = vec![
                CompactSaplingOutput {
                    cmu: [next() as u8; 32],
                    ephemeral_key: [next() as u8; 32],
                    ciphertext: [next() as u8; 52],
                };
                (next() % 4) as usize
            ];
            let mk_actions = |n: usize, next: &mut dyn FnMut() -> u64| {
                (0..n)
                    .map(|_| {
                        let shifted = if epk_shift::ENABLED {
                            match next() % 3 {
                                0 => None,
                                1 => Some([0; 32]),
                                _ => Some([next() as u8; 32]),
                            }
                        } else {
                            None
                        };
                        CompactShieldedAction {
                            nullifier: [next() as u8; 32],
                            commitment: [next() as u8; 32],
                            ephemeral_key: [next() as u8; 32],
                            ephemeral_key_shifted: shifted,
                            ciphertext: [next() as u8; 52],
                        }
                    })
                    .collect::<Vec<_>>()
            };
            let orchard_actions = mk_actions((next() % 4) as usize, &mut next);
            let ironwood = match next() % 4 {
                0 => {
                    let count = if next() % 2 == 0 { 2 } else { 5 };
                    let nullifiers = (0..count).map(|_| [next() as u8; 32]).collect();
                    let outputs = (0..count)
                        .map(|_| CompactIronwoodOutput {
                            commitment: [next() as u8; 32],
                            ephemeral_key: [next() as u8; 32],
                            ciphertext: [next() as u8; 52],
                            opaque_payload: IronwoodOpaquePayload::filled(next() as u8),
                        })
                        .collect();
                    Some(CompactIronwoodBundle::JoinSplits(vec![CompactJoinSplit {
                        nullifiers,
                        outputs,
                    }]))
                }
                1 => {
                    let nullifiers = (0..10).map(|_| [next() as u8; 32]).collect();
                    let outputs = (0..2)
                        .map(|_| CompactIronwoodOutput {
                            commitment: [next() as u8; 32],
                            ephemeral_key: [next() as u8; 32],
                            ciphertext: [next() as u8; 52],
                            opaque_payload: IronwoodOpaquePayload::filled(next() as u8),
                        })
                        .collect();
                    Some(CompactIronwoodBundle::JoinSplits(vec![CompactJoinSplit {
                        nullifiers,
                        outputs,
                    }]))
                }
                _ => CompactIronwoodBundle::legacy(mk_actions((next() % 4) as usize, &mut next)),
            };
            if spends.is_empty()
                && outputs.is_empty()
                && orchard_actions.is_empty()
                && ironwood.is_none()
            {
                spends.push([0xfe; 32]);
            }
            transactions.push(CompactTransaction {
                index: if t == 0 && next() % 2 == 0 { 0 } else { next() },
                txid: transaction::Hash([next() as u8; 32]),
                fee: if next() % 3 == 0 { 0 } else { next() as u32 },
                orchard_spend_nullifiers: Vec::new(),
                sapling_spends: spends,
                sapling_outputs: outputs,
                orchard_actions,
                ironwood,
            });
        }
        let record = CompactBlockRecord {
            height,
            hash: block::Hash([next() as u8; 32]),
            previous_hash: block::Hash([next() as u8; 32]),
            time,
            transactions,
            end_tree_sizes: TreeSizes {
                sapling: if next() % 3 == 0 { 0 } else { next() as u32 },
                orchard: if next() % 3 == 0 { 0 } else { next() as u32 },
                ironwood: if next() % 3 == 0 { 0 } else { next() as u32 },
            },
        };
        assert_wire_matches_proto(&record, &format!("fuzz case {case}"));
    }
}

#[test]
fn shielded_only_filter_matches_prost_across_many_transactions() {
    let sapling_output =
        CompactSaplingOutput { cmu: [0x11; 32], ephemeral_key: [0x22; 32], ciphertext: [0x33; 52] };
    let shifted = CompactShieldedAction {
        ephemeral_key_shifted: epk_shift::ENABLED.then_some([0x77; 32]),
        ..action(0x44)
    };
    let unshifted = CompactShieldedAction { ephemeral_key_shifted: None, ..action(0x55) };

    for tx_count in [0usize, 1, 2, 23, 24, 25, 26, 48, 49, 100] {
        for unshielded_stride in [1usize, 2, 3, 7, 24, 25] {
            let mut has_unshielded = false;
            let transactions: Vec<_> = (0..tx_count)
                .map(|i| {
                    let is_unshielded = i % unshielded_stride == 0;
                    has_unshielded |= is_unshielded;
                    if is_unshielded {
                        CompactTransaction {
                            index: i as u64,
                            txid: transaction::Hash([i as u8; 32]),
                            fee: (i as u32) * 100,
                            orchard_spend_nullifiers: Vec::new(),
                            sapling_spends: Vec::new(),
                            sapling_outputs: Vec::new(),
                            orchard_actions: Vec::new(),
                            ironwood: None,
                        }
                    } else {
                        CompactTransaction {
                            index: i as u64,
                            txid: transaction::Hash([i as u8; 32]),
                            fee: if i % 3 == 0 { 0 } else { (i as u32) * 1_000 },
                            orchard_spend_nullifiers: Vec::new(),
                            sapling_spends: vec![[i as u8; 32]; i % 3],
                            sapling_outputs: vec![sapling_output; (i + 1) % 2],
                            orchard_actions: if i % 4 == 0 { vec![shifted] } else { Vec::new() },
                            ironwood: CompactIronwoodBundle::legacy(
                                if i % 5 == 0 || (i % 3 == 0 && (i + 1) % 2 == 0) {
                                    vec![unshifted]
                                } else {
                                    Vec::new()
                                },
                            ),
                        }
                    }
                })
                .collect();
            let record = CompactBlockRecord {
                height: 123_456,
                hash: hash(123_456),
                previous_hash: hash(123_455),
                time: 1_700_000_000,
                transactions,
                end_tree_sizes: TreeSizes { sapling: 10, orchard: 20, ironwood: 30 },
            };

            let mut expected = record.to_proto();
            expected.vtx.retain(|tx| {
                !tx.spends.is_empty()
                    || !tx.outputs.is_empty()
                    || !tx.actions.is_empty()
                    || !tx.ironwood_actions.is_empty()
            });
            assert_eq!(
                EncodedBlockRecord::from_record(&record).block.to_bytes().as_ref(),
                expected.encode_to_vec().as_slice(),
                "tx_count={tx_count}, unshielded_stride={unshielded_stride}"
            );
            if has_unshielded {
                assert_eq!(record.encode(), Err(CodecError::InvalidRecord));
            }
        }
    }
}

#[test]
fn encode_enforces_exact_max_record_bytes_boundary() {
    // Envelope (77 bytes) + header/metadata (85 bytes for height=128, time=1<<28, sapling=1<<28)
    // + one tx with index=1, fee=0, 55_549 Sapling spends + 1 Orchard spend nullifier
    // = 2_000_000 bytes (exact MAX_RECORD_BYTES).
    let mut record = CompactBlockRecord {
        height: 128,
        hash: block::Hash([0x11; 32]),
        previous_hash: block::Hash([0x22; 32]),
        time: 1 << 28,
        transactions: vec![CompactTransaction {
            index: 1,
            txid: transaction::Hash([0x33; 32]),
            fee: 0,
            orchard_spend_nullifiers: vec![[0x66; 32]],
            sapling_spends: vec![[0x44; 32]; 55_549],
            sapling_outputs: Vec::new(),
            orchard_actions: Vec::new(),
            ironwood: None,
        }],
        end_tree_sizes: TreeSizes { sapling: 1 << 28, orchard: 0, ironwood: 0 },
    };
    let encoded = record.encode().unwrap();
    assert_eq!(encoded.len(), MAX_RECORD_BYTES);
    let env = protobuf_envelope(&encoded).unwrap();
    assert!(env.ironwood_payloads.is_empty());
    assert_eq!(env.payload, record.to_proto().encode_to_vec().as_slice());
    assert_eq!(CompactBlockRecord::decode(&encoded).unwrap(), record);

    // Changing height from 128 (2-byte varint) to 16_384 (3-byte varint) exceeds MAX_RECORD_BYTES by 1.
    record.height = 16_384;
    assert_eq!(record.encode(), Err(CodecError::Length));

    // Restoring height and adding one more spend also exceeds MAX_RECORD_BYTES.
    record.height = 128;
    record.transactions[0].sapling_spends.push([0x55; 32]);
    assert_eq!(record.encode(), Err(CodecError::Length));
}

#[test]
fn range_decoder_trusted_checks_envelope_and_requested_bounds() {
    let records: Vec<_> =
        (0..RANGE_SIZE).map(|height| crate::test_utils::record(height, Vec::new())).collect();
    let encoded = encode_range(&records).unwrap();

    // Trusted decoder reads every record identically to full validation.
    let trusted = RangeDecoder::new_trusted(&encoded).unwrap();
    for (index, expected) in records.iter().enumerate() {
        assert_eq!(trusted.record(index).unwrap(), *expected);
    }
    assert_eq!(trusted.record(RANGE_SIZE as usize), Err(CodecError::RangeIndex));
    assert_eq!(trusted.record(usize::MAX), Err(CodecError::RangeIndex));

    // Envelope, truncation, and endpoint checks still run in O(1).
    let truncated = &encoded[..RANGE_ENVELOPE_BYTES + 100];
    assert_eq!(RangeDecoder::new_trusted(truncated).unwrap_err(), CodecError::Truncated);

    let mut bad_version = encoded.clone();
    bad_version[0] = RANGE_FORMAT_VERSION + 1;
    assert_eq!(
        RangeDecoder::new_trusted(&bad_version).unwrap_err(),
        CodecError::Version { kind: "range", version: RANGE_FORMAT_VERSION + 1 }
    );

    let mut bad_start_offset = encoded.clone();
    bad_start_offset[RANGE_ENVELOPE_BYTES..RANGE_ENVELOPE_BYTES + 4]
        .copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(RangeDecoder::new_trusted(&bad_start_offset).unwrap_err(), CodecError::Length);

    let mut bad_end_offset = encoded.clone();
    let last_off = RANGE_ENVELOPE_BYTES + RANGE_SIZE as usize * size_of::<u32>();
    bad_end_offset[last_off..last_off + 4].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(RangeDecoder::new_trusted(&bad_end_offset).unwrap_err(), CodecError::Length);

    // Corrupting an interior offset (500) makes RangeDecoder::new fail, while
    // RangeDecoder::new_trusted opens in O(1), reads unrelated index 0, and rejects index 500.
    let mut bad_mid = encoded.clone();
    let mid_off = RANGE_ENVELOPE_BYTES + 500 * size_of::<u32>();
    bad_mid[mid_off..mid_off + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(RangeDecoder::new(&bad_mid).unwrap_err(), CodecError::Length);
    let trusted_mid = RangeDecoder::new_trusted(&bad_mid).unwrap();
    assert_eq!(trusted_mid.record(0).unwrap(), records[0]);
    assert_eq!(trusted_mid.record(499), Err(CodecError::Length));
    assert_eq!(trusted_mid.record(500), Err(CodecError::Length));
}

fn read_range_offset(bytes: &[u8], slot: usize) -> u32 {
    let pos = RANGE_ENVELOPE_BYTES + slot * size_of::<u32>();
    u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap())
}

fn write_range_offset(bytes: &mut [u8], slot: usize, offset: u32) {
    let pos = RANGE_ENVELOPE_BYTES + slot * size_of::<u32>();
    bytes[pos..pos + 4].copy_from_slice(&offset.to_be_bytes());
}

#[test]
fn range_decoder_trusted_rejects_in_bounds_wrong_and_aliased_offsets() {
    let records: Vec<_> =
        (0..RANGE_SIZE).map(|height| crate::test_utils::record(height, Vec::new())).collect();
    let encoded = encode_range(&records).unwrap();

    // Aliased offsets: point slot 10 directly at record 20's frame.
    let mut aliased = encoded.clone();
    write_range_offset(&mut aliased, 10, read_range_offset(&encoded, 20));
    write_range_offset(&mut aliased, 11, read_range_offset(&encoded, 21));
    assert_eq!(RangeDecoder::new(&aliased).unwrap_err(), CodecError::Length);
    let decoder = RangeDecoder::new_trusted(&aliased).unwrap();
    assert_eq!(decoder.record(10), Err(CodecError::InvalidRange));
    assert_eq!(decoder.record_as::<RecordHeader>(10), Err(CodecError::InvalidRange));
    assert_eq!(decoder.record_as::<RecordTreeMeta>(10), Err(CodecError::InvalidRange));
    assert_eq!(decoder.record_as::<EncodedBlockRecord>(10).unwrap_err(), CodecError::InvalidRange);
    assert_eq!(decoder.record(9), Err(CodecError::TrailingBytes));
    assert_eq!(decoder.record(11), Err(CodecError::Length));
    assert_eq!(decoder.record(0).unwrap(), records[0]);
    assert_eq!(decoder.record(20).unwrap(), records[20]);

    // Descending in-body offsets: swap slots 50 and 51.
    let mut descending = encoded.clone();
    write_range_offset(&mut descending, 50, read_range_offset(&encoded, 51));
    write_range_offset(&mut descending, 51, read_range_offset(&encoded, 50));
    assert_eq!(RangeDecoder::new(&descending).unwrap_err(), CodecError::Length);
    let decoder = RangeDecoder::new_trusted(&descending).unwrap();
    assert_eq!(decoder.record(50), Err(CodecError::Length));
    assert_eq!(decoder.record_as::<RecordHeader>(50), Err(CodecError::Length));
    assert_eq!(decoder.record_as::<RecordTreeMeta>(50), Err(CodecError::Length));
    assert_eq!(decoder.record_as::<EncodedBlockRecord>(50).unwrap_err(), CodecError::Length);
    assert_eq!(decoder.record(0).unwrap(), records[0]);

    // Equal in-body offsets: slot 30 has an empty slice while slot 29 spans two frames.
    let mut equal = encoded.clone();
    write_range_offset(&mut equal, 30, read_range_offset(&encoded, 31));
    let strict = RangeDecoder::new(&equal).unwrap();
    let trusted = RangeDecoder::new_trusted(&equal).unwrap();
    for decoder in [strict, trusted] {
        assert_eq!(decoder.record(30), Err(CodecError::Truncated));
        assert_eq!(decoder.record_as::<RecordHeader>(30), Err(CodecError::Truncated));
        assert_eq!(decoder.record_as::<RecordTreeMeta>(30), Err(CodecError::Truncated));
        assert_eq!(decoder.record_as::<EncodedBlockRecord>(30).unwrap_err(), CodecError::Truncated);
        assert_eq!(decoder.record(29), Err(CodecError::TrailingBytes));
        assert_eq!(decoder.record(31).unwrap(), records[31]);
    }

    // Off-by-one in-body offset: stays in bounds and monotonic, breaks both neighboring frames.
    let mut off_by_one = encoded;
    let shifted_offset = read_range_offset(&off_by_one, 40) + 1;
    write_range_offset(&mut off_by_one, 40, shifted_offset);
    let decoder = RangeDecoder::new_trusted(&off_by_one).unwrap();
    for idx in [39, 40] {
        assert!(decoder.record(idx).is_err());
        assert!(decoder.record_as::<RecordHeader>(idx).is_err());
        assert!(decoder.record_as::<RecordTreeMeta>(idx).is_err());
        assert!(decoder.record_as::<EncodedBlockRecord>(idx).is_err());
    }
    assert_eq!(decoder.record(41).unwrap(), records[41]);
}

#[test]
fn range_decoder_random_offset_corruption_never_panics_or_returns_wrong_record() {
    let records: Vec<_> =
        (0..RANGE_SIZE).map(|height| crate::test_utils::record(height, Vec::new())).collect();
    let encoded = encode_range(&records).unwrap();
    let table_len = (RANGE_SIZE as usize + 1) * size_of::<u32>();
    let body_len = (encoded.len() - RANGE_ENVELOPE_BYTES - table_len) as u32;

    let mut seed = 0x517c_c1b7_2722_0a95u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for _ in 0..1_000 {
        let mut corrupted = encoded.clone();
        let mutations = 1 + (next() % 5) as usize;
        let mut touched = Vec::with_capacity(mutations * 3 + 4);
        for _ in 0..mutations {
            let slot = (next() % (RANGE_SIZE as u64 + 1)) as usize;
            let orig = read_range_offset(&corrupted, slot);
            match next() % 9 {
                0 => write_range_offset(&mut corrupted, slot, (next() as u32) % (body_len + 1)),
                1 => {
                    let other = (next() % (RANGE_SIZE as u64 + 1)) as usize;
                    write_range_offset(&mut corrupted, slot, read_range_offset(&encoded, other));
                }
                2 => write_range_offset(&mut corrupted, slot, orig.wrapping_add(1)),
                3 => write_range_offset(&mut corrupted, slot, orig.wrapping_sub(1)),
                4 => write_range_offset(&mut corrupted, slot, 0),
                5 => write_range_offset(&mut corrupted, slot, body_len),
                6 => write_range_offset(&mut corrupted, slot, body_len.saturating_add(1)),
                7 => write_range_offset(&mut corrupted, slot, u32::MAX),
                _ => {
                    // Alias a full record frame onto another slot.
                    let dst = (next() % u64::from(RANGE_SIZE)) as usize;
                    let src = (next() % u64::from(RANGE_SIZE)) as usize;
                    write_range_offset(&mut corrupted, dst, read_range_offset(&encoded, src));
                    write_range_offset(
                        &mut corrupted,
                        dst + 1,
                        read_range_offset(&encoded, src + 1),
                    );
                    touched.push(dst);
                }
            }
            if slot < RANGE_SIZE as usize {
                touched.push(slot);
            }
            if let Some(prev) = slot.checked_sub(1) {
                touched.push(prev.min(RANGE_SIZE as usize - 1));
            }
        }
        touched.extend([0, RANGE_SIZE as usize - 1, (next() % u64::from(RANGE_SIZE)) as usize]);

        // Independent monotonicity + endpoint check must agree with RangeDecoder::new.
        let endpoints_ok = read_range_offset(&corrupted, 0) == 0
            && read_range_offset(&corrupted, RANGE_SIZE as usize) == body_len;
        let monotonic = (1..=RANGE_SIZE as usize)
            .all(|i| read_range_offset(&corrupted, i - 1) <= read_range_offset(&corrupted, i));
        match RangeDecoder::new(&corrupted) {
            Ok(_) => assert!(endpoints_ok && monotonic),
            Err(err) => {
                assert!(!(endpoints_ok && monotonic));
                assert_eq!(err, CodecError::Length);
            }
        }

        // Trusted open must agree with endpoint check, never panic, and never return a wrong record.
        match RangeDecoder::new_trusted(&corrupted) {
            Err(err) => {
                assert!(!endpoints_ok);
                assert_eq!(err, CodecError::Length);
            }
            Ok(decoder) => {
                assert!(endpoints_ok);
                for &idx in &touched {
                    let expected = &records[idx];
                    if let Ok(actual) = decoder.record(idx) {
                        assert_eq!(actual, *expected);
                    }
                    if let Ok(header) = decoder.record_as::<RecordHeader>(idx) {
                        assert_eq!(header, RecordHeader::from_record(expected));
                    }
                    if let Ok(meta) = decoder.record_as::<RecordTreeMeta>(idx) {
                        assert_eq!(meta, RecordTreeMeta::from_record(expected));
                    }
                    if let Ok(enc) = decoder.record_as::<EncodedBlockRecord>(idx) {
                        assert_eq!(enc.height, expected.height);
                        assert_eq!(enc.hash, expected.hash);
                        assert_eq!(enc.previous_hash, expected.previous_hash);
                        assert_eq!(
                            enc.block.to_bytes().as_ref(),
                            EncodedBlockRecord::from_record(expected).block.to_bytes().as_ref()
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn self_contained_joinsplit_record_round_trips_and_rejects_corrupt_tails() {
    for bytes in [
        include_bytes!("../parser/v7/fixtures/orchard-key-switch.bin").as_slice(),
        include_bytes!("../parser/v7/fixtures/mixed-payment.bin").as_slice(),
    ] {
        let tx = crate::parser::parse_transaction(bytes, transaction::Hash([1; 32]), 1).unwrap();
        let expected_outputs = tx.ironwood_join_split_output_count();
        let record = crate::test_utils::record(100, vec![tx]);
        let encoded = record.encode().unwrap();
        assert_eq!(encoded[0], BLOCK_FORMAT_VERSION);

        let borrowed = EncodedBlockRef::decode(&encoded).unwrap();
        assert_eq!(borrowed.payload, record.to_proto().encode_to_vec().as_slice());
        assert_eq!(
            borrowed.ironwood_payloads.len(),
            expected_outputs * IRONWOOD_OPAQUE_PAYLOAD_BYTES
        );
        assert_eq!(CompactBlockRecord::decode(&encoded).unwrap(), record);

        // Old block versions (1..=4) must fail closed.
        for old_version in 1u8..=4 {
            let mut old = encoded.clone();
            old[0] = old_version;
            assert_eq!(CompactBlockRecord::decode(&old), Err(CodecError::InvalidRecord));
        }

        // Extra or missing payload chunk in the tail must fail closed.
        let mut extra = encoded.clone();
        let count_off = PROTOBUF_ENVELOPE_BYTES - size_of::<u32>();
        extra[count_off..count_off + 4]
            .copy_from_slice(&((expected_outputs + 1) as u32).to_be_bytes());
        extra.extend_from_slice(&[0xee; IRONWOOD_OPAQUE_PAYLOAD_BYTES]);
        assert_eq!(CompactBlockRecord::decode(&extra), Err(CodecError::InvalidRecord));

        let mut short = encoded[..encoded.len() - IRONWOOD_OPAQUE_PAYLOAD_BYTES].to_vec();
        short[count_off..count_off + 4]
            .copy_from_slice(&((expected_outputs - 1) as u32).to_be_bytes());
        assert_eq!(CompactBlockRecord::decode(&short), Err(CodecError::InvalidRecord));

        // Response-only marker or inline opaque payload in stored protobuf must fail closed.
        let mut with_marker = record.to_proto();
        with_marker.ironwood_opaque_payloads_included = true;
        let payload = with_marker.encode_to_vec();
        let mut bad_marker = encoded[..PROTOBUF_ENVELOPE_BYTES - 2 * size_of::<u32>()].to_vec();
        bad_marker.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        bad_marker.extend_from_slice(&(expected_outputs as u32).to_be_bytes());
        bad_marker.extend_from_slice(&payload);
        bad_marker.extend_from_slice(borrowed.ironwood_payloads);
        assert_eq!(CompactBlockRecord::decode(&bad_marker), Err(CodecError::InvalidRecord));

        let mut with_inline = record.to_proto();
        with_inline.vtx[0].ironwood_join_splits[0].outputs[0].opaque_payload =
            vec![0xaa; IRONWOOD_OPAQUE_PAYLOAD_BYTES];
        let payload = with_inline.encode_to_vec();
        let mut bad_inline = encoded[..PROTOBUF_ENVELOPE_BYTES - 2 * size_of::<u32>()].to_vec();
        bad_inline.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        bad_inline.extend_from_slice(&(expected_outputs as u32).to_be_bytes());
        bad_inline.extend_from_slice(&payload);
        bad_inline.extend_from_slice(borrowed.ironwood_payloads);
        assert_eq!(CompactBlockRecord::decode(&bad_inline), Err(CodecError::InvalidRecord));

        // Mixing legacy ironwood_actions with ironwood_join_splits must fail closed.
        let mut mixed = record.to_proto();
        mixed.vtx[0].ironwood_actions.push(Default::default());
        let payload = mixed.encode_to_vec();
        let mut bad_mixed = encoded[..PROTOBUF_ENVELOPE_BYTES - 2 * size_of::<u32>()].to_vec();
        bad_mixed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        bad_mixed.extend_from_slice(&(expected_outputs as u32).to_be_bytes());
        bad_mixed.extend_from_slice(&payload);
        bad_mixed.extend_from_slice(borrowed.ironwood_payloads);
        assert_eq!(CompactBlockRecord::decode(&bad_mixed), Err(CodecError::InvalidRecord));
    }
}

#[test]
fn rejects_empty_malformed_and_mixed_joinsplits_before_writing() {
    let parse = |bytes: &[u8]| {
        crate::parser::parse_transaction(bytes, transaction::Hash([1; 32]), 1).unwrap()
    };
    let payment = parse(include_bytes!("../parser/v7/fixtures/mixed-payment.bin"));
    let switch = parse(include_bytes!("../parser/v7/fixtures/orchard-key-switch.bin"));
    let mut malformed = payment.ironwood_join_splits()[0].clone();
    malformed.outputs.pop();
    for bundle in [
        CompactIronwoodBundle::Legacy(vec![]),
        CompactIronwoodBundle::JoinSplits(vec![]),
        CompactIronwoodBundle::JoinSplits(vec![malformed]),
        CompactIronwoodBundle::JoinSplits(vec![
            payment.ironwood_join_splits()[0].clone(),
            switch.ironwood_join_splits()[0].clone(),
        ]),
    ] {
        let mut tx = payment.clone();
        tx.ironwood = Some(bundle);
        assert_eq!(
            crate::test_utils::record(100, vec![tx]).encode(),
            Err(CodecError::InvalidRecord)
        );
    }
}

#[test]
fn exact_ironwood_payload_byte_boundary_accepts_1183_and_refuses_1184() {
    let make_split = |n: usize| CompactJoinSplit {
        nullifiers: vec![[1; 32]; n],
        outputs: vec![
            CompactIronwoodOutput {
                commitment: [2; 32],
                ephemeral_key: [3; 32],
                ciphertext: [4; 52],
                opaque_payload: IronwoodOpaquePayload::filled(0x5a),
            };
            n
        ],
    };
    let make_block = |fives: usize, twos: usize| {
        let mut splits = vec![make_split(5); fives];
        splits.extend(std::iter::repeat_n(make_split(2), twos));
        let outputs = (fives * 5 + twos * 2) as u32;
        CompactBlockRecord {
            end_tree_sizes: TreeSizes { sapling: 0, orchard: 0, ironwood: outputs },
            ..crate::test_utils::record(
                100,
                vec![CompactTransaction {
                    index: 1,
                    txid: transaction::Hash([7; 32]),
                    fee: 0,
                    orchard_spend_nullifiers: Vec::new(),
                    sapling_spends: Vec::new(),
                    sapling_outputs: Vec::new(),
                    orchard_actions: Vec::new(),
                    ironwood: Some(CompactIronwoodBundle::JoinSplits(splits)),
                }],
            )
        }
    };

    // 235*5 + 4*2 = 1,183 outputs -> 1,999,270 B <= MAX_IRONWOOD_PAYLOAD_BYTES (2,000,000 B).
    let at_limit = make_block(235, 4);
    assert_eq!(at_limit.ironwood_payload_count(), 1_183);
    let encoded = at_limit.encode().unwrap();
    assert_eq!(CompactBlockRecord::decode(&encoded).unwrap(), at_limit);

    // 236*5 + 2*2 = 1,184 outputs -> 2,000,960 B > MAX_IRONWOOD_PAYLOAD_BYTES.
    let over_limit = make_block(236, 2);
    assert_eq!(over_limit.ironwood_payload_count(), 1_184);
    assert_eq!(over_limit.encode(), Err(CodecError::Length));
}
