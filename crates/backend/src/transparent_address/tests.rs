use super::{
    ua::{encode_bech32m_bytes, f4jumble, f4jumble_inv},
    *,
};

fn push_compact_size(out: &mut Vec<u8>, value: u32) {
    match value {
        0..=252 => out.push(value as u8),
        253..=0xffff => {
            out.push(253);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        _ => {
            out.push(254);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn encode_ua_with_items(hrp: &str, items: &[(u32, &[u8])]) -> String {
    let mut raw = Vec::new();
    for &(typecode, value) in items {
        push_compact_size(&mut raw, typecode);
        push_compact_size(&mut raw, value.len() as u32);
        raw.extend_from_slice(value);
    }
    let mut pad = [0u8; 16];
    pad[..hrp.len()].copy_from_slice(hrp.as_bytes());
    raw.extend_from_slice(&pad);
    f4jumble(&mut raw);
    encode_bech32m_bytes(hrp, &raw)
}

#[test]
fn f4jumble_matches_upstream_zcash_test_vector() {
    // First 48-byte vector from zcash-test-vectors/zcash_test_vectors/f4jumble.py.
    let normal: [u8; 48] = [
        0x5d, 0x7a, 0x8f, 0x73, 0x9a, 0x2d, 0x9e, 0x94, 0x5b, 0x0c, 0xe1, 0x52, 0xa8, 0x04, 0x9e,
        0x29, 0x4c, 0x4d, 0x6e, 0x66, 0xb1, 0x64, 0x93, 0x9d, 0xaf, 0xfa, 0x2e, 0xf6, 0xee, 0x69,
        0x21, 0x48, 0x1c, 0xdd, 0x86, 0xb3, 0xcc, 0x43, 0x18, 0xd9, 0x61, 0x4f, 0xc8, 0x20, 0x90,
        0x5d, 0x04, 0x2b,
    ];
    let expected_jumbled: [u8; 48] = [
        0x03, 0x04, 0xd0, 0x29, 0x14, 0x1b, 0x99, 0x5d, 0xa5, 0x38, 0x7c, 0x12, 0x59, 0x70, 0x67,
        0x35, 0x04, 0xd6, 0xc7, 0x64, 0xd9, 0x1e, 0xa6, 0xc0, 0x82, 0x12, 0x37, 0x70, 0xc7, 0x13,
        0x9c, 0xcd, 0x88, 0xee, 0x27, 0x36, 0x8c, 0xd0, 0xc0, 0x92, 0x1a, 0x04, 0x44, 0xc8, 0xe5,
        0x85, 0x8d, 0x22,
    ];
    let mut buf = normal;
    f4jumble(&mut buf);
    assert_eq!(buf, expected_jumbled);
    f4jumble_inv(&mut buf);
    assert_eq!(buf, normal);
}

#[test]
fn parses_legacy_and_canonical_tu_pq_addresses_across_networks() {
    let legacy = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs";
    let parsed = TransparentAddress::parse(legacy, &Network::Mainnet).unwrap();
    assert!(!parsed.is_pq());
    assert_eq!(parsed.pq_lock(), None);
    assert_eq!(parsed.to_string(), legacy);

    // Commitment `0x20..=0x3f` from pqt-ua-5.
    let commitment: [u8; 32] = std::array::from_fn(|i| 0x20 + i as u8);
    let lock = PqLock::new(0, 1, commitment).unwrap();
    let testnet = Network::new_default_testnet();
    let regtest = Network::new_regtest(Default::default());

    let main = TransparentAddress::pq(&Network::Mainnet, lock);
    let test = TransparentAddress::pq(&testnet, lock);
    let reg = TransparentAddress::pq(&regtest, lock);

    let main_str = main.to_string();
    let test_str = test.to_string();
    let reg_str = reg.to_string();

    // ZIP 316 R2 lengths (common#812 33-byte receiver): 51 bytes -> 82 Bech32m data chars + 6
    // checksum + HRP + '1'.
    assert!(main_str.starts_with("tu1"));
    assert_eq!(main_str.len(), 91);
    assert!(test_str.starts_with("tutest1"));
    assert_eq!(test_str.len(), 95);
    assert!(reg_str.starts_with("turegtest1"));
    assert_eq!(reg_str.len(), 98);

    // Matches Zakura's canonical `PqAddress` encoding across all networks.
    let zakura_lock =
        transparent::PqLock { parameters: transparent::PqParameters::Bonsai, commitment };
    assert_eq!(
        main_str,
        transparent::PqAddress::new(Network::Mainnet.kind(), zakura_lock).to_string()
    );
    assert_eq!(test_str, transparent::PqAddress::new(testnet.kind(), zakura_lock).to_string());
    assert_eq!(reg_str, transparent::PqAddress::new(regtest.kind(), zakura_lock).to_string());

    assert_eq!(TransparentAddress::parse(&main_str, &Network::Mainnet).unwrap(), main);
    assert_eq!(TransparentAddress::parse(&test_str, &testnet).unwrap(), test);
    assert_eq!(TransparentAddress::parse(&reg_str, &regtest).unwrap(), reg);
    assert_eq!(main.pq_lock(), Some(lock));

    // Uppercase normalizes to the same decoded value and canonical lowercase Display.
    let upper =
        TransparentAddress::parse(&main_str.to_ascii_uppercase(), &Network::Mainnet).unwrap();
    assert_eq!(upper, main);
    assert_eq!(upper.to_string(), main_str);

    // Mixed case is rejected per BIP 350.
    let mut mixed = main_str.clone().into_bytes();
    mixed[0] = b'T';
    assert_eq!(
        TransparentAddress::parse(&String::from_utf8(mixed).unwrap(), &Network::Mainnet),
        Err(ParseTransparentAddressError::Invalid)
    );

    // Wrong network HRP is rejected with WrongNetwork (no regtest/testnet aliasing).
    assert_eq!(
        TransparentAddress::parse(&test_str, &Network::Mainnet),
        Err(ParseTransparentAddressError::WrongNetwork { hrp: "tutest".into() })
    );
    assert_eq!(
        TransparentAddress::parse(&test_str, &regtest),
        Err(ParseTransparentAddressError::WrongNetwork { hrp: "tutest".into() })
    );
    assert_eq!(
        TransparentAddress::parse(&reg_str, &testnet),
        Err(ParseTransparentAddressError::WrongNetwork { hrp: "turegtest".into() })
    );
}

#[test]
fn accepts_valid_expiry_and_should_understand_metadata_with_canonical_reply() {
    let commitment: [u8; 32] = std::array::from_fn(|i| 0x20 + i as u8);
    let lock = PqLock::new(0, 1, commitment).unwrap();
    let canonical = TransparentAddress::pq(&Network::Mainnet, lock);

    let mut receiver = [0u8; 33];
    receiver[0] = PQ_SCHEME_BONSAI;
    receiver[1..].copy_from_slice(&commitment);

    // PQ receiver + SHOULD-understand (0xC1) + ExpiryHeight (0xE0) + ExpiryTime (0xE1).
    let with_metadata = encode_ua_with_items(
        "tu",
        &[
            (0x04, &receiver),
            (0xC1, &[0xde, 0xad]),
            (0xE0, &500_000u32.to_le_bytes()),
            (0xE1, &1_700_000_000u64.to_le_bytes()),
        ],
    );
    assert_ne!(with_metadata, canonical.to_string());

    let parsed = TransparentAddress::parse(&with_metadata, &Network::Mainnet).unwrap();
    // Deduplicates to the exact same value as the bare form and replies with the canonical string.
    assert_eq!(parsed, canonical);
    assert_eq!(parsed.to_string(), canonical.to_string());
}

#[test]
fn enforces_pqt_ua_5_rejection_matrix() {
    let commitment: [u8; 32] = std::array::from_fn(|i| 0x20 + i as u8);
    let mut receiver = [0u8; 33];
    receiver[0] = PQ_SCHEME_BONSAI;
    receiver[1..].copy_from_slice(&commitment);
    let mut unknown_scheme_receiver = receiver;
    unknown_scheme_receiver[0] = 2;
    let p2pkh = [0x11u8; 20];

    let invalid_cases: &[(&str, String)] = &[
        // PQ plus P2PKH (two data items: D1 rejects).
        ("pq_plus_p2pkh", encode_ua_with_items("tu", &[(0x00, &p2pkh), (0x04, &receiver)])),
        // PQ plus unknown receiver (catches code counting only recognized receivers).
        (
            "pq_plus_unknown_receiver",
            encode_ua_with_items("tu", &[(0x04, &receiver), (0xFFFA, &[1, 2, 3, 4])]),
        ),
        // Two PQ receivers (duplicate typecode).
        ("two_pq_receivers", encode_ua_with_items("tu", &[(0x04, &receiver), (0x04, &receiver)])),
        // Unsorted items (metadata before data).
        (
            "unsorted_items",
            encode_ua_with_items("tu", &[(0xE0, &10u32.to_le_bytes()), (0x04, &receiver)]),
        ),
        // Pre-common#812 32-byte receiver (missing scheme byte).
        ("legacy_32_byte_pq_receiver", encode_ua_with_items("tu", &[(0x04, &commitment)])),
        // Unknown PQ scheme byte.
        ("unknown_pq_scheme", encode_ua_with_items("tu", &[(0x04, &unknown_scheme_receiver)])),
        // `zu` with a PQ receiver.
        ("zu_with_pq", encode_ua_with_items("zu", &[(0x04, &receiver)])),
        // Revision 0 `u` with a PQ receiver.
        ("r0_u_with_pq", encode_ua_with_items("u", &[(0x04, &receiver)])),
        // Metadata only (no data item).
        (
            "metadata_only",
            encode_ua_with_items("tu", &[(0xC1, &[0u8; 20]), (0xE0, &1u32.to_le_bytes())]),
        ),
        // Malformed ExpiryHeight (3 bytes instead of 4).
        (
            "malformed_expiry_height",
            encode_ua_with_items("tu", &[(0x04, &receiver), (0xE0, &[1, 2, 3])]),
        ),
        // Malformed ExpiryTime (4 bytes instead of 8).
        (
            "malformed_expiry_time",
            encode_ua_with_items("tu", &[(0x04, &receiver), (0xE1, &[1, 2, 3, 4])]),
        ),
        // Unknown MUST-understand metadata item (0xE2..=0xFC).
        (
            "unknown_must_understand",
            encode_ua_with_items("tu", &[(0x04, &receiver), (0xE2, &[0x01])]),
        ),
        // Retired standalone `tpq1...` string.
        (
            "retired_tpq",
            "tpq1qpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqcu3qd".to_owned(),
        ),
        // String exceeding the 256-character DoS cap (valid UA with large SHOULD-understand item).
        (
            "over_256_char_cap",
            encode_ua_with_items("tu", &[(0x04, &receiver), (0xC1, &[0xaa; 130])]),
        ),
    ];

    for (name, encoded) in invalid_cases {
        assert_eq!(
            TransparentAddress::parse(encoded, &Network::Mainnet),
            Err(ParseTransparentAddressError::Invalid),
            "expected Invalid for case {name} (len={})",
            encoded.len()
        );
    }

    // Verify the over-cap test really exceeds 256 characters.
    assert!(invalid_cases.last().unwrap().1.len() > 256);

    // Corrupted Bech32m checksum is rejected.
    let mut bad_chk = encode_ua_with_items("tu", &[(0x04, &receiver)]).into_bytes();
    *bad_chk.last_mut().unwrap() = if *bad_chk.last().unwrap() == b'q' { b'p' } else { b'q' };
    assert_eq!(
        TransparentAddress::parse(&String::from_utf8(bad_chk).unwrap(), &Network::Mainnet),
        Err(ParseTransparentAddressError::Invalid)
    );

    // Wrong 16-byte HRP padding is rejected.
    let mut bad_pad_raw = vec![0x04, 33];
    bad_pad_raw.extend_from_slice(&receiver);
    bad_pad_raw.extend_from_slice(&[0u8; 16]); // missing "tu" prefix in padding
    f4jumble(&mut bad_pad_raw);
    let bad_pad = encode_bech32m_bytes("tu", &bad_pad_raw);
    assert_eq!(
        TransparentAddress::parse(&bad_pad, &Network::Mainnet),
        Err(ParseTransparentAddressError::Invalid)
    );
}
