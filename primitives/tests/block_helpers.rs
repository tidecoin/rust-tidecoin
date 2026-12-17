// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "alloc")]
use tidecoin_primitives as p;
#[path = "common/block_cases.rs"]
mod block_cases;
use encoding::{Decodable as _, Decoder as _, Encodable as _, Encoder as _, ExactSizeEncoder as _};
use hashes::sha256;
use p::block::{
    check_block_sanity, check_block_witness_and_weight, BlockSanityError, Header, Version,
};
use p::transaction::TransactionSanityError;
use serde_json::{json, Value};

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| {
            [char::from(DIGITS[usize::from(b >> 4)]), char::from(DIGITS[usize::from(b & 15)])]
        })
        .collect()
}
fn reversed_hex(mut bytes: [u8; 32]) -> String {
    bytes.reverse();
    hex(&bytes)
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn fixture() -> Value {
    serde_json::from_str(include_str!("data/block_helpers.json")).unwrap()
}
fn row<'a>(f: &'a Value, name: &str, request: &Value) -> &'a Value {
    let row = f["cases"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap();
    assert_eq!(
        hex(&sha256::Hash::hash(&serde_json::to_vec(request).unwrap()).to_byte_array()),
        row["input_sha256"].as_str().unwrap(),
        "input bytes changed: {name}"
    );
    &row["node"]
}
fn reason(result: Result<(), BlockSanityError>) -> &'static str {
    match result {
        Ok(()) => "",
        Err(BlockSanityError::InvalidMerkleRoot) => "bad-txnmrklroot",
        Err(BlockSanityError::MutatedMerkleRoot) => "bad-txns-duplicate",
        Err(BlockSanityError::NoTransactions | BlockSanityError::SizeLimits) => "bad-blk-length",
        Err(BlockSanityError::MissingCoinbase) => "bad-cb-missing",
        Err(BlockSanityError::MultipleCoinbase { .. }) => "bad-cb-multiple",
        Err(BlockSanityError::TooManyLegacySigops { .. }) => "bad-blk-sigops",
        Err(BlockSanityError::Transaction { source, .. }) => match source {
            TransactionSanityError::NoOutputs => "bad-txns-vout-empty",
            TransactionSanityError::CoinbaseScriptSigTooSmall { .. } => "bad-cb-length",
            TransactionSanityError::DuplicateInput(_) => "bad-txns-inputs-duplicate",
            other => panic!("unexpected transaction error: {other:?}"),
        },
        other => panic!("unexpected sanity result: {other:?}"),
    }
}

#[test]
fn block_sizes_merkle_sigops_and_failure_order_match_original_node() {
    let f = fixture();
    for (name, block) in block_cases::block_cases() {
        let bytes = encoding::encode_to_vec(&block);
        let node = row(&f, &name, &json!({"op":"block_inspection","block":hex(&bytes)}));
        assert_eq!(block.base_size() as u64, node["base_size"].as_u64().unwrap(), "{name}");
        assert_eq!(block.total_size() as u64, node["total_size"].as_u64().unwrap(), "{name}");
        assert_eq!(block.weight().to_wu(), node["weight"].as_u64().unwrap(), "{name}");
        let (header, txs) = block.as_parts();
        let root = p::block::compute_merkle_root(txs);
        assert_eq!(root.is_none(), txs.is_empty() || node["mutated"] == true, "{name}");
        if let Some(root) = root {
            assert_eq!(
                reversed_hex(root.to_byte_array()),
                node["root"].as_str().unwrap(),
                "{name}"
            );
        }
        let root_matches = !txs.is_empty()
            && !node["mutated"].as_bool().unwrap()
            && reversed_hex(header.merkle_root.to_byte_array()) == node["root"].as_str().unwrap();
        assert_eq!(block.check_merkle_root(), root_matches, "{name}");
        let sanity = check_block_sanity(&block);
        if let Err(BlockSanityError::TooManyLegacySigops { cost }) = &sanity {
            assert_eq!(*cost as u64, node["legacy_sigops"].as_u64().unwrap() * 4, "{name}");
        }
        assert_eq!(reason(sanity), node["sanity"]["reason"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn witness_nonce_commitment_and_weight_boundaries_match_original_node() {
    let f = fixture();
    for (name, block) in block_cases::block_cases() {
        let node = row(
            &f,
            &name,
            &json!({"op":"block_inspection","block":hex(&encoding::encode_to_vec(&block))}),
        );
        if node["sanity"]["valid"] != true {
            continue;
        }
        let expected = node["witness_active"]["valid"].as_bool().unwrap();
        let (valid, root) = block.check_witness_commitment();
        assert_eq!(valid, expected, "{name}: {}", node["witness_active"]);
        if expected && node["commitment_index"].as_i64().unwrap() >= 0 {
            assert_eq!(
                reversed_hex(root.unwrap().to_byte_array()),
                node["witness_root"].as_str().unwrap(),
                "{name}"
            );
        }
        let expected_result = if !expected {
            Err(BlockSanityError::InvalidWitnessCommitment)
        } else if node["weight"].as_u64().unwrap() > node["max_weight"].as_u64().unwrap() {
            Err(BlockSanityError::WeightLimit)
        } else {
            Ok(root)
        };
        assert_eq!(check_block_witness_and_weight(&block), expected_result, "{name}");
        assert_eq!(block.clone().validate().is_ok(), expected_result.is_ok(), "{name}");
    }
}

#[test]
fn header_encoding_length_hash_and_chunk_boundaries_match_original_node() {
    let f = fixture();
    for (name, bytes) in block_cases::header_cases() {
        let node = row(&f, &name, &json!({"op":"header_inspection","header":hex(&bytes)}));
        if name.starts_with("parent-no-outputs-") {
            assert_eq!(node["auxpow_structure"], true, "{name}");
        }
        let header: Header =
            encoding::decode_from_slice(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let expected = unhex(node["canonical"].as_str().unwrap());
        assert_eq!(encoding::encode_to_vec(&header), expected, "{name}");
        assert_eq!(header.serialized_len() as u64, node["size"].as_u64().unwrap(), "{name}");
        assert_eq!(
            header.pure_header_bytes().as_slice(),
            unhex(node["pure"].as_str().unwrap()),
            "{name}"
        );
        assert_eq!(
            reversed_hex(header.block_hash().to_byte_array()),
            node["hash"].as_str().unwrap(),
            "{name}"
        );
        let mut encoder = header.encoder();
        let mut offset = 0;
        loop {
            assert_eq!(encoder.len(), expected.len() - offset, "{name} offset {offset}");
            let chunk = encoder.current_chunk();
            assert_eq!(chunk, &expected[offset..offset + chunk.len()]);
            offset += chunk.len();
            if !encoder.advance() {
                break;
            }
        }
        assert_eq!(offset, expected.len());
        assert_eq!(encoder.len(), 0);
        assert!(!encoder.advance());
        for chunk_size in [1, 2, 3, 7, 31, 32, 79, 80, 81, 253] {
            let mut decoder = Header::decoder();
            for chunk in bytes.chunks(chunk_size) {
                let mut data = chunk;
                let _ = decoder.push_bytes(&mut data).unwrap();
                assert!(data.is_empty());
            }
            assert_eq!(decoder.end().unwrap(), header, "{name} chunks {chunk_size}");
        }
    }
}

#[test]
fn version_masks_flags_and_boundaries_match_original_node() {
    let f = fixture();
    assert_eq!(Version::VERSION_AUXPOW_TOP_MASK, 0x7000_0000);
    for raw in block_cases::versions() {
        let node = row(&f, &format!("version-{raw}"), &json!({"op":"block_version","version":raw}));
        let version = Version::from_consensus(raw);
        assert_eq!(i64::from(version.base_version()), node["base"].as_i64().unwrap());
        assert_eq!(i64::from(version.chain_id()), node["chain"].as_i64().unwrap());
        assert_eq!(version.is_auxpow(), node["auxpow"].as_bool().unwrap());
        assert_eq!(version.is_legacy(), node["legacy"].as_bool().unwrap());
        assert_eq!(Version::is_valid_base_version(raw), node["valid_base"].as_bool().unwrap());
        assert_eq!(
            i64::from(version.with_auxpow(true).to_consensus()),
            node["enabled"].as_i64().unwrap()
        );
        assert_eq!(
            i64::from(version.with_auxpow(false).to_consensus()),
            node["disabled"].as_i64().unwrap()
        );
    }
    // The Rust constructor is an unchecked bit combiner, unlike the node setter
    // which asserts its base-version precondition. Overlapping bits remain set.
    assert_eq!(Version::with_base_version(0x2001_0002, 1).to_consensus(), 0x2001_0002);
    assert_eq!(Version::with_base_version(2, 20).to_consensus(), 0x0014_0002);
}

#[test]
fn original_minimal_auxpow_and_parent_transaction_context() {
    let f = fixture();
    let mut h = block_cases::header();
    h.version = Version::with_base_version(2, 20).with_auxpow(true);
    let node = row(
        &f,
        "minimal-original",
        &json!({"op":"minimal_auxpow", "header":hex(&h.pure_header_bytes())}),
    );
    h.auxpow = Some(Box::new(p::block::AuxPow::minimal_for_header(&h)));
    assert_eq!(encoding::encode_to_vec(&h), unhex(node["canonical"].as_str().unwrap()));
    // The original helper is serialization scaffolding: its script lacks the
    // merged-mining marker required by CAuxPow::check.
    assert_eq!(node["auxpow_structure"], false);
    let decoded: Header = encoding::decode_from_slice(&encoding::encode_to_vec(&h)).unwrap();
    assert_eq!(decoded, h);
    let parent = &decoded.auxpow.as_ref().unwrap().coinbase_tx;
    assert!(parent.outputs.is_empty());
    assert!(
        encoding::decode_from_slice::<p::Transaction>(&encoding::encode_to_vec(parent)).is_err()
    );
}
