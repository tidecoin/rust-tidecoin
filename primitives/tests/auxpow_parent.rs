// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "alloc")]
use tidecoin_primitives as p;
#[path = "common/auxpow_cases.rs"]
mod auxpow_cases;
use encoding::{Decodable as _, Decoder as _, Encodable as _, Encoder as _, ExactSizeEncoder as _};
use p::transaction::{AuxPowTransaction, AuxPowTxOut};
use serde_json::{json, Value};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn hash_hex(mut bytes: [u8; 32]) -> String {
    bytes.reverse();
    hex(&bytes)
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn fixture() -> Value {
    serde_json::from_str(include_str!("data/auxpow_parent.json")).unwrap()
}

#[test]
fn parent_wire_values_hashes_and_sizes_match_original_node() {
    let fixture = fixture();
    for (name, bytes) in auxpow_cases::cases() {
        let row = fixture["cases"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap();
        let request = json!({"op":"parent_transaction","tx":hex(&bytes)});
        assert_eq!(
            hex(&hashes::sha256::Hash::hash(&serde_json::to_vec(&request).unwrap()).to_byte_array()),
            row["input_sha256"],
            "{name}"
        );
        let node = &row["node"];
        let rust = encoding::decode_from_slice::<AuxPowTransaction>(&bytes);
        assert_eq!(rust.is_ok(), node["decoded"] == true, "{name}: {node}");
        if let Ok(tx) = rust {
            assert_eq!(
                tx.outputs.iter().map(|out| out.value).collect::<Vec<_>>(),
                node["values"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_i64().unwrap())
                    .collect::<Vec<_>>(),
                "{name}"
            );
            assert_eq!(
                encoding::encode_to_vec(&tx),
                unhex(node["canonical"].as_str().unwrap()),
                "{name}"
            );
            assert_eq!(hash_hex(tx.compute_txid().to_byte_array()), node["txid"], "{name}");
            assert_eq!(hash_hex(tx.compute_wtxid().to_byte_array()), node["wtxid"], "{name}");
            assert_eq!(tx.base_size() as u64, node["base_size"].as_u64().unwrap(), "{name}");
            assert_eq!(tx.total_size() as u64, node["total_size"].as_u64().unwrap(), "{name}");
            let mut stripped = tx.clone();
            for input in &mut stripped.inputs {
                input.witness.clear();
            }
            assert_eq!(
                encoding::encode_to_vec(&stripped),
                unhex(node["stripped"].as_str().unwrap()),
                "{name}"
            );
        }
    }
}

#[test]
fn parent_decoder_chunks_and_encoder_remaining_lengths() {
    let fixture = fixture();
    for (name, bytes) in auxpow_cases::cases() {
        let row = fixture["cases"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap();
        for size in [1, 2, 3, 7, 31, 32, 63, 64, 253] {
            let mut decoder = AuxPowTransaction::decoder();
            let mut failed = false;
            for chunk in bytes.chunks(size) {
                let mut view = chunk;
                if decoder.push_bytes(&mut view).is_err() || !view.is_empty() {
                    failed = true;
                    break;
                }
            }
            let result = if failed { None } else { decoder.end().ok() };
            assert_eq!(result.is_some(), row["node"]["decoded"] == true, "{name} size {size}");
            if let Some(tx) = result {
                let expected = unhex(row["node"]["canonical"].as_str().unwrap());
                let mut encoder = tx.encoder();
                let mut result = Vec::new();
                loop {
                    assert_eq!(encoder.len(), expected.len() - result.len(), "{name}");
                    result.extend_from_slice(encoder.current_chunk());
                    if !encoder.advance() {
                        break;
                    }
                }
                assert_eq!(result, expected, "{name}");
                assert_eq!(encoder.len(), 0);
                assert!(!encoder.advance());
                assert!(encoder.current_chunk().is_empty());
            }
        }
    }
}

#[test]
fn ordinary_amount_and_sanity_rules_remain_enforced() {
    for value in [i64::MIN, -1, 0, 1, 2_100_000_000_000_000, 2_100_000_000_000_001, i64::MAX] {
        let tx = auxpow_cases::transaction(&[value], false);
        let bytes = encoding::encode_to_vec(&tx);
        assert!(encoding::decode_from_slice::<AuxPowTransaction>(&bytes).is_ok());
        assert_eq!(
            encoding::decode_from_slice::<p::Transaction>(&bytes).is_ok(),
            (0..=2_100_000_000_000_000).contains(&value)
        );
        let output = AuxPowTxOut { value, script_pubkey: p::ScriptPubKeyBuf::new() };
        let raw = encoding::encode_to_vec(&output);
        assert_eq!(&raw[..8], value.to_le_bytes());
        assert_eq!(encoding::decode_from_slice::<AuxPowTxOut>(&raw).unwrap(), output);
    }
    for mut tx in [
        auxpow_cases::transaction(&[], false),
        auxpow_cases::transaction(&[2_100_000_000_000_000; 2], true),
    ] {
        let raw = encoding::encode_to_vec(&tx);
        assert!(encoding::decode_from_slice::<AuxPowTransaction>(&raw).is_ok());
        assert!(encoding::decode_from_slice::<p::Transaction>(&raw).is_err());
        tx.outputs = vec![AuxPowTxOut { value: 0, script_pubkey: p::ScriptPubKeyBuf::new() }];
        tx.inputs[0].script_sig = p::ScriptSigBuf::from_bytes(vec![0x51; 107]);
        let raw = encoding::encode_to_vec(&tx);
        assert!(encoding::decode_from_slice::<AuxPowTransaction>(&raw).is_ok());
        assert!(encoding::decode_from_slice::<p::Transaction>(&raw).is_err());
    }
}

#[test]
fn parent_transaction_partial_order_agrees_with_total_order() {
    // Rust collection ordering is a type contract, not a node consensus rule.
    let base = auxpow_cases::transaction(&[-1], false);
    let mut variants = vec![base.clone()];
    let mut value = base.clone();
    value.outputs[0].value = i64::MIN;
    variants.push(value);
    let mut version = base.clone();
    version.version = p::transaction::Version::ONE;
    variants.push(version);
    let mut lock_time = base.clone();
    lock_time.lock_time = p::absolute::LockTime::ZERO;
    variants.push(lock_time);
    let mut input = base;
    input.inputs[0].witness = p::Witness::from_slice(&[vec![1]]);
    variants.push(input);
    for lhs in &variants {
        for rhs in &variants {
            assert_eq!(lhs.partial_cmp(rhs), Some(lhs.cmp(rhs)));
            assert_eq!(lhs == rhs, lhs.cmp(rhs).is_eq());
            assert_eq!(lhs.cmp(rhs), rhs.cmp(lhs).reverse());
        }
    }
}
