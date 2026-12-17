// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "alloc")]
use tidecoin_primitives as p;
#[path = "common/transaction_cases.rs"]
mod transaction_cases;
use encoding::{Decodable as _, Decoder as _, Encodable as _};
use p::transaction::{check_transaction_sanity, WitnessesEncoder};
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
fn hash_hex(mut bytes: [u8; 32]) -> String {
    bytes.reverse();
    hex(&bytes)
}
fn fixture() -> Value {
    serde_json::from_str(include_str!("data/transaction_helpers.json")).unwrap()
}
fn row<'a>(fixture: &'a Value, name: &str, tx: &p::Transaction) -> &'a Value {
    let row = fixture["cases"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap();
    let request = json!({"op":"transaction_inspection", "tx":hex(&encoding::encode_to_vec(tx))});
    assert_eq!(
        hex(&hashes::sha256::Hash::hash(&serde_json::to_vec(&request).unwrap()).to_byte_array()),
        row["input_sha256"],
        "{name}"
    );
    &row["node"]
}
fn collect_exact(mut encoder: impl encoding::ExactSizeEncoder, expected_len: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        assert_eq!(encoder.len(), expected_len - bytes.len());
        bytes.extend_from_slice(encoder.current_chunk());
        if !encoder.advance() {
            break;
        }
    }
    assert_eq!(bytes.len(), expected_len);
    assert_eq!(encoder.len(), 0);
    assert!(encoder.current_chunk().is_empty());
    assert!(!encoder.advance());
    bytes
}

#[test]
fn transaction_sizes_weights_sanity_and_hashes_match_original_node() {
    let fixture = fixture();
    let mut remainders = std::collections::BTreeSet::new();
    for (name, tx) in transaction_cases::cases() {
        let node = row(&fixture, &name, &tx);
        assert_eq!(tx.base_size() as u64, node["base_size"].as_u64().unwrap(), "{name}");
        assert_eq!(tx.total_size() as u64, node["total_size"].as_u64().unwrap(), "{name}");
        assert_eq!(tx.weight().to_wu(), node["weight"].as_u64().unwrap(), "{name}");
        assert_eq!(tx.vsize() as u64, node["vsize"].as_u64().unwrap(), "{name}");
        remainders.insert(node["weight"].as_u64().unwrap() % 4);
        assert_eq!(hash_hex(tx.compute_txid().to_byte_array()), node["txid"], "{name}");
        assert_eq!(hash_hex(tx.compute_wtxid().to_byte_array()), node["wtxid"], "{name}");
        assert_eq!(
            transaction_cases::reason(check_transaction_sanity(&tx)),
            node["reason"],
            "{name}"
        );
        for (input, expected) in tx.inputs.iter().zip(node["inputs"].as_array().unwrap()) {
            let base = expected["base_size"].as_u64().unwrap() as usize;
            let witness = expected["witness_size"].as_u64().unwrap() as usize;
            assert_eq!(input.base_size(), base, "{name}");
            // TxIn::total_size includes an empty witness's count byte even
            // when the transaction itself uses non-witness serialization.
            assert_eq!(input.total_size(), base + witness, "{name}");
            assert_eq!(collect_exact(input.encoder(), base), encoding::encode_to_vec(input));
            assert_eq!(
                collect_exact(input.witness.encoder(), witness),
                encoding::encode_to_vec(&input.witness)
            );
        }
        for (output, expected) in tx.outputs.iter().zip(node["outputs"].as_array().unwrap()) {
            let size = expected.as_u64().unwrap() as usize;
            assert_eq!(output.size(), size, "{name}");
            assert_eq!(collect_exact(output.encoder(), size), encoding::encode_to_vec(output));
        }
        let bytes = collect_exact(tx.encoder(), node["total_size"].as_u64().unwrap() as usize);
        assert_eq!(bytes, encoding::encode_to_vec(&tx), "{name}");
    }
    assert_eq!(remainders.len(), 4, "exercise every virtual-size rounding remainder");
}

#[test]
fn transaction_decoder_chunks_match_node_sanity_and_witness_encoder_lengths() {
    let fixture = fixture();
    assert!(collect_exact(WitnessesEncoder::new(&[]), 0).is_empty());
    for (name, tx) in transaction_cases::cases() {
        let node = row(&fixture, &name, &tx);
        let witness_size = node["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["witness_size"].as_u64().unwrap() as usize)
            .sum();
        let expected: Vec<_> =
            tx.inputs.iter().flat_map(|i| encoding::encode_to_vec(&i.witness)).collect();
        assert_eq!(
            collect_exact(WitnessesEncoder::new(&tx.inputs), witness_size),
            expected,
            "{name}"
        );
        let bytes = encoding::encode_to_vec(&tx);
        let valid = node["valid"].as_bool().unwrap();
        let decoded = encoding::decode_from_slice::<p::Transaction>(&bytes);
        assert_eq!(decoded.is_ok(), valid, "{name}");
        if let Ok(ref decoded) = decoded {
            assert_eq!(decoded, &tx, "{name}");
        }
        let sizes: &[usize] = if bytes.len() < 1000 {
            &[1, 2, 3, 7, 31, 32, 63, 64, 253]
        } else {
            &[251, 4093, 65_536]
        };
        for &size in sizes {
            let mut decoder = p::Transaction::decoder();
            let mut failed = false;
            for chunk in bytes.chunks(size) {
                let mut remaining = chunk;
                while !remaining.is_empty() {
                    let before = remaining.len();
                    match decoder.push_bytes(&mut remaining) {
                        Err(_) => {
                            failed = true;
                            break;
                        }
                        Ok(false) => {
                            assert!(remaining.is_empty(), "{name}: early completion");
                            break;
                        }
                        Ok(true) => assert!(remaining.len() < before, "{name}: no progress"),
                    }
                }
                if failed {
                    break;
                }
            }
            let result = if failed { None } else { decoder.end().ok() };
            assert_eq!(result.is_some(), valid, "{name}, chunk {size}");
            if let Some(decoded) = result {
                assert_eq!(decoded, tx, "{name}, chunk {size}");
            }
        }
    }
}

#[test]
#[cfg(feature = "std")]
fn transaction_reader_apis_preserve_bytes_across_allocation_batches() {
    use std::io::Read as _;
    let fixture = fixture();
    for (name, tx) in transaction_cases::cases() {
        let valid = row(&fixture, &name, &tx)["valid"].as_bool().unwrap();
        let mut bytes = encoding::encode_to_vec(&tx);
        let tx_len = bytes.len();
        let suffix = [0xa5, 0x5a, 0x13];
        bytes.extend_from_slice(&suffix);
        let mut buffer = std::io::BufReader::with_capacity(251, std::io::Cursor::new(&bytes));
        let buffered = encoding::decode_from_read::<p::Transaction, _>(&mut buffer);
        assert_eq!(buffered.is_ok(), valid, "{name}: buffered {:?}", buffered.as_ref().err());
        if let Ok(ref decoded) = buffered {
            assert_eq!(decoded, &tx);
            let mut rest = Vec::new();
            buffer.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, suffix);
        }
        let mut reader = std::io::Cursor::new(&bytes);
        let unbuffered = encoding::decode_from_read_unbuffered::<p::Transaction, _>(&mut reader);
        assert_eq!(unbuffered.is_ok(), valid, "{name}: unbuffered {:?}", unbuffered.as_ref().err());
        if let Ok(ref decoded) = unbuffered {
            assert_eq!(decoded, &tx);
            assert_eq!(reader.position() as usize, tx_len);
        }
        let mut reader = std::io::Cursor::new(&bytes);
        let custom =
            encoding::decode_from_read_unbuffered_with::<p::Transaction, _, 251>(&mut reader);
        assert_eq!(custom.is_ok(), valid, "{name}: custom {:?}", custom.as_ref().err());
        if let Ok(ref decoded) = custom {
            assert_eq!(decoded, &tx);
            assert_eq!(reader.position() as usize, tx_len);
        }
    }
}
