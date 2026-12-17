// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "tidecoin-node-validation")]
use primitives as p;
#[path = "../../primitives/tests/common/auxpow_cases.rs"]
mod auxpow_cases;
use internals::hex::DisplayHex as _;
use node_parity::{validation, TidecoinNodeHarness};
use serde_json::{json, Value};
use tidecoin::hashes::sha256;

#[test]
fn parent_transaction_fixtures_match_original_node() {
    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    let cases = auxpow_cases::cases();
    let requests: Vec<_> = cases
        .iter()
        .map(|(_, bytes)| json!({"op":"parent_transaction","tx":bytes.to_lower_hex_string()}))
        .collect();
    let results = validation::run(&requests).unwrap();
    let records: Vec<_> = cases.iter().zip(&requests).zip(results).map(|(((name,_),request),node)| {
        assert!(node.get("error").is_none(),"{name}: {node}");
        json!({"name":name,"input_sha256":sha256::Hash::hash(&serde_json::to_vec(request).unwrap()).to_string(),"node":node})
    }).collect();
    let mut sources = serde_json::Map::new();
    for name in
        ["src/primitives/transaction.h", "src/auxpow.h", "src/auxpow.cpp", "src/validation.cpp"]
    {
        sources.insert(
            name.into(),
            json!(sha256::Hash::hash(&std::fs::read(node.node_repo().join(name)).unwrap())
                .to_string()),
        );
    }
    let actual = json!({"node_revision":include_str!("../../node-parity/NODE_REVISION").trim(),"source_sha256":sources,"cases":records});
    if let Some(output) = std::env::var_os("TIDECOIN_CAPTURE_PARENT_FIXTURE") {
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(node.node_repo())
            .args(["diff", "--quiet", "HEAD"])
            .status()
            .unwrap()
            .success());
        std::fs::write(output, serde_json::to_string_pretty(&actual).unwrap() + "\n").unwrap();
    } else {
        let expected: Value =
            serde_json::from_str(include_str!("../../primitives/tests/data/auxpow_parent.json"))
                .unwrap();
        assert_eq!(actual, expected);
    }
}

#[test]
#[cfg(feature = "pow")]
fn signed_parent_values_pass_complete_original_header_proof_check() {
    let Some(_) = TidecoinNodeHarness::optional_from_env() else { return };
    use tidecoin::{block::Header, BlockHeight, Params, TxMerkleNode};
    let mut requests = Vec::new();
    let mut expected = Vec::new();
    for value in [i64::MIN, -1, 0, 2_100_000_000_000_000, 2_100_000_000_000_001, i64::MAX] {
        for witness in [false, true] {
            let h = valid_parent_header(value, witness);
            for edit in 0..7 {
                let mut candidate = h.clone();
                if edit == 1 {
                    candidate.auxpow.as_mut().unwrap().coinbase_tx.outputs[0].value ^= 1;
                }
                if edit == 2 {
                    candidate.auxpow.as_mut().unwrap().coinbase_tx.inputs[0].script_sig =
                        p::ScriptSigBuf::new();
                    let a = candidate.auxpow.as_mut().unwrap();
                    a.parent_block.merkle_root =
                        TxMerkleNode::from_byte_array(a.coinbase_tx.compute_txid().to_byte_array());
                }
                if edit == 3 {
                    let parent = &mut candidate.auxpow.as_mut().unwrap().parent_block;
                    while Params::REGTEST
                        .max_attainable_target
                        .is_met_by(tidecoin::pow::scrypt_pow_hash(parent))
                    {
                        parent.nonce += 1;
                    }
                }
                if edit == 4 {
                    candidate.auxpow.as_mut().unwrap().coinbase_tx.inputs[0].witness =
                        p::Witness::from_slice(&[vec![0x42; 33]]);
                }
                if edit == 5 || edit == 6 {
                    let aux = candidate.auxpow.as_mut().unwrap();
                    if edit == 5 {
                        aux.coinbase_tx.inputs.clear();
                        aux.coinbase_tx.outputs.clear();
                    } else {
                        aux.coinbase_tx.inputs.push(aux.coinbase_tx.inputs[0].clone());
                    }
                    aux.parent_block.merkle_root = TxMerkleNode::from_byte_array(
                        aux.coinbase_tx.compute_txid().to_byte_array(),
                    );
                    while !Params::REGTEST
                        .max_attainable_target
                        .is_met_by(tidecoin::pow::scrypt_pow_hash(&aux.parent_block))
                    {
                        aux.parent_block.nonce += 1;
                    }
                }
                let bytes = encoding::encode_to_vec(&candidate);
                let decoded: Header = encoding::decode_from_slice(&bytes).unwrap();
                assert_eq!(decoded, candidate);
                use tidecoin::pow::AuxPowValidationError as E;
                let expected_error = match edit {
                    1 => Some(E::CoinbaseMerkleRoot),
                    2 => Some(E::MissingChainMerkleRoot),
                    3 => Some(E::ParentProofOfWork),
                    5 => Some(E::CoinbaseNoInputs),
                    _ => None,
                };
                assert_eq!(
                    tidecoin::pow::validate_auxpow_context(
                        &decoded,
                        Params::REGTEST,
                        Some(BlockHeight::from_u32(0))
                    )
                    .err(),
                    expected_error
                );
                requests.push(json!({"op":"proof","network":2,"height":0,"header":bytes.to_lower_hex_string()}));
                expected.push((
                    edit == 0 || edit == 4 || edit == 6,
                    if edit == 3 {
                        "auxpow-parent-pow"
                    } else if edit == 0 || edit == 4 || edit == 6 {
                        ""
                    } else {
                        "auxpow-invalid"
                    },
                ));
            }
        }
    }
    for (node, (valid, reason)) in validation::run(&requests).unwrap().iter().zip(expected) {
        assert_eq!(node["valid"], valid, "{node}");
        assert_eq!(node["reason"], reason, "{node}");
    }
}

#[cfg(feature = "pow")]
fn valid_parent_header(value: i64, witness: bool) -> tidecoin::block::Header {
    use tidecoin::{
        block::{AuxPow, Header, Version},
        BlockHash, BlockTime, Params, TxMerkleNode,
    };
    let mut h = Header {
        version: Version::with_base_version(2, 8).with_auxpow(true),
        prev_blockhash: BlockHash::from_byte_array([0; 32]),
        merkle_root: TxMerkleNode::from_byte_array([0; 32]),
        time: BlockTime::from_u32(1_700_000_000),
        bits: Params::REGTEST.max_attainable_target.to_compact_lossy(),
        nonce: 0,
        auxpow: None,
    };
    let mut aux = AuxPow::minimal_for_header(&h);
    let mut root = h.block_hash().to_byte_array();
    root.reverse();
    let mut script = vec![0xfa, 0xbe, 0x6d, 0x6d];
    script.extend_from_slice(&root);
    script.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    aux.coinbase_tx = auxpow_cases::transaction(&[value], witness);
    aux.coinbase_tx.inputs[0].script_sig = p::ScriptSigBuf::from_bytes(script);
    aux.parent_block.merkle_root =
        TxMerkleNode::from_byte_array(aux.coinbase_tx.compute_txid().to_byte_array());
    let target = Params::REGTEST.max_attainable_target;
    while !target.is_met_by(tidecoin::pow::scrypt_pow_hash(&aux.parent_block)) {
        aux.parent_block.nonce += 1;
    }
    h.auxpow = Some(Box::new(aux));
    h
}
