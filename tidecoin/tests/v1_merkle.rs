// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "tidecoin-node-validation")]
//! Compare original final-release merkle functions, including their empty-input
//! behavior. Root calculation alone does not establish block validity.

use internals::hex::DisplayHex as _;
use node_parity::{validation, TidecoinNodeHarness};
use serde_json::json;
use tidecoin::block::{
    check_block_sanity, compute_merkle_root, compute_witness_root, BlockSanityError, Header,
    Version,
};
use tidecoin::script::{ScriptPubKeyBuf, ScriptSigBuf};
use tidecoin::{
    absolute, transaction, Amount, Block, BlockHash, BlockTime, CompactTarget, OutPoint, Sequence,
    Transaction, TxIn, TxMerkleNode, TxOut, Txid, Witness,
};

fn tx(index: u32) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        inputs: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([1; 32]), vout: index },
            script_sig: ScriptSigBuf::from_bytes(vec![0x51]),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[index.to_le_bytes()]),
        }],
        outputs: vec![TxOut { amount: Amount::ONE_SAT, script_pubkey: ScriptPubKeyBuf::new() }],
    }
}

fn block(txs: Vec<Transaction>) -> Block {
    Block::new_unchecked(
        Header {
            version: Version::TWO,
            prev_blockhash: BlockHash::from_byte_array([0; 32]),
            merkle_root: TxMerkleNode::from_byte_array([0; 32]),
            time: BlockTime::from_u32(0),
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
            auxpow: None,
        },
        txs,
    )
}

#[test]
fn final_node_merkle_roots_and_mutation_flags() {
    let Some(_) = TidecoinNodeHarness::optional_from_env() else { return };
    let mut cases: Vec<_> = [0, 1, 2, 3, 7, 8, 9, 252, 253]
        .into_iter()
        .map(|count| (0..count).map(tx).collect::<Vec<_>>())
        .collect();
    // Duplicate siblings and an entire repeated subtree: mutation can occur at
    // different levels. Odd-width padding itself must not count as mutation.
    cases.push(vec![tx(0), tx(1), tx(2), tx(2)]);
    cases.push(vec![tx(0), tx(1), tx(2), tx(3), tx(4), tx(5), tx(4), tx(5)]);
    // Same txid, different witness: the two trees have different mutation flags.
    let mut changed = tx(2);
    changed.inputs[0].witness = Witness::from_slice(&[vec![0x42]]);
    cases.push(vec![tx(0), tx(1), tx(2), changed]);
    // The first transaction's witness is excluded from the witness tree.
    let mut first_witness = vec![tx(0), tx(1), tx(2)];
    first_witness[0].inputs[0].witness = Witness::from_slice(&[vec![0x77; 32]]);
    cases.push(first_witness);

    let requests: Vec<_> = cases
        .iter()
        .map(|txs| {
            json!({"op":"merkle_roots", "block":encoding::encode_to_vec(&block(txs.clone())).to_lower_hex_string()})
        })
        .collect();
    let results = validation::run(&requests).expect("final node merkle roots");
    for (i, (txs, result)) in cases.iter().zip(&results).enumerate() {
        let tx_mutated = result["tx_mutated"].as_bool().expect("transaction mutation flag");
        let witness_mutated = result["witness_mutated"].as_bool().expect("witness mutation flag");
        assert_eq!(tx_mutated, [9, 10, 11].contains(&i), "case {i}: {result}");
        assert_eq!(witness_mutated, [9, 10].contains(&i), "case {i}: {result}");
        let root = compute_merkle_root(txs);
        let witness = compute_witness_root(txs);
        if txs.is_empty() {
            // Rust's Option API deliberately has no root for an empty list;
            // final C++ returns zero for both trees. Empty blocks stay invalid.
            assert_eq!(root, None);
            assert_eq!(witness, None);
            assert_eq!(result["tx_root"], "00".repeat(32));
            assert_eq!(result["witness_root"], "00".repeat(32));
        } else {
            assert_eq!(root.is_none(), tx_mutated, "case {i}");
            assert_eq!(witness.is_none(), witness_mutated, "case {i}");
            if let Some(root) = root {
                assert_eq!(root.to_string(), result["tx_root"].as_str().unwrap(), "case {i}");
            }
            if let Some(root) = witness {
                assert_eq!(root.to_string(), result["witness_root"].as_str().unwrap(), "case {i}");
            }
        }
    }
    assert_eq!(results[3], results[12], "first transaction witness must not affect either root");
}

#[test]
fn final_node_and_rust_reject_empty_blocks() {
    let Some(_) = TidecoinNodeHarness::optional_from_env() else { return };
    let empty = block(Vec::new());
    assert_eq!(check_block_sanity(&empty), Err(BlockSanityError::NoTransactions));
    let result = validation::run(&[json!({
        "op":"block", "block":encoding::encode_to_vec(&empty).to_lower_hex_string(),
        "check_pow":false, "check_merkle":true,
    })])
    .unwrap();
    assert_eq!(result[0]["valid"], false);
    assert_eq!(result[0]["reason"], "bad-blk-length");
}
