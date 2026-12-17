// SPDX-License-Identifier: CC0-1.0
// Shared test inputs. Expected results are captured from the original node,
// and each fixture binds the exact input bytes with SHA-256.
use super::p;
use p::block::{compute_merkle_root, AuxPow, Block, Header, Version};
use p::merkle_tree::TxMerkleNode;
use p::script::{ScriptPubKeyBuf, ScriptSigBuf};
use p::{
    absolute, transaction, Amount, BlockHash, BlockTime, CompactTarget, OutPoint, Sequence,
    Transaction, TxIn, TxOut, Txid, Witness,
};

pub fn header() -> Header {
    Header {
        version: Version::TWO,
        prev_blockhash: BlockHash::from_byte_array([0x12; 32]),
        merkle_root: TxMerkleNode::from_byte_array([0; 32]),
        time: BlockTime::from_u32(0x1234_5678),
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0x8765_4321,
        auxpow: None,
    }
}

pub fn transaction(index: u32) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        inputs: vec![TxIn {
            previous_output: if index == 0 {
                OutPoint::COINBASE_PREVOUT
            } else {
                OutPoint { txid: Txid::from_byte_array([0x34; 32]), vout: index }
            },
            script_sig: ScriptSigBuf::from_bytes(vec![0x51, 0x51]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        outputs: vec![TxOut {
            amount: Amount::ONE_SAT,
            script_pubkey: ScriptPubKeyBuf::from_bytes(vec![0x51]),
        }],
    }
}

pub fn block(txs: Vec<Transaction>) -> Block {
    let mut h = header();
    h.merkle_root = compute_merkle_root(&txs).unwrap_or(TxMerkleNode::from_byte_array([0; 32]));
    Block::new_unchecked(h, txs)
}

fn edit(block: Block, f: impl FnOnce(&mut Header, &mut Vec<Transaction>)) -> Block {
    let (mut h, mut txs) = block.into_parts();
    f(&mut h, &mut txs);
    Block::new_unchecked(h, txs)
}

fn witness_block(size: usize) -> Block {
    let mut txs = vec![transaction(0), transaction(1)];
    txs[0].inputs[0].witness = Witness::from_slice(&[vec![0x42; 32]]);
    txs[1].inputs[0].witness = Witness::from_slice(&[vec![0x61; size]]);
    let (_, commitment) = block(txs.clone()).compute_witness_commitment(&[0x42; 32]).unwrap();
    let mut bytes = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    bytes.extend_from_slice(commitment.as_byte_array());
    txs[0]
        .outputs
        .push(TxOut { amount: Amount::ZERO, script_pubkey: ScriptPubKeyBuf::from_bytes(bytes) });
    block(txs)
}

#[allow(clippy::too_many_lines)] // Declarative boundary and combined-failure cases.
pub fn block_cases() -> Vec<(String, Block)> {
    let mut cases = Vec::new();
    let mut add = |name: &str, value| cases.push((name.to_owned(), value));
    add("empty", block(vec![]));
    add(
        "empty-wrong-root",
        edit(block(vec![]), |h, _| h.merkle_root = TxMerkleNode::from_byte_array([1; 32])),
    );
    for count in [1, 2, 3, 7, 8, 9, 252, 253] {
        add(&format!("count-{count}"), block((0..count).map(transaction).collect()));
    }
    let valid = block(vec![transaction(0), transaction(1), transaction(2)]);
    add(
        "wrong-root",
        edit(valid.clone(), |h, _| h.merkle_root = TxMerkleNode::from_byte_array([1; 32])),
    );
    add("missing-coinbase", block(vec![transaction(1)]));
    add(
        "missing-coinbase-wrong-root",
        edit(block(vec![transaction(1)]), |h, _| {
            h.merkle_root = TxMerkleNode::from_byte_array([1; 32]);
        }),
    );
    let mut cb2 = transaction(0);
    cb2.lock_time = absolute::LockTime::from_consensus(1);
    add("two-coinbases", block(vec![transaction(0), cb2.clone()]));
    add(
        "two-coinbases-wrong-root",
        edit(block(vec![transaction(0), cb2]), |h, _| {
            h.merkle_root = TxMerkleNode::from_byte_array([1; 32]);
        }),
    );
    for wrong in [false, true] {
        let (mut h, mut txs) = valid.clone().into_parts();
        txs.push(txs[2].clone());
        if wrong {
            h.merkle_root = TxMerkleNode::from_byte_array([1; 32]);
        }
        add(
            if wrong { "duplicate-wrong-root" } else { "duplicate-root" },
            Block::new_unchecked(h, txs),
        );
    }
    for count in [6, 12] {
        let canonical = block((0..count).map(transaction).collect());
        let (h, mut txs) = canonical.into_parts();
        let repeated = txs[(count as usize * 2 / 3)..].to_vec();
        txs.extend(repeated);
        add(&format!("duplicate-subtree-{count}"), Block::new_unchecked(h, txs));
    }
    add("three-coinbases", block(vec![transaction(0); 3]));
    for count in [3, 5, 6] {
        let mut txs: Vec<_> = (0..count).map(transaction).collect();
        txs[1] = txs[0].clone();
        add(&format!("duplicate-leading-{count}"), block(txs));
    }
    let mut bad = transaction(0);
    bad.inputs[0].script_sig = ScriptSigBuf::from_bytes(vec![0x51]);
    add("short-coinbase-script", block(vec![bad]));
    let mut bad = transaction(1);
    bad.outputs.clear();
    add("no-outputs", block(vec![transaction(0), bad]));
    let mut bad = transaction(1);
    bad.inputs.push(bad.inputs[0].clone());
    add("duplicate-input", block(vec![transaction(0), bad]));
    for target in [1_499_999, 1_500_000, 1_500_001] {
        let mut txs = vec![transaction(0), transaction(1)];
        txs[1].outputs[0].script_pubkey = ScriptPubKeyBuf::from_bytes(vec![0x61; target]);
        let overhead = encoding::encode_to_vec(&block(txs.clone())).len() - target;
        txs[1].outputs[0].script_pubkey =
            ScriptPubKeyBuf::from_bytes(vec![0x61; target - overhead]);
        let b = block(txs);
        assert_eq!(encoding::encode_to_vec(&b).len(), target);
        add(&format!("base-{target}"), b.clone());
        if target > 1_500_000 {
            add(
                "oversize-wrong-root",
                edit(b, |h, _| h.merkle_root = TxMerkleNode::from_byte_array([1; 32])),
            );
        }
    }
    for count in [19_999, 20_000, 20_001] {
        let mut txs = vec![transaction(0), transaction(1), transaction(2)];
        txs[1].inputs[0].script_sig = ScriptSigBuf::from_bytes(vec![0xac; count / 2]);
        txs[2].outputs[0].script_pubkey =
            ScriptPubKeyBuf::from_bytes(vec![0xad; count - count / 2]);
        add(&format!("sigops-{count}"), block(txs));
    }
    let mut txs = vec![transaction(0), transaction(1)];
    txs[1].outputs[0].script_pubkey =
        ScriptPubKeyBuf::from_bytes(vec![0x52, 0xae, 0x02, 0xac, 0xae, 0xaf, 0x4c, 0x05, 0xac]);
    add("sigops-push-and-multisig", block(txs));
    let w = witness_block(1);
    add("witness-valid", w.clone());
    for length in [0, 1, 31, 32, 33] {
        let (_, mut txs) = w.clone().into_parts();
        txs[0].inputs[0].witness = Witness::from_slice(&[vec![0x42; length]]);
        add(&format!("nonce-{length}"), block(txs));
    }
    for size in [0, 2] {
        let (_, mut txs) = w.clone().into_parts();
        txs[0].inputs[0].witness = Witness::from_slice(&vec![vec![0x42; 32]; size]);
        add(&format!("nonce-items-{size}"), block(txs));
    }
    let (_, mut txs) = w.clone().into_parts();
    for tx in &mut txs {
        for input in &mut tx.inputs {
            input.witness.clear();
        }
    }
    add("commitment-without-any-witness", block(txs.clone()));
    txs.truncate(1);
    add("coinbase-commitment-without-witness", block(txs));
    for mode in 0..5 {
        let (_, mut txs) = w.clone().into_parts();
        let mut good = txs[0].outputs[1].clone();
        let mut bad = good.clone();
        bad.script_pubkey.as_mut_bytes()[6] ^= 1;
        match mode {
            0 => {
                txs[0].outputs[1] = bad;
            }
            1 => {
                txs[0].outputs.push(bad);
            }
            2 => {
                txs[0].outputs[1] = bad;
                txs[0].outputs.push(good);
            }
            3 => {
                let mut b = good.script_pubkey.as_bytes().to_vec();
                b.extend_from_slice(&[0xff; 3]);
                good.script_pubkey = ScriptPubKeyBuf::from_bytes(b);
                txs[0].outputs.push(good);
            }
            _ => {
                txs[0].outputs[1].script_pubkey =
                    ScriptPubKeyBuf::from_bytes(vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]);
            }
        }
        add(&format!("commitment-output-{mode}"), block(txs));
    }
    for target in [5_999_999, 6_000_000, 6_000_001] {
        let b = witness_block(target);
        let (h, mut txs) = b.clone().into_parts();
        for tx in &mut txs {
            for input in &mut tx.inputs {
                input.witness.clear();
            }
        }
        let base = encoding::encode_to_vec(&Block::new_unchecked(h, txs)).len();
        let actual = base * 3 + encoding::encode_to_vec(&b).len();
        let adjusted = witness_block(2 * target - actual);
        add(&format!("weight-{target}"), adjusted.clone());
        if target > 6_000_000 {
            let (_, mut txs) = adjusted.into_parts();
            txs[0].outputs[1].script_pubkey.as_mut_bytes()[6] ^= 1;
            add("overweight-bad-commitment", block(txs));
        }
    }
    // AuxPoW parent-coinbase witness is serialized even in stripped block sizes.
    let (mut h, txs) = valid.into_parts();
    h.version = h.version.with_auxpow(true);
    let mut aux = AuxPow::minimal_for_header(&h);
    aux.coinbase_tx.inputs[0].witness = Witness::from_slice(&[vec![0x35; 253]]);
    h.auxpow = Some(Box::new(aux));
    add("auxpow-parent-witness", Block::new_unchecked(h, txs));
    cases
}

pub fn header_cases() -> Vec<(String, Vec<u8>)> {
    let mut cases = vec![("plain".to_owned(), encoding::encode_to_vec(&header()))];
    for count in [0, 1, 252, 253] {
        let mut h = header();
        h.version = Version::with_base_version(2, 20).with_auxpow(true);
        let mut aux = AuxPow::minimal_for_header(&h);
        aux.merkle_branch = vec![BlockHash::from_byte_array([0x23; 32]); count];
        aux.chain_merkle_branch = vec![BlockHash::from_byte_array([0x45; 32]); 2];
        aux.chain_index = 3;
        if count == 1 {
            aux.coinbase_tx.inputs[0].witness = Witness::from_slice(&[vec![0x67; 253]]);
        }
        let cb_size = encoding::encode_to_vec(&aux.coinbase_tx).len();
        h.auxpow = Some(Box::new(aux));
        let bytes = encoding::encode_to_vec(&h);
        cases.push((format!("auxpow-{count}"), bytes.clone()));
        if count == 0 {
            let index_offset = 80 + cb_size + 32 + 1;
            for index in [-1, 1, i32::MIN, i32::MAX] {
                let mut raw = bytes.clone();
                raw[index_offset..index_offset + 4].copy_from_slice(&index.to_le_bytes());
                cases.push((format!("ignored-index-{index}"), raw));
            }
            let mut raw = bytes;
            raw[80 + cb_size..80 + cb_size + 32].fill(0xff);
            cases.push(("ignored-parent-hash".to_owned(), raw));
        }
    }
    for length in [44, 100, 101, 253] {
        let mut h = header();
        h.version = Version::with_base_version(2, 20).with_auxpow(true);
        let mut aux = AuxPow::minimal_for_header(&h);
        aux.coinbase_tx.outputs.clear();
        // Replace the helper's push prefix with the merged-mining marker.
        let mut script = vec![0xfa, 0xbe, 0x6d, 0x6d];
        script.extend_from_slice(&aux.coinbase_tx.inputs[0].script_sig.as_bytes()[1..]);
        script.resize(length, 0x61);
        aux.coinbase_tx.inputs[0].script_sig = ScriptSigBuf::from_bytes(script);
        aux.parent_block.merkle_root =
            TxMerkleNode::from_byte_array(aux.coinbase_tx.compute_txid().to_byte_array());
        h.auxpow = Some(Box::new(aux));
        cases.push((format!("parent-no-outputs-script-{length}"), encoding::encode_to_vec(&h)));
    }
    cases
}

pub fn versions() -> Vec<i32> {
    let mut values =
        vec![0, 1, 2, -1, i32::MIN, i32::MAX, 0xffff, 0x1_0000, 0x1_0001, 0x1f_ffff, 0x20_0000];
    for bit in 0..32 {
        values.push(1u32.wrapping_shl(bit) as i32);
        values.push(!(1u32.wrapping_shl(bit) as i32));
    }
    for base in [0, 1, 0xffff, 0x1_0000] {
        for top in [0, 0x1000_0000, 0x2000_0000, 0x4000_0000, 0x7000_0000] {
            values.push(base | top);
        }
    }
    values.sort_unstable();
    values.dedup();
    values
}
