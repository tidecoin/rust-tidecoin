// SPDX-License-Identifier: CC0-1.0
use super::p;
use p::transaction::{AuxPowTransaction, AuxPowTxOut, Version};
use p::{absolute, Amount, ScriptPubKeyBuf, ScriptSigBuf, Transaction, TxIn, TxOut, Witness};

pub fn transaction(values: &[i64], witness: bool) -> AuxPowTransaction {
    AuxPowTransaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::from_consensus(0x1234_5678),
        inputs: vec![TxIn {
            script_sig: ScriptSigBuf::from_bytes(vec![0x51, 0x51]),
            witness: if witness {
                Witness::from_slice(&[vec![1, 2, 3], vec![]])
            } else {
                Witness::new()
            },
            ..TxIn::EMPTY_COINBASE
        }],
        outputs: values
            .iter()
            .map(|&value| AuxPowTxOut {
                value,
                script_pubkey: ScriptPubKeyBuf::from_bytes(vec![0x51]),
            })
            .collect(),
    }
}

pub fn cases() -> Vec<(String, Vec<u8>)> {
    let mut cases = Vec::new();
    for value in [i64::MIN, -1, 0, 1, 2_100_000_000_000_000, 2_100_000_000_000_001, i64::MAX] {
        for witness in [false, true] {
            cases.push((
                format!("value-{value}-witness-{witness}"),
                encoding::encode_to_vec(&transaction(&[value], witness)),
            ));
        }
    }
    for count in [0, 2, 252, 253] {
        let values = vec![i64::MAX; count];
        cases.push((
            format!("outputs-{count}"),
            encoding::encode_to_vec(&transaction(&values, true)),
        ));
    }
    let mut long_script = transaction(&[-1], false);
    long_script.inputs[0].script_sig = ScriptSigBuf::from_bytes(vec![0x61; 253]);
    long_script.outputs[0].script_pubkey = ScriptPubKeyBuf::from_bytes(vec![0x51; 253]);
    cases.push(("long-scripts".into(), encoding::encode_to_vec(&long_script)));
    let mut duplicate = transaction(&[i64::MAX, i64::MAX], false);
    duplicate.inputs.push(duplicate.inputs[0].clone());
    cases.push(("duplicate-inputs".into(), encoding::encode_to_vec(&duplicate)));
    let empty = AuxPowTransaction { inputs: vec![], outputs: vec![], ..transaction(&[], false) };
    cases.push(("empty-legacy".into(), encoding::encode_to_vec(&empty)));
    // Explicit node wire cases: zero inputs with witness flag is superfluous.
    cases.push(("empty-witness-marker".into(), vec![2, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
    let plain = encoding::encode_to_vec(&transaction(&[1], false));
    let mut superfluous = plain[..4].to_vec();
    superfluous.extend_from_slice(&[0, 1]);
    superfluous.extend_from_slice(&plain[4..plain.len() - 4]);
    superfluous.push(0);
    superfluous.extend_from_slice(&plain[plain.len() - 4..]);
    cases.push(("superfluous-witness".into(), superfluous));
    let witnessed = encoding::encode_to_vec(&transaction(&[-1], true));
    for flag in [2, 3, 255] {
        let mut bytes = witnessed.clone();
        bytes[5] = flag;
        cases.push((format!("unknown-flag-{flag}"), bytes));
    }
    let mut nonminimal = plain.clone();
    nonminimal.splice(4..5, [0xfd, 1, 0]);
    cases.push(("nonminimal-input-count".into(), nonminimal));
    // 4-byte version, 1-byte input count, 36-byte prevout, script length+2 bytes, sequence.
    let mut nonminimal = plain.clone();
    nonminimal.splice(48..49, [0xfd, 1, 0]);
    cases.push(("nonminimal-output-count".into(), nonminimal));
    let mut trailing = witnessed.clone();
    trailing.push(0);
    cases.push(("trailing".into(), trailing));
    for end in 0..witnessed.len() {
        cases.push((format!("truncated-{end}"), witnessed[..end].to_vec()));
    }
    // Confirm the one-way conversion preserves ordinary valid transaction bytes.
    let ordinary = Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        inputs: vec![TxIn {
            script_sig: ScriptSigBuf::from_bytes(vec![0x51, 0x51]),
            ..TxIn::EMPTY_COINBASE
        }],
        outputs: vec![TxOut { amount: Amount::ONE_SAT, script_pubkey: ScriptPubKeyBuf::new() }],
    };
    let bytes = encoding::encode_to_vec(&ordinary);
    assert_eq!(encoding::encode_to_vec(&AuxPowTransaction::from(ordinary)), bytes);
    cases.push(("ordinary-conversion".into(), bytes));
    cases
}
