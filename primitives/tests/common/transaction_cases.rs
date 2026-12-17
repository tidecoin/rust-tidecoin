// SPDX-License-Identifier: CC0-1.0
use super::p;
use p::transaction::{TransactionSanityError, Version};
use p::{
    absolute, Amount, OutPoint, ScriptPubKeyBuf, ScriptSigBuf, Transaction, TxIn, TxOut, Txid,
    Witness,
};

fn input(index: u32) -> TxIn {
    TxIn {
        previous_output: OutPoint { txid: Txid::from_byte_array([3; 32]), vout: index },
        script_sig: ScriptSigBuf::from_bytes(vec![0x51; 3]),
        ..TxIn::EMPTY_COINBASE
    }
}
fn transaction() -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::from_consensus(0x1234_5678),
        inputs: vec![input(0)],
        outputs: vec![TxOut {
            amount: Amount::ONE_SAT,
            script_pubkey: ScriptPubKeyBuf::from_bytes(vec![0x51; 2]),
        }],
    }
}

pub fn cases() -> Vec<(String, Transaction)> {
    let mut cases = vec![("plain".into(), transaction())];
    for count in [1, 2, 252, 253] {
        let mut tx = transaction();
        tx.inputs = (0..count).map(input).collect();
        cases.push((format!("inputs-{count}"), tx.clone()));
        tx.inputs.last_mut().unwrap().witness = Witness::from_slice(&[vec![1, 2, 3], vec![]]);
        cases.push((format!("inputs-{count}-mixed-witness"), tx));
    }
    for count in [0, 1, 2, 252, 253] {
        let mut tx = transaction();
        tx.outputs = vec![tx.outputs[0].clone(); count];
        cases.push((format!("outputs-{count}"), tx));
    }
    for len in [0, 1, 252, 253, 65_535, 65_536] {
        let mut tx = transaction();
        tx.inputs[0].script_sig = ScriptSigBuf::from_bytes(vec![0x61; len]);
        cases.push((format!("input-script-{len}"), tx));
        let mut tx = transaction();
        tx.outputs[0].script_pubkey = ScriptPubKeyBuf::from_bytes(vec![0x61; len]);
        cases.push((format!("output-script-{len}"), tx));
    }
    for count in [0, 1, 2, 252, 253] {
        let mut tx = transaction();
        tx.inputs = vec![input(0), input(1), input(2)];
        tx.inputs[1].witness = Witness::from_slice(&vec![vec![]; count]);
        cases.push((format!("witness-items-{count}"), tx));
    }
    // Lengths 0..=4 also cover every weight remainder for vsize rounding.
    for len in [0, 1, 2, 3, 4, 252, 253, 65_535, 65_536] {
        let mut tx = transaction();
        tx.inputs = vec![input(0), input(1), input(2)];
        tx.inputs[0].witness = Witness::from_slice(&[vec![], vec![0x42; len]]);
        tx.inputs[2].witness = Witness::from_slice(&[vec![0x43; 17]]);
        cases.push((format!("witness-element-{len}"), tx));
    }
    // One ordinary input with a 3-byte script and one output with a 5-byte
    // CompactSize script prefix: 4 + 1 + 44 + 1 + 8 + 5 + script + 4.
    // These are CheckTransaction boundaries, not script execution cases.
    for size in [1_499_999, 1_500_000, 1_500_001] {
        for witness in [false, true] {
            let mut tx = transaction();
            tx.outputs[0].script_pubkey = ScriptPubKeyBuf::from_bytes(vec![0x61; size - 67]);
            if witness {
                tx.inputs[0].witness = Witness::from_slice(&[vec![0x42; 33]]);
            }
            cases.push((format!("base-size-{size}-witness-{witness}"), tx));
        }
    }
    for len in [0, 1, 2, 106, 107] {
        let mut tx = transaction();
        tx.inputs[0] =
            TxIn { script_sig: ScriptSigBuf::from_bytes(vec![0x51; len]), ..TxIn::EMPTY_COINBASE };
        cases.push((format!("coinbase-script-{len}"), tx));
    }
    for (name, value) in [("sum-at-limit", 0), ("sum-over-limit", 1)] {
        let mut tx = transaction();
        tx.outputs[0].amount = Amount::MAX_MONEY;
        tx.outputs.push(TxOut {
            amount: Amount::from_sat(value).unwrap(),
            script_pubkey: ScriptPubKeyBuf::new(),
        });
        cases.push((name.into(), tx.clone()));
        tx.inputs.push(tx.inputs[0].clone());
        cases.push((format!("{name}-duplicate"), tx.clone()));
        tx.inputs[0] = TxIn::EMPTY_COINBASE;
        tx.inputs[1] = TxIn::EMPTY_COINBASE;
        cases.push((format!("{name}-duplicate-null"), tx));
    }
    let mut tx = transaction();
    tx.inputs.push(TxIn::EMPTY_COINBASE);
    cases.push(("null-prevout-second".into(), tx.clone()));
    tx.inputs.swap(0, 1);
    cases.push(("null-prevout-first".into(), tx));
    cases
}

pub fn reason(result: Result<(), TransactionSanityError>) -> &'static str {
    match result {
        Ok(()) => "",
        Err(TransactionSanityError::NoInputs) => "bad-txns-vin-empty",
        Err(TransactionSanityError::NoOutputs) => "bad-txns-vout-empty",
        Err(TransactionSanityError::Oversize { .. }) => "bad-txns-oversize",
        Err(TransactionSanityError::OutputValueSumTooLarge(_)) => "bad-txns-txouttotal-toolarge",
        Err(TransactionSanityError::DuplicateInput(_)) => "bad-txns-inputs-duplicate",
        Err(
            TransactionSanityError::CoinbaseScriptSigTooSmall { .. }
            | TransactionSanityError::CoinbaseScriptSigTooLarge { .. },
        ) => "bad-cb-length",
        Err(TransactionSanityError::NullPrevoutInNonCoinbase { .. }) => "bad-txns-prevout-null",
        Err(other) => panic!("unexpected sanity error: {other:?}"),
    }
}
