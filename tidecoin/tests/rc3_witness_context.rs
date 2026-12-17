// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "tidecoin-node-validation")]
use node_parity::{validation, TidecoinNodeHarness};
use serde_json::json;
use tidecoin::script::{ScriptPubKeyBuf, ScriptSigBuf};
use tidecoin::{
    absolute,
    hashes::{hash160, sha256, sha512},
    transaction::{TransactionExt, Version},
    Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn intervening_signature_opcodes_preserve_node_cost_and_policy_results() {
    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    for (script, accurate) in [
        (vec![0, 0x63, 0x52, 0xac, 0xae, 0x68, 0x51], 21usize),
        (vec![0, 0x63, 0x52, 0xae, 0xae, 0x68, 0x51], 22),
        (vec![0, 0x63, 0x52, 0xad, 0xaf, 0x68, 0x51], 21),
    ] {
        // The signature operations are in an unexecuted branch. These are
        // valid spends, but static sigop accounting still includes that branch.
        for form in 0..5 {
            let program = match form {
                0 => script.clone(),
                1 | 2 => {
                    [vec![0, 32], sha256::Hash::hash(&script).to_byte_array().to_vec()].concat()
                }
                _ => {
                    [vec![0x51, 64], sha512::Hash::hash(&script).to_byte_array().to_vec()].concat()
                }
            };
            let wrapped = matches!(form, 0 | 2 | 4);
            let locking = if wrapped {
                [vec![0xa9, 20], hash160::Hash::hash(&program).to_byte_array().to_vec(), vec![0x87]]
                    .concat()
            } else {
                program.clone()
            };
            for active in [false, true] {
                let flags = consensus_core::VERIFY_P2SH
                    | consensus_core::VERIFY_WITNESS
                    | if active { consensus_core::VERIFY_WITNESS_V1_512 } else { 0 };
                let tx = Transaction {
                    version: Version::TWO,
                    lock_time: absolute::LockTime::ZERO,
                    inputs: vec![TxIn {
                        previous_output: OutPoint { txid: Txid::from_byte_array([2; 32]), vout: 0 },
                        script_sig: ScriptSigBuf::from_bytes(if wrapped {
                            [vec![program.len() as u8], program.clone()].concat()
                        } else {
                            vec![]
                        }),
                        sequence: Sequence::MAX,
                        witness: if form == 0 {
                            Witness::new()
                        } else {
                            Witness::from_slice(&[script.as_slice()])
                        },
                    }],
                    outputs: vec![TxOut {
                        amount: Amount::ONE_SAT,
                        script_pubkey: ScriptPubKeyBuf::from_bytes(vec![0x51]),
                    }],
                };
                let prevout = TxOut {
                    amount: Amount::from_sat_u32(1000),
                    script_pubkey: ScriptPubKeyBuf::from_bytes(locking.clone()),
                };
                let raw = hex(&encoding::encode_to_vec(&tx));
                let expected_verify = match node.verify_tx_input_hex(&raw, 0, &locking, 1000, flags)
                {
                    Ok(()) => Ok(()),
                    Err(node_parity::NodeParityError::Script(error)) => Err(error.to_string()),
                    Err(error) => panic!("node bridge failed: {error}"),
                };
                let actual_verify = consensus_core::verify_script_input_detailed(
                    &tx,
                    0,
                    consensus_core::SpendContext::new(&locking, None, 1000, true),
                    flags,
                )
                .map_err(|error| error.script_error.to_string());
                assert_eq!(actual_verify, expected_verify);
                if form < 3 || (form == 3 && active) {
                    assert_eq!(actual_verify, Ok(()));
                }
                let result=validation::run(&[json!({"op":"witness_policy","tx":raw,"prev_script":hex(&locking),"flags":flags})]).unwrap().remove(0);
                let expected_cost = if form == 0 {
                    accurate * 4
                } else if form == 1 || form == 2 || (form == 3 && active) {
                    accurate
                } else {
                    0
                };
                assert_eq!(result["sigop_cost"].as_u64().unwrap(), expected_cost as u64);
                let cost = tx.total_sigop_cost_with_flags(|_| Some(prevout.clone()), flags);
                let standard =
                    tidecoin::policy::are_inputs_standard(&tx, |_| Some(prevout.clone()));
                let vsize =
                    tidecoin::policy::get_virtual_tx_size(tx.weight().to_wu() as i64, cost as i64);
                assert_eq!(
                    (cost as u64, standard, vsize),
                    (
                        result["sigop_cost"].as_u64().unwrap(),
                        result["inputs_standard"].as_bool().unwrap(),
                        result["policy_vsize"].as_i64().unwrap()
                    ),
                    "form {form}, active {active}, script {}",
                    hex(&script)
                );
                if form == 0 {
                    assert!(!standard);
                }
            }
        }
    }
}

#[test]
fn witness_execution_context_and_exact_errors_match_original_node() {
    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    let witness_script = [0x51]; // A valid script, so activated paths can succeed.
    let programs = [
        [vec![0, 32], sha256::Hash::hash(&witness_script).to_byte_array().to_vec()].concat(),
        [vec![0x51, 64], sha512::Hash::hash(&witness_script).to_byte_array().to_vec()].concat(),
        [vec![0x51, 32], vec![0x42; 32]].concat(),
        vec![0x51, 2, 0x4e, 0x73],
        vec![0x51, 2, 0x4f, 0x73],
        [vec![0x52, 64], vec![0x42; 64]].concat(),
        [vec![0, 41], vec![0x42; 41]].concat(),
    ];
    for (kind, program) in programs.iter().enumerate() {
        for wrapped in [false, true] {
            let locking = if wrapped {
                [vec![0xa9, 20], hash160::Hash::hash(program).to_byte_array().to_vec(), vec![0x87]]
                    .concat()
            } else {
                program.clone()
            };
            for active in [false, true] {
                for discourage in [false, true] {
                    for clean in [false, true] {
                        let flags = consensus_core::VERIFY_P2SH
                            | consensus_core::VERIFY_WITNESS
                            | if active { consensus_core::VERIFY_WITNESS_V1_512 } else { 0 }
                            | if discourage {
                                consensus_core::VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM
                            } else {
                                0
                            }
                            | if clean { consensus_core::VERIFY_CLEANSTACK } else { 0 };
                        for witness in [vec![], vec![vec![0x51]], vec![vec![0x00]]] {
                            let tx = Transaction {
                                version: Version::TWO,
                                lock_time: absolute::LockTime::ZERO,
                                inputs: vec![TxIn {
                                    previous_output: OutPoint {
                                        txid: Txid::from_byte_array([2; 32]),
                                        vout: 0,
                                    },
                                    script_sig: ScriptSigBuf::from_bytes(if wrapped {
                                        [vec![program.len() as u8], program.clone()].concat()
                                    } else {
                                        vec![]
                                    }),
                                    sequence: Sequence::MAX,
                                    witness: Witness::from_slice(&witness),
                                }],
                                outputs: vec![TxOut {
                                    amount: Amount::ONE_SAT,
                                    script_pubkey: ScriptPubKeyBuf::from_bytes(vec![0x51]),
                                }],
                            };
                            let raw = hex(&encoding::encode_to_vec(&tx));
                            let expected =
                                match node.verify_tx_input_hex(&raw, 0, &locking, 1000, flags) {
                                    Ok(()) => Ok(()),
                                    Err(node_parity::NodeParityError::Script(error)) => {
                                        Err(error.to_string())
                                    }
                                    Err(error) => panic!("node bridge failed: {error}"),
                                };
                            let actual = consensus_core::verify_script_input_detailed(
                                &tx,
                                0,
                                consensus_core::SpendContext::new(&locking, None, 1000, true),
                                flags,
                            )
                            .map_err(|error| error.script_error.to_string());
                            assert_eq!(actual, expected,
                                "kind {kind}, wrapped {wrapped}, flags {flags:#x}, witness {witness:?}");
                            // Pin the successful paths as well as comparing errors. The
                            // 64-byte v1 form executes witness only when native and active.
                            if witness == [vec![0x51]]
                                && (kind == 0 || (kind == 1 && active && !wrapped))
                            {
                                assert_eq!(actual, Ok(()));
                            }
                            if (kind == 3 || kind == 4) && !discourage {
                                assert_eq!(actual, Ok(()));
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn rc3_witness_policy_dependence_and_sigops_match_original_node() {
    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    let script = [0x51, 0xac]; // One sigop; policy is separate from execution.
    let programs = [
        [vec![0, 32], sha256::Hash::hash(&script).to_byte_array().to_vec()].concat(),
        [vec![0x51, 64], sha512::Hash::hash(&script).to_byte_array().to_vec()].concat(),
        [vec![0x51, 32], vec![3; 32]].concat(),
        vec![0x51, 2, 0x4e, 0x73], // pay-to-anchor
        [vec![0x52, 32], vec![3; 32]].concat(),
    ];
    let mut requests = Vec::new();
    let mut expected = Vec::new();
    for (kind, program) in programs.iter().enumerate() {
        for wrapped in [false, true] {
            for active in [false, true] {
                let flags = consensus_core::VERIFY_P2SH
                    | consensus_core::VERIFY_WITNESS
                    | if active { consensus_core::VERIFY_WITNESS_V1_512 } else { 0 };
                let locking = if wrapped {
                    [
                        vec![0xa9, 20],
                        hash160::Hash::hash(program).to_byte_array().to_vec(),
                        vec![0x87],
                    ]
                    .concat()
                } else {
                    program.clone()
                };
                let script_sig = if wrapped {
                    [vec![program.len() as u8], program.clone()].concat()
                } else {
                    vec![]
                };
                let tx = Transaction {
                    version: Version::TWO,
                    lock_time: absolute::LockTime::ZERO,
                    inputs: vec![TxIn {
                        previous_output: OutPoint { txid: Txid::from_byte_array([2; 32]), vout: 0 },
                        script_sig: ScriptSigBuf::from_bytes(script_sig),
                        sequence: Sequence::MAX,
                        witness: Witness::from_slice(&[script.as_slice()]),
                    }],
                    outputs: vec![TxOut {
                        amount: Amount::ONE_SAT,
                        script_pubkey: ScriptPubKeyBuf::from_bytes(vec![0x51]),
                    }],
                };
                let prevout = TxOut {
                    amount: Amount::from_sat_u32(1000),
                    script_pubkey: ScriptPubKeyBuf::from_bytes(locking.clone()),
                };
                let raw = hex(&encoding::encode_to_vec(&tx));
                let sigops = usize::from(kind == 0 || (kind == 1 && active && !wrapped));
                assert_eq!(node.count_witness_sigops(&raw, 0, &locking, flags).unwrap(), sigops);
                assert_eq!(
                    tx.total_sigop_cost_with_flags(|_| Some(prevout.clone()), flags),
                    sigops
                );
                let standard =
                    tidecoin::policy::is_witness_standard(&tx, |_| Some(prevout.clone()));
                let dependent = tidecoin::policy::spends_non_anchor_witness_program_with_flags(
                    &tx,
                    |_| Some(prevout.clone()),
                    flags,
                );
                assert_eq!(dependent, sigops != 0);
                requests.push(json!({"op":"witness_policy", "tx":raw,"prev_script":hex(&locking),"flags":flags}));
                expected.push((standard, dependent));
            }
        }
    }
    for (result, (standard, dependent)) in validation::run(&requests).unwrap().iter().zip(expected)
    {
        assert_eq!(result["standard"], standard);
        assert_eq!(result["dependent"], dependent);
    }
}

#[test]
#[cfg(feature = "p2p")]
fn rc3_headers_batch_size_and_message_limits_match_node() {
    let Some(_) = TidecoinNodeHarness::optional_from_env() else { return };
    use p2p_messages::message::{HeadersMessageSize, MAX_MSG_SIZE};
    let mut cases = Vec::new();
    for count in [0, 1, 252, 253, 1999, 2000, 2001] {
        cases.push(vec![80; count]);
    }
    for last in [1_499_994, 1_499_995, 1_499_996] {
        cases.push(vec![1_500_000, 1_500_000, 1_500_000, last]);
    }
    for max_count in [3, 2000] {
        let requests = cases
            .iter()
            .map(|sizes| json!({"op":"headers_size","sizes":sizes,"max_count":max_count}))
            .collect::<Vec<_>>();
        for (sizes, result) in cases.iter().zip(validation::run(&requests).unwrap()) {
            let mut size = HeadersMessageSize::new();
            for &bytes in sizes {
                size.add(bytes);
            }
            assert_eq!(result["size"], size.size());
            assert_eq!(result["full"], size.is_full(max_count));
            assert_eq!(result["max_message"], MAX_MSG_SIZE);
            assert_eq!(result["max_header"], tidecoin::block_validation::MAX_BLOCK_HEADER_SIZE);
        }
    }
}

#[test]
fn malformed_witness_shapes_policy_and_sigops_match_original_callers() {
    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    let mut requests = Vec::new();
    let mut expected = Vec::new();
    for version in [0u8, 1, 2, 16] {
        for length in [0, 1, 2, 19, 20, 21, 31, 32, 33, 40, 41, 63, 64, 65] {
            let program = [
                vec![if version == 0 { 0 } else { 0x50 + version }, length as u8],
                vec![0; length],
            ]
            .concat();
            for wrapped in [false, true] {
                for malformed_sig in [false, true] {
                    for active in [false, true] {
                        for witness in [
                            vec![],
                            vec![vec![]],
                            vec![vec![0xac]],
                            vec![vec![0; 8193], vec![0x75, 0x51]],
                        ] {
                            let mut tx = Transaction {
                                version: Version::TWO,
                                lock_time: absolute::LockTime::ZERO,
                                inputs: vec![TxIn {
                                    previous_output: OutPoint {
                                        txid: Txid::from_byte_array([9; 32]),
                                        vout: 0,
                                    },
                                    script_sig: ScriptSigBuf::new(),
                                    sequence: Sequence::MAX,
                                    witness: Witness::from(witness),
                                }],
                                outputs: vec![TxOut {
                                    amount: Amount::ONE_SAT,
                                    script_pubkey: ScriptPubKeyBuf::new(),
                                }],
                            };
                            let locking = if wrapped {
                                let mut sig = vec![program.len() as u8];
                                sig.extend_from_slice(&program);
                                tx.inputs[0].script_sig = ScriptSigBuf::from_bytes(sig);
                                [
                                    vec![0xa9, 20],
                                    hash160::Hash::hash(&program).to_byte_array().to_vec(),
                                    vec![0x87],
                                ]
                                .concat()
                            } else {
                                program.clone()
                            };
                            if malformed_sig {
                                let mut sig = tx.inputs[0].script_sig.as_bytes().to_vec();
                                sig.push(0);
                                tx.inputs[0].script_sig = ScriptSigBuf::from_bytes(sig);
                            }
                            let flags = consensus_core::VERIFY_P2SH
                                | consensus_core::VERIFY_WITNESS
                                | if active { consensus_core::VERIFY_WITNESS_V1_512 } else { 0 };
                            let prevout = TxOut {
                                amount: Amount::from_sat_u32(2),
                                script_pubkey: ScriptPubKeyBuf::from_bytes(locking.clone()),
                            };
                            let raw = hex(&encoding::encode_to_vec(&tx));
                            assert_eq!(tx.total_sigop_cost_with_flags(|_|Some(prevout.clone()),flags),
                                node.count_witness_sigops(&raw,0,&locking,flags).unwrap(),
                                "version={version} length={length} wrapped={wrapped} malformed={malformed_sig} active={active}");
                            requests.push(json!({"op":"witness_policy","tx":raw,"prev_script":hex(&locking),"flags":flags}));
                            expected.push((
                                tidecoin::policy::is_witness_standard(&tx, |_| {
                                    Some(prevout.clone())
                                }),
                                tidecoin::policy::spends_non_anchor_witness_program_with_flags(
                                    &tx,
                                    |_| Some(prevout.clone()),
                                    flags,
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }
    for (batch, answers) in requests.chunks(128).zip(expected.chunks(128)) {
        for ((request, (standard, dependent)), result) in
            batch.iter().zip(answers).zip(validation::run(batch).unwrap())
        {
            assert_eq!(result["standard"], *standard, "{request}");
            assert_eq!(result["dependent"], *dependent, "{request}");
        }
    }
}
