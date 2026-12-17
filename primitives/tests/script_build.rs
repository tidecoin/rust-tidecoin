// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "alloc")]

use serde_json::Value;
use tidecoin_primitives::opcodes::{all::*, Opcode};
use tidecoin_primitives::script::{Builder, Error, Instruction, Script, ScriptBuf};

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn fixture() -> Value {
    serde_json::from_str(include_str!("data/script_build.json")).unwrap()
}

#[test]
fn inspection_matches_original_node() {
    for row in fixture()["cases"].as_array().unwrap() {
        let Some(text) = row["request"]["script"].as_str() else { continue };
        let bytes = decode_hex(text);
        let script = Script::<()>::from_bytes(&bytes);
        let expected = &row["node"];
        assert_eq!(script.count_sigops() as u64, expected["accurate"].as_u64().unwrap(), "{text}");
        assert_eq!(
            script.count_sigops_legacy() as u64,
            expected["legacy"].as_u64().unwrap(),
            "{text}"
        );
        if expected["last"].is_null() {
            assert!(script.last_opcode().is_none());
            assert!(script.last_pushdata().is_none());
        } else if let Some(data) = expected["last"]["data"].as_str() {
            assert!(script.last_opcode().is_none());
            assert_eq!(script.last_pushdata().unwrap().as_bytes(), decode_hex(data));
        } else {
            assert_eq!(
                u64::from(script.last_opcode().unwrap().to_u8()),
                expected["last"]["opcode"].as_u64().unwrap()
            );
            assert!(script.last_pushdata().is_none());
        }
    }
}

#[test]
fn integer_builders_match_original_node_serializers() {
    for row in fixture()["cases"].as_array().unwrap() {
        let Some(value) = row["request"]["value"].as_i64() else { continue };
        let numeric = decode_hex(row["node"]["numeric"].as_str().unwrap());
        let raw = decode_hex(row["node"]["bytes"].as_str().unwrap());
        let mut script = ScriptBuf::<()>::new();
        script.push_int_unchecked(value);
        assert_eq!(script.as_bytes(), numeric, "{value}");
        assert_eq!(Builder::<()>::new().push_int_unchecked(value).into_bytes(), numeric);
        let mut script = ScriptBuf::<()>::new();
        script.push_int_non_minimal(value);
        assert_eq!(script.as_bytes(), raw, "{value}");
        assert_eq!(Builder::<()>::new().push_int_non_minimal(value).into_bytes(), raw);
        if let Ok(value) = i32::try_from(value) {
            let mut script = ScriptBuf::<()>::from_bytes(vec![0x61]);
            let result = script.push_int(value);
            let builder = Builder::<()>::new().push_opcode(OP_NOP).push_int(value);
            if value == i32::MIN {
                // Rust's checked API excludes this five-byte number. The node
                // serializer and the unchecked API accept it.
                assert_eq!(result, Err(Error::NumericOverflow));
                assert_eq!(builder.unwrap_err(), Error::NumericOverflow);
                assert_eq!(script.as_bytes(), [0x61]);
            } else {
                result.unwrap();
                let expected = [vec![0x61], numeric].concat();
                assert_eq!(script.as_bytes(), expected);
                assert_eq!(builder.unwrap().into_bytes(), expected);
            }
        }
    }
}

#[test]
fn slice_builders_match_node_byte_and_numeric_pushes() {
    let node: Value = serde_json::from_str(include_str!("data/script_instructions.json")).unwrap();
    let integers = fixture();
    for case in node["cases"].as_array().unwrap() {
        for step in case["node"]["steps"].as_array().unwrap() {
            let Some(data) = step["data"].as_str() else { continue };
            let bytes = decode_hex(data);
            let raw = decode_hex(step["serialized"].as_str().unwrap());
            let optimized = match bytes.as_slice() {
                [1..=16 | 0x81] => {
                    let value = if bytes[0] == 0x81 { -1 } else { i64::from(bytes[0]) };
                    let row = integers["cases"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|row| row["request"]["value"].as_i64() == Some(value))
                        .unwrap();
                    decode_hex(row["node"]["numeric"].as_str().unwrap())
                }
                _ => raw.clone(),
            };
            let mut script = ScriptBuf::<()>::new();
            script.push_slice(&bytes);
            assert_eq!(script.as_bytes(), optimized);
            let builder = Builder::<()>::new().push_slice(&bytes);
            assert_eq!(builder.as_bytes(), optimized);
            assert_eq!(builder.clone().into_script().as_bytes(), optimized);
            let mut script = ScriptBuf::<()>::new();
            script.push_slice_non_minimal(&bytes);
            assert_eq!(script.as_bytes(), raw);
            assert_eq!(Builder::<()>::new().push_slice_non_minimal(&bytes).into_bytes(), raw);
            assert_eq!(ScriptBuf::<()>::reserved_len_for_slice(bytes.len()), raw.len());
        }
    }
}

#[test]
fn verify_rewrites_respect_instruction_boundaries_and_builder_state() {
    // The node's miniscript serializer selects these VERIFY forms. This Rust
    // builder optimization is not a claim that arbitrary scripts are identical.
    for byte in 0..=u8::MAX {
        let expected = match byte {
            0x87 => vec![0x88],
            0x9c => vec![0x9d],
            0xac => vec![0xad],
            0xae => vec![0xaf],
            _ => vec![byte, 0x69],
        };
        assert_eq!(
            Builder::<()>::new().push_opcode(Opcode::from(byte)).push_verify().into_bytes(),
            expected
        );
    }
    for (opcode, verify) in [
        (OP_EQUAL, OP_EQUALVERIFY),
        (OP_NUMEQUAL, OP_NUMEQUALVERIFY),
        (OP_CHECKSIG, OP_CHECKSIGVERIFY),
        (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY),
    ] {
        let byte = opcode.to_u8();
        for prefix in [vec![], vec![0x51], vec![1, byte]] {
            let initial = [prefix, vec![byte]].concat();
            let expected = [initial[..initial.len() - 1].to_vec(), vec![verify.to_u8()]].concat();
            let mut script = ScriptBuf::<()>::from_bytes(initial.clone());
            script.scan_and_push_verify();
            assert_eq!(script.as_bytes(), expected);
            assert_eq!(Builder::<()>::from(initial).push_verify().into_bytes(), expected);
            script.scan_and_push_verify();
            assert_eq!(script.as_bytes(), [expected, vec![0x69]].concat());
        }
        // A pushed byte which looks like an opcode cannot be rewritten.
        for builder in [
            Builder::<()>::new().push_opcode(opcode).push_slice([byte]),
            Builder::<()>::new().push_opcode(opcode).push_slice_non_minimal([byte]),
            Builder::<()>::new().push_opcode(opcode).push_int(2).unwrap(),
            Builder::<()>::new().push_opcode(opcode).push_int_unchecked(2),
            Builder::<()>::new().push_opcode(opcode).push_int_non_minimal(2),
        ] {
            let expected = [builder.as_bytes().to_vec(), vec![0x69]].concat();
            assert_eq!(builder.push_verify().into_bytes(), expected);
        }
    }
    for bytes in [vec![], vec![0x51], vec![1, 0x87], vec![0x87, 0x4c], vec![2, 0xac]] {
        let expected = [bytes.clone(), vec![0x69]].concat();
        let mut script = ScriptBuf::<()>::from_bytes(bytes.clone());
        script.scan_and_push_verify();
        assert_eq!(script.as_bytes(), expected);
        assert_eq!(Builder::<()>::from(bytes).push_verify().into_bytes(), expected);
    }
}

#[test]
fn builder_views_capacity_display_and_collection_contracts() {
    let builder = Builder::<()>::with_capacity(64);
    assert!(builder.is_empty());
    assert_eq!(builder.len(), 0);
    assert!(builder.into_script().capacity() >= 64);
    let builder = Builder::<()>::new().push_opcode(OP_2).push_opcode(OP_EQUAL);
    assert_eq!(builder.len(), 2);
    assert!(!builder.is_empty());
    assert_eq!(builder.as_script().as_bytes(), [0x52, 0x87]);
    assert_eq!(builder.to_string(), "OP_2 OP_EQUAL");
    assert_eq!(format!("{builder:?}"), builder.to_string());
    // Collection output cannot depend on the iterator's size-hint threshold.
    for count in 0..=8 {
        let instructions = vec![Instruction::Op(OP_CHECKSIG); count];
        let script: ScriptBuf<()> = instructions.clone().into_iter().collect();
        assert_eq!(script.as_bytes(), vec![0xac; count]);
        let mut iter = instructions.into_iter();
        let script: ScriptBuf<()> = core::iter::from_fn(|| iter.next()).collect();
        assert_eq!(script.as_bytes(), vec![0xac; count]);
    }
}

#[test]
fn verify_after_raw_opcode_appends_never_rewrites_pushed_data() {
    for (header, length_bytes) in
        [(0x01, vec![]), (0x4c, vec![1]), (0x4d, vec![1, 0]), (0x4e, vec![1, 0, 0, 0])]
    {
        for opcode in [OP_EQUAL, OP_NUMEQUAL, OP_CHECKSIG, OP_CHECKMULTISIG] {
            let prefix = [vec![header], length_bytes.clone()].concat();
            // Appending this raw byte completes a data push, not an opcode.
            let builder = Builder::<()>::from(prefix.clone()).push_opcode(opcode);
            let expected = [prefix.clone(), vec![opcode.to_u8(), 0x69]].concat();
            assert_eq!(builder.push_verify().into_bytes(), expected);
            let builder = prefix
                .iter()
                .fold(Builder::<()>::new(), |builder, byte| {
                    builder.push_opcode(Opcode::from(*byte))
                })
                .push_opcode(opcode);
            assert_eq!(builder.push_verify().into_bytes(), expected);
        }
    }
    // A slice append may also complete an earlier raw push. In this example
    // its length byte is the payload, leaving OP_EQUAL as the actual last opcode.
    let expected = [1, 1, 0x88];
    assert_eq!(
        Builder::<()>::from(vec![1]).push_slice([0x87]).push_verify().into_bytes(),
        expected
    );
    assert_eq!(
        Builder::<()>::from(vec![1]).push_slice_non_minimal([0x87]).push_verify().into_bytes(),
        expected
    );
}
