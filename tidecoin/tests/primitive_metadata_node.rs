// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "tidecoin-node-validation")]

//! Replay the primitives' ordinary-test fixtures through original node functions.

use node_parity::{validation, TidecoinNodeHarness};
use serde_json::{json, Value};
use tidecoin::hashes::sha256;
use tidecoin::script::{ScriptBufExt, ScriptExt, ScriptPubKeyBuf, ScriptPubKeyExt as _};

#[test]
fn script_number_fixture_and_public_helpers_match_original_node() {
    use tidecoin::script::{
        read_scriptbool, read_scriptint_non_minimal, PushBytes, ScriptIntError,
    };

    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    let fixture: Value =
        serde_json::from_str(include_str!("../../primitives/tests/data/script_numbers.json"))
            .unwrap();
    assert_eq!(fixture["node_revision"], include_str!("../../node-parity/NODE_REVISION").trim());
    for (path, expected) in fixture["source_sha256"].as_object().unwrap() {
        let bytes = std::fs::read(node.node_repo().join(path)).unwrap();
        assert_eq!(sha256::Hash::hash(&bytes).to_string(), expected.as_str().unwrap(), "{path}");
    }
    for chunk in fixture["cases"].as_array().unwrap().chunks(128) {
        let requests: Vec<_> = chunk.iter().map(|case| case["request"].clone()).collect();
        let results = validation::run(&requests).unwrap();
        assert_eq!(results.len(), chunk.len());
        for (case, result) in chunk.iter().zip(results) {
            assert_eq!(result, case["node"]);
            let text = case["request"]["data"].as_str().unwrap();
            let bytes: Vec<_> = (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect();
            assert_eq!(read_scriptbool(&bytes), result["truth"].as_bool().unwrap(), "{text}");
            let push: &PushBytes = bytes.as_slice().try_into().unwrap();
            for number in result["numbers"].as_array().unwrap() {
                let expected = match number["error"].as_str() {
                    Some("script number overflow") => Err(ScriptIntError::NumericOverflow),
                    Some("non-minimally encoded script number") => Err(ScriptIntError::NonMinimal),
                    Some(error) => panic!("unexpected node error: {error}"),
                    None => Ok(number["value"].as_i64().unwrap()),
                };
                match (number["maximum"].as_u64().unwrap(), number["minimal"].as_bool().unwrap()) {
                    (4, false) => assert_eq!(
                        read_scriptint_non_minimal(&bytes).map(i64::from),
                        expected,
                        "{text}"
                    ),
                    (4, true) => {
                        assert_eq!(push.read_scriptint().map(i64::from), expected, "{text}")
                    }
                    (5, true) => assert_eq!(push.read_cltv_scriptint(), expected, "{text}"),
                    _ => (),
                }
            }
        }
    }
}

#[test]
fn script_build_fixture_and_public_inspection_match_original_node() {
    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    let fixture: Value =
        serde_json::from_str(include_str!("../../primitives/tests/data/script_build.json"))
            .unwrap();
    assert_eq!(fixture["node_revision"], include_str!("../../node-parity/NODE_REVISION").trim());
    for (path, expected) in fixture["source_sha256"].as_object().unwrap() {
        let bytes = std::fs::read(node.node_repo().join(path)).unwrap();
        assert_eq!(sha256::Hash::hash(&bytes).to_string(), expected.as_str().unwrap(), "{path}");
    }
    for chunk in fixture["cases"].as_array().unwrap().chunks(128) {
        let requests: Vec<_> = chunk.iter().map(|case| case["request"].clone()).collect();
        let results = validation::run(&requests).unwrap();
        assert_eq!(results.len(), chunk.len());
        for (case, result) in chunk.iter().zip(results) {
            assert_eq!(result, case["node"]);
            if let Some(text) = case["request"]["script"].as_str() {
                let bytes: Vec<_> = (0..text.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                    .collect();
                let script = ScriptPubKeyBuf::from_bytes(bytes);
                assert_eq!(
                    ScriptExt::count_sigops(script.as_script()) as u64,
                    result["accurate"].as_u64().unwrap()
                );
                assert_eq!(
                    ScriptExt::count_sigops_legacy(script.as_script()) as u64,
                    result["legacy"].as_u64().unwrap()
                );
                assert_eq!(script.is_push_only(), result["push_only"].as_bool().unwrap());
                // Use the original parser's final instruction to distinguish
                // opcode rewriting from bytes which only look like opcodes.
                let bytes = script.as_bytes();
                let rewrite = if result["last"]["data"].is_null() {
                    match result["last"]["opcode"].as_u64() {
                        Some(0x87) => Some(0x88),
                        Some(0x9c) => Some(0x9d),
                        Some(0xac) => Some(0xad),
                        Some(0xae) => Some(0xaf),
                        _ => None,
                    }
                } else {
                    None
                };
                let mut expected = bytes.to_vec();
                if let Some(opcode) = rewrite {
                    *expected.last_mut().unwrap() = opcode;
                } else {
                    expected.push(0x69);
                }
                let builder = if let Some((last, prefix)) = bytes.split_last() {
                    tidecoin::script::Builder::<()>::from(prefix.to_vec())
                        .push_opcode(tidecoin::opcodes::Opcode::from(*last))
                } else {
                    tidecoin::script::Builder::new()
                };
                assert_eq!(builder.push_verify().into_bytes(), expected);
            }
        }
    }
}

#[test]
fn script_instruction_fixture_and_public_offsets_match_original_node() {
    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    let fixture: Value =
        serde_json::from_str(include_str!("../../primitives/tests/data/script_instructions.json"))
            .unwrap();
    assert_eq!(fixture["node_revision"], include_str!("../../node-parity/NODE_REVISION").trim());
    for (path, expected) in fixture["source_sha256"].as_object().unwrap() {
        let bytes = std::fs::read(node.node_repo().join(path)).unwrap();
        assert_eq!(sha256::Hash::hash(&bytes).to_string(), expected.as_str().unwrap(), "{path}");
    }
    for chunk in fixture["cases"].as_array().unwrap().chunks(64) {
        let requests: Vec<_> = chunk
            .iter()
            .map(|case| json!({"op":"script_instructions", "script":case["script"]}))
            .collect();
        let results = validation::run(&requests).unwrap();
        assert_eq!(results.len(), chunk.len());
        for (case, node) in chunk.iter().zip(results) {
            assert_eq!(node, case["node"]);
            let text = case["script"].as_str().unwrap();
            let bytes: Vec<_> = (0..text.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
                .collect();
            let script = ScriptPubKeyBuf::from_bytes(bytes);
            for (skip, step) in node["steps"].as_array().unwrap().iter().enumerate() {
                if step["valid"] == true {
                    // Explicitly use the product extension trait, not just the
                    // underlying primitive's inherent method.
                    let (offset, instruction) = ScriptExt::instruction_indices(script.as_script())
                        .nth(skip)
                        .unwrap()
                        .unwrap();
                    assert_eq!(offset as u64, step["offset"].as_u64().unwrap());
                    if let Some(serialized) = step["serialized"].as_str() {
                        let mut rebuilt = ScriptPubKeyBuf::new();
                        ScriptBufExt::push_instruction(&mut rebuilt, instruction);
                        let actual: String =
                            rebuilt.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
                        assert_eq!(actual, serialized);
                    }
                }
            }
        }
    }
}

#[test]
fn primitive_metadata_fixture_matches_original_node() {
    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    let fixture: Value =
        serde_json::from_str(include_str!("../../primitives/tests/data/node_metadata.json"))
            .unwrap();
    assert_eq!(fixture["node_revision"], include_str!("../../node-parity/NODE_REVISION").trim());
    for (path, expected) in fixture["source_sha256"].as_object().unwrap() {
        let bytes = std::fs::read(node.node_repo().join(path)).unwrap();
        assert_eq!(sha256::Hash::hash(&bytes).to_string(), expected.as_str().unwrap(), "{path}");
    }
    let results = validation::run(&[json!({"op": "primitive_metadata"})]).unwrap();
    assert_eq!(results[0], fixture["metadata"]);
}

#[test]
fn witness_shapes_fixture_and_public_helpers_match_original_node() {
    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    let fixture: Value =
        serde_json::from_str(include_str!("../../primitives/tests/data/witness_shapes.json"))
            .unwrap();
    assert_eq!(fixture["node_revision"], include_str!("../../node-parity/NODE_REVISION").trim());
    for (path, expected) in fixture["source_sha256"].as_object().unwrap() {
        let bytes = std::fs::read(node.node_repo().join(path)).unwrap();
        assert_eq!(sha256::Hash::hash(&bytes).to_string(), expected.as_str().unwrap(), "{path}");
    }
    for chunk in fixture["cases"].as_array().unwrap().chunks(128) {
        let requests: Vec<_> = chunk
            .iter()
            .map(|case| json!({"op": "witness_shape", "script": case["script"]}))
            .collect();
        let results = validation::run(&requests).unwrap();
        assert_eq!(results.len(), chunk.len());
        for (case, node) in chunk.iter().zip(results) {
            assert_eq!(node, case["node"], "{}", case["script"]);
            let text = case["script"].as_str().unwrap();
            let bytes: Vec<_> = (0..text.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
                .collect();
            let script = ScriptPubKeyBuf::from_bytes(bytes);
            assert_eq!(
                script.witness_version().map(|version| u64::from(version.to_num())),
                node["version"].as_u64(),
                "{text}"
            );
            assert_eq!(script.is_p2wpkh(), node["solver"] == "witness_v0_keyhash", "{text}");
            assert_eq!(script.is_p2wsh(), node["solver"] == "witness_v0_scripthash", "{text}");
            assert_eq!(
                script.is_p2wsh512(),
                node["solver"] == "witness_v1_scripthash_512",
                "{text}"
            );
            assert_eq!(script.is_p2a(), text == "51024e73", "{text}");
        }
    }
}
