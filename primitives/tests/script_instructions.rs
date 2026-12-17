// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "alloc")]

use serde_json::Value;
use tidecoin_primitives::script::{Error, Script, ScriptBuf};

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn number(value: &Value) -> usize {
    usize::try_from(value.as_u64().unwrap()).unwrap()
}

#[test]
fn instruction_streams_match_original_node() {
    let fixture: Value =
        serde_json::from_str(include_str!("data/script_instructions.json")).unwrap();
    for (case_index, case) in fixture["cases"].as_array().unwrap().iter().enumerate() {
        let bytes = decode_hex(case["script"].as_str().unwrap());
        let script = Script::<()>::from_bytes(&bytes);
        let mut iter = script.instructions();
        let mut indices = script.instruction_indices();
        let mut minimal = script.instructions_minimal();
        let mut minimal_stopped = false;
        for step in case["node"]["steps"].as_array().unwrap() {
            let offset = number(&step["offset"]);
            assert_eq!(iter.as_script::<()>().as_bytes(), &bytes[offset..]);
            assert_eq!(indices.as_script::<()>().as_bytes(), &bytes[offset..]);
            let instruction = iter.next().unwrap();
            let indexed = indices.next().unwrap();
            if !step["valid"].as_bool().unwrap() {
                assert_eq!(instruction, Err(Error::EarlyEndOfScript), "case {case_index}");
                assert_eq!(indexed, Err(Error::EarlyEndOfScript));
                if !minimal_stopped {
                    // This storage iterator may detect a non-minimal length
                    // header before noticing a missing payload. GetOp itself
                    // does not enforce minimal pushes. Pin this distinction below.
                    assert!(matches!(
                        minimal.next(),
                        Some(Err(Error::EarlyEndOfScript | Error::NonMinimalPush))
                    ));
                }
                break;
            }
            let instruction = instruction.unwrap();
            assert_eq!(indexed.unwrap(), (offset, instruction));
            let end = number(&step["end"]);
            assert_eq!(iter.as_script::<()>().as_bytes(), &bytes[end..]);
            if step["data"].is_null() {
                let opcode = u8::try_from(number(&step["opcode"])).unwrap();
                assert_eq!(instruction.opcode().unwrap().to_u8(), opcode);
                assert!(instruction.push_bytes().is_none());
                // Numeric opcode semantics from original EvalScript; other
                // opcodes do not represent numbers through this Rust API.
                let expected = match opcode {
                    0x4f => Some(-1),
                    0x51..=0x60 => Some(i64::from(opcode) - 0x50),
                    _ => None,
                };
                assert_eq!(instruction.script_num(), expected);
                assert_eq!(instruction.read_int(), expected);
            } else {
                let data = decode_hex(step["data"].as_str().unwrap());
                assert_eq!(instruction.push_bytes().unwrap().as_bytes(), data);
                assert!(instruction.opcode().is_none());
                assert_eq!(instruction.script_num(), step["num4"].as_i64());
                assert_eq!(instruction.read_int(), step["num5"].as_i64());
                // FromIterator uses the private serialized-length helper, but
                // the output uses the node's byte-vector push encoding, which
                // intentionally does not optimize numeric one-byte payloads.
                let rebuilt: ScriptBuf<()> = [instruction].into_iter().collect();
                let serialized = decode_hex(step["serialized"].as_str().unwrap());
                assert_eq!(rebuilt.as_bytes(), serialized);
                let mut appended = ScriptBuf::<()>::new();
                appended.push_instruction(instruction);
                assert_eq!(appended.as_bytes(), serialized);
                // Exercise both sides of Extend's size-hint optimization.
                let many: ScriptBuf<()> = [instruction; 6].into_iter().collect();
                assert_eq!(many.as_bytes(), serialized.repeat(6));
                let mut one = Some(instruction);
                let unknown_hint: ScriptBuf<()> = core::iter::from_fn(|| one.take()).collect();
                assert_eq!(unknown_hint.as_bytes(), serialized);
            }
            if !minimal_stopped {
                if step["minimal"].as_bool().unwrap() {
                    assert_eq!(minimal.next(), Some(Ok(instruction)));
                } else {
                    assert_eq!(minimal.next(), Some(Err(Error::NonMinimalPush)));
                    minimal_stopped = true;
                }
            }
        }
        for _ in 0..3 {
            assert_eq!(iter.next(), None);
            assert_eq!(indices.next(), None);
            assert_eq!(minimal.next(), None);
        }
        assert_eq!(iter.size_hint(), (0, Some(0)));
        assert_eq!(indices.size_hint(), (0, Some(0)));
        assert!(iter.as_script::<()>().is_empty());
        assert!(indices.as_script::<()>().is_empty());
        assert!(minimal.as_script::<()>().is_empty());
    }
}

#[test]
fn indexed_nth_matches_repeated_next_and_node_offsets() {
    let fixture: Value =
        serde_json::from_str(include_str!("data/script_instructions.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let bytes = decode_hex(case["script"].as_str().unwrap());
        let script = Script::<()>::from_bytes(&bytes);
        let steps = case["node"]["steps"].as_array().unwrap();
        for skip in 0..=steps.len() + 1 {
            let mut indexed = script.instruction_indices();
            let actual = indexed.nth(skip);
            if let Some(step) = steps.get(skip).filter(|step| step["valid"] == true) {
                assert_eq!(actual.as_ref().unwrap().as_ref().unwrap().0, number(&step["offset"]));
            }
            for enforce_minimal in [false, true] {
                let mut by_next =
                    tidecoin_primitives::script::InstructionIndices::new(script, enforce_minimal);
                let mut by_nth = by_next.clone();
                // Compare interleaved next/nth, including stopping at errors.
                assert_eq!(by_nth.next(), by_next.next());
                for _ in 0..skip {
                    let _ = by_next.next();
                }
                assert_eq!(by_nth.nth(skip), by_next.next());
                assert_eq!(
                    by_nth.as_script::<()>().as_bytes(),
                    by_next.as_script::<()>().as_bytes()
                );
                assert_eq!(by_nth.collect::<Vec<_>>(), by_next.collect::<Vec<_>>());
            }
        }
    }
}

#[test]
fn truncated_nonminimal_headers_have_an_explicit_iterator_contract() {
    for bytes in [&[0x4c, 2, 0x42][..], &[0x4d, 2, 0, 0x42], &[0x4e, 2, 0, 0, 0, 0x42]] {
        let script = Script::<()>::from_bytes(bytes);
        assert_eq!(script.instructions().next(), Some(Err(Error::EarlyEndOfScript)));
        assert_eq!(script.instructions_minimal().next(), Some(Err(Error::NonMinimalPush)));
    }
    // A truncated length header cannot establish non-minimality.
    for bytes in [&[0x4c][..], &[0x4d, 2], &[0x4e, 2, 0, 0]] {
        assert_eq!(
            Script::<()>::from_bytes(bytes).instructions_minimal().next(),
            Some(Err(Error::EarlyEndOfScript))
        );
    }
}
