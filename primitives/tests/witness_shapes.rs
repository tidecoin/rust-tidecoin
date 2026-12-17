// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "alloc")]

//! Node-captured shape recognition, separately from Rust container validation.

use serde_json::Value;
use tidecoin_primitives::script::{
    validate_witness_program, ParsedWitnessProgram, WitnessProgramClass as Class,
    WitnessProgramError as Error, P2A_PROGRAM, WITNESS_PROGRAM_MAX_SIZE, WITNESS_PROGRAM_MIN_SIZE,
};

fn decode_hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn witness_shapes_match_original_node_fixture() {
    let fixture: Value = serde_json::from_str(include_str!("data/witness_shapes.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2518);
    for row in cases {
        let text = row["script"].as_str().unwrap();
        let script = decode_hex(text);
        let expected = &row["node"];
        let parsed = ParsedWitnessProgram::parse_script_pubkey(&script);
        assert_eq!(parsed.is_some(), expected["recognized"].as_bool().unwrap(), "{text}");
        if let Some(parsed) = parsed {
            let version = u8::try_from(expected["version"].as_u64().unwrap()).unwrap();
            let program = decode_hex(expected["program"].as_str().unwrap());
            let class = match expected["solver"].as_str().unwrap() {
                "witness_v0_keyhash" => Class::P2wpkh,
                "witness_v0_scripthash" => Class::P2wsh,
                "witness_v1_scripthash_512" => Class::P2wsh512,
                // P2A is a Rust shape tag, not a special node Solver/policy rule.
                "nonstandard" if version == 1 && program == [0x4e, 0x73] => Class::P2a,
                "nonstandard" => Class::Upgradable,
                other => panic!("unexpected node witness class {other}"),
            };
            assert_eq!(parsed.version(), version, "{text}");
            assert_eq!(parsed.program(), program, "{text}");
            assert_eq!(parsed.class(), class, "{text}");
            assert_eq!(ParsedWitnessProgram::from_program(version, &program), parsed);
        } else {
            assert!(expected["version"].is_null());
            assert!(expected["program"].is_null());
        }
    }
}

#[test]
fn witness_container_lengths_are_not_output_recognition() {
    assert_eq!(WITNESS_PROGRAM_MIN_SIZE, 2);
    assert_eq!(WITNESS_PROGRAM_MAX_SIZE, 64);
    assert_eq!(P2A_PROGRAM, [0x4e, 0x73]);
    for version in 0..=u8::MAX {
        for size in (0..=76).chain([usize::MAX]) {
            // This helper validates storage lengths, not the version range,
            // address namespace, activation, or a script's witness shape.
            let expected = if size < 2 || size > 64 {
                Err(Error::InvalidLength(size))
            } else if version == 0 && ![20, 32].contains(&size) {
                Err(Error::InvalidSegwitV0Length(size))
            } else {
                Ok(())
            };
            assert_eq!(validate_witness_program(version, size), expected, "v{version}/{size}");
        }
    }
    for version in [1, 2, 16] {
        for size in [41, 63, 64] {
            let script = [vec![0x50 + version, size], vec![0x42; usize::from(size)]].concat();
            assert!(validate_witness_program(version, usize::from(size)).is_ok());
            assert_eq!(
                ParsedWitnessProgram::parse_script_pubkey(&script).is_some(),
                version == 1 && size == 64
            );
        }
    }
}

#[test]
fn unchecked_program_views_preserve_the_supplied_data() {
    // from_program deliberately makes a view without doing parser validation.
    for (version, program) in [(0, vec![]), (1, vec![7]), (16, vec![3; 65]), (255, vec![4; 32])] {
        let view = ParsedWitnessProgram::from_program(version, &program);
        assert_eq!(view.version(), version);
        assert_eq!(view.program(), program);
        assert_eq!(view.class(), Class::Upgradable);
    }
}
