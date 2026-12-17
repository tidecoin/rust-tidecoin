// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "alloc")]

use serde_json::Value;
use tidecoin_primitives::script::{
    encode_scriptnum, is_minimally_encoded_scriptnum, read_scriptbool, read_scriptint_non_minimal,
    read_scriptnum, write_scriptint, PushBytes, Script, ScriptBuf, ScriptIntError,
};

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn number_and_boolean_helpers_match_original_node() {
    let fixture: Value = serde_json::from_str(include_str!("data/script_numbers.json")).unwrap();
    for row in fixture["cases"].as_array().unwrap() {
        let text = row["request"]["data"].as_str().unwrap();
        let bytes = decode_hex(text);
        assert_eq!(read_scriptbool(&bytes), row["node"]["truth"].as_bool().unwrap(), "{text}");
        for number in row["node"]["numbers"].as_array().unwrap() {
            let maximum = number["maximum"].as_u64().unwrap() as usize;
            let minimal = number["minimal"].as_bool().unwrap();
            let expected = match number["error"].as_str() {
                Some("script number overflow") => Err(ScriptIntError::NumericOverflow),
                Some("non-minimally encoded script number") => Err(ScriptIntError::NonMinimal),
                Some(error) => panic!("unexpected node error: {error}"),
                None => Ok(number["value"].as_i64().unwrap()),
            };
            assert_eq!(read_scriptnum(&bytes, minimal, maximum), expected, "{text}: {number}");
            if minimal {
                assert_eq!(
                    is_minimally_encoded_scriptnum(&bytes, maximum),
                    expected.is_ok(),
                    "{text}: {number}"
                );
                let push: &PushBytes = bytes.as_slice().try_into().unwrap();
                if maximum == 4 {
                    assert_eq!(push.read_scriptint().map(i64::from), expected, "{text}");
                } else if maximum == 5 {
                    assert_eq!(push.read_cltv_scriptint(), expected, "{text}");
                }
            } else if maximum == 4 {
                assert_eq!(read_scriptint_non_minimal(&bytes).map(i64::from), expected, "{text}");
            }
        }
    }
}

#[test]
fn integer_writers_match_original_node_and_preserve_unused_buffer() {
    let fixture: Value = serde_json::from_str(include_str!("data/script_build.json")).unwrap();
    for row in fixture["cases"].as_array().unwrap() {
        let Some(value) = row["request"]["value"].as_i64() else { continue };
        let pushed = decode_hex(row["node"]["bytes"].as_str().unwrap());
        // CScript << CScriptNum uses a direct push for these at-most-nine bytes.
        assert_eq!(usize::from(pushed[0]), pushed.len() - 1);
        let expected = &pushed[1..];
        assert_eq!(encode_scriptnum(value), expected, "{value}");
        if expected.len() <= 8 {
            let mut out = [0x55; 8];
            let length = write_scriptint(&mut out, value);
            assert_eq!(length, expected.len(), "{value}");
            assert_eq!(&out[..length], expected, "{value}");
            assert!(out[length..].iter().all(|byte| *byte == 0x55));
        }
    }
}

#[test]
#[should_panic(expected = "encoded script integer exceeds output buffer")]
fn legacy_fixed_buffer_writer_rejects_nine_byte_minimum() {
    write_scriptint(&mut [0; 8], i64::MIN);
}

#[test]
fn public_number_decoder_eight_byte_negative_does_not_overflow() {
    assert_eq!(read_scriptnum(&[0xff; 8], true, 8), Ok(-i64::MAX));
}

#[test]
fn public_number_decoder_handles_full_i64_range() {
    // These wider limits belong to the Rust helper API; interpreter callers
    // use only four or five bytes. No wider C++ execution contract is asserted.
    for value in [i64::MIN, i64::MIN + 1, -(1i64 << 55), -128, -1, 0, 1, 128, 1i64 << 55, i64::MAX]
    {
        let encoded = encode_scriptnum(value);
        for minimal in [false, true] {
            assert_eq!(read_scriptnum(&encoded, minimal, encoded.len()), Ok(value), "{value}");
        }
        if !encoded.is_empty() {
            assert_eq!(
                read_scriptnum(&encoded, false, encoded.len() - 1),
                Err(ScriptIntError::NumericOverflow)
            );
        }
    }
    // Positive 2^63 and negative -(2^63+1) do not fit, regardless of max_len.
    for bytes in
        [vec![0, 0, 0, 0, 0, 0, 0, 0x80, 0], vec![1, 0, 0, 0, 0, 0, 0, 0x80, 0x80], vec![0xff; 16]]
    {
        for minimal in [false, true] {
            assert_eq!(
                read_scriptnum(&bytes, minimal, usize::MAX),
                Err(ScriptIntError::NumericOverflow)
            );
        }
    }
    for value in [-1, 0, 1] {
        let mut bytes = vec![0; 128];
        bytes[0] = i32::abs(value) as u8;
        if value < 0 {
            bytes[127] = 0x80;
        }
        assert_eq!(read_scriptnum(&bytes, false, 128), Ok(i64::from(value)));
        assert_eq!(read_scriptnum(&bytes, true, 128), Err(ScriptIntError::NonMinimal));
        assert_eq!(read_scriptnum(&bytes, true, 127), Err(ScriptIntError::NumericOverflow));
    }
}

#[test]
fn script_formatting_preserves_data_and_reports_truncated_pushes() {
    // Display is a Rust API contract, not the node's RPC assembly spelling.
    let cases = [
        ("", ""),
        ("004c004d00004e00000000", "OP_0 OP_PUSHDATA1 OP_PUSHDATA2 OP_PUSHDATA4"),
        ("51018769", "OP_1 OP_PUSHBYTES_1 87 OP_VERIFY"),
        ("0200ff", "OP_PUSHBYTES_2 00ff"),
        ("02ff", "OP_PUSHBYTES_2 <push past end>"),
        ("4c02ff", "OP_PUSHDATA1 <push past end>"),
        ("4d0200ff", "OP_PUSHDATA2 <push past end>"),
        ("4e02000000ff", "OP_PUSHDATA4 <push past end>"),
        ("4c", "<unexpected end>"),
        ("4d01", "<unexpected end>"),
        ("4e010000", "<unexpected end>"),
    ];
    for (hex, expected) in cases {
        let bytes = decode_hex(hex);
        let script = Script::<()>::from_bytes(&bytes);
        let owned = ScriptBuf::<()>::from(bytes.clone());
        assert_eq!(script.to_string(), expected);
        assert_eq!(owned.to_string(), expected);
        assert_eq!(format!("{script:?}"), format!("Script({expected})"));
        assert_eq!(format!("{owned:?}"), format!("Script({expected})"));
        #[cfg(feature = "hex")]
        {
            assert_eq!(format!("{script:x}"), hex);
            assert_eq!(format!("{owned:X}"), hex.to_uppercase());
        }
    }
}
