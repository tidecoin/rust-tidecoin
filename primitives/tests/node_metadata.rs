// SPDX-License-Identifier: CC0-1.0

//! Node-captured metadata, with explicit differences for Rust display/API contracts.
//! Regenerate with `contrib/generate_node_metadata.py`; the product's node-enabled
//! test replays this fixture against the pinned checkout and checks source hashes.

use serde_json::Value;
#[cfg(feature = "alloc")]
use tidecoin_primitives::opcodes::{all::*, Opcode};
use tidecoin_primitives::pq::{PqScheme, PqSignatureSize};

fn metadata() -> Value {
    serde_json::from_str::<Value>(include_str!("data/node_metadata.json")).unwrap()["metadata"]
        .clone()
}

fn number(value: &Value) -> usize {
    usize::try_from(value.as_u64().unwrap()).unwrap()
}

#[test]
#[cfg(feature = "alloc")]
fn all_opcode_bytes_names_and_small_integers() {
    let data = metadata();
    let opcodes = data["opcodes"].as_array().unwrap();
    assert_eq!(opcodes.len(), 256);
    for (index, row) in opcodes.iter().enumerate() {
        let byte = u8::try_from(index).unwrap();
        assert_eq!(number(&row["byte"]), index);
        let opcode = Opcode::from(byte);
        assert_eq!(opcode.to_u8(), byte);
        // Rust names direct pushes and reserved high bytes individually, and
        // preserves the rust-bitcoin spelling of small integers and CLTV/CSV.
        let node_name = row["name"].as_str().unwrap();
        let name = match byte {
            0x00..=0x4b => {
                assert_eq!(node_name, if byte == 0 { "0" } else { "OP_UNKNOWN" });
                format!("OP_PUSHBYTES_{byte}")
            }
            0x4f => {
                assert_eq!(node_name, "-1");
                "OP_1NEGATE".into()
            }
            0x51..=0x60 => {
                assert_eq!(node_name, row["small_integer"].to_string());
                format!("OP_{}", row["small_integer"])
            }
            0xb1 => {
                assert_eq!(node_name, "OP_CHECKLOCKTIMEVERIFY");
                "OP_CLTV".into()
            }
            0xb2 => {
                assert_eq!(node_name, "OP_CHECKSEQUENCEVERIFY");
                "OP_CSV".into()
            }
            0xbb..=0xfe => {
                assert_eq!(node_name, "OP_UNKNOWN");
                format!("OP_RETURN_{byte}")
            }
            _ => node_name.to_owned(),
        };
        assert_eq!(opcode.as_str(), name, "opcode {byte:#04x}");
        assert_eq!(opcode.to_string(), name);
        assert_eq!(format!("{opcode:?}"), name);
        #[cfg(feature = "serde")]
        assert_eq!(serde_json::to_value(opcode).unwrap(), name);

        // DecodeOP_N also accepts zero. Rust's decode_pushnum intentionally
        // only decodes OP_1..OP_16, excluding OP_0 and OP_1NEGATE.
        let expected = row["small_integer"]
            .as_u64()
            .filter(|value| *value != 0)
            .map(|value| u8::try_from(value).unwrap());
        assert_eq!(opcode.decode_pushnum(), expected, "opcode {byte:#04x}");
    }
}

#[test]
#[cfg(feature = "alloc")]
fn named_opcode_constants_and_aliases() {
    for (opcode, byte) in [
        (OP_0, 0x00),
        (OP_FALSE, 0x00),
        (OP_TRUE, 0x51),
        (OP_PUSHBYTES_75, 0x4b),
        (OP_PUSHDATA1, 0x4c),
        (OP_PUSHDATA2, 0x4d),
        (OP_PUSHDATA4, 0x4e),
        (OP_1NEGATE, 0x4f),
        (OP_RESERVED, 0x50),
        (OP_1, 0x51),
        (OP_16, 0x60),
        (OP_CODESEPARATOR, 0xab),
        (OP_CHECKSIG, 0xac),
        (OP_CHECKSIGVERIFY, 0xad),
        (OP_CHECKMULTISIG, 0xae),
        (OP_CHECKMULTISIGVERIFY, 0xaf),
        (OP_CLTV, 0xb1),
        (OP_NOP2, 0xb1),
        (OP_CSV, 0xb2),
        (OP_NOP3, 0xb2),
        (OP_SHA512, 0xb3),
        (OP_NOP4, 0xb3),
        (OP_CHECKSIGADD, 0xba),
        (OP_RETURN_187, 0xbb),
        (OP_RETURN_254, 0xfe),
        (OP_INVALIDOPCODE, 0xff),
    ] {
        assert_eq!(opcode, Opcode::from(byte));
        assert_eq!(opcode.to_u8(), byte);
    }
}

#[test]
fn pq_scheme_prefixes_cover_the_entire_byte_range() {
    let known = [
        PqScheme::Falcon512,
        PqScheme::Falcon1024,
        PqScheme::MlDsa44,
        PqScheme::MlDsa65,
        PqScheme::MlDsa87,
    ];
    assert_eq!(PqScheme::KNOWN, known);
    let data = metadata();
    let schemes = data["schemes"].as_array().unwrap();
    assert_eq!(schemes.len(), known.len());
    for byte in 0..=u8::MAX {
        let expected = schemes
            .iter()
            .position(|row| number(&row["prefix"]) == usize::from(byte))
            .map(|index| known[index]);
        assert_eq!(PqScheme::from_prefix(byte), expected, "prefix {byte:#04x}");
        if let Some(scheme) = expected {
            assert_eq!(scheme.prefix(), byte);
        }
    }
}

#[test]
fn pq_key_and_signature_sizes_match_node_metadata() {
    let data = metadata();
    for row in data["schemes"].as_array().unwrap() {
        let scheme = PqScheme::from_prefix(u8::try_from(number(&row["prefix"])).unwrap()).unwrap();
        assert_eq!(scheme.pubkey_len(), number(&row["pubkey"]));
        assert_eq!(scheme.seckey_len(), number(&row["seckey"]));
        assert_eq!(scheme.prefixed_pubkey_len(), number(&row["prefixed_pubkey"]));
        // This helper describes a scheme prefix plus raw secret, not historical WIF layout.
        assert_eq!(scheme.prefixed_seckey_len(), number(&row["seckey"]) + 1);
        assert_eq!(scheme.max_sig_len(), number(&row["maximum_signature"]));
        assert_eq!(scheme.local_signing_max_sig_len(), number(&row["local_signature"]));
        assert_eq!(scheme.max_sig_len_in_script(), number(&row["maximum_script_signature"]));
        assert_eq!(
            PqSignatureSize::Maximum.signature_len_in_script(Some(scheme)),
            number(&row["maximum_script_signature"])
        );
        assert_eq!(
            PqSignatureSize::LocalSigning.signature_len_in_script(Some(scheme)),
            number(&row["local_script_signature"])
        );
    }
}

#[test]
fn unknown_scheme_estimates_match_node_dummy_creators() {
    let data = metadata();
    assert_eq!(
        PqSignatureSize::LocalSigning.signature_len_in_script(None),
        number(&data["unknown_local"])
    );
    assert_eq!(
        PqSignatureSize::Maximum.signature_len_in_script(None),
        number(&data["unknown_maximum"])
    );
}

#[test]
fn pqhd_seed_lengths_match_original_keygen_inputs() {
    // src/pq/pqhd_keygen.cpp selects these seed widths before invoking the
    // original deterministic key generators. Its source hash is in the fixture.
    for (scheme, bytes) in [
        (PqScheme::Falcon512, 48),
        (PqScheme::Falcon1024, 48),
        (PqScheme::MlDsa44, 32),
        (PqScheme::MlDsa65, 32),
        (PqScheme::MlDsa87, 32),
    ] {
        assert_eq!(scheme.deterministic_seed_len(), bytes);
    }
}

#[test]
fn scheme_activation_matches_node_and_rust_height_domain() {
    let data = metadata();
    for row in data["schemes"].as_array().unwrap() {
        let scheme = PqScheme::from_prefix(u8::try_from(number(&row["prefix"])).unwrap()).unwrap();
        for point in row["activation"].as_array().unwrap() {
            let start = u32::try_from(number(&point[0])).unwrap();
            let height = u32::try_from(number(&point[1])).unwrap();
            assert_eq!(
                scheme.is_allowed_at_height(height, Some(start)),
                point[2].as_bool().unwrap(),
                "{scheme:?}: start {start}, height {height}"
            );
        }
        // None and heights beyond C++'s int range are Rust API cases, not extra
        // node comparisons. None means activation never happens.
        let falcon512 = scheme == PqScheme::Falcon512;
        for height in [0, 1, u32::MAX - 1, u32::MAX] {
            assert_eq!(scheme.is_allowed_at_height(height, None), falcon512);
            assert!(scheme.is_allowed_at_height(height, Some(0)));
        }
        assert_eq!(scheme.is_allowed_at_height(u32::MAX - 1, Some(u32::MAX)), falcon512);
        assert!(scheme.is_allowed_at_height(u32::MAX, Some(u32::MAX)));
    }
}
