// SPDX-License-Identifier: CC0-1.0
#![cfg(not(feature = "alloc"))]
//! Exercise the separate no-alloc header encoder against original-node bytes.
use encoding::{Decodable as _, Decoder as _, Encodable as _, Encoder as _, ExactSizeEncoder as _};
use tidecoin_primitives::block::Header;

#[test]
fn plain_header_matches_original_node_without_alloc() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("data/block_helpers.json")).unwrap();
    let node =
        &fixture["cases"].as_array().unwrap().iter().find(|row| row["name"] == "plain").unwrap()
            ["node"];
    let hex = node["canonical"].as_str().unwrap();
    let expected: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let header: Header = encoding::decode_from_slice(&expected).unwrap();
    let hash_hex = node["hash"].as_str().unwrap();
    let mut hash_bytes: Vec<u8> = (0..hash_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hash_hex[i..i + 2], 16).unwrap())
        .collect();
    hash_bytes.reverse(); // The node displays block hashes in reverse byte order.
    assert_eq!(header.block_hash().to_byte_array().as_slice(), hash_bytes);
    assert_eq!(header.pure_header_bytes().as_slice(), expected);
    let mut encoder = header.encoder();
    let mut encoded = Vec::new();
    loop {
        assert_eq!(encoder.len(), expected.len() - encoded.len());
        encoded.extend_from_slice(encoder.current_chunk());
        if !encoder.advance() {
            break;
        }
    }
    assert_eq!(encoded, expected);
    assert_eq!(encoder.len(), 0);
    assert!(!encoder.advance());
    assert!(encoder.current_chunk().is_empty());
    for size in [1, 2, 7, 31, 79, 80] {
        let mut decoder = Header::decoder();
        for chunk in expected.chunks(size) {
            let mut view = chunk;
            decoder.push_bytes(&mut view).unwrap();
            assert!(view.is_empty());
        }
        assert_eq!(decoder.end().unwrap(), header);
    }
}
