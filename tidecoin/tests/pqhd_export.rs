// SPDX-License-Identifier: CC0-1.0
//! Public test seeds exported by the 1.0.1 wallet RPC, with keys derived by its
//! descriptor implementation. Ordinary runs use the recorded node results;
//! required-node runs also check the source revision and file hashes.

use std::{env, fs, path::Path, process::Command};

use internals::hex::DisplayHex as _;
use serde_json::Value;
use tidecoin::{hashes::sha256, hex, pqhd::SeedId, PqhdKeyExpression};

#[test]
fn exported_master_seeds_match_node_ids_and_all_scheme_keys() {
    let vectors: Value =
        serde_json::from_str(include_str!("data/pqhd_export_vectors.json")).unwrap();
    assert_eq!(vectors["schema_version"], 1);
    assert_eq!(
        vectors["source_node_commit"],
        include_str!("../../node-parity/NODE_REVISION").trim()
    );
    if let Ok(repo) = env::var("TIDECOIN_NODE_REPO") {
        let revision = Command::new("git")
            .args(["-C", &repo, "rev-parse", "HEAD"])
            .output()
            .expect("node source revision");
        assert!(revision.status.success());
        assert_eq!(
            String::from_utf8(revision.stdout).unwrap().trim(),
            vectors["source_node_commit"].as_str().unwrap()
        );
        for (path, expected) in vectors["source_files"].as_object().unwrap() {
            let bytes = fs::read(Path::new(&repo).join(path)).expect("node fixture source");
            assert_eq!(
                sha256::Hash::hash(&bytes).to_string(),
                expected.as_str().unwrap(),
                "{path}"
            );
        }
    } else {
        assert_ne!(env::var("TIDECOIN_NODE_PARITY_REQUIRED").as_deref(), Ok("1"));
    }

    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 30);
    let seeds = [
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".to_owned(),
        format!("{}01", "00".repeat(31)),
        "11".repeat(32),
    ];
    for (index, case) in cases.iter().enumerate() {
        let seed_hex = case["exported_seed"].as_str().unwrap();
        assert_eq!(seed_hex, seeds[index / 10]);
        let seed = hex::decode_to_array::<32>(seed_hex).unwrap();
        // Raw seed bytes are decoded in order, never as a uint256 or a number.
        assert_eq!(seed.to_lower_hex_string(), seed_hex);
        let seed_id = SeedId::compute(&seed);
        assert_eq!(seed_id.to_string(), case["seed_id"].as_str().unwrap());
        let expression: PqhdKeyExpression =
            case["key_expression"].as_str().unwrap().parse().unwrap();
        assert_eq!(expression.seed_id(), seed_id);
        let key = expression.derive_public_key(&seed, None).unwrap();
        assert_eq!(key.scheme().prefix(), 7 + ((index % 10) / 2) as u8);
        assert_eq!(
            key.to_prefixed_bytes().to_lower_hex_string(),
            case["public_key"].as_str().unwrap(),
            "case {index}: {expression}"
        );
    }
}
