// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "tidecoin-node-validation")]
use primitives as p;
#[path = "../../primitives/tests/common/block_cases.rs"]
mod block_cases;
use internals::hex::DisplayHex as _;
use node_parity::{validation, TidecoinNodeHarness};
use serde_json::{json, Value};
use tidecoin::hashes::sha256;

#[test]
fn block_helper_fixtures_match_original_node() {
    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    let mut inputs = Vec::new();
    for (name, block) in block_cases::block_cases() {
        inputs.push((name,json!({"op":"block_inspection","block":encoding::encode_to_vec(&block).to_lower_hex_string()})));
    }
    for (name, bytes) in block_cases::header_cases() {
        inputs.push((name, json!({"op":"header_inspection","header":bytes.to_lower_hex_string()})));
    }
    let mut minimal = block_cases::header();
    minimal.version = p::block::Version::with_base_version(2, 20).with_auxpow(true);
    inputs.push((
        "minimal-original".to_owned(),
        json!({"op":"minimal_auxpow", "header":minimal.pure_header_bytes().to_lower_hex_string()}),
    ));
    for version in block_cases::versions() {
        inputs
            .push((format!("version-{version}"), json!({"op":"block_version","version":version})));
    }
    let mut cases = Vec::new();
    // Keep multi-megabyte boundary cases out of a single large request batch.
    for (name, request) in inputs {
        let result = validation::run(std::slice::from_ref(&request)).unwrap().remove(0);
        assert!(result.get("error").is_none(), "{name}: {result}");
        let input = serde_json::to_vec(&request).unwrap();
        cases.push(json!({"name":name,"input_sha256":sha256::Hash::hash(&input).to_string(),"node":result}));
    }
    let sources = [
        "src/validation.cpp",
        "src/primitives/pureheader.h",
        "src/primitives/block.h",
        "src/auxpow.h",
        "src/auxpow.cpp",
        "src/primitives/transaction.h",
        "src/consensus/consensus.h",
        "src/consensus/merkle.cpp",
        "src/consensus/validation.h",
        "src/consensus/tx_check.cpp",
    ];
    let mut hashes = serde_json::Map::new();
    for path in sources {
        hashes.insert(
            path.to_owned(),
            json!(sha256::Hash::hash(&std::fs::read(node.node_repo().join(path)).unwrap())
                .to_string()),
        );
    }
    let actual = json!({"node_revision":include_str!("../../node-parity/NODE_REVISION").trim(),"source_sha256":hashes,"cases":cases});
    if let Some(output) = std::env::var_os("TIDECOIN_CAPTURE_BLOCK_FIXTURE") {
        // Explicit fixture-generation mode; never set in ordinary tests or CI.
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(node.node_repo())
            .args(["diff", "--quiet", "HEAD"])
            .status()
            .unwrap()
            .success());
        std::fs::write(output, serde_json::to_string_pretty(&actual).unwrap() + "\n").unwrap();
    } else {
        let expected: Value =
            serde_json::from_str(include_str!("../../primitives/tests/data/block_helpers.json"))
                .unwrap();
        assert_eq!(actual, expected);
    }
}
