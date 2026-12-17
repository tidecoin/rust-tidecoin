// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "tidecoin-node-validation")]
use primitives as p;
#[path = "../../primitives/tests/common/transaction_cases.rs"]
mod transaction_cases;
use internals::hex::DisplayHex as _;
use node_parity::{validation, TidecoinNodeHarness};
use serde_json::{json, Value};
use tidecoin::hashes::sha256;

#[test]
fn transaction_helper_fixtures_match_original_node() {
    let Some(node) = TidecoinNodeHarness::optional_from_env() else { return };
    let cases = transaction_cases::cases();
    let requests: Vec<_> = cases.iter().map(|(_, tx)| json!({"op":"transaction_inspection","tx":encoding::encode_to_vec(tx).to_lower_hex_string()})).collect();
    let results = validation::run(&requests).unwrap();
    let records: Vec<_> = cases.iter().zip(&requests).zip(results).map(|(((name,tx),request),node)| {
        assert!(node.get("error").is_none(),"{name}: {node}");
        assert_eq!(node["decoded"], true, "{name}: {node}");
        assert_eq!(transaction_cases::reason(p::transaction::check_transaction_sanity(tx)), node["reason"], "{name}");
        json!({"name":name,"input_sha256":sha256::Hash::hash(&serde_json::to_vec(request).unwrap()).to_string(),"node":node})
    }).collect();
    let mut sources = serde_json::Map::new();
    for name in [
        "src/primitives/transaction.h",
        "src/consensus/tx_check.cpp",
        "src/consensus/validation.h",
        "src/policy/policy.cpp",
        "src/serialize.h",
    ] {
        sources.insert(
            name.into(),
            json!(sha256::Hash::hash(&std::fs::read(node.node_repo().join(name)).unwrap())
                .to_string()),
        );
    }
    let actual = json!({"node_revision":include_str!("../../node-parity/NODE_REVISION").trim(),"source_sha256":sources,"cases":records});
    if let Some(output) = std::env::var_os("TIDECOIN_CAPTURE_TRANSACTION_FIXTURE") {
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(node.node_repo())
            .args(["diff", "--quiet", "HEAD"])
            .status()
            .unwrap()
            .success());
        std::fs::write(output, serde_json::to_string_pretty(&actual).unwrap() + "\n").unwrap();
    } else {
        let expected: Value = serde_json::from_str(include_str!(
            "../../primitives/tests/data/transaction_helpers.json"
        ))
        .unwrap();
        assert_eq!(actual, expected);
    }
}
