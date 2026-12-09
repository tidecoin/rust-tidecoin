# Tidecoin 1.0.0 compatibility migration

Status: implementation and local validation complete (2026-12-09).
Release checkpoint prepared; hosted CI and publication are pending.

## Authority and scope

Target: signed `v1.0.0`, `aa8248c386e4bbc82fc7012d60d6f7b0927cffbf`,
in the clean local `tidecoin` checkout. `git verify-tag v1.0.0` passed.
Previous target: rc4, `78aca4a6b656f43a1efe4b43cf884214219b6c09`.
Rust starts from the published rc4 checkpoint `ad03ab9`.
The complete delta is seven commits and 70 files. The node implementation is
binding under [AGENTS.md](../AGENTS.md); this document records implementation
work and evidence, not an independent protocol definition.

## Original-source review

| Final-release change | Disposition in this library |
| --- | --- |
| `wallet/spend.cpp`, `wallet/rpc/spend.cpp`, `txmempool.cpp`, `node/interfaces.cpp`: unavailable ancestor bump fees are explicit failures; unsigned wallet preflight uses at least the estimated signed weight; sendall checks cluster limits before saving/locking. | No wallet funding, coin selection or mempool graph exists here. Retain the source-derived maximum-size estimates and rc4 arithmetic comparisons; record requirements in the wallet roadmap. Admission still stages actual weight. |
| `wallet/wallet.cpp` and RPC/Qt callers: persistent coin locks update memory only after storage succeeds; importprunedfunds retries failed persistence; PQHD seed removal requires unlock. | No wallet storage, lock management, seed lifecycle or encrypted wallet exists here. PQHD derivation and deterministic key mappings are unchanged. |
| `crypto/aes.*`: secure allocation/cleanup of AES schedules and IVs; CMake moves lockedpool into the crypto target. | No AES wallet encryption API exists here. Rebuild original-source bridges/oracle to validate linking. No change to Falcon, ML-DSA or ML-KEM construction. |
| `consensus/merkle.cpp`: reserve even capacity; empty witness-merkle input safely returns zero. | Rust already returns `None` for empty input under its explicit API contract. Preserve that contract and compare roots/mutation flags on populated inputs, including odd widths and duplicate subtrees. Both validators reject an empty block. |
| `rpc/rawtransaction.cpp`: joinpsbts preserves global proprietary records, first input wins conflicts; append-only JSON map construction. | No Rust PSBT container/join implementation exists. Record the joining requirement without claiming PSBT interoperability. Serialization and signing rules are unchanged. |
| REST getutxos decoding, external-signer enumeration, Windows subprocess storage, RPC pagination/JSON construction and sendall destination comparison. | No corresponding RPC/REST/server/process/wallet implementation exists. Existing address, transaction and P2P codecs are distinct surfaces. |
| Block filter and coin statistics index recovery, atomic index position persistence and tip validation; coin-cache duplicate-insert accounting. | No persistent index, coin cache or chainstate implementation exists. Filter formats and consensus UTXO rules are unchanged. |
| `pubkey.cpp`: recovery iterates `pq::kKnownSchemes`. | Same five schemes in the same order as the previous initializer list. No key/signature contract change. |
| Release metadata, documentation and ARM32 CI invocation. | Update active target references; retain historical migration evidence. |

No change occurs in script execution, witness activation/recognition, sighash,
PQ cryptographic implementations, PQHD KDF, transaction wire encoding, PoW
algorithms or chain parameters. Mainnet AuxPoW remains disabled; testnet remains
at height 1,000. No new production Rust behavior mismatch has been established.

## Yespower 0.4.0

Use published `rust-yespower` 0.4.0 (MSRV 1.94.1), with default features disabled.
Keep the native backend as the default. Add `yespower-pure-rust`, which enables
`pow` and the dependency's `pure-rust` backend. Both use the existing owned
`YespowerHasher`; single calls still release their scratch, repeated calls reuse
it, and worker-local construction remains required. Rust allocation replaces
native allocation only when the feature is enabled. Cargo feature unification
can select that backend across consumers of this dependency.

The algorithm remains yespower 1.0, N=2048, r=8, no personalization, over the
pure 80-byte header. Do not change activation or the post-activation scrypt path.
Batch hashing remains available in the dependency; no new batch API is needed
for this library's existing header-validation interface.

## Validation plan

- Rebuild both original-source bridges and the standalone oracle at the final pin.
- Add merkle-root comparisons with empty, singleton, odd/even widths, witness
  changes and repeated subtrees. Pin empty-block rejection separately from the
  optional Rust root API.
- Expand yespower comparisons across all header fields, scratch reuse and workers;
  run the PoW suite against the node separately with native and pure Rust backends.
- Run the full workspace/node differential suite, doctests, strict Clippy,
  MSRV 1.94.1, no-default-feature builds, formatting and expanded-code screening.
- Refresh fixture provenance only after checking all referenced source changes.
- Use registry dependencies, no local overrides. No new scheduled campaigns.

The five broader investigations in the
[rc3 follow-up](RC3_MIGRATION_PLAN.md#ordered-compatibility-follow-up) remain open.
This migration does not implement full-node chainstate, mempool, wallet or PSBT
functionality, and passing finite comparisons does not establish exhaustive parity.

## Evidence

The original-source oracle configured and rebuilt at the final pin. The public
`tidecoin/tidecoin` release tag resolves to the same commit. The full workspace
all-feature/all-target run used required-node mode and the rebuilt oracle:
**1,909 passed, 0 failed, 0 ignored**, across 113 test binaries. This retains
Falcon strict/legacy boundaries, ML-DSA/ML-KEM, WIF, deterministic keys/PQHD,
script, witness, sighash, signed transactions, decoding, block/header/context
and policy comparisons. No new Rust/node behavior discrepancy was found.

| Local check | Result |
| --- | --- |
| Final original-source oracle configure/build | Passed. |
| New merkle comparisons | 2 passed; 13 root/mutation cases and one empty-block rejection. |
| Workspace all features/all targets (pure Rust yespower) | 1,909 passed; 0 failed; 0 ignored. |
| Separate default-feature native-backend PoW suite | 137 passed. |
| Strict Clippy, default and all features/all targets | Passed. |
| MSRV 1.94.1 workspace/all features/all targets | Passed. |
| Workspace without default features | Passed. |
| MSRV no-std product builds with native and pure Rust yespower, separately | Passed. |
| Pure Rust/no-std AArch64 and thumbv7m builds | Passed compilation; not executed on these targets. |
| Core no-std tests on MSRV | 40 passed. |
| Workspace all-feature doctests | 83 passed; 0 failed; 2 intentionally ignored. |
| Expanded-code screening, pinned nightly | Passed, including the new integration test. |
| Formatting and diff whitespace | Passed. |

Each backend's expanded yespower test uses 42 header entries, including a return
to the original header after varied inputs. It compares reusable and single-call
public hashing plus four worker-local contexts with the node C implementation.
All serialized fields vary; arbitrary target/version bits are hashed without
changing the pure-header boundary. Existing activation, target and AuxPoW tests
also run with each backend. This is runtime evidence on the local x86-64 host.

The native yespower C sources/context code are unchanged from 0.3.0; 0.4.0 moves
the Rust native wrapper into its backend module. Cargo resolves one registry
`rust-yespower` 0.4.0, source `b98ca5c5cd1bf7401565af023590a7c4875cfaec`,
checksum `be838c4917206b9ad7af438940f7032213409f0b9441f6971e099fd1c32d029e`.
No path or Git override was used. The pinned MSRV remains 1.94.1.

All fourteen policy-provenance sources and both PQ fixtures are byte-identical
to rc4. Both metadata generators were rerun: only the source revision changed.
The 30-case script hash remains
`9bfbfe565a9ec22a8be72cc577e877164251a2b2789451da705d4c1387d1f637`;
the 33-case policy hash remains
`5b26286e5e17300c337a07d165c48d11ef94dc965d0fb68bfc8deb05ee3ef775`.

CI's existing required-node job now runs both yespower backends separately and
checks the pure Rust/no-std feature. No new schedules were added. Hosted CI,
a new long fuzz campaign, Miri, wallet functional tests and cross-platform
runtime tests have not run for this checkpoint. Broader follow-up remains open.
Logs and the machine-readable local gate results are saved under ignored
`target/v1-migration-evidence/`.

## Release preparation

Prepared versions: `tidecoin` **0.34.0** and `tidecoin-node-parity` **0.2.2**.
The product's optional node-parity dependency now requires 0.2.2 so registry
consumers cannot resolve the old rc4 harness. All other crate versions remain
unchanged. Removing the beta suffix completes this library release series; it
does not add the future wallet, PSBT or full-node services listed above.

The full compatibility checks above preceded this metadata-only version bump.
The joint all-feature publication dry run passed for both new versions using
registry dependencies for the other workspace crates. Normalized archive
manifests contain the intended versions/features and no local path or Git
overrides; node-parity packages the final node revision. No upload occurred.
Publish node-parity before tidecoin; repeat the clean-tree dry run after commit.
Commit/push, hosted CI, tagging and publication remain separate release steps.

## Validation commands

Run from the workspace with the clean final node checkout:

```sh
export TIDECOIN_NODE_REPO=/home/yaroslav/dev/tidecoin/tidecoin
export TIDECOIN_NODE_PARITY_REQUIRED=1
export TIDECOIN_NODE_VALIDATION_ORACLE="$PWD/target/node-oracle/tidecoin-validation-oracle"
cmake -S node-parity/validation-oracle -B target/node-oracle \
  -DTIDECOIN_NODE_REPO="$TIDECOIN_NODE_REPO" -DCMAKE_BUILD_TYPE=Release
cmake --build target/node-oracle --target tidecoin-validation-oracle -j 2
cargo +1.99.1 test -p tidecoin --features tidecoin-node-validation --test v1_merkle
cargo +1.99.1 test --workspace --all-features --all-targets
cargo +1.99.1 test -p tidecoin --features tidecoin-node-validation --lib pow::tests::
cargo +1.99.1 clippy --workspace --all-targets --all-features -- -D warnings
cargo +1.99.1 clippy --workspace --all-targets -- -D warnings
cargo +1.94.1 check --workspace --all-targets --all-features
cargo +1.99.1 check --workspace --no-default-features
cargo +1.94.1 check -p tidecoin --no-default-features --features yespower-pure-rust
cargo +1.94.1 check -p tidecoin --no-default-features --features pow
cargo +1.99.1 check -p tidecoin --no-default-features --features yespower-pure-rust --target aarch64-unknown-linux-gnu
cargo +1.99.1 check -p tidecoin --no-default-features --features yespower-pure-rust --target thumbv7m-none-eabi
cargo +1.94.1 test -p tidecoin-consensus-core --no-default-features --lib
cargo +1.99.1 test --workspace --all-features --doc
python3 contrib/check-expanded-safety.py
cargo +1.99.1 fmt --all --check
git diff --check
```

All-features selects pure Rust yespower. The separate default-feature PoW run is
required to test the native backend; enabling all features cannot test both at
once. Cross-compilation checks are not runtime comparisons on those platforms.
