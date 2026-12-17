# Tidecoin 1.0.x compatibility migration

Active target: signed `v1.0.1`, `e4d42b37913c7cfc89e507130724e90dff466328`.
Status: 1.0.1 implementation and local validation complete (2026-12-17).
Hosted CI and release steps are pending. The subsequent compatibility reviews
below extend that checkpoint; the current pending product version is 0.35.0.

## 1.0.1 maintenance update

The clean node checkout and signed tag were verified. The delta from the
previous target (`v1.0.0`, `aa8248c386e4bbc82fc7012d60d6f7b0927cffbf`)
is ten commits and 34 files. Rust starts from released `v0.34.0` at `dd907fe`.
The pinned node remains the behavioral authority under [AGENTS.md](../AGENTS.md).

| Original node change | Rust disposition |
| --- | --- |
| `wallet/rpc/wallet.cpp::exportpqhdseed` exports one selected master seed, checks its ID, requires unlock and returns raw bytes as hex. | Existing `SeedId::compute` and key-expression derivation already match. Add captured RPC interoperability vectors; no RPC client or wallet storage API is introduced. |
| `walletdb.cpp::LoadWallet` validates PQHD caches before returning recoverable warning/rescan results. | No persistent wallet cache exists here. Preserve the requirement in the wallet roadmap. The validation function and derivation rules are unchanged. |
| `wallet.cpp` restore warnings preserve a recovery height and describe locked address-cache limitations. | No restore/rescan/address-allocation implementation exists. Record the distinction between seed import, descriptor recovery and scanning in the wallet roadmap. |
| GUI progress, queued duplicate wallet opening, CLI test handling of exported hex strings and release/docs changes. | No corresponding GUI or RPC service exists. The fixture generator explicitly preserves raw CLI seed text. |

Script, witness, sighash, transaction/block validation, policy, PQ cryptography,
PQHD KDF/key generation, descriptors, PSBT encoding, P2P and PoW sources are
unchanged. No production Rust behavior change or dependency upgrade is required.
Yespower remains 0.4.0, with native default and optional pure Rust backend.

### Exported-seed evidence

`tidecoin/contrib/generate_pqhd_export_vectors.py` starts an isolated regtest
node from the pinned checkout, imports three public test seeds and calls the
real `exportpqhdseed` RPC through `tidecoin-cli`. It preserves leading zeroes,
byte order and numeric-only hex output, then captures public keys through
original descriptor import/derivation and `getaddressinfo`. The temporary wallet
is stopped and removed. No existing wallet is opened.

`tidecoin/tests/pqhd_export.rs` checks the resulting 30 cases: three seeds,
five schemes, both receive/change branches; paths include purposes 10007,
10084 and 10087 and coin types 6868 and 1. Rust checks the exported seed ID
and exact prefixed public-key bytes. Ordinary runs use the recorded results;
required-node runs also check the source revision and six source-file hashes.
This covers exported bytes and deterministic derivation, not wallet recovery,
RPC permissions, encrypted-wallet storage or completeness of a restored wallet.

The existing policy/script metadata generators were rerun. Only their source
revision changed; all source/fixture hashes and 33 policy / 30 script cases
remain identical. `NODE_REVISION` now requires 1.0.1 in the bridge and oracle.

### 1.0.1 validation and release status

The rebuilt bridge/oracle and full workspace suite used the clean pinned node
in required-node mode: **1,910 passed, 0 failed, 0 ignored**, across 114 test
binaries. This is the preceding 1,909 tests plus the exported-seed comparison.
No Rust/node discrepancy was found.

| Check | Result |
| --- | --- |
| Isolated wallet RPC fixture capture and second capture | 30 cases; replay byte-identical. Temporary nodes stopped and wallets removed. |
| Exported-seed test on MSRV, with and without a node configured | Passed. |
| Workspace all features/all targets (pure Rust yespower) | 1,910 passed; 0 failed; 0 ignored. |
| Separate default-feature native-backend PoW suite | 137 passed. |
| Strict Clippy, default and all features/all targets | Passed. |
| MSRV 1.94.1 workspace/all features/all targets | Passed. |
| Workspace without default features | Passed. |
| MSRV no_std product builds, native and pure Rust yespower separately | Passed. |
| Pure Rust/no_std AArch64 and thumbv7m builds | Passed compilation; not executed on these targets. |
| Core no_std tests on MSRV | 40 passed. |
| Workspace all-feature doctests | 83 passed; 0 failed; 2 intentionally ignored. |
| Expanded-code screening, formatting, diff whitespace and workflow YAML parsing | Passed. |
| Joint all-feature publication dry run | Both packages built; no upload. Used `--allow-dirty` for this uncommitted checkpoint. |

Normalized package manifests contain the new versions and registry dependencies,
without path/Git overrides. The node-parity archive pins 1.0.1 and the product
archive includes the exported-seed vectors. The first sandboxed dry run failed
to read/write Cargo's temporary registry/cache; rerunning with cache access
passed. A clean-tree dry run remains a release-time check after commit.

Logs and machine-readable results are retained under ignored
`target/v101-migration-evidence/`. Hosted CI, a new long fuzz campaign, Miri,
full node wallet functional suites and cross-platform runtime tests have not
run for this update. Existing broader compatibility follow-up remains open.
Prepared patch versions are `tidecoin` **0.34.1** and
`tidecoin-node-parity` **0.2.3**; the optional product dependency requires 0.2.3.
Other package versions and the MSRV (1.94.1) are unchanged. These versions have
not been committed, tagged or published. This describes the migration checkpoint;
the subsequent encoding and script fixes below add crates to release preparation.

## Encoding mutation review (2026-12-17)

The [December 6 mutation run](https://github.com/tidecoin/rust-tidecoin/actions/runs/47613337778)
at `ad03ab91d530ad56eb9bf1b7b57eab628429c231` reported 442 surviving mutations:
six in consensus encoding and 436 in primitives. That job tested the package
being changed, not its downstream consumers. This first batch addresses the six
encoding mutations; it does not resolve or exclude the remaining 436.

| Mutation group | Before new tests | After new tests |
| --- | --- | --- |
| `Option<T>::len` returns constant 0 or 1 | Both survive. | Both detected. |
| `SliceEncoder::len` returns constant 0 or 1 | Both survive. | Both detected. |
| `SliceEncoder::len` adds remaining lengths using subtraction or multiplication | Both survive. | Both detected. |

Before adding tests, cargo-mutants 27.1.0 reapplied these six changes to the
current tree with tests selected from `tidecoin-consensus-encoding`,
`tidecoin-primitives` and `tidecoin-p2p-messages`. All six still survived. This
confirms a gap in those three suites, not a result for every downstream package.
After adding tests, the encoding package alone detected all six, with no
unviable mutations or timeouts. Its normal package-local mutation selection is
sufficient for this batch; no CI schedule or broader exclusion was added.

`consensus_encoding/tests/exact_size.rs` adds five tests of the existing Rust
`ExactSizeEncoder` contract: `len()` counts bytes still to be yielded. Coverage
includes absent/present optional encoders, empty/single/multiple records,
empty chunks before/between/after data, partial records, composition, cloning
the byte iterator at partial positions, and repeated exhaustion. Expected byte
sequences are explicit; remaining lengths are checked as those bytes are emitted.

The original node's `src/serialize.h::SizeComputer`, `GetSerializeSize` and
`VectorFormatter::Ser` were reviewed at the pinned 1.0.1 revision. These count
serialized bytes and serialize vector elements in sequence. The Rust slice
helper explicitly omits the enclosing length prefix. The remaining-length API
and optional encoder adapter are Rust interfaces, not additional node rules;
no new C++ oracle operation is needed to test their internal state contract.

### Additional iterator defect found and fixed

The exhaustion regression failed on the original code: after the last nonempty
chunk, `next()` returned `None` without resetting `position`. A subsequent
`len()` subtracted the old offset from zero and panicked with overflow checks.
Trailing empty chunks could mask the defect, so the regression includes both
forms. `EncodableByteIter::next` now resets the offset before advancing,
including when advancement exhausts the encoder. Returned bytes and encoding
rules are unchanged. This is a Rust API defect, not a node discrepancy.

### Validation and release follow-up

- All six focused mutations are detected by assertion failures in the new tests.
- Encoding tests pass with all features, no default features, and alloc alone.
- MSRV 1.94.1 tests, release-mode regressions, strict crate Clippy, formatting and
  expanded-code screening pass.
- Full workspace/all-feature/all-target validation after the iterator fix,
  with required-node mode and the rebuilt pinned 1.0.1 oracle: **1,915 passed,
  0 failed, 0 ignored**, across 115 binaries. This is the migration checkpoint's
  1,910 tests plus the five new encoding tests. Existing node comparisons passed.
- Local logs and before/after mutation artifacts are under ignored
  `target/mutation-encoding-review/`.

The earlier two-package publication dry run predates this fix. Before release,
prepare a patch version of `tidecoin-consensus-encoding`, require that version
from the product, and repeat packaging validation. No versions were changed or
packages published as part of this mutation batch. The opcode/PQ follow-up below
supersedes the review status of 60 of the other 436 historical survivors.

Remaining counts are from the historical artifact, not a new full campaign or
a count of distinct bugs:

| Primitives area | Historical survivors after the encoding batch |
| --- | ---: |
| `opcodes.rs` | 11 |
| `pq.rs` | 49 |
| `script/` (including witness-program recognition) | 267 |
| `block.rs` | 60 |
| `transaction.rs` | 47 |
| `witness.rs` | 2 |

The focused commands (Rust 1.99.1) were:

```sh
# Before adding the new tests, include two downstream consumers.
cargo +1.99.1 mutants --in-place -p tidecoin-consensus-encoding \
  --re '<impl ExactSizeEncoder for (Option<T>|SliceEncoder.*)>::len' \
  --test-package tidecoin-consensus-encoding --test-package tidecoin-primitives \
  --test-package tidecoin-p2p-messages --timeout 120 --build-timeout 300 \
  --output target/mutation-encoding-review/before
# After adding tests, the encoding crate's own tests suffice.
cargo +1.99.1 mutants --in-place -p tidecoin-consensus-encoding \
  --re '<impl ExactSizeEncoder for (Option<T>|SliceEncoder.*)>::len' \
  --timeout 120 --build-timeout 300 \
  --output target/mutation-encoding-review/after
```

## Opcode and PQ metadata mutation review (2026-12-17)

This batch reviews the 11 historical survivors in `primitives/src/opcodes.rs`
and 49 in `primitives/src/pq.rs`. Production implementations did not change.
The focused configuration retains the existing exclusions, including opcode
classification; this is not a new review of `Opcode::classify` or script execution.

### Original-node reference and tests

The rebuilt 1.0.1 validation oracle now exposes `primitive_metadata`. It calls
the node's `GetOpName`, `CScript::DecodeOP_N`, `SchemeFromPrefix`, PQ size helpers,
`IsSchemeAllowedAtHeight`, and both real dummy-signature creators. It returns
256 opcode records, five scheme records, 140 activation decisions, and the two
unknown-key signature estimates. No rule bodies were copied into the adapter.

`primitives/contrib/generate_node_metadata.py` captures that output, the pinned
revision and hashes of eleven original source files in
`primitives/tests/data/node_metadata.json`. It requires an unmodified pinned
checkout. Two captures were byte-identical. Seven tests in
`primitives/tests/node_metadata.rs` consume the saved fixture without needing
a node checkout. `tidecoin/tests/primitive_metadata_node.rs` checks its source
hashes and compares the entire saved response with the live original-node oracle.

The tests cover all opcode bytes, Rust display/debug/serde names, small-integer
decoding and selected named aliases; all 256 scheme-prefix inputs; public/secret
key lengths; prefixed lengths; local and maximum signature-estimation modes;
unknown-key fallback; deterministic seed widths; and activation boundaries.
The two opcode tests require `alloc`, as the opcode module itself does; all five
PQ tests also run with no default features.

Intentional interface differences are explicit:

- Rust displays direct pushes and high reserved bytes with individual names,
  uses `OP_CLTV`/`OP_CSV`, and names numeric opcodes differently from the node.
  These names do not establish execution semantics. `decode_pushnum` accepts
  OP_1 through OP_16; the node's `DecodeOP_N` additionally accepts OP_0.
- Scheme-prefixed secret length is a Rust helper, not a claim about historical
  WIF layout. PQHD seed widths (48 Falcon / 32 ML-DSA) are source-derived from
  `pq/pqhd_keygen.cpp`; the full PQHD stream key remains 64 bytes.
- Optional activation and `u32` heights above the node's signed-int domain are
  tested as Rust API cases, separately from the captured node comparisons.
- Signing budgets and external estimates remain separate from verification.
  The original `script/sign.cpp` dummy creators, `script/descriptor.cpp` sizing
  caller, `pq/pq_api.h` signer budgets and `wallet/spend.cpp` activation callers
  were reviewed. This batch does not add new signed-transaction or wallet tests.

### Mutation evidence and interpretation

| Run | Detected by tests | Survived | Unviable | Timed out |
| --- | ---: | ---: | ---: | ---: |
| Before new tests, 67 selected mutations | 5 | 60 | 2 | 0 |
| After new tests, same 67 mutations | 63 | 1 | 2 | 1 |

Thus 58 of the 60 historical survivors now fail tests. The other two
are explicitly accounted for, with no new mutation exclusions:

- `PqSignatureSize::signature_len_in_script`, `>` to `>=`: equivalent. On
  equality the changed branch assigns `maximum` the value it already holds.
  The returned value cannot differ, including if future schemes have equal sizes.
- The same function, `i += 1` to `i *= 1`: nonterminating. The loop starts at
  zero and its index never advances. The unknown-scheme test now reaches it;
  cargo-mutants stops it at the explicit ten-second test deadline. This is
  timeout evidence, not an ordinary assertion failure. It remains visible in
  future mutation output. The focused run therefore intentionally exits nonzero.

Two representative changes (`Opcode::to_u8` returning zero and
`PqScheme::max_sig_len` returning zero) were also tested using the pre-existing
product `rc3_fee_estimation` suite with required-node mode. Both were caught.
The unchanged product suite was run first; the focused downstream mutation run
then skipped cargo-mutants' package-local baseline. This demonstrates that the
original package-only selection omitted useful coverage for those two changes,
not that every historical survivor was already covered downstream.

### Validation and remaining work

Primitive no-default/alloc-only/all-feature and MSRV 1.94.1 tests pass. The live
metadata replay, strict all-feature workspace Clippy, formatting and expanded-code
checks pass. Required-node workspace/all-feature/all-target validation passed
**1,923 tests, 0 failed, 0 ignored**, across 117 binaries: the preceding 1,915
plus seven primitive tests and one live-oracle replay. Final strengthening of
the display-alias assertions was checked separately on stable and MSRV, with
strict Clippy and formatting, after that workspace run.

Local logs, the focused configuration and mutation outcomes are retained under
ignored `target/mutation-metadata-review/`. The focused configuration differs
from `.cargo/mutants.toml` only by restricting `examine_globs` to these two files.
The mutation commands use Rust 1.99.1, cargo-mutants 27.1.0, all features from
the configuration, a ten-second test timeout and a 300-second build timeout.
Fixture reproduction uses:

```sh
cmake --build target/node-oracle --target tidecoin-validation-oracle -j 2
python3 primitives/contrib/generate_node_metadata.py --node-repo /home/yaroslav/dev/tidecoin/tidecoin
cargo +1.99.1 test -p tidecoin-primitives --all-features --test node_metadata
# Set the required-node environment from the validation commands below.
cargo +1.99.1 test -p tidecoin --features tidecoin-node-validation --test primitive_metadata_node
```

No production defect or Rust/node discrepancy was found in this batch. At its
close, **376** historical survivors remained unreviewed: script helpers 267,
blocks 60, transactions 47 and witness storage 2. These counts are not results
of a new full mutation campaign. The witness-program batch follows below. No CI
schedules, package versions, commits or publications were changed by this batch.

## Witness-program mutation review (2026-12-17)

This batch reviews the **39** historical survivors in
`primitives/src/script/witness_program.rs`. It does not cover the remaining
script helpers or the separately excluded `Opcode::classify`. Production
behavior is unchanged; three API documentation passages now distinguish the
Rust program container from output recognition and execution context.

### Original-node comparison and API boundaries

The rebuilt validation oracle exposes `witness_shape`, which calls the pinned
node's original `CScript::IsWitnessProgram` and `Solver`. Failed recognition
returns null version/program fields: partial C++ output-parameter writes on
failure are not part of Rust's `Option` contract. No node rule body is copied
into this adapter.

`primitives/contrib/generate_witness_shapes.py` captures **2,518** script shapes
in `primitives/tests/data/witness_shapes.json`, together with the pinned revision
and hashes of six original script/interpreter/policy files. It requires a clean,
pinned node checkout. A second capture was byte-identical. The cases include:

- All 17 version opcodes and lengths 0 through 76; all 256 possible first
  opcodes at lengths 2 and 64.
- Truncated or extra payload bytes, short script prefixes, and PUSHDATA1/2/4
  alternatives at relevant lengths, including the 40/41 and 63/64/65 boundaries.
- The exact P2A bytes and adjacent byte changes under several versions.

Three ordinary primitive tests compare recognition, exact version/program
bytes, and class with the saved node output, and separately test the Rust
container and unchecked borrowed-view contracts. The container accepts lengths
2 through 64 for nonzero versions, including some byte sequences that are not
recognized witness outputs; v0 requires 20 or 32. The raw helper does not validate
version range. These are storage/API tests, not claims about node address support.
The three tests require `alloc`, as the script module itself does.

The live replay in `tidecoin/tests/primitive_metadata_node.rs` checks the source
hashes, every captured response, and the product's public witness-version and
P2WPKH/P2WSH/P2WSH512/P2A shape helpers. The node's Solver reports the retained
Rust P2A shape as nonstandard. Rust's shape label grants no special validation
or policy treatment; the node treats it as an unassigned witness program.

`tidecoin/tests/rc3_witness_context.rs` adds **336** execution comparisons with
original `VerifyScript`, including successful spends and exact errors. They
combine native/P2SH context, v1 activation, CLEANSTACK, upgrade-policy flags,
and empty/correct/incorrect witnesses. The 64-byte v1 form executes as witness
only when native and activated. Existing original-node witness-policy and
sigop comparisons also pass. The original callers in `script/interpreter.cpp`
and `policy/policy.cpp` were reviewed; the static flag-aware recognition helper
was not reimplemented in the oracle.

### Mutation evidence

| Run | Detected by tests | Survived | Unviable | Timed out |
| --- | ---: | ---: | ---: | ---: |
| Before new tests, 46 selected mutations | 0 | 39 | 7 | 0 |
| After new tests, same 46 mutations | 38 | 1 | 7 | 0 |

The remaining mutation changes `WITNESS_PROGRAM_MIN_SIZE + 2` to
`WITNESS_PROGRAM_MIN_SIZE * 2`. The constant is 2, so both expressions are 4;
this cannot change the parser's result. The test also pins that constant.
It remains visible in future output, with no new exclusion. The seven unviable
mutations fail to compile (missing `Default` implementations or unavailable
`Vec` in generated replacements); they are not counted as test detections.

Both focused runs retain the repository exclusions and change only
`examine_globs` to this file. Commands use Rust 1.99.1, cargo-mutants 27.1.0,
all features, a ten-second test timeout and a 300-second build timeout.
The final mutation exit status is 2 because the equivalent mutation survives.
Logs, configuration, outcomes and gate commands are retained under ignored
`target/mutation-witness-review/`.

### Validation and remaining work

Primitive no-default/alloc-only/all-feature and MSRV 1.94.1 tests pass, as do
the required-node fixture replay and execution/policy/sigop tests, strict
all-feature workspace Clippy, formatting and product expanded-code checks.
The live fixture/public-helper and contextual execution suites also pass on
MSRV 1.94.1 with the node required.
Required-node workspace/all-feature/all-target validation passed **1,928 tests,
0 failed, 0 ignored**, across 118 binaries: the preceding 1,923 plus three
primitive tests, one live fixture/public-helper comparison and one contextual
execution comparison. No runtime source changes were needed.

No new production defect or Rust/node discrepancy was found. At this checkpoint,
**337** historical survivors remained unreviewed: other script helpers **228**, blocks **60**,
transactions **47**, and witness storage **2**. These are bookkeeping counts
from the December 6 run, not fresh full-campaign results. Next are script
instruction/push parsing and the remaining script helper callers, followed by
witness storage, block and transaction helpers. No new fuzz campaign, CI
schedule, package bump, commit or publication is part of this batch.

## Script instruction and push mutation review (2026-12-17)

This batch covers the 40 historical survivors in `script/instruction.rs` and
27 in `script/push_bytes.rs`, plus the `ScriptBuf::push_instruction` caller
identified during the source review. It does not claim a complete review of
`script/owned.rs` or the other script helpers.

### Original-node comparison and Rust interface tests

The rebuilt oracle's `script_instructions` operation calls original
`CScript::GetOp`, `CheckMinimalPush`, `CScriptNum`, and the byte-vector push
serializer. The fixture generator captures **687** cases and hashes of the
original script and interpreter files; a second capture is byte-identical.
Ordinary tests consume the fixture without a node checkout. The live replay
also exercises the product's public offset and instruction-building wrappers.

Cases cover all opcode bytes, all one-byte payload values, numeric sign/width
boundaries, direct pushes and PUSHDATA1/2/4, payload sizes through 65,536, missing
length bytes, incomplete payloads, and oversized declared lengths without
allocating their claimed payload. Node-derived offsets and remaining bytes are
checked through iteration and skipping. Appending and collecting instructions
use the node's serialized bytes as the expected result.

The large cases test parsing and serialization, not valid script execution.
Numeric comparisons use the existing Rust API configurations: four bytes with
nonminimal encoding allowed, and five bytes requiring minimal encoding. They
do not replace the interpreter's flag-dependent numeric rules.

The minimal-push iterator can report `NonMinimalPush` for a short-form length
header before finding its incomplete payload. Original `GetOp` does not enforce
minimality and first rejects incomplete data. This existing Rust iterator
contract is tested separately; consensus error ordering is still the separate
interpreter's responsibility. The iterator is fused after either error and
exposes an empty remainder.

Storage tests cover borrowed/mutable views, ownership conversion, appending,
removal, truncation, clearing and capacity guarantees. A private helper test
checks the exact 2^32-byte rejection boundary as an integer, without allocating
a large buffer. Allocation-reservation lengths are tested separately from
serialized output.

### Rust defects found and fixed

1. `InstructionIndices::nth(n)` returned the offset from before skipping. The
   node-derived regression failed with byte offset 0 where the selected
   instruction starts at byte 1. Removing the override uses the standard
   iterator implementation, which advances through `next` and preserves the
   correct position. Tests include interleaved next/nth, exhaustion and errors.
2. `ScriptBuf::push_instruction` optimized pushed one-byte numbers into numeric
   opcodes, but short `FromIterator` collections bypassed that optimization.
   Consequently serialization depended on iterator size hints. The regression
   reproduced `51` for a pushed byte `01`, versus the node's `01 01`.
   Explicit instruction assembly now uses the same byte-vector serializer in
   every path. Tests cover direct appending, short/long collections and unknown
   size hints. Explicit `push_slice` numeric optimization is unchanged.

The second fix changes generated script bytes for callers using the affected
instruction-building paths; it is recorded in the primitives changelog and API
docs. It preserves pushed data but does not preserve an original nonminimal
PUSHDATA header: `Instruction` does not retain that header. Node-compatible
byte-vector serialization chooses its normal length header.

No current production caller in this tree uses `InstructionIndices::nth`.
Policy and coinbase-height callers use ordinary instruction iteration; the
consensus interpreter has its own parser. Neither fix changes validation rules
or the node. Both are Rust library defects, so no node-review pause applies.

### Mutation evidence and validation

The initial focused run exactly reproduced the 67 historical missed records.
Across 108 mutations it reported 5 caught, 67 missed and 36 unviable. After the
new tests and offset fix, it reported 70 caught, 2 missed and 36 unviable, with
no timeouts. Thus 65 of those 67 historical survivors are detected.

The two remaining changes replace `len.max(1) - 1` with `+ 1` or `/ 1` in
`Instructions::kill`. Both ask the slice iterator to advance to/past its end,
leaving exactly the same exhausted state. Valid byte slices cannot be large
enough to overflow the addition. No new exclusions were added; the equivalent
mutations remain visible and make cargo-mutants exit with status 2.

The final rerun after strengthening the builder tests has the same 108-mutation
result. A separate targeted run detects the historical `push_instruction` body
deletion in `script/owned.rs`; its unchanged baseline also passes. In total,
this batch accounts for **68** historical survivors: **66** detected and **2**
equivalent. The rest of `script/owned.rs` is still awaiting mutation review.
The existing configuration excludes iterator trait implementations; next/nth
are exercised by the regressions, but this is not a new mutation campaign over
those excluded bodies.

Primitive no-default/alloc-only/all-feature tests pass, as do the primitive
and required-node product fixture tests on MSRV 1.94.1. Strict all-feature
workspace Clippy, formatting and product expanded-code checks pass. The full
required-node workspace/all-feature/all-target run passed **1,936 tests,
0 failed, 0 ignored**, across 120 binaries. This is the preceding 1,928 tests
plus three instruction tests, two push-buffer tests, two private-helper tests
and one live fixture/product-wrapper comparison.
Local configurations, commands, regression failures, outcomes and validation
logs are under ignored `target/mutation-script-review/`. Focused campaigns use
Rust 1.99.1, cargo-mutants 27.1.0, all features, a ten-second test timeout and a
300-second build timeout.

Before publication, prepare a patch release of `tidecoin-primitives` and raise
the required dependency versions in affected consumers, in addition to the
previous encoding patch. Repeat packaging checks after those updates. No
versions, CI schedules, commits or publications changed in this batch.

At that checkpoint, **269** historical survivors remained unreviewed: other script helpers **160**,
blocks **60**, transactions **47**, and witness storage **2**. These are counts
from the original artifact, not newly confirmed defects. Next is the rest of
script construction/inspection and numeric helpers, including the other
collection and builder paths. No new long fuzz campaign or hosted CI run was
performed for this batch.

## Script construction and inspection mutation review (2026-12-17)

This batch covers `script/borrowed.rs`, `script/builder.rs` and the remainder of
`script/owned.rs`. The historical artifact contains 100 survivors in these files;
one (`push_instruction`) was already reviewed above, leaving **99** for this batch.
The initial focused run reports 166 mutations: 38 caught, 74 missed, 54 unviable.
Of the 100 historical records, 26 are already caught by the earlier batches'
tests and 74 still survive. This distinguishes new coverage from prior coverage.

### Original-node comparison and tests

The oracle adds `script_inspection` and `script_integer`, calling original
`CScript::GetSigOpCount`, `IsPushOnly`, `GetOp`, integer insertion and
`CScriptNum` insertion. `generate_script_build.py` captures **4,273** inspection
cases and **72** integer cases, along with hashes of original script, miniscript,
transaction-verification and policy sources. A second capture is byte-identical.
The ordinary primitive tests do not require a node checkout; the product replay
compares the complete captured output and checks source hashes.

Coverage includes all immediately preceding opcode bytes around multisig,
intervening signature opcodes, pushed bytes which resemble opcodes, malformed
tails, integer boundaries through both i64 endpoints, all one-byte data values,
push-header widths, VERIFY variants and builder state transitions. Existing
instruction fixtures supply independent expected push serialization. The
checked i32 API intentionally rejects i32::MIN; the unchecked API and node
serializer accept its five-byte encoding. This Rust API distinction is explicit.

Builder tests also cover capacity guarantees, views, Display/Debug, collection
size hints around the optimization threshold, and the difference between
numeric push optimization and byte-vector push serialization. VERIFY rewriting
uses the four forms selected by the node's miniscript serializer. This is a
builder contract, not a claim that arbitrary scripts are interchangeable under
all operation limits or byte commitments.

### Accurate sigop counting defect

The primitive counter retained a cached OP_N across CHECKSIG/CHECKSIGVERIFY or
CHECKMULTISIG/CHECKMULTISIGVERIFY. The original node replaces `lastOpcode` after
every decoded opcode. Thus `OP_2 CHECKSIG CHECKMULTISIG` counts 21, not 3.
Rust now updates its cached predecessor after every opcode too.

The regression includes the executable script `006352acae6851`: the signature
operations are in an unexecuted branch and the script returns true. Before the
fix, the P2SH input comparison reported:

| Quantity | Old Rust | Original node / corrected Rust |
| --- | ---: | ---: |
| Accurate script sigops | 3 | 21 |
| Transaction sigop cost | 12 | 84 |
| `are_inputs_standard` | true | false |
| Sigop-adjusted policy vsize (default bytes-per-sigop setting) | 69 | 420 |

The test demonstrates valid script execution and an input-policy difference;
it does not assert whole-transaction relay acceptance for its minimal fixture.
The oracle now returns original `AreInputsStandard`, `GetTransactionSigOpCost`
and `GetVirtualTransactionSize` results. Thirty caller cases cover three opcode
sequences, P2SH, native/wrapped v0, native/wrapped v1, and activation flags.
Expected costs and script success are pinned where applicable; other contexts
compare exact verification errors. Product inspection wrappers also replay the
original script counts directly.

Affected Rust callers are transaction sigop accounting and policy helpers.
Legacy counting, used for context-free block sanity, is unchanged. The separate
consensus-core counter already updated its predecessor correctly and is not
changed. Original transaction, policy, and node validation callers were reviewed.
This is a Rust discrepancy, not a node defect.

### Builder cached-opcode defect

Raw opcode appends can complete an earlier data push. The builder cached the
appended byte as an opcode without checking the encoded instruction boundary.
For `Builder::from(vec![1]).push_opcode(OP_EQUAL).push_verify()`, it produced
`01 88`, modifying the pushed byte. The correct result is `01 87 69`: preserve
the data and append VERIFY. A regression fails on the previous implementation.

The builder now uses `ScriptBuf::scan_and_push_verify`. Its cached opcode field
and duplicate VERIFY mapping are removed. Tests cover partial direct pushes and
PUSHDATA1/2/4, raw construction from both vectors and successive opcode appends,
and slice appends that complete a push. The live product replay uses original
`GetOp` results to distinguish final opcodes from payload bytes. This changes
generated bytes in the affected cases and is documented in both changelogs.
`push_verify` now scans the encoded script instead of using a cached value;
no new parsing implementation or consensus rule was introduced.

### Mutation interpretation, validation and remaining work

After the sigop fix and initial tests, the same 166 mutations produce 110 caught,
2 missed and 54 unviable, with no timeouts. The two survivors have bounded reasons:

- Deleting the special zero branch in `push_int_unchecked` is equivalent: the
  fallback serializes zero as an empty vector and emits the same OP_0 byte.
- Replacing `total_size += length` with multiplication leaves preallocation at
  zero. Vec then grows while appending the same instructions. This can change
  allocation behavior/capacity, but not output or the API's capacity guarantee.
  It is an allocation-only survivor, not strict equality of internal execution.

Neither is excluded. The final run after builder consolidation reports **160**
mutations: **105 caught, 2 missed, 53 unviable**, with no timeouts. Its exit
status remains 2 for the two explained survivors. The five historical mutations
in the removed builder VERIFY mapping are tracked as consolidation into the
tested ScriptBuf implementation, not assertion failures against deleted code.
The removed helper also accounted for one unviable mutation, explaining the
six-record decrease from the initial run.

Of the 100 historical records in these files, 93 are now caught, five consolidated
and two explained. Excluding the already-reviewed `push_instruction` record,
this batch accounts for **99** more historical survivors: **92 caught, 5
consolidated, 2 explained**. Classification is matched by file and mutation
description; source positions shifted during the fixes.

The required-node full workspace run passes: **1,944 passed, 0 failed, 0 ignored**
across 121 test binaries. Feature checks, MSRV 1.94.1, strict all-feature workspace
Clippy, formatting and the expanded-code check pass. A Clippy request to nest an
equivalent test match pattern was applied after mutation testing and checked
again on MSRV and in the full workspace run; it changes no behavior.
Commands, regressions, fixtures and outcomes are under ignored
`target/mutation-script-build-review/`. Mutation runs use Rust 1.99.1,
cargo-mutants 27.1.0, all features, a ten-second test timeout and a 300-second
build timeout, retaining existing repository exclusions.

The pending primitives patch release must include both fixes and update consumer
dependency requirements. No package versions, commits, publications or CI
schedules were changed by this batch.

At that checkpoint, **170** historical survivors remained unreviewed: script numeric/formatting helpers
in `script/mod.rs` **61**, blocks **60**, transactions **47**, and witness storage
**2**. These are historical review counts, not a count of confirmed defects.
The existing mutation exclusions and wider compatibility follow-up still apply.

## Script number and formatting mutation review (2026-12-17)

This batch reviews the **61** historical survivors in `primitives/src/script/mod.rs`.
The focused baseline, before new tests, contains 127 mutations: **78 caught,
12 missed, 36 unviable and 1 timeout**. Of the 61 historical records, 48 are
already caught by the earlier batches' tests, 12 survive and one times out.
The wider file selection also checks formatting and conversion helpers; all
61 historical survivors in this file concern number/boolean helpers.

### Original-source comparison

The new `script_number` oracle operation calls original `CScriptNum` and
`CastToBool`, without copying their implementations. Numeric queries cover
maximum lengths zero through five, both minimal-encoding settings, exact
values and original exception messages. The actual interpreter uses four
bytes for arithmetic and five for CLTV/CSV. The bridge never asks the C++
number decoder to process values with a wider bound.

`generate_script_numbers.py` records **1,817** byte strings, producing **21,804**
numeric results and **1,817** boolean results, along with hashes of original
`script.h` and `interpreter.cpp`. A second capture is byte-identical. Cases
include all single-byte values, pairs with different sign/minimality endings,
size boundaries, sparse nonzero bytes, negative zero and large boolean inputs.
Oversized boolean inputs are helper tests, not claims about valid script stacks.

The ordinary primitive tests compare `read_scriptnum`, the minimality predicate,
standard/minimal four-byte helpers, the five-byte lock-time helper and boolean
conversion. The product test replays the complete fixture through the original
node and checks the public product wrappers. Integer writer checks reuse the
72 original `script_integer` cases from the preceding batch, including exact
output lengths and preservation of unused bytes in the legacy eight-byte buffer.
The writer still explicitly panics on `i64::MIN`, whose encoding needs nine bytes.

Formatting checks pin the Rust display contract for pushed data, opcode-like
payloads, empty pushes, malformed headers, truncated payloads and hex/debug
formatting. They do not equate Rust display spelling with the node's RPC assembly.
The `ScriptHashableTag` docs also remove an inherited prohibition on wrapped
witness v1: the pinned node and the preceding execution tests support activated
wrapped v1_512. No hashing or activation behavior is changed by that correction.

### Wide-bound Rust decoder defect

`read_scriptnum` exposes a caller-selected length bound but used unchecked signed
shifts and a signed sign-bit mask. Two regression tests failed on the old code:
`[0xff; 8]` with an eight-byte bound panicked during sign removal, and the nine-byte
encoding of `i64::MIN` panicked during shifting. These were observed in the debug
test build; unchecked arithmetic also made the wider API depend on build settings.

The implementation now accumulates bytes in reverse order using checked signed
multiplication and addition/subtraction. Accumulating negative values directly
avoids a positive intermediate that cannot represent the magnitude of `i64::MIN`.
Representable values, including permitted nonminimal padding, decode normally;
values outside `i64` return `NumericOverflow`. Error order remains length,
minimal encoding, then numeric conversion. The public API documentation states
these boundaries explicitly.

Both original and Rust interpreter callers were reviewed: they pass only four
or five as the bound. The change therefore fixes the wider public Rust helper,
not a node rule or interpreter acceptance difference. Direct node comparisons
retain the consensus limits. Wider tests assert the Rust API contract separately,
including both i64 endpoints, overflow on either side, padded values and error
precedence. No node defect requiring review was found.

### Mutation and validation evidence

Before changing the decoder, a coverage-only run of the original implementation
with the new tests reports **127 mutations: 89 caught, 1 missed, 36 unviable and
1 timeout**. This run explicitly skips only the two known failing wide-bound
regressions (`-- -- --skip public_number_decoder`); it measures coverage of the
old implementation, not a passing final suite. All **61** historical records
are accounted for in that run: **59 caught, 1 equivalent, 1 nonterminating**.

- `encode_scriptnum`, changing `n < 0` to `n <= 0`, is equivalent: zero already
  returned before the condition.
- Changing its `while abs > 0` to `while abs >= 0` makes the loop continue after
  the magnitude becomes zero. The ten-second test deadline stops it. This is
  timeout evidence, not an ordinary assertion failure.

Neither mutation is newly excluded. The final run, with no tests skipped, reports
**116 mutations: 78 caught, 1 equivalent survivor, 36 unviable and 1 timeout**.
It exits 3 because the survivor and timeout remain visible. The decoder rewrite
reduces its mutation selection from 22 to 11; all 22 old variants were caught in
the coverage run and all 11 final variants are caught. This is separate evidence
for each implementation, not a one-to-one claim about replaced expressions.
The other 39 historical records are directly matched to their final outcomes:
37 caught, one equivalent and one timeout. Source positions and multiplicity
are retained so repeated mutation descriptions are not collapsed.

Release-mode numeric tests, no-default/alloc-only feature tests, MSRV 1.94.1
primitive tests and live product replay, strict Clippy and formatting pass.
The expanded-code check passes. The required-node full workspace run passes:
**1,951 passed, 0 failed, 0 ignored**, across 122 test binaries. This is the
preceding 1,944 tests plus six primitive tests and one live product replay.
All final validation uses the unmodified post-mutation source, with no tests skipped.
Local commands, source hashes and logs are retained
under ignored `target/mutation-script-number-review/`. The focused configuration
only narrows the examined file; repository exclusions are preserved. Mutation
runs use Rust 1.99.1, cargo-mutants 27.1.0, all features, a ten-second test deadline
and a 300-second build deadline.

At that checkpoint, **109** historical survivors remained unreviewed: blocks **60**, transactions **47**
and witness storage **2**. These are review counts, not confirmed defects. The
existing broader exclusions and compatibility follow-up remain open. No new CI
schedule, package version, commit or publication was introduced by this batch.
The pending primitives patch release must include the decoder fix.

## Block and header mutation review (2026-12-17)

This batch reviews the **60** historical survivors in `primitives/src/block.rs`.
The focused baseline reports **205 mutations: 106 caught, 60 missed and 39
unviable**, with no timeouts. Its 60 survivors match the historical artifact.

### Original-node cases and scope

The oracle adds `block_inspection`, `header_inspection`, `minimal_auxpow` and
`block_version`.
They call original `CheckBlock`, `CheckWitnessMalleation`, `BlockMerkleRoot`,
`BlockWitnessMerkleRoot`, serialization/weight helpers and `CPureBlockHeader`
version methods. The block response includes original weight and sigop constants.
Rebuild the oracle with `cmake --build target/node-oracle --target
tidecoin-validation-oracle` before live replay to include the new operations.
No node rule bodies are copied. The fixtures pin the source hashes for validation,
merkle calculation, block/header serialization, AuxPoW and consensus constants.

The shared builders and minimal-AuxPoW helper request define **151** cases:
**54** blocks, **14** header byte encodings, **1** original minimal builder
result and **82** version values. Each saved result binds
the entire request with SHA-256, so changes to a case's generated bytes cannot
silently update its expected result. The ordinary primitive suite uses these
recorded results without a node checkout; `tidecoin/tests/block_helpers_node.rs`
replays them through the original node. `generate_block_helpers.py` checks the
clean pinned checkout and invokes the explicit fixture-capture mode. A second
capture is byte-identical.

Coverage includes empty and nonempty blocks; transaction-count encoding at
252/253; merkle mismatch alone and with missing/multiple coinbases, duplicate
transactions/subtrees, and oversized blocks; context-free transaction errors;
legacy sigops split across inputs, outputs and transactions; nonce stack counts
and lengths; last matching commitment output and trailing bytes; witness and
base-size boundaries; AuxPoW parent-coinbase witness; ignored historical fields;
header streaming in chunks of 1/2/3/7/31/32/79/80/81/253 bytes; exact encoder
remaining lengths; pure-header bytes/hashes; and version masks/flag idempotence.

The original limit is **6,000,000 WU**, so stripped-size boundaries are
**1,499,999 / 1,500,000 / 1,500,001 bytes**, full-weight boundaries are
**5,999,999 / 6,000,000 / 6,000,001 WU**, and legacy sigop-cost boundaries are
**79,996 / 80,000 / 80,004**. An initial test-development assumption of Bitcoin's
4,000,000-WU limit was corrected against `consensus/consensus.h` and oracle
results before the final fixtures; it was not a production library defect.

These are parsing and validation-stage cases, not claims that the synthetic
blocks have valid PoW, spend available UTXOs or execute valid scripts. Oversized
witness items exercise the block weight stage independently of script execution.
Header cases have consistent AuxPoW flag/payload pairs. Four parent-context
cases additionally assert original proof-structure acceptance; other cases do
not claim it, and none asserts valid parent proof-of-work. Witness/weight comparisons run after successful context-free sanity,
and the primitive witness helper assumes activation. Existing contextual tests
select activation separately. The Rust unchecked version constructor is tested
as a bit combiner; it is not equated with the node setter on inputs that violate
the setter's assertions. Block comparisons assert acceptance and reject-reason
order, plus exposed Rust payloads such as sigop cost. Original result-category
flags are saved, but this batch does not add a Rust equivalent of the node's
block-state/category machinery.

### Four Rust differences fixed

1. **Present commitment without a reserved value.** The helper previously
   returned success whenever all witnesses were empty, before looking for a
   commitment output. Original `CheckWitnessMalleation` first finds the last
   commitment and requires exactly one 32-byte coinbase witness item. Saved
   cases with all witness data removed failed against the old Rust helper:
   Rust accepted; the node reported `bad-witness-nonce-size`. Rust now checks
   present commitments first. Absence of both commitment and witness remains
   permitted. The product contextual comparison also rejects this case against
   original `ContextualCheckBlock`, covering the affected caller. Before witness
   activation, the same stripped block remains accepted by both implementations.
2. **Block failure order.** Rust checked sizes and coinbase placement before
   merkle validation, and discarded the computed root as soon as duplicates
   were detected. Original `CheckBlock` checks the root before those rules, and
   compares the root before reporting duplicates. The shared merkle calculation
   now retains both root and duplicate status. Block sanity follows original
   order, including empty blocks with a nonzero header root and wrong-root
   blocks with other failures. Existing public root APIs still return `None`
   for empty input or duplicate trees. No second merkle implementation is added.
3. **Historical AuxPoW index decoding.** Original `CAuxPow` reads its parent
   coinbase-index field into a temporary and discards it; Rust rejected nonzero
   values. Four original-node cases accept negative/positive boundary values
   and serialize them back as zero. Rust now does the same. The reserved hash
   field was already ignored and is also tested. `InvalidCoinbaseIndex` remains
   in the public enum for compatibility but is no longer emitted.
4. **Parent-proof transaction context.** The node deserializes the parent
   transaction without ordinary child-chain transaction sanity checks. Rust
   incorrectly required these checks, rejecting even the original node's
   output-free `CAuxPow::createAuxPow` result. The existing parser now has an
   internal completion path for parent proof data; standalone transaction
   decoding still applies sanity checks. Structural wire checks remain shared.
   Source-derived parent cases with no outputs and script lengths 44, 100, 101
   and 253 decode and pass original `CAuxPow::check` after supplying the required
   merged-mining marker. Rust's minimal serialization helper now matches the
   original builder byte-for-byte (version 2, no outputs). The unmodified original
   builder omits that marker and is serialization scaffolding, not a valid proof.
   Two deliberate controls confirm the tests fail if parent sanity checks are
   restored or standalone sanity checks are removed.

The before-fix regressions are retained in the evidence directory. Two old unit
tests merely evaluated `matches!` and never asserted its result; these now use
assertions and valid merkle roots so they reach their intended missing-transaction
and missing-coinbase rules. The product constructor test is also updated to
assert root-mismatch precedence and then supply matching roots when testing
empty transactions and missing coinbase. All four production differences are Rust-side;
no node change or node-review pause is called for.

### Parent-output representation gap (resolved below)

This records the pre-fix finding; the [parent representation follow-up](#auxpow-parent-transaction-representation-2026-12-17) below resolves it.

Source review of the parent-proof caller also found a separate limitation.
`CAuxPow::check` checks the parent transaction hash, input script and branches;
it does not apply the child chain's output-money rules. Original deserialization
preserves each signed 64-bit parent output value. Rust currently represents
`AuxPow.coinbase_tx` using ordinary `Transaction`/`TxOut`, whose `AmountDecoder`
only accepts 0 through 2,100,000,000,000,000 satoshis. Skipping final transaction
sanity does not remove that field-level restriction.

A local source-derived comparison starts from the valid 44-byte merged-mining
script case, adds one empty-script output, and recomputes the parent transaction
hash and parent header merkle root. The original node decodes, re-encodes and
accepts proof structure for all six values: 0, MAX_MONEY, MAX_MONEY + 1, -1,
i64::MIN and i64::MAX. A temporary Rust diagnostic decodes only the first two;
the other four fail in `AmountDecoder`. Its intended parity assertion fails
(2 accepted versus 6), and its source and log are retained as an unresolved-gap
reproduction, not installed as a passing regression. These checks do not claim
parent proof-of-work or parent
chain transaction validity. The child node deliberately validates proof data,
not the parent chain's complete transaction rules.

The follow-up must provide a parent-proof representation that preserves the
original signed output bytes, with shared encoding/decoding where possible;
retain ordinary `Amount` invariants and standalone transaction checks; migrate
AuxPoW hash/size/structure callers; and compare round trips and complete header
validation against the original node. This can affect the public `AuxPow` field
type and therefore needs release/API planning. Do not claim full AuxPoW wire
parity or publish this checkpoint as resolving it. This is a Rust limitation,
not a node defect requiring a review pause. Diagnostic sources and node results
are retained in `target/mutation-block-review/parent_amount_*` and
`parent-amount-node.json` / `parent-amount-rust.log`.

### Mutation and final validation

The final selection includes both `block.rs` and the changed shared
`merkle_tree.rs`. Repository exclusions remain unchanged. The final run uses a
20-second test deadline (the unmodified suite takes about five seconds with
large boundary cases), versus ten seconds for the initial smaller baseline;
both use a 300-second build deadline, Rust 1.99.1 and cargo-mutants 27.1.0.
The complete all-feature run reports **224 mutations: 172 caught, 6 missed,
46 unviable and no timeouts**. It exits 2 and leaves every survivor visible.
An earlier candidate run was interrupted to fix parent parsing; it is incomplete
and is not included in those totals. The six complete-run survivors were reviewed:

- Two transaction-count guard changes (`>` to `==` or `>=`) cannot alter the
  returned result. At 1,500,000 transactions or more, even ten-byte transactions
  necessarily exceed the independent stripped-byte limit, which returns the same
  `SizeLimits` error. These variants can change the work performed, not acceptance
  or the Rust error returned.
- Two OR-to-XOR changes combine disjoint constant version bits and are equivalent.
- The no-alloc `Header::encoder` replacement with `Default::default()` is inactive
  in the all-feature configuration. Repeating it without default features makes
  it **unviable**: `PureHeaderEncoder` has no `Default` implementation. It is not
  evidence of a passing alternative implementation. A new no-alloc test compares
  the plain saved-node header, hash, encoded bytes, remaining lengths and chunked
  decoding. A separate viable control that skips an encoder chunk fails this
  test. The focused no-alloc run also selected an unrelated struct-field mutation
  in alloc-only code; its survival there is solely because that code is inactive.
- Changing the new merkle duplicate accumulator from `|=` to `&=` exposed a real
  test gap. Three additional original-node cases put leading duplicates in trees
  of 3, 5 and 6 transactions, and the test compares public root availability
  directly with the node's duplicate flag. The focused follow-up detects this
  change (and the additional minimal-builder struct-field mutation selected by
  the tool). The full 224-result totals above precede this test addition; they
  have not been relabeled as a second complete campaign.

All **60 historical survivors** are now accounted for: **54 detected** (including
one corresponding root-comparison expression after its rewrite), **4 equivalent**,
**1 inactive/unviable across feature configurations**, and **1 removed incorrect
AuxPoW index rejection**. Source locations and repeated descriptions are retained
in the local mapping. The new merkle accumulator was not a historical survivor.
Two additional deliberate decoder controls fail as expected: restoring parent
sanity checks, or removing standalone transaction sanity checks. No new mutation
exclusions were introduced.

Final validation passes: release-mode block tests; primitive no-default and
alloc-only configurations; MSRV 1.94.1 primitive tests and live node replay;
strict all-feature workspace Clippy and no-default primitive Clippy; formatting;
and the expanded-code check. The required-node full workspace run passes:
**1,957 passed, 0 failed, 0 ignored**, across **125 test binaries**.
The no-alloc header test runs separately in the no-default configuration; it is
compiled out of the all-feature workspace run. Fixture recapture is byte-identical.
The initial workspace attempt found the stale product error-order expectation
described above; after correcting that test, the complete workspace was rerun
successfully. No production rule was weakened to satisfy the old expectation.
The separate parent-amount diagnostic remains an intentionally failing
reproduction of the documented open gap, not part of this passing suite.

Local logs, exact commands and machine-readable outcomes are retained under
ignored `target/mutation-block-review/`. **49** historical survivors remain
unreviewed: transactions **47** and witness storage **2**. These are review counts,
not confirmed defects. The broader exclusions and compatibility work remain
open. No CI schedules, package versions, commits or publications were changed
by this batch. The primitives patch release and consumer requirements must
include these fixes before publication.

## AuxPoW parent transaction representation (2026-12-17)

This resolves the parent-output limitation found during the block review above.
The behavioral sources are original `auxpow.h` serialization,
`primitives/transaction.h::{CTxOut,UnserializeTransaction,SerializeTransaction}`,
`CAuxPow::check`, and `validation.cpp::{CheckAuxPowContext,CheckBlockHeader}` at
pinned 1.0.1. Parent proof outputs preserve signed 64-bit values. The proof check
uses the transaction hash, first input script, branches and parent work; it does
not apply child-chain transaction sanity to this parent data.

### Implementation and public API

`AuxPow.coinbase_tx` now uses `AuxPowTransaction`, with
`AuxPowTxOut { value: i64, script_pubkey }` outputs. These types live in
`primitives::transaction` and are re-exported alongside `AuxPow` from block
modules, including the public product crate. They expose transaction IDs,
witness IDs, and base/total sizes. Values are preserved exactly, with no sum,
clamp, signed-to-unsigned reinterpretation or money-range check.

The existing transaction state machine is shared through a private output-type
parameter. Ordinary outputs still use `AmountDecoder`, and ordinary completion
still runs `check_transaction_sanity`. Parent outputs use signed wire values and
structural completion. Both paths use shared encoder layouts and witness
iteration. There is no second transaction parser, no extra intermediate output
vector during decoding, and no new dependency or unsafe operation.

The parent path follows two additional original wire details: an empty
input/output transaction uses the legacy encoding (zero inputs, zero outputs),
and an explicit witness marker without any witness is rejected even with zero
inputs. The ordinary Rust empty-input serialization and rejection behavior are
unchanged. Parent decoding alone does not establish a valid proof: the proof
checker still rejects missing inputs and invalid commitments/work.

Migration: when constructing an AuxPoW value from an existing ordinary
`Transaction`, assign `coinbase_tx: tx.into()`. The infallible owned conversion
preserves in-range output values and moves the existing input/script data. Raw
parent outputs use `.value`, not `.amount`. There is no implicit reverse
conversion into an ordinary transaction. Direct callers of transaction sanity,
signing, fee and UTXO APIs continue to require ordinary `Transaction`/`TxOut`.

This is a public type break, so the pending release versions are now:

| Package | Pending version |
| --- | --- |
| `tidecoin-primitives` | 0.104.0 |
| `tidecoin-consensus-core` | 0.3.0 |
| `tidecoin-p2p-messages` | 0.3.0 |
| `tidecoin` | 0.35.0 |
| `tidecoin-node-parity` | 0.2.3 (unchanged) |

The consensus-core and P2P bumps coordinate public primitive types across the
workspace. Manifest requirements are updated together. This supersedes the
initial 0.34.1 patch plan; the local unpublished `consensus` wrapper stays 0.1.0.
Earlier encoding fixes still need their patch/minimum-dependency release
preparation before publication. No tags, commits or registry publication are
part of this implementation.

### Executable evidence

- `parent_transaction` calls original deserialization, serialization and hash/
  size functions. The saved fixture contains **101** requests: **22** decode
  successfully and **79** reject. It binds each complete request with SHA-256
  and records the pinned revision and original source hashes. Ordinary primitive
  tests replay it without a node checkout; the product integration replays it
  against the original node. `generate_auxpow_parent.py` checks the pinned clean
  checkout before explicit fixture capture.
- Cases include both i64 endpoints, -1, zero, one, MAX_MONEY and MAX_MONEY+1;
  witnesses; zero/2/252/253 outputs; long scripts; duplicate parent inputs;
  empty legacy transactions; unnecessary/unknown witness flags; noncanonical
  count encodings; trailing data; and truncation at every offset of a witnessed
  transaction. Comparisons cover completion/rejection, exact canonical bytes,
  decoded values, stripped bytes, txid/wtxid and sizes. Rust chunk sizes
  1/2/3/7/31/32/63/64/253 and encoder remaining lengths/exhaustion are also tested.
- **84** live header proof cases combine six boundary values, witness/no-witness
  forms, and seven variants each. Valid parent work is constructed against the
  regtest child target. The original `CheckBlockHeader` proof stage and Rust
  agree on acceptance and exposed error ordering for changed outputs, missing
  commitments, insufficient parent work, and missing parent inputs. Changing
  only parent witness data and adding duplicate parent inputs remain accepted,
  as original proof validation requires. These are proof-stage checks, not
  claims of complete block/UTXO/contextual-history acceptance.
- Ordinary transactions still reject out-of-range values, no outputs, excessive
  output sums and oversized coinbase scripts. A conversion test preserves
  ordinary valid transaction bytes. The parent type cannot be passed directly
  to ordinary transaction APIs.
- Six deliberately incorrect implementations fail the permanent regressions:
  clamping negative values, wrong byte order, hashing witness data into txid,
  restoring ordinary empty-input handling to parent decoding, dropping ordinary
  sanity checks, and restoring a parent money-range restriction. All controls
  were reverted before final validation. This is focused regression-control
  evidence, not a new whole-transaction mutation campaign.

Wire rejection comparisons do not equate Rust errors to C++ exception text or
claim identical failure byte offsets. No change to node rules, signing, wallet
key derivation or activation choices is introduced. At that checkpoint, the 47
historical transaction and two witness-storage mutation findings still awaited
review; the following section records their completion. Broader compatibility
follow-ups remain open.

Final validation passes: **1,962 tests, 0 failed, 0 ignored**, across **127**
workspace test binaries with the pinned node required. This adds three primitive
and two live-node tests to the preceding 1,957-test checkpoint. Primitive release,
no-default and alloc-only tests pass; MSRV 1.94.1 primitive tests and live parent
proof replay pass; consensus-core builds without default features. Strict Clippy,
formatting and expanded-code checks pass. The final 84-case proof suite was also
replayed on MSRV after adding empty/duplicate-parent-input cases. A second fixture
capture is byte-identical. The resolved local dependency graph uses the prepared
versions above without old/new workspace primitive types mixed together.

No new long fuzz campaign, hosted CI or cross-platform runtime run is claimed.
Joint registry packaging and the earlier encoding patch/minimum-dependency update
remain release preparation; the working tree has not been committed or published.
Local commands, controls, source hashes and logs are retained under ignored
`target/auxpow-parent-review/`.

## Transaction and witness mutation review (2026-12-17)

This completes review of the final **49 historical findings** from the December 6
artifact: 47 in `transaction.rs` and two in `witness.rs`. It closes that artifact's
442-finding review queue, not every possible defect or the broader compatibility
work. Earlier sections retain their checkpoint counts and classifications.

### Original source and permanent comparisons

The authority remains node `e4d42b37913c7cfc89e507130724e90dff466328`.
Reviewed `primitives/transaction.h` serialization and its callers,
`consensus/tx_check.cpp::CheckTransaction`, `consensus/validation.h` transaction
weight, `policy/policy.cpp::GetVirtualTransactionSize`, and `serialize.h` lengths.
The oracle's new `transaction_inspection` operation invokes those original
implementations. It does not duplicate their size arithmetic or sanity rules.
Its virtual size uses the default zero sigop adjustment; it does not claim
policy-adjusted sizing, fees or UTXO/script acceptance.

`primitives/tests/common/transaction_cases.rs` defines **59 cases**, recorded in
`primitives/tests/data/transaction_helpers.json` with input and original-source
hashes. All 59 decode structurally in the node; **46 pass** context-free sanity
and **13 fail** with recorded reasons. Normal Rust transaction decoding also
applies sanity, so its completion is compared with that final node verdict.
`tidecoin/tests/transaction_helpers_node.rs` replays the original node; ordinary
primitive tests consume the fixture without needing a node checkout.

Coverage includes:

- Input/output counts 252/253; script lengths 252/253 and 65,535/65,536;
  witness item counts 252/253 and element lengths across the same boundaries.
- Mixed empty/nonempty witnesses, stripped and total size, input/output sizes,
  txid/wtxid and all four weight remainders for virtual-size ceiling division.
- Stripped transaction sizes **1,499,999 / 1,500,000 / 1,500,001**, with and
  without witnesses. Equality is accepted by the node's stripped-size check;
  the next byte is rejected. Witness bytes do not enter that check.
- Coinbase script lengths 0/1/2/106/107; output sums at/above the monetary
  maximum; duplicate/null inputs, including simultaneous sum/duplicate failures.
- Encoder remaining lengths at every step and after exhaustion, including
  individual witnesses, the combined witness section and empty input lists.
- Complete slices, incremental chunks, buffered and unbuffered readers, including
  preservation of bytes following the transaction. Large cases cross the shared
  decoder's allocation boundary. The incremental driver retains a partially
  consumed chunk rather than assuming every call consumes it completely.

These are serialization and context-free sanity cases. Large output scripts do
not establish that those scripts can execute or be relayed. Chunk tests compare
Rust API results with the node's whole-object result, not a C++ incremental
parser interface or identical exception text.

### Rust reader defect found and fixed

The new large cases found a separate problem in
`consensus_encoding::decode_from_read_unbuffered_with` (also used by the default
unbuffered API). `ByteVecDecoder` can stop at its **1,000,000-byte allocation
batch boundary** with an unread suffix in the supplied slice. Slice and buffered
entry points retain that suffix. The unbuffered helper discarded it on the next
read. It could reject complete data as truncated, or consume bytes following the
field and return different field contents.

The helper now feeds the unread suffix again before reading more bytes. The
field decoder's batch allocation and wire rules are unchanged. The node,
ordinary transaction sanity rules, amount bounds and parent-proof distinction
are unchanged; this is a Rust reader defect and does not trigger a node review.

`consensus_encoding/tests/unbuffered.rs` pins exact field contents and the reader
position around one and two allocation batches, plus truncated input rejection.
The transaction regression uses the node-confirmed large cases through both
unbuffered entry points. Restoring the old helper makes both regressions fail;
the fixed helper passes. Existing mutation exclusions cover `decode_from_read`,
so these explicit restoration controls supply evidence for the reader fix.

### Mutation evidence

Before adding these tests, the complete focused transaction/AuxPoW scan tested
**198 mutations: 144 detected, 9 survived, 45 could not compile, no timeouts**.
Among the 47 historical transaction findings, **39 were already detected** by
prior batches and **8 still survived**:

| Remaining group | Count |
| --- | ---: |
| Transaction weight arithmetic | 4 |
| Virtual size replaced with 0 or 1 | 2 |
| Stripped-size comparison changed from `>` to `>=` | 1 |
| Combined witness encoder length uses subtraction | 1 |

Both historical standalone witness-encoder length mutations were already
detected in a separate two-mutation baseline. The broader transaction scan also
found a new gap: `AuxPowTransaction::partial_cmp` returning `None`. A Rust-only
trait-contract test now checks agreement with total ordering, equality and
reversed operands. This is not a node consensus-ordering comparison.

The final scan includes those 198 transaction/AuxPoW mutations and the two
witness mutations: **200 tested, 155 detected, 45 could not compile, zero
survivors and zero timeouts**. All **49 historical findings** are detected.
The added ordering test detects the additional AuxPoW mutation as well.

No mutation exclusion or CI schedule was added. Compile failures are not counted
as detected behavioral changes. The historical findings map to exact current
source locations in the ignored evidence directory.

### Validation and remaining release work

All **13 validation gates passed**. The full workspace run with the pinned node
required reports **1,968 passed, 0 failed, 0 ignored**, across **130 test binaries**.
This adds six tests to the preceding 1,962-test checkpoint: three primitive
transaction tests, one live-node fixture replay, one parent ordering test and one
encoding regression. The second original-node fixture capture is byte-identical.

Encoding tests pass with all features and without default features. Primitive
alloc-only and release-mode comparisons pass. MSRV 1.94.1 encoding/primitive
tests and live-node replay pass, as do strict workspace Clippy, formatting,
expanded-code screening of encoding and the product crate, and whitespace checks.

Reproduce the fixture with:

```sh
python3 primitives/contrib/generate_transaction_helpers.py \
  --node-repo /home/yaroslav/dev/tidecoin/tidecoin
```

No new long fuzz campaign, hosted CI or cross-platform runtime validation is
claimed. The broader rc3 follow-up investigations remain open. Before release,
prepare the pending consensus-encoding patch and require it from affected
consumers, then repeat joint packaging and registry-only validation. This batch
has not committed, pushed, tagged or published the accumulated changes. Commands,
source snapshots, before/after mutation results, historical mappings, restoration
controls and gate logs are in ignored `target/mutation-transaction-review/`.

## Release preparation follow-up (2026-12-18)

The nine-package release set is consensus encoding **0.1.2**, hashes **0.21.1**,
units **0.3.2**, I/O **0.6.1**, primitives **0.104.0**, consensus-core **0.3.0**,
P2P messages **0.3.0**, node-parity **0.2.3** and the product **0.35.0**.
The current registry versions were checked before preparation; none of these
versions is published. Updated packages require the corrected encoding release;
new hashes/units/I/O dependency requirements stay within compatible patch lines.
The earlier paragraphs about pending encoding version preparation are superseded
by this release set.

Reviewing the I/O dependency found that its separate no-std-capable unbuffered
reader retained the same unread-buffer pattern as the standard encoding helper.
Updating the dependency alone would not repair that wrapper. The same suffix
preservation fix is now applied in `io/src/lib.rs`. `io/tests/unbuffered.rs`
checks exact field contents, reader positions and truncated input around one
and two allocation batches. The regression fails on the previous reader at
1,000,001 bytes and passes after the fix, including MSRV alloc-only mode.
No transaction or node rules change.

CI regenerates Cargo.lock. Release checks likewise use a fresh resolution of
the existing manifest requirements, including Serde 1.0.230 instead of the yanked
1.0.229 family. This also resolves compatible patch updates already permitted
by the manifests; no unrelated dependency requirement was widened. Cargo.lock
remains untracked. Final validation uses this resolution.

Initial joint dry runs failed with a Cargo checksum lookup error because the
restricted environment could not write the registry cache. Repeating with cache
access completed verification of the nine unpublished packages. The final joint
publication dry run after the I/O fix passed on **Rust 1.94.1** with all features.
All nine normalized archive manifests contain registry dependencies without
path/Git overrides. The product archive lockfile resolves one intended version
of each release crate, 153 packaged source files match the working source, and
the node-parity archive contains the 1.0.1 pin. No packages were uploaded.

Final local validation with the fresh dependency resolution and the pinned node
required: **1,969 passed, 0 failed, 0 ignored**, across **131** workspace binaries.
The separate native PoW suite passes **137** tests. Doctests report **83 passed,
0 failed, 2 intentionally ignored**. MSRV all-feature/all-target and no-default
workspace builds, strict Clippy, formatting, encoding expanded-code checks, and
I/O tests without default features pass. The alloc-only I/O regression also
passes on MSRV. The added test raises the previous 1,968-test checkpoint by one.

The release preparation is ready for commit and push. Hosted CI must pass before
tagging or publishing. A clean-checkout archive verification will follow the
commit; its records and other release evidence are retained under ignored
`target/release-prep-035/`.

## CI feature-matrix correction (2026-12-18)

The first release-preparation CI run at `1b85201` passed the required 1.0.1 node
comparisons and original-node differential run, but its stable, nightly and MSRV
feature matrices failed to compile `auxpow_parent_node`. They enabled
`tidecoin-node-validation` without `pow`; the new proof test and its header
builder called functions that only exist with `pow`. The earlier local
all-features and no-default checks did not cover that intermediate combination.

The proof test and its helper now require `pow`. The parent serialization fixture
comparison still compiles and runs with node validation alone. Production code,
feature definitions, dependencies and versions are unchanged.

Targeted required-node validation passes on stable 1.99.1, MSRV 1.94.1 and pinned
nightly without `pow` (one fixture test on each). With `pow`, both fixture and
proof tests pass. All product test targets compile on MSRV with node validation
and no default features; strict Clippy for the failing configuration, formatting
and whitespace checks pass. Logs are retained under ignored
`target/ci-pow-feature-fix/`. The corrected commit still requires hosted CI before
release.

## 1.0.0 historical checkpoint

Released 2026-12-09: `tidecoin` 0.34.0 and `tidecoin-node-parity` 0.2.2,
signed tag `v0.34.0`, commit `dd907fe2555beb5f6f275730b5dadc54c1e78f9f`.
[Hosted CI passed](https://github.com/tidecoin/rust-tidecoin/actions/runs/48297685151),
as did [50,000 original-node differential runs](https://github.com/tidecoin/rust-tidecoin/actions/runs/48297685231).
Published archives matched the tagged source; registry-only MSRV consumers
passed with native and pure Rust yespower. Release evidence is retained under
ignored `target/release-evidence/v0.34.0/`. The details below describe that
historical source review and local validation.

## 1.0.0 authority and scope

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
checks the pure Rust/no-std feature. No new schedules were added. At the local
checkpoint, hosted CI and cross-platform runtime checks were pending; the release record above supersedes that status. No additional long
local fuzz campaign, Miri or wallet functional tests were run for 1.0.0.
Broader follow-up remains open.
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
overrides; node-parity packages the final node revision. The preparation dry
run uploaded nothing. The subsequent clean-tree validation, hosted CI, tagging
and publication completed as recorded above.

## Validation commands

Run from the workspace with the clean checkout matching `NODE_REVISION`.
The 1.0.1 exported-seed fixture can be reproduced with:

```sh
python3 tidecoin/contrib/generate_pqhd_export_vectors.py --node-repo /home/yaroslav/dev/tidecoin/tidecoin
cargo +1.94.1 test -p tidecoin --test pqhd_export
```

The generator requires node binaries built from the pinned checkout. It opens
only a disposable regtest wallet containing known public test seeds.

The workspace checks are:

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
