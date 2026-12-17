# Changelog

All notable Tidecoin-specific changes for the node-parity harness are documented here.

## 0.2.3 — Unreleased

- Add `transaction_inspection`, returning original-node serialization sizes,
  hashes, weight/vsize and context-free transaction sanity results.
- Require hashes 0.21.1, which requires the corrected consensus encoding 0.1.2.

- Add `parent_transaction`, calling original transaction deserialization,
  serialization and hash/size helpers without child-chain sanity checks.

- Add original-node block facts/checks, header canonicalization and version
  metadata operations for saved fixtures and live replay. Capture the node's
  actual weight/sigop constants alongside boundary results. Expose original
  `CAuxPow::createAuxPow` serialization and `CAuxPow::check` structure results.

- Add `script_number`, calling original `CScriptNum` and `CastToBool` for
  numeric bounds, minimal encoding, exact errors and boolean fixture replay.

- Add original-node script inspection and integer construction, plus transaction
  sigop cost, input standardness and sigop-adjusted vsize to the policy oracle.

- Add `script_instructions`, calling original instruction parsing, minimal-push
  checking, numeric decoding and byte-vector push serialization for fixture replay.

- Pin Tidecoin 1.0.1 (`e4d42b3791`). The original-node bridge interface is unchanged.
- Add the `primitive_metadata` oracle operation to capture opcode names/small integers,
  PQ scheme sizes, activation decisions and unknown-key dummy-signature sizes directly
  from the pinned node for fixture replay and primitive mutation tests.
- Add `witness_shape`, calling the original `CScript::IsWitnessProgram` and `Solver`,
  for saved recognition/classification fixtures and live replay.

## 0.2.2 — 2026-12-09

- Pin Tidecoin 1.0.0 final (`aa8248c386`) and add direct original-node transaction/witness merkle-root and mutation comparisons.

## 0.2.1 — 2026-11-23

- Pin Tidecoin v1.0.0rc4 (78aca4a6b6) and add serialization-only transaction/input weight comparisons using the original C++ functions.

## 0.2.0

- Breaking: expanded public error enums and original-node comparison interfaces. Pin rc3 and package the current oracle support.

## 0.1.0 — published 2026-04-30

- Added the shared harness for comparing Rust behavior against the Tidecoin Core node.
- Centralized node fixture loading and native bridge helpers used by consensus and top-level tests.
- Documented the parity workflow as the replacement for inherited large-corpus validation.
- Kept node integration out of the core consensus engine so production validation remains standalone.
- Set the crate MSRV to Rust 1.94.1.
