# Changelog

All notable Tidecoin-specific changes for protocol primitives are documented here.

## 0.104.0 — Unreleased

- Require the updated workspace dependencies, including consensus encoding 0.1.2.

- Breaking: `AuxPow.coinbase_tx` is now `AuxPowTransaction`, with
  `AuxPowTxOut { value: i64, script_pubkey }` outputs. Preserve the node's full
  signed parent output range while retaining ordinary `Amount` and transaction
  sanity checks. Convert owned ordinary transactions with `.into()`; there is no
  implicit conversion back into an ordinary transaction.
- Share transaction encoder layouts and the incremental decoder across ordinary
  and parent transactions. Parent empty-input encoding and superfluous-witness
  rejection follow the original node; ordinary transaction behavior is retained.
- Add saved original-node parent transaction comparisons and live header proof
  checks, including negative/large values, parent work and controlled edits.

- Require the coinbase witness reserved value whenever a witness commitment
  output is present, including blocks whose witnesses are all empty.
- Match original-node block error ordering: compare the merkle root, then
  duplicate-subtree status, before size, coinbase and transaction checks. Share
  the merkle calculation while preserving the public `Option` root APIs.
- Accept and discard the historical AuxPoW parent-coinbase index during decoding,
  matching the node. Re-encoding writes zero; `InvalidCoinbaseIndex` remains in
  the error enum for API compatibility but is no longer emitted.
- Decode AuxPoW parent transactions without ordinary child-chain sanity checks,
  while retaining them for standalone transaction decoding. Match the node's
  minimal serialization helper (version 2, no outputs).
- Add recorded original-node block/header/version comparisons, boundary and
  streaming-header tests; repair two old tests which did not assert their result.

- Fix `read_scriptnum` overflowing signed arithmetic for caller-selected wide
  bounds. Decode representable `i64` values, including the nine-byte minimum,
  with checked arithmetic; return `NumericOverflow` for values outside that
  range. The interpreter's four-/five-byte limits and error ordering are unchanged.
- Add original-node numeric/boolean fixtures, integer writer boundary checks,
  and script formatting regressions. Correct the script-hashing trait's stale
  restriction on wrapped witness v1_512 programs.

- Fix `Builder::push_verify` mistaking bytes inside raw data pushes for cached
  opcodes. It now scans the encoded instructions using the shared `ScriptBuf`
  implementation; VERIFY rewriting has one implementation and preserves payloads.

- Fix accurate sigop counting retaining an earlier numeric opcode across a
  signature opcode. Multisig now uses only its immediately preceding opcode,
  matching the node. Legacy counting is unchanged.

- Fix `InstructionIndices::nth` returning the offset before skipped instructions.
  It now uses the standard iterator implementation and returns the selected
  instruction's byte offset. Script execution is unchanged.
- Preserve pushed bytes in `push_instruction` without replacing one-byte numbers
  with numeric opcodes. Instruction collection now produces identical bytes
  regardless of the iterator's size hint, matching the node's byte-vector push
  serializer. Explicit `push_slice` numeric optimization is unchanged.
- Add original-node instruction parsing, numeric decoding and push serialization
  fixtures, and tests for iterator state, storage lengths and buffer operations.

## 0.103.0

- Breaking dependency update: public hash types use tidecoin_hashes 0.21. Include rc3 witness recognition and signature-size estimation modes.

## 0.102.0 — published 2026-04-30

- Made this crate the canonical home for Tidecoin transaction, block, script, witness, locktime, and header primitives.
- Centralized primitive serialization through `tidecoin-consensus-encoding`.
- Added Tidecoin header and AuxPoW data structures used by the node-parity and consensus layers.
- Kept primitive types below validation logic so higher-level crates do not duplicate protocol data models.
- Set the crate MSRV to Rust 1.94.1.
