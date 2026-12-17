# Changelog

All notable Tidecoin-specific changes for the public Tidecoin crate are documented here.

## 0.35.0 — Unreleased

- Require the corrected encoding and I/O readers, preserving unread data when
  large fields cross decoder allocation batches.
- Require the updated workspace dependencies, including consensus encoding 0.1.2.

- Breaking: expose `AuxPowTransaction` and `AuxPowTxOut` for parent proofs, and
  change `AuxPow.coinbase_tx` to the new type. Signed 64-bit parent values now
  decode and verify like the node. Ordinary transaction amount rules are retained.
- Coordinate public dependency types with primitives 0.104.0, consensus-core
  0.3.0 and P2P messages 0.3.0. This supersedes the pending 0.34.1 patch version.

- Reject a present witness commitment without its required coinbase witness
  reserved value, matching original-node contextual block validation.
- Match block sanity error ordering, including merkle mismatch before duplicate,
  size and coinbase errors. Accept and normalize the ignored historical AuxPoW
  parent-coinbase index during header decoding.
- Accept output-free AuxPoW parent transactions during header decoding, without
  weakening standalone transaction sanity.

- Fix VERIFY appending after raw opcode construction could complete a data push:
  the builder now identifies the last encoded instruction before rewriting it.

- Fix underestimated sigop costs and affected input-policy decisions when a
  signature opcode separates a numeric opcode from multisig. This also corrects
  sigop-adjusted virtual sizes derived from those costs.

- Target Tidecoin 1.0.1 and require node-parity 0.2.3 for optional original-node checks.
- Add recorded wallet-RPC seed-export and all-scheme key-derivation comparisons.
  The node upgrade itself requires no changes to PQHD, signing, script execution
  or yespower.
- Fix skipped instruction offsets and make explicit instruction assembly preserve
  pushed bytes consistently across iterator size hints. This can change generated
  script bytes for callers that previously received numeric-opcode substitutions;
  `push_slice` remains the API for that optimization. Validation rules are unchanged.

## 0.34.0 — 2026-12-09

- Complete the 0.34.0 prerelease series with the existing public library scope.
- Target Tidecoin 1.0.0 final and retain the documented optional merkle-root API.
- Upgrade rust-yespower to 0.4.0; add opt-in `yespower-pure-rust`, which implies `pow`. The native backend remains the default; mining parameters and output bytes are unchanged.

## 0.34.0-beta.2 — 2026-11-23

- Revalidate against Tidecoin rc4. Add original-node comparisons for count/change and mixed-input size boundaries and document exact input-weight conventions. Existing sizing behavior is preserved; no wallet-funding API is introduced.

## 0.34.0-beta.1

- Include unit-test data in release archives so extracted library tests compile.

- Breaking prerelease: updated public dependencies, owned Address conversions, CoinbaseRef, spent-output validation and rc3 signing/policy/PQHD integration. Includes Falcon 0.5.0.

- Upgrade Falcon signing/key generation to published 0.5.0 packages, alongside
  the shared verifier fix for the legacy norm boundary. Normal signing explicitly
  selects `TidecoinStrict`; preserve local output budgets, advancing RNG retries,
  actual-length serialization, deterministic keys and PQHD derivation.
- Direct strict Falcon verification reports `BackendFailure` for an invalid key
  encoding even if the signature is also malformed; the shared-core changelog
  records this error-precedence clarification.

- Removed `Address::as_unchecked()`; use `to_unchecked()` instead. Removed
  `Address<NetworkUnchecked>::assume_checked_ref()`; use `assume_checked()`
  instead. Addresses are `Copy`; these value conversions do not change
  network-validation rules.
- `BlockCheckedExt::coinbase()` now returns `CoinbaseRef<'_>` instead of
  `&Coinbase`. Use `CoinbaseRef::assume_coinbase(&tx)` in place of
  `Coinbase::assume_coinbase_ref(&tx)`. The view borrows without cloning, and
  `Coinbase::as_coinbase_ref()` exposes the same view from an owned coinbase.
- Forbid unsafe code in this crate; CI also checks expanded dependency macros.

## 0.33.0-beta — published 2026-04-30

- Reoriented the crate around Tidecoin-native transaction, block, script, address, network, and post-quantum key surfaces.
- Routed consensus validation through the shared Tidecoin consensus runtime and node-parity harness instead of inherited validation dependencies.
- Delegated protocol primitives and consensus serialization to the lower-level `tidecoin-primitives` and `tidecoin-consensus-encoding` crates.
- Removed inherited signing and validation surfaces that do not describe Tidecoin consensus.
- Set the crate MSRV to Rust 1.94.1.
