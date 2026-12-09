# Changelog

All notable Tidecoin-specific changes for the public Tidecoin crate are documented here.

## 0.34.0 — Unreleased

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
