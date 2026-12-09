# PSBT

A complete Rust PSBT API remains future work. Its target is Tidecoin node
`v1.0.0`, commit `aa8248c386e4bbc82fc7012d60d6f7b0927cffbf`.

The [wallet roadmap](../ai-docs/WALLET_API_ROADMAP.md) records planned format
handling, previous-output integrity, signing consent, combining, finalization,
analysis, external-signing data requirements and PQHD origins. The
[1.0.0 migration plan](../ai-docs/V1_MIGRATION_PLAN.md) owns source-review evidence
and current priorities.

The final release retains native-only witness-v1 signing and top-level `wsh512(...)`
descriptors. Future PSBT APIs must preserve selected-era eligibility, complete
non-ANYONECANPAY v1 context, full previous transactions for legacy finals,
exact wrapped-v0 final pushes and classification of invalid, excluded and
unknown partials. Review the pinned `psbt.cpp`, `script/sign.cpp` and
`script/descriptor.cpp` callers for each implementation slice.

Use `SighashCache::new_with_spent_outputs` for non-ANYONECANPAY v1 signing.
Complete-context verification is available through the product transaction API
and `verify_script_with_spent_outputs`. These existing primitives form the
foundation for future PSBT interoperability tests.

Witness version 1 identifies Tidecoin's SHA-512 script/signature rules.
Historical legacy/v0 verification, new signing, relay admission and PSBT
finalization retain their respective node contracts.

When implementing joining, preserve global proprietary records as final
`rpc/rawtransaction.cpp::joinpsbts` does: retain the first PSBT value on a
conflicting global proprietary key, including after input/output shuffling.
Joining distinct transactions is separate from combining partial data for the
same transaction. No existing Rust PSBT API is being changed here.
