# Changelog

All notable Tidecoin-specific changes for consensus encoding are documented here.

## Unreleased — 0.1.2

- Preserve unread bytes in unbuffered decoding when a field decoder stops at
  an allocation batch boundary. Large scripts now decode consistently through
  slice, buffered and unbuffered APIs; bytes following the object remain unread.
- Reset `EncodableByteIter`'s byte offset when advancing past its last chunk.
  Calling `len()` after `next()` returns `None` now reports zero instead of
  underflowing. Encoded bytes and wire formats are unchanged.
- Test remaining lengths for optional, sliced and composed encoders, including
  partial consumption, empty chunks and repeated iterator exhaustion. All six
  previously surviving encoding-length mutations are detected by the crate's tests.

## 0.1.1

- Enforce the unsafe-code restriction and require the updated internal helpers; encoding APIs are unchanged.

## 0.1.0 — published 2026-04-30

- Made this crate the canonical serialization layer for Tidecoin consensus data.
- Kept encoding traits, varint handling, vectors, strings, arrays, and hash integrations in one shared no-std-capable crate.
- Removed compatibility helpers whose only purpose was preserving old API shape.
- Provided the single codec path used by primitives, consensus, p2p, and top-level crate surfaces.
- Set the crate MSRV to Rust 1.94.1.
