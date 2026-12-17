// SPDX-License-Identifier: CC0-1.0

//! Remaining lengths are checked against explicit output bytes at each encoder state.

use tidecoin_consensus_encoding::{
    BytesEncoder, Encodable, EncodableByteIter, Encoder, Encoder2, ExactSizeEncoder, SliceEncoder,
};

struct Record<'a>(&'a [u8], &'a [u8]);

impl Encodable for Record<'_> {
    type Encoder<'e>
        = Encoder2<BytesEncoder<'e>, BytesEncoder<'e>>
    where
        Self: 'e;

    fn encoder(&self) -> Self::Encoder<'_> {
        Encoder2::new(
            BytesEncoder::without_length_prefix(self.0),
            BytesEncoder::without_length_prefix(self.1),
        )
    }
}

struct Records<'a> {
    prefix: Option<&'a [u8]>,
    records: &'a [Record<'a>],
}

impl<'a> Encodable for Records<'a> {
    type Encoder<'e>
        = Encoder2<Option<BytesEncoder<'e>>, SliceEncoder<'e, Record<'a>>>
    where
        Self: 'e;

    fn encoder(&self) -> Self::Encoder<'_> {
        Encoder2::new(
            self.prefix.map(BytesEncoder::without_length_prefix),
            SliceEncoder::without_length_prefix(self.records),
        )
    }
}

fn assert_state(encoder: &impl ExactSizeEncoder, chunk: &[u8], remaining: usize) {
    assert_eq!(encoder.current_chunk(), chunk);
    assert_eq!(encoder.len(), remaining);
    assert_eq!(encoder.is_empty(), remaining == 0);
}

fn assert_remaining_bytes(encoder: &mut impl ExactSizeEncoder, mut expected: &[u8]) {
    // Empty chunks are permitted, including between fields of one record.
    // Bound the walk so a broken advance() fails instead of hanging the test.
    for _ in 0..64 {
        assert_eq!(encoder.len(), expected.len());
        assert_eq!(encoder.is_empty(), expected.is_empty());
        let chunk = encoder.current_chunk();
        assert!(expected.starts_with(chunk));
        expected = &expected[chunk.len()..];
        if !encoder.advance() {
            assert!(expected.is_empty());
            assert_state(encoder, &[], 0);
            assert!(!encoder.advance());
            assert_state(encoder, &[], 0);
            return;
        }
    }
    panic!("encoder did not finish within the fixture's chunk bound");
}

#[test]
fn optional_encoder_remaining_length() {
    for mut encoder in [None, Some(BytesEncoder::without_length_prefix(&[]))] {
        assert_state(&encoder, &[], 0);
        for _ in 0..2 {
            assert!(!encoder.advance());
            assert_state(&encoder, &[], 0);
        }
    }

    let record = Record(&[0x11, 0x12], &[0x13, 0x14, 0x15]);
    let mut encoder = Some(record.encoder());
    assert_state(&encoder, &[0x11, 0x12], 5);
    assert!(encoder.advance());
    assert_state(&encoder, &[0x13, 0x14, 0x15], 3);
    for _ in 0..2 {
        assert!(!encoder.advance());
        assert_state(&encoder, &[], 0);
    }
}

#[test]
fn slice_encoder_remaining_length() {
    let records = [
        Record(&[], &[]),
        Record(&[0x11, 0x12], &[0x13]),
        Record(&[], &[]),
        Record(&[], &[0x21, 0x22, 0x23]),
        Record(&[], &[]),
    ];
    let mut encoder = SliceEncoder::without_length_prefix(&records);
    assert_state(&encoder, &[], 6);
    assert_remaining_bytes(&mut encoder, &[0x11, 0x12, 0x13, 0x21, 0x22, 0x23]);
}

#[test]
fn empty_slice_encoder_remaining_length() {
    let empty_records = [Record(&[], &[]), Record(&[], &[])];
    for records in [&empty_records[..0], &empty_records[..1], &empty_records[..]] {
        let mut encoder = SliceEncoder::without_length_prefix(records);
        assert_remaining_bytes(&mut encoder, &[]);
    }
}

#[test]
fn composed_encoder_remaining_length() {
    let records = [Record(&[0x11, 0x12], &[0x13]), Record(&[0x21], &[0x22])];
    let data = Records { prefix: Some(&[0xaa, 0xbb]), records: &records };
    let mut encoder = data.encoder();
    assert_state(&encoder, &[0xaa, 0xbb], 7);
    assert!(encoder.advance());
    assert_state(&encoder, &[0x11, 0x12], 5);
    assert!(encoder.advance());
    assert_state(&encoder, &[0x13], 3);
    assert!(encoder.advance());
    assert_state(&encoder, &[0x21], 2);
    assert!(encoder.advance());
    assert_state(&encoder, &[0x22], 1);
    assert!(!encoder.advance());
    assert_state(&encoder, &[], 0);
}

#[test]
fn byte_iterator_remaining_length_through_exhaustion() {
    let records = [Record(&[], &[]), Record(&[0x11, 0x12], &[0x13]), Record(&[], &[])];
    let cases: [(Records<'_>, &[u8]); 6] = [
        (Records { prefix: None, records: &[] }, &[]),
        (Records { prefix: Some(&[]), records: &records[..1] }, &[]),
        (Records { prefix: None, records: &records[1..2] }, &[0x11, 0x12, 0x13]),
        (
            Records { prefix: Some(&[0xaa, 0xbb]), records: &records[1..2] },
            &[0xaa, 0xbb, 0x11, 0x12, 0x13],
        ),
        (Records { prefix: None, records: &records }, &[0x11, 0x12, 0x13]),
        (
            Records { prefix: Some(&[0xaa, 0xbb]), records: &records },
            &[0xaa, 0xbb, 0x11, 0x12, 0x13],
        ),
    ];
    for (data, expected) in cases {
        let mut iter = EncodableByteIter::new(&data);
        for (index, byte) in expected.iter().enumerate() {
            assert_eq!(iter.len(), expected.len() - index);
            assert_eq!(iter.clone().count(), expected.len() - index);
            assert_eq!(iter.next(), Some(*byte));
        }
        assert_eq!(iter.len(), 0);
        for _ in 0..2 {
            assert_eq!(iter.next(), None);
            assert_eq!(iter.len(), 0);
            assert_eq!(iter.clone().count(), 0);
        }
    }
}
