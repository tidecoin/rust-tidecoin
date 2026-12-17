// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "std")]
use encoding::{ByteVecDecoder, ByteVecDecoderError, Decodable, Decoder};
use tidecoin_consensus_encoding as encoding;

#[derive(Debug, PartialEq)]
struct Field(Vec<u8>);
struct FieldDecoder(ByteVecDecoder);
impl Decodable for Field {
    type Decoder = FieldDecoder;
    fn decoder() -> Self::Decoder {
        FieldDecoder(ByteVecDecoder::new())
    }
}
impl Decoder for FieldDecoder {
    type Output = Field;
    type Error = ByteVecDecoderError;
    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<bool, Self::Error> {
        self.0.push_bytes(bytes)
    }
    fn end(self) -> Result<Field, Self::Error> {
        self.0.end().map(Field)
    }
    fn read_limit(&self) -> usize {
        self.0.read_limit()
    }
}

#[test]
fn unbuffered_reader_keeps_suffix_at_byte_vector_allocation_boundaries() {
    for len in [999_999, 1_000_000, 1_000_001, 1_000_011, 2_000_011] {
        let expected = Field((0..len).map(|i| (i % 251) as u8).collect());
        let mut bytes = vec![0xfe];
        bytes.extend_from_slice(&(len as u32).to_le_bytes());
        bytes.extend_from_slice(&expected.0);
        let field_len = bytes.len();
        bytes.extend_from_slice(&[0xa5, 0x5a]);
        let mut reader = std::io::Cursor::new(&bytes);
        assert!(
            encoding::decode_from_read_unbuffered::<Field, _>(&mut reader).unwrap() == expected,
            "default reader changed field contents at length {len}"
        );
        assert_eq!(reader.position() as usize, field_len);
        let mut reader = std::io::Cursor::new(&bytes);
        assert!(
            encoding::decode_from_read_unbuffered_with::<Field, _, 251>(&mut reader).unwrap()
                == expected,
            "custom reader changed field contents at length {len}"
        );
        assert_eq!(reader.position() as usize, field_len);
        assert!(encoding::decode_from_read_unbuffered::<Field, _>(&bytes[..field_len - 1]).is_err());
    }
}
