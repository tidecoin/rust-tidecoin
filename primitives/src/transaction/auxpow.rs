// SPDX-License-Identifier: CC0-1.0

//! Parent-proof transaction data. These outputs do not create Tidecoin UTXOs.
use super::*;
use encoding::{Decodable, ExactSizeEncoder as _};

/// A transaction embedded in an `AuxPoW` parent proof.
///
/// Matches the node's parent transaction wire representation, including signed
/// output values. Decoding applies structural wire checks, not Tidecoin money,
/// coinbase, duplicate-input or transaction-size sanity rules. Proof validation
/// remains the caller's responsibility. This type cannot be passed to ordinary
/// Tidecoin transaction validation or signing APIs.
#[derive(Clone, PartialEq, Eq, Debug, Hash)]
pub struct AuxPowTransaction {
    /// Parent transaction version bits.
    pub version: Version,
    /// Parent transaction lock time.
    pub lock_time: absolute::LockTime,
    /// Parent inputs, including their witnesses.
    pub inputs: Vec<TxIn>,
    /// Parent outputs with unrestricted signed wire values.
    pub outputs: Vec<AuxPowTxOut>,
}

impl AuxPowTransaction {
    /// Computes the parent transaction ID, excluding witness data.
    pub fn compute_txid(&self) -> Txid {
        Txid::from_byte_array(
            sha256d_hash_encoder(base_transaction_encoder(
                &self.version,
                &self.inputs,
                &self.outputs,
                &self.lock_time,
            ))
            .to_byte_array(),
        )
    }

    /// Computes the parent transaction ID including witness data.
    pub fn compute_wtxid(&self) -> Wtxid {
        Wtxid::from_byte_array(sha256d_hash_encoder(self.encoder()).to_byte_array())
    }

    /// Whether the original node serializes witness data for this transaction.
    /// Unlike constructed empty ordinary Rust transactions, an empty parent
    /// transaction uses the node's witness-free encoding.
    pub fn uses_segwit_serialization(&self) -> bool {
        self.inputs.iter().any(|input| !input.witness.is_empty())
    }

    /// Size excluding marker, flag and witness data.
    pub fn base_size(&self) -> usize {
        base_transaction_encoder(&self.version, &self.inputs, &self.outputs, &self.lock_time).len()
    }

    /// Size including witness data, when present.
    pub fn total_size(&self) -> usize {
        self.encoder().len()
    }
}

impl cmp::PartialOrd for AuxPowTransaction {
    fn partial_cmp(&self, other: &Self) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl cmp::Ord for AuxPowTransaction {
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        self.version
            .cmp(&other.version)
            .then(self.lock_time.to_consensus_u32().cmp(&other.lock_time.to_consensus_u32()))
            .then(self.inputs.cmp(&other.inputs))
            .then(self.outputs.cmp(&other.outputs))
    }
}

impl From<Transaction> for AuxPowTransaction {
    fn from(tx: Transaction) -> Self {
        Self {
            version: tx.version,
            lock_time: tx.lock_time,
            inputs: tx.inputs,
            outputs: tx.outputs.into_iter().map(AuxPowTxOut::from).collect(),
        }
    }
}

/// A parent-proof output, preserving the original signed 64-bit wire value.
/// No Tidecoin money range or sum rule applies to this proof data.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct AuxPowTxOut {
    /// Original signed output value. It is not a validated Tidecoin amount.
    pub value: i64,
    /// Parent output script bytes.
    pub script_pubkey: ScriptPubKeyBuf,
}
impl From<TxOut> for AuxPowTxOut {
    fn from(output: TxOut) -> Self {
        Self { value: output.amount.to_sat() as i64, script_pubkey: output.script_pubkey }
    }
}

encoding::encoder_newtype_exact! {
    /// Encoder for a parent-proof output.
    pub struct AuxPowTxOutEncoder<'e>(Encoder2<ArrayEncoder<8>, ScriptEncoder<'e>>);
}
impl encoding::Encodable for AuxPowTxOut {
    type Encoder<'e> = AuxPowTxOutEncoder<'e>;
    fn encoder(&self) -> Self::Encoder<'_> {
        AuxPowTxOutEncoder::new(Encoder2::new(
            ArrayEncoder::without_length_prefix(self.value.to_le_bytes()),
            self.script_pubkey.encoder(),
        ))
    }
}

type OutputDecoder = Decoder2<encoding::ArrayDecoder<8>, ScriptPubKeyBufDecoder>;
/// Decoder for a parent-proof output.
pub struct AuxPowTxOutDecoder(OutputDecoder);
impl Default for AuxPowTxOutDecoder {
    fn default() -> Self {
        Self::new()
    }
}
impl AuxPowTxOutDecoder {
    /// Creates a parent-proof output decoder.
    pub const fn new() -> Self {
        Self(Decoder2::new(encoding::ArrayDecoder::new(), ScriptPubKeyBufDecoder::new()))
    }
}
impl encoding::Decoder for AuxPowTxOutDecoder {
    type Output = AuxPowTxOut;
    type Error = AuxPowTxOutDecoderError;
    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<bool, Self::Error> {
        self.0.push_bytes(bytes).map_err(AuxPowTxOutDecoderError)
    }
    fn end(self) -> Result<Self::Output, Self::Error> {
        let (value, script_pubkey) = self.0.end().map_err(AuxPowTxOutDecoderError)?;
        Ok(AuxPowTxOut { value: i64::from_le_bytes(value), script_pubkey })
    }
    fn read_limit(&self) -> usize {
        self.0.read_limit()
    }
}
impl Decodable for AuxPowTxOut {
    type Decoder = AuxPowTxOutDecoder;
    fn decoder() -> Self::Decoder {
        AuxPowTxOutDecoder::new()
    }
}
/// A structural parent-output decoding error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuxPowTxOutDecoderError(<OutputDecoder as encoding::Decoder>::Error);
impl From<Infallible> for AuxPowTxOutDecoderError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}
impl fmt::Display for AuxPowTxOutDecoderError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write_err!(f, "parent output decoder error"; self.0)
    }
}
#[cfg(feature = "std")]
impl std::error::Error for AuxPowTxOutDecoderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}
impl DecodeOutput for AuxPowTxOut {
    const PARENT_PROOF: bool = true;
    fn decode_error(error: VecDecoderError<AuxPowTxOutDecoderError>) -> TransactionDecoderError {
        TransactionDecoderError(TransactionDecoderErrorInner::ParentOutputs(error))
    }
}

encoding::encoder_newtype_exact! {
    /// Encoder for a parent-proof transaction using the shared transaction layout.
    pub struct AuxPowTransactionEncoder<'e>(TransactionEncoderInner<'e, AuxPowTxOut>);
}
impl encoding::Encodable for AuxPowTransaction {
    type Encoder<'e> = AuxPowTransactionEncoder<'e>;
    fn encoder(&self) -> Self::Encoder<'_> {
        AuxPowTransactionEncoder::new(transaction_encoder(
            &self.version,
            &self.inputs,
            &self.outputs,
            &self.lock_time,
            self.uses_segwit_serialization(),
        ))
    }
}

/// Parent-proof transaction decoder, sharing the ordinary transaction state machine.
pub struct AuxPowTransactionDecoder {
    state: TransactionDecoderState<AuxPowTxOut>,
}
impl AuxPowTransactionDecoder {
    /// Creates a parent-proof transaction decoder.
    pub const fn new() -> Self {
        Self { state: TransactionDecoderState::Version(VersionDecoder::new()) }
    }
}
impl Default for AuxPowTransactionDecoder {
    fn default() -> Self {
        Self::new()
    }
}
impl encoding::Decoder for AuxPowTransactionDecoder {
    type Output = AuxPowTransaction;
    type Error = TransactionDecoderError;
    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<bool, Self::Error> {
        self.state.push_bytes(bytes)
    }
    fn end(self) -> Result<Self::Output, Self::Error> {
        let parts = self.state.end()?;
        Ok(AuxPowTransaction {
            version: parts.version,
            lock_time: parts.lock_time,
            inputs: parts.inputs,
            outputs: parts.outputs,
        })
    }
    fn read_limit(&self) -> usize {
        self.state.read_limit()
    }
}
impl Decodable for AuxPowTransaction {
    type Decoder = AuxPowTransactionDecoder;
    fn decoder() -> Self::Decoder {
        AuxPowTransactionDecoder::new()
    }
}
