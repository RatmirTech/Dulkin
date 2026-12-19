//! Cryptographic channels of the Dulkin protocol.
//!
//! Every channel is a Noise IK handshake over X25519, ChaCha20-Poly1305 and SHA-256. The
//! initiator pins the responder's static key and the responder learns the initiator's static
//! key from the first message, so both sides know whom they talk to before any payload flows.

#![forbid(unsafe_code)]

pub mod control;
pub mod identity;
pub mod session;

pub use control::{ControlChannel, ControlInitiator, ControlResponder};
pub use identity::Identity;
pub use session::{Session, SessionInitiator, SessionResponder};

/// Separates the handshake transcripts of the channels that share one key pair.
pub const CONTROL_PROLOGUE: &[u8] = b"dulkin-control-v1";
pub const DATA_PROLOGUE: &[u8] = b"dulkin-data-v1";

const PATTERN: &str = "Noise_IK_25519_ChaChaPoly_SHA256";

/// Bytes a Noise IK first message adds around its payload.
pub const HANDSHAKE_HEADROOM: usize = 128;

/// AEAD tag length.
pub const TAG_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("noise: {0}")]
    Noise(#[from] snow::Error),
    #[error("codec: {0}")]
    Codec(#[from] dulkin_proto::CodecError),
    #[error("handshake message of {0} bytes is too long")]
    Oversized(usize),
    #[error("peer presented an unexpected static key")]
    WrongPeer,
}

pub(crate) fn builder(prologue: &'static [u8]) -> snow::Builder<'static> {
    snow::Builder::new(PATTERN.parse().expect("built-in pattern name is valid"))
        .prologue(prologue)
        .expect("built-in prologue is valid")
}
