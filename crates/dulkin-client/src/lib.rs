//! Dulkin client.
//!
//! [`run`] is the entry point: it connects to a server, joins a room, brings the virtual
//! interface up and keeps all of that alive across disconnects. [`Engine`] is the packet
//! switch at its core and can be driven on its own with any [`VirtualInterface`], which is
//! how the tests use it.

#![forbid(unsafe_code)]

pub mod control;
mod engine;
mod peer;
mod runner;

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use dulkin_proto::PROTOCOL_VERSION;
use dulkin_proto::addr::NodeId;
use dulkin_proto::control::{Member, RejectReason};
pub use dulkin_tun::VirtualInterface;

pub use control::ControlLink;
pub use engine::Engine;
pub use peer::PathKind;
pub use runner::{RunConfig, run};

/// What the runner observes, in order. Intended for a UI or a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Connected(SocketAddr),
    Joined {
        room: String,
        ip: Ipv4Addr,
        prefix_len: u8,
        mtu: u16,
        interface: String,
        members: Vec<Member>,
    },
    PeerJoined(Member),
    /// An encrypted session with the peer is ready to carry packets.
    PeerReady(NodeId),
    PeerLeft(NodeId),
    /// The path used for sending to a peer changed.
    Path {
        peer: NodeId,
        path: PathKind,
        addr: Option<SocketAddr>,
    },
    Disconnected(String),
    Reconnecting {
        delay: Duration,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("cryptography: {0}")]
    Crypto(#[from] dulkin_crypto::CryptoError),
    #[error("codec: {0}")]
    Codec(#[from] dulkin_proto::CodecError),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("the server closed the connection during the handshake")]
    ClosedDuringHandshake,
    #[error("the server speaks protocol version {0}, this build speaks {PROTOCOL_VERSION}")]
    VersionMismatch(u8),
    #[error("the server did not present the pinned key")]
    WrongServerKey,
    #[error("rejected by the server: {0}")]
    Rejected(#[from] RejectReason),
    #[error("disconnected from the server")]
    Disconnected,
    #[error("the server stopped responding")]
    ServerTimeout,
    #[error("virtual interface: {0}")]
    Tun(std::io::Error),
}

impl ClientError {
    /// Whether another attempt later can help.
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Io(_)
                | Self::Protocol(_)
                | Self::ClosedDuringHandshake
                | Self::Disconnected
                | Self::ServerTimeout
        )
    }
}
