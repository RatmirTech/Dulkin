//! Messages of the control channel. After the handshake every frame carries one of them.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::addr::{NodeId, PublicKey};

/// First payload of a client, sent inside the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    pub version: u8,
    pub nick: String,
    /// UDP endpoints reachable without NAT, used for direct connections inside one LAN.
    pub local_addrs: Vec<SocketAddr>,
}

/// First payload of the server, sent inside the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    pub version: u8,
    pub node_id: NodeId,
    /// UDP port where clients announce their public endpoint.
    pub udp_port: u16,
}

/// One member of a room as the server sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub node_id: NodeId,
    pub nick: String,
    pub vip: Ipv4Addr,
    pub public_key: PublicKey,
    /// Public UDP endpoint as observed by the server.
    pub udp_addr: Option<SocketAddr>,
    pub local_addrs: Vec<SocketAddr>,
}

/// The room as seen by the member that has just joined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomView {
    pub name: String,
    pub prefix_len: u8,
    pub ip: Ipv4Addr,
    pub mtu: u16,
    pub members: Vec<Member>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum RejectReason {
    VersionMismatch,
    InvalidNick,
    InvalidRoomName,
    InvalidPassword,
    PasswordMismatch,
    RoomFull,
    TooManyRooms,
}

impl fmt::Display for RejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::VersionMismatch => "protocol version mismatch",
            Self::InvalidNick => "invalid nickname",
            Self::InvalidRoomName => "invalid room name",
            Self::InvalidPassword => "invalid password",
            Self::PasswordMismatch => "wrong password",
            Self::RoomFull => "the room is full",
            Self::TooManyRooms => "the server hosts too many rooms",
        };
        f.write_str(text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientMessage {
    Ping {
        nonce: u64,
    },
    JoinRoom {
        name: String,
        password: Option<String>,
    },
    LeaveRoom,
    /// Associates a token with this connection; the client then sends the token from its UDP
    /// socket so the server learns the socket's public endpoint.
    BindUdp {
        token: u64,
    },
    /// Carries one data-plane packet to a peer through the server.
    Relay {
        target: NodeId,
        payload: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerMessage {
    Pong {
        nonce: u64,
    },
    Joined(RoomView),
    Rejected(RejectReason),
    MemberJoined(Member),
    MemberLeft(NodeId),
    MemberUpdated(Member),
    /// Carries one data-plane packet from a peer through the server.
    Relay {
        source: NodeId,
        payload: Vec<u8>,
    },
}
