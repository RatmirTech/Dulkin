//! Wire format of the Dulkin protocol: framing, control messages, data packets and address pools.
//!
//! The crate is pure: no sockets, timers or cryptography. The client, the server and any
//! third-party implementation build on exactly these types.

pub mod addr;
pub mod control;
pub mod data;
pub mod frame;
pub mod ip;
pub mod pool;
pub mod replay;

use serde::Serialize;

pub use control::{
    ClientHello, ClientMessage, Member, RejectReason, RoomView, ServerHello, ServerMessage,
};

pub const PROTOCOL_VERSION: u8 = 1;
pub const DEFAULT_PORT: u16 = 7788;
pub const DEFAULT_MTU: u16 = 1280;
pub const MIN_MTU: u16 = 576;
pub const MAX_MTU: u16 = 1400;
pub const MAX_CONTROL_FRAME: usize = 16 * 1024;
pub const MAX_NICK: usize = 32;
pub const MAX_ROOM_NAME: usize = 64;
pub const MAX_PASSWORD: usize = 128;
pub const MAX_ROOM_MEMBERS: usize = 254;

/// Prefix length of the subnet every room receives.
pub const ROOM_PREFIX_LEN: u8 = 24;

/// Largest datagram of the data plane: header, MTU-sized packet and AEAD tag.
pub const MAX_DATAGRAM: usize = data::PACKET_HEADER_LEN + MAX_MTU as usize + data::TAG_LEN;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct CodecError(String);

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, CodecError> {
    postcard::to_allocvec(value).map_err(|e| CodecError(e.to_string()))
}

pub fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, CodecError> {
    postcard::from_bytes(bytes).map_err(|e| CodecError(e.to_string()))
}

/// A nickname is non-empty text without control characters.
pub fn valid_nick(nick: &str) -> bool {
    !nick.is_empty() && nick.len() <= MAX_NICK && !nick.chars().any(char::is_control)
}

/// A room name is non-empty, trimmed text without control characters.
pub fn valid_room_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ROOM_NAME
        && name.trim() == name
        && !name.chars().any(char::is_control)
}

pub fn valid_password(password: &str) -> bool {
    password.len() <= MAX_PASSWORD
}

#[cfg(test)]
mod tests {
    use super::control::{ClientMessage, ServerMessage};

    #[test]
    fn messages_roundtrip_through_the_codec() {
        let messages = vec![
            ClientMessage::Ping { nonce: 7 },
            ClientMessage::JoinRoom {
                name: "minecraft".into(),
                password: Some("hunter2".into()),
            },
            ClientMessage::LeaveRoom,
            ClientMessage::Relay {
                target: [9u8; 8].into(),
                payload: vec![1, 2, 3],
            },
        ];
        for message in messages {
            let bytes = super::encode(&message).unwrap();
            assert_eq!(super::decode::<ClientMessage>(&bytes).unwrap(), message);
        }
        let bytes = super::encode(&ServerMessage::Pong { nonce: 1 }).unwrap();
        assert_eq!(
            super::decode::<ServerMessage>(&bytes).unwrap(),
            ServerMessage::Pong { nonce: 1 }
        );
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(super::decode::<ClientMessage>(&[0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn text_limits_are_enforced() {
        assert!(super::valid_nick("steve"));
        assert!(!super::valid_nick(""));
        assert!(!super::valid_nick("bad\nnick"));
        assert!(super::valid_room_name("minecraft"));
        assert!(!super::valid_room_name(" minecraft"));
        assert!(!super::valid_room_name(" "));
        assert!(super::valid_password(""));
        assert!(!super::valid_password(&"x".repeat(super::MAX_PASSWORD + 1)));
    }
}
