//! Data plane layout. One packet per UDP datagram or relay payload.
//!
//! Everything after the header is opaque to the data plane: handshakes and encrypted traffic
//! are produced by `dulkin-crypto`.

use crate::addr::NodeId;

pub const MAGIC: u8 = 0xd1;
pub const UDP_HELLO_MAGIC: u8 = 0xd2;
pub const TAG_LEN: usize = 16;

const KIND_HANDSHAKE_INIT: u8 = 1;
const KIND_HANDSHAKE_RESP: u8 = 2;
const KIND_PACKET: u8 = 3;

/// magic, kind, source node id, sequence number.
pub const PACKET_HEADER_LEN: usize = 18;

/// Upper bound for a Noise IK handshake message: 96 bytes of handshake plus a small payload.
pub const MAX_HANDSHAKE_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DataError {
    #[error("data packet is too short")]
    TooShort,
    #[error("unknown magic byte")]
    BadMagic,
    #[error("unknown packet kind {0}")]
    UnknownKind(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataPacket<'a> {
    HandshakeInit(&'a [u8]),
    HandshakeResp(&'a [u8]),
    /// Encrypted IP packet (or an empty keepalive) with its explicit sequence number.
    ///
    /// The source id is unauthenticated and only routes the packet to the right session; the
    /// tag inside the body authenticates the real sender.
    Packet {
        source: NodeId,
        seq: u64,
        body: &'a [u8],
    },
}

pub fn parse(buf: &[u8]) -> Result<DataPacket<'_>, DataError> {
    let (&magic, rest) = buf.split_first().ok_or(DataError::TooShort)?;
    if magic != MAGIC {
        return Err(DataError::BadMagic);
    }
    let (&kind, rest) = rest.split_first().ok_or(DataError::TooShort)?;
    match kind {
        KIND_HANDSHAKE_INIT => Ok(DataPacket::HandshakeInit(rest)),
        KIND_HANDSHAKE_RESP => Ok(DataPacket::HandshakeResp(rest)),
        KIND_PACKET => {
            if rest.len() < 16 {
                return Err(DataError::TooShort);
            }
            let (source, seq) = rest.split_at(8);
            let source: [u8; 8] = source.try_into().expect("split at 8");
            let source = NodeId::from(source);
            let seq = u64::from_be_bytes(seq[..8].try_into().expect("8 bytes left"));
            Ok(DataPacket::Packet {
                source,
                seq,
                body: &rest[16..],
            })
        }
        other => Err(DataError::UnknownKind(other)),
    }
}

pub fn handshake_init(out: &mut Vec<u8>, body: &[u8]) {
    out.reserve(2 + body.len());
    out.push(MAGIC);
    out.push(KIND_HANDSHAKE_INIT);
    out.extend_from_slice(body);
}

pub fn handshake_resp(out: &mut Vec<u8>, body: &[u8]) {
    out.reserve(2 + body.len());
    out.push(MAGIC);
    out.push(KIND_HANDSHAKE_RESP);
    out.extend_from_slice(body);
}

pub fn packet_header(out: &mut Vec<u8>, source: &NodeId, seq: u64) {
    out.reserve(PACKET_HEADER_LEN);
    out.push(MAGIC);
    out.push(KIND_PACKET);
    out.extend_from_slice(source.as_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
}

pub fn packet(out: &mut Vec<u8>, source: &NodeId, seq: u64, body: &[u8]) {
    packet_header(out, source, seq);
    out.extend_from_slice(body);
}

/// Announcement sent from a client's UDP socket to the server's UDP port.
pub fn udp_hello(out: &mut Vec<u8>, token: u64) {
    out.reserve(9);
    out.push(UDP_HELLO_MAGIC);
    out.extend_from_slice(&token.to_be_bytes());
}

pub fn parse_udp_hello(buf: &[u8]) -> Option<u64> {
    let (&magic, rest) = buf.split_first()?;
    if magic != UDP_HELLO_MAGIC {
        return None;
    }
    let token: [u8; 8] = rest.get(..8)?.try_into().expect("8 bytes");
    Some(u64::from_be_bytes(token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_roundtrips() {
        let source = NodeId::from([1u8; 8]);
        let mut buf = Vec::new();
        packet(&mut buf, &source, 0x0102_0304_0506_0708, &[9, 9]);
        assert_eq!(
            parse(&buf).unwrap(),
            DataPacket::Packet {
                source,
                seq: 0x0102_0304_0506_0708,
                body: &[9, 9],
            }
        );
        assert_eq!(buf.len(), PACKET_HEADER_LEN + 2);
    }

    #[test]
    fn handshakes_roundtrip() {
        let mut init = Vec::new();
        handshake_init(&mut init, &[1, 2, 3]);
        assert_eq!(parse(&init).unwrap(), DataPacket::HandshakeInit(&[1, 2, 3]));
        let mut resp = Vec::new();
        handshake_resp(&mut resp, &[]);
        assert_eq!(parse(&resp).unwrap(), DataPacket::HandshakeResp(&[]));
    }

    #[test]
    fn malformed_packets_are_rejected() {
        assert_eq!(parse(&[]), Err(DataError::TooShort));
        assert_eq!(parse(&[0xd1]), Err(DataError::TooShort));
        assert_eq!(parse(&[0x99, 3]), Err(DataError::BadMagic));
        assert_eq!(parse(&[0xd1, 9]), Err(DataError::UnknownKind(9)));
        assert_eq!(parse(&[0xd1, 3, 0, 0]), Err(DataError::TooShort));
    }

    #[test]
    fn udp_hello_roundtrips() {
        let mut buf = Vec::new();
        udp_hello(&mut buf, 42);
        assert_eq!(parse_udp_hello(&buf), Some(42));
        assert_eq!(parse_udp_hello(&[0xd1, 0, 0]), None);
        assert_eq!(parse_udp_hello(&[]), None);
    }
}
