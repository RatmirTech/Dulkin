//! End-to-end session between two peers.
//!
//! The handshake travels through the server. The resulting keys are used with explicit
//! sequence numbers, so encrypted packets may arrive over UDP in any order and from any
//! address, and the path may switch mid-session without another handshake.

use dulkin_proto::addr::{NodeId, PublicKey};
use dulkin_proto::data::{self, MAX_HANDSHAKE_LEN};
use snow::{HandshakeState, StatelessTransportState};

use crate::control::expect_peer;
use crate::identity::Identity;
use crate::{CryptoError, DATA_PROLOGUE, HANDSHAKE_HEADROOM, TAG_LEN, builder};

pub struct SessionInitiator(HandshakeState);

impl SessionInitiator {
    pub fn start(
        identity: &Identity,
        peer_key: &PublicKey,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        let mut state = builder(DATA_PROLOGUE)
            .local_private_key(identity.secret())?
            .remote_public_key(peer_key)?
            .build_initiator()?;
        let message = write_empty(&mut state)?;
        Ok((Self(state), message))
    }

    pub fn finish(mut self, peer_key: &PublicKey, reply: &[u8]) -> Result<Session, CryptoError> {
        read(&mut self.0, reply)?;
        expect_peer(&self.0, peer_key)?;
        Ok(Session(self.0.into_stateless_transport_mode()?))
    }
}

pub struct SessionResponder(HandshakeState);

impl SessionResponder {
    pub fn accept(identity: &Identity, init: &[u8]) -> Result<Self, CryptoError> {
        let mut state = builder(DATA_PROLOGUE)
            .local_private_key(identity.secret())?
            .build_responder()?;
        read(&mut state, init)?;
        Ok(Self(state))
    }

    /// Yields the session, the reply to send back and nothing else: call `Session` only after
    /// the peer key has been verified, because the peer key decides whether the reply is sent.
    pub fn reply(mut self) -> Result<(Session, Vec<u8>), CryptoError> {
        let message = write_empty(&mut self.0)?;
        Ok((Session(self.0.into_stateless_transport_mode()?), message))
    }

    /// The static key the initiator authenticated with.
    pub fn peer_key(&self) -> Result<PublicKey, CryptoError> {
        self.0
            .get_remote_static()
            .and_then(|key| key.try_into().ok())
            .ok_or(CryptoError::WrongPeer)
    }
}

fn write_empty(state: &mut HandshakeState) -> Result<Vec<u8>, CryptoError> {
    let mut message = vec![0u8; HANDSHAKE_HEADROOM];
    let len = state.write_message(&[], &mut message)?;
    message.truncate(len);
    Ok(message)
}

fn read(state: &mut HandshakeState, message: &[u8]) -> Result<(), CryptoError> {
    if message.len() > MAX_HANDSHAKE_LEN {
        return Err(CryptoError::Oversized(message.len()));
    }
    let mut payload = vec![0u8; MAX_HANDSHAKE_LEN];
    state.read_message(message, &mut payload)?;
    Ok(())
}

/// One direction pair of encrypted traffic with explicit sequence numbers.
pub struct Session(StatelessTransportState);

impl Session {
    /// Fills `out` with a complete data-plane packet that carries `plain` under `seq`.
    pub fn seal_into(
        &self,
        out: &mut Vec<u8>,
        source: &NodeId,
        seq: u64,
        plain: &[u8],
    ) -> Result<(), CryptoError> {
        out.clear();
        data::packet_header(out, source, seq);
        let start = out.len();
        out.resize(start + plain.len() + TAG_LEN, 0);
        let len = self.0.write_message(seq, plain, &mut out[start..])?;
        out.truncate(start + len);
        Ok(())
    }

    /// Decrypts the body of a data packet; fails for tampered packets or a wrong `seq`.
    pub fn open(&self, seq: u64, body: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        Ok(self.0.read_message(seq, body, out)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dulkin_proto::data::DataPacket;

    fn established() -> (Identity, Identity, Session, Session) {
        let (a, b) = (
            Identity::from_secret([1u8; 32]),
            Identity::from_secret([2u8; 32]),
        );
        let (initiator, first) = SessionInitiator::start(&a, b.public_key()).unwrap();
        let responder = SessionResponder::accept(&b, &first).unwrap();
        assert_eq!(responder.peer_key().unwrap(), *a.public_key());
        let (b_session, second) = responder.reply().unwrap();
        let a_session = initiator.finish(b.public_key(), &second).unwrap();
        (a, b, a_session, b_session)
    }

    #[test]
    fn peers_talk_in_any_order_and_in_both_directions() {
        let (a, b, a_session, b_session) = established();
        let (a_id, b_id) = (a.node_id(), b.node_id());
        let mut wire = Vec::new();
        let mut plain = [0u8; 1500];

        a_session.seal_into(&mut wire, &a_id, 0, b"ping").unwrap();
        let DataPacket::Packet { source, seq, body } = data::parse(&wire).unwrap() else {
            unreachable!()
        };
        assert_eq!(source, a_id);
        assert_eq!(b_session.open(seq, body, &mut plain).unwrap(), 4);
        assert_eq!(&plain[..4], b"ping");

        a_session.seal_into(&mut wire, &a_id, 2, b"third").unwrap();
        let third = wire.clone();
        a_session.seal_into(&mut wire, &a_id, 1, b"second").unwrap();
        for (packet, text) in [(&third, "third"), (&wire, "second")] {
            let DataPacket::Packet { seq, body, .. } = data::parse(packet).unwrap() else {
                unreachable!()
            };
            assert_eq!(b_session.open(seq, body, &mut plain).unwrap(), text.len());
            assert_eq!(&plain[..text.len()], text.as_bytes());
        }

        b_session.seal_into(&mut wire, &b_id, 0, b"pong").unwrap();
        let DataPacket::Packet { source, seq, body } = data::parse(&wire).unwrap() else {
            unreachable!()
        };
        assert_eq!(source, b_id);
        assert_eq!(a_session.open(seq, body, &mut plain).unwrap(), 4);
        assert_eq!(&plain[..4], b"pong");

        a_session.seal_into(&mut wire, &a_id, 3, &[]).unwrap();
        let DataPacket::Packet { seq, body, .. } = data::parse(&wire).unwrap() else {
            unreachable!()
        };
        assert_eq!(b_session.open(seq, body, &mut plain).unwrap(), 0);
    }

    #[test]
    fn tampered_and_misaddressed_packets_fail() {
        let (a, _, a_session, b_session) = established();
        let mut wire = Vec::new();
        let mut plain = [0u8; 1500];
        a_session
            .seal_into(&mut wire, &a.node_id(), 7, b"hello")
            .unwrap();
        let DataPacket::Packet { seq, body, .. } = data::parse(&wire).unwrap() else {
            unreachable!()
        };
        assert!(b_session.open(seq + 1, body, &mut plain).is_err());
        assert!(
            b_session
                .open(seq, &body[..body.len() - 1], &mut plain)
                .is_err()
        );
        let last = wire.len() - 1;
        wire[last] ^= 0x01;
        let DataPacket::Packet { seq, body, .. } = data::parse(&wire).unwrap() else {
            unreachable!()
        };
        assert!(b_session.open(seq, body, &mut plain).is_err());
    }

    #[test]
    fn a_foreign_initiator_is_recognised() {
        let (a, b, mallory) = (
            Identity::from_secret([1u8; 32]),
            Identity::from_secret([2u8; 32]),
            Identity::from_secret([3u8; 32]),
        );
        let (_, first) = SessionInitiator::start(&mallory, b.public_key()).unwrap();
        let responder = SessionResponder::accept(&b, &first).unwrap();
        assert_eq!(responder.peer_key().unwrap(), *mallory.public_key());
        assert_ne!(responder.peer_key().unwrap(), *a.public_key());
    }
}
