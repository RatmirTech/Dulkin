//! Encrypted control channel between a client and the rendezvous server.
//!
//! The handshake doubles as login: `ClientHello` rides in the first message and `ServerHello`
//! in the second, so the channel is fully established after a single round trip.

use dulkin_proto::addr::PublicKey;
use dulkin_proto::control::{ClientHello, ServerHello};
use dulkin_proto::{MAX_CONTROL_FRAME, decode, encode};
use snow::{HandshakeState, TransportState};

use crate::identity::Identity;
use crate::{CONTROL_PROLOGUE, CryptoError, HANDSHAKE_HEADROOM, TAG_LEN, builder};

pub struct ControlInitiator(HandshakeState);

impl ControlInitiator {
    /// Prepares the first handshake message.
    pub fn start(
        identity: &Identity,
        server_key: &PublicKey,
        hello: &ClientHello,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        let mut state = builder(CONTROL_PROLOGUE)
            .local_private_key(identity.secret())?
            .remote_public_key(server_key)?
            .build_initiator()?;
        let message = write_handshake(&mut state, &encode(hello)?)?;
        Ok((Self(state), message))
    }

    /// Consumes the reply and yields the transport channel together with the server hello.
    pub fn finish(
        mut self,
        server_key: &PublicKey,
        reply: &[u8],
    ) -> Result<(ControlChannel, ServerHello), CryptoError> {
        let payload = read_handshake(&mut self.0, reply)?;
        expect_peer(&self.0, server_key)?;
        let hello = decode(&payload)?;
        Ok((ControlChannel(self.0.into_transport_mode()?), hello))
    }
}

pub struct ControlResponder(HandshakeState);

impl ControlResponder {
    /// Reads the first handshake message and yields the client hello.
    pub fn accept(identity: &Identity, init: &[u8]) -> Result<(Self, ClientHello), CryptoError> {
        let mut state = builder(CONTROL_PROLOGUE)
            .local_private_key(identity.secret())?
            .build_responder()?;
        let hello = decode(&read_handshake(&mut state, init)?)?;
        Ok((Self(state), hello))
    }

    /// Completes the handshake: yields the channel, the message to send back and the
    /// authenticated public key of the client.
    pub fn reply(
        mut self,
        hello: &ServerHello,
    ) -> Result<(ControlChannel, Vec<u8>, PublicKey), CryptoError> {
        let message = write_handshake(&mut self.0, &encode(hello)?)?;
        let key: PublicKey = self
            .0
            .get_remote_static()
            .and_then(|key| key.try_into().ok())
            .ok_or(CryptoError::WrongPeer)?;
        Ok((ControlChannel(self.0.into_transport_mode()?), message, key))
    }
}

/// Reliable, ordered transport: the sequence number stays internal to Noise.
pub struct ControlChannel(TransportState);

impl ControlChannel {
    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut out = vec![0u8; plain.len() + TAG_LEN];
        let len = self.0.write_message(plain, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    pub fn open(&mut self, cipher: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        Ok(self.0.read_message(cipher, out)?)
    }
}

pub(crate) fn write_handshake(
    state: &mut HandshakeState,
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut message = vec![0u8; payload.len() + HANDSHAKE_HEADROOM];
    let len = state.write_message(payload, &mut message)?;
    message.truncate(len);
    Ok(message)
}

pub(crate) fn read_handshake(
    state: &mut HandshakeState,
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if message.len() > MAX_CONTROL_FRAME {
        return Err(CryptoError::Oversized(message.len()));
    }
    let mut payload = vec![0u8; MAX_CONTROL_FRAME];
    let len = state.read_message(message, &mut payload)?;
    payload.truncate(len);
    Ok(payload)
}

pub(crate) fn expect_peer(state: &HandshakeState, key: &PublicKey) -> Result<(), CryptoError> {
    if state.get_remote_static() == Some(key.as_slice()) {
        Ok(())
    } else {
        Err(CryptoError::WrongPeer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dulkin_proto::PROTOCOL_VERSION;
    use dulkin_proto::control::ServerMessage;

    fn pair() -> (Identity, Identity) {
        (
            Identity::from_secret([3u8; 32]),
            Identity::from_secret([4u8; 32]),
        )
    }

    fn server_hello(server: &Identity) -> ServerHello {
        ServerHello {
            version: PROTOCOL_VERSION,
            node_id: server.node_id(),
            udp_port: 7788,
        }
    }

    #[test]
    fn handshake_carries_both_hellos_and_pins_the_server() {
        let (client, server) = pair();
        let client_hello = ClientHello {
            version: PROTOCOL_VERSION,
            nick: "steve".into(),
            local_addrs: vec!["192.168.1.5:4000".parse().unwrap()],
        };
        let (initiator, first) =
            ControlInitiator::start(&client, server.public_key(), &client_hello).unwrap();
        let (responder, received) = ControlResponder::accept(&server, &first).unwrap();
        assert_eq!(received, client_hello);
        let hello = server_hello(&server);
        let (mut server_channel, second, client_key) = responder.reply(&hello).unwrap();
        assert_eq!(client_key, *client.public_key());
        let (mut client_channel, received) =
            initiator.finish(server.public_key(), &second).unwrap();
        assert_eq!(received, hello);

        let ping = encode(&ServerMessage::Pong { nonce: 5 }).unwrap();
        let mut plain = vec![0u8; MAX_CONTROL_FRAME];
        let n = client_channel
            .open(&server_channel.seal(&ping).unwrap(), &mut plain)
            .unwrap();
        assert_eq!(plain[..n], ping[..]);
        let n = server_channel
            .open(&client_channel.seal(&ping).unwrap(), &mut plain)
            .unwrap();
        assert_eq!(plain[..n], ping[..]);
        assert!(client_channel.open(b"garbage", &mut plain).is_err());
    }

    #[test]
    fn an_impersonating_server_is_refused() {
        let (client, server) = pair();
        let impostor = Identity::from_secret([9u8; 32]);
        let hello = ClientHello {
            version: PROTOCOL_VERSION,
            nick: "steve".into(),
            local_addrs: vec![],
        };
        let (_, first) = ControlInitiator::start(&client, server.public_key(), &hello).unwrap();
        assert!(ControlResponder::accept(&impostor, &first).is_err());
    }
}
