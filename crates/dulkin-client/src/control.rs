//! Control link: the encrypted, reliable connection to the rendezvous server.

use std::net::SocketAddr;

use dulkin_crypto::{ControlChannel, ControlInitiator, Identity};
use dulkin_proto::addr::{NodeId, PublicKey};
use dulkin_proto::control::{ClientHello, ClientMessage, RoomView, ServerMessage};
use dulkin_proto::{MAX_CONTROL_FRAME, PROTOCOL_VERSION, decode, encode, frame};
use tokio::io::split;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::trace;

use crate::ClientError;

/// Relayed game traffic may burst; control messages are rare.
const QUEUE: usize = 1024;
const EARLY_QUEUE: usize = 64;

/// Two queues around one TCP connection: `outgoing` is drained to the server, `incoming` is
/// filled from it. Dropping both ends stops the connection.
pub struct ControlLink {
    pub outgoing: mpsc::Sender<ClientMessage>,
    pub incoming: mpsc::Receiver<ServerMessage>,
    /// UDP port the server asked clients to announce on.
    pub server_udp_port: u16,
    /// Messages that overtook the reply to [`ControlLink::join_room`].
    pub early: Vec<ServerMessage>,
}

impl ControlLink {
    /// Performs the handshake and verifies that the server holds `server_key`.
    pub async fn connect(
        server: SocketAddr,
        server_key: &PublicKey,
        identity: &Identity,
        hello: ClientHello,
    ) -> Result<Self, ClientError> {
        let mut stream = TcpStream::connect(server).await?;
        stream.set_nodelay(true)?;
        let (initiator, first) = ControlInitiator::start(identity, server_key, &hello)?;
        frame::write_frame(&mut stream, &first).await?;
        let mut decoder = frame::Decoder::default();
        let second = frame::read_frame(&mut stream, &mut decoder)
            .await?
            .ok_or(ClientError::ClosedDuringHandshake)?;
        let (channel, hello) = initiator.finish(server_key, &second)?;
        if hello.version != PROTOCOL_VERSION {
            return Err(ClientError::VersionMismatch(hello.version));
        }
        if hello.node_id != NodeId::of(server_key) {
            return Err(ClientError::WrongServerKey);
        }
        let (outgoing, messages) = mpsc::channel(QUEUE);
        let (events, incoming) = mpsc::channel(QUEUE);
        tokio::spawn(async move {
            if let Err(error) = pump(stream, channel, messages, events, decoder).await {
                trace!(error = %error, "control link closed");
            }
        });
        Ok(Self {
            outgoing,
            incoming,
            server_udp_port: hello.udp_port,
            early: Vec::new(),
        })
    }

    pub async fn send(&self, message: ClientMessage) -> Result<(), ClientError> {
        self.outgoing
            .send(message)
            .await
            .map_err(|_| ClientError::Disconnected)
    }

    /// Sends a join request and waits for the server's answer.
    pub async fn join_room(
        &mut self,
        room: &str,
        password: Option<String>,
    ) -> Result<RoomView, ClientError> {
        self.send(ClientMessage::JoinRoom {
            name: room.into(),
            password,
        })
        .await?;
        loop {
            match self.incoming.recv().await {
                Some(ServerMessage::Joined(view)) => return Ok(view),
                Some(ServerMessage::Rejected(reason)) => return Err(ClientError::Rejected(reason)),
                Some(other) => {
                    if self.early.len() >= EARLY_QUEUE {
                        self.early.remove(0);
                    }
                    self.early.push(other);
                }
                None => return Err(ClientError::Disconnected),
            }
        }
    }
}

async fn pump(
    stream: TcpStream,
    mut channel: ControlChannel,
    mut messages: mpsc::Receiver<ClientMessage>,
    events: mpsc::Sender<ServerMessage>,
    mut decoder: frame::Decoder,
) -> Result<(), ClientError> {
    let (mut reader, mut writer) = split(stream);
    let mut plain = vec![0u8; MAX_CONTROL_FRAME];
    loop {
        tokio::select! {
            frame = frame::read_frame(&mut reader, &mut decoder) => {
                let Some(frame) = frame? else { return Err(ClientError::Disconnected) };
                let len = channel.open(&frame, &mut plain)?;
                let message = decode(&plain[..len])?;
                events.send(message).await.map_err(|_| ClientError::Disconnected)?;
            }
            message = messages.recv() => {
                let Some(message) = message else { return Ok(()) };
                frame::write_frame(&mut writer, &channel.seal(&encode(&message)?)?).await?;
            }
        }
    }
}
