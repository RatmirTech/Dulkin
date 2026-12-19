//! One control connection: the handshake, then a loop that merges decrypted client frames
//! with the server messages destined to this client.

use std::sync::Arc;
use std::time::Duration;

use dulkin_crypto::{ControlChannel, ControlResponder, Identity};
use dulkin_proto::addr::NodeId;
use dulkin_proto::control::{ClientMessage, ServerHello, ServerMessage};
use dulkin_proto::{MAX_CONTROL_FRAME, PROTOCOL_VERSION, decode, encode, frame};
use tokio::io::{AsyncWrite, split};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::ServerError;
use crate::hub::{HubHandle, SESSION_QUEUE, SessionInfo};

/// A silent client is dropped after this long; clients ping well within it.
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

pub async fn run(
    mut stream: TcpStream,
    identity: Arc<Identity>,
    hub: HubHandle,
    udp_port: u16,
    shutdown: CancellationToken,
) {
    let peer = stream
        .peer_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_default();
    let begun = begin(&mut stream, &identity, udp_port).await;
    let (mut channel, public_key, hello) = match begun {
        Ok(begun) => begun,
        Err(error) => {
            debug!(%peer, error = %error, "control connection refused");
            return;
        }
    };
    let node = NodeId::of(&public_key);
    let (outbox, messages) = mpsc::channel(SESSION_QUEUE);
    let generation = hub
        .attach(
            SessionInfo {
                node,
                public_key,
                nick: hello.nick,
                local_addrs: hello.local_addrs,
            },
            outbox,
        )
        .await;
    if let Err(error) = exchange(&mut stream, &mut channel, &hub, node, messages, shutdown).await {
        debug!(%peer, error = %error, "control session ended");
    }
    hub.detach(node, generation).await;
}

async fn begin(
    stream: &mut TcpStream,
    identity: &Identity,
    udp_port: u16,
) -> Result<
    (
        ControlChannel,
        dulkin_proto::addr::PublicKey,
        dulkin_proto::control::ClientHello,
    ),
    ServerError,
> {
    stream.set_nodelay(true)?;
    let mut decoder = frame::Decoder::default();
    let first = frame::read_frame(stream, &mut decoder)
        .await?
        .ok_or_else(|| ServerError::Protocol("closed before the handshake".into()))?;
    let (responder, hello) = ControlResponder::accept(identity, &first)?;
    let (channel, second, public_key) = responder.reply(&ServerHello {
        version: PROTOCOL_VERSION,
        node_id: identity.node_id(),
        udp_port,
    })?;
    frame::write_frame(stream, &second).await?;
    if hello.version != PROTOCOL_VERSION {
        return Err(ServerError::Protocol(format!(
            "client speaks protocol version {}",
            hello.version
        )));
    }
    Ok((channel, public_key, hello))
}

async fn exchange(
    stream: &mut TcpStream,
    channel: &mut ControlChannel,
    hub: &HubHandle,
    node: NodeId,
    mut messages: mpsc::Receiver<ServerMessage>,
    shutdown: CancellationToken,
) -> Result<(), ServerError> {
    let (mut reader, mut writer) = split(stream);
    let mut decoder = frame::Decoder::default();
    let mut plain = vec![0u8; MAX_CONTROL_FRAME];
    let mut last_frame = Instant::now();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep_until(last_frame + IDLE_TIMEOUT) => {
                return Err(ServerError::Protocol("client went silent".into()));
            }
            frame = frame::read_frame(&mut reader, &mut decoder) => {
                let Some(frame) = frame? else { return Ok(()) };
                last_frame = Instant::now();
                let len = channel.open(&frame, &mut plain)?;
                let message: ClientMessage = decode(&plain[..len])?;
                if let ClientMessage::Ping { nonce } = message {
                    write(&mut writer, channel, &ServerMessage::Pong { nonce }).await?;
                } else {
                    hub.dispatch(node, message).await;
                }
            }
            message = messages.recv() => {
                let Some(message) = message else { return Ok(()) };
                write(&mut writer, channel, &message).await?;
            }
        }
    }
}

async fn write<W: AsyncWrite + Unpin>(
    writer: &mut W,
    channel: &mut ControlChannel,
    message: &ServerMessage,
) -> Result<(), ServerError> {
    let cipher = channel.seal(&encode(message)?)?;
    Ok(frame::write_frame(writer, &cipher).await?)
}
