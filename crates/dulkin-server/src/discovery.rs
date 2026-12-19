//! UDP endpoint discovery: clients announce a token from their UDP socket and the server
//! remembers the source address as the client's public endpoint.

use std::io;

use dulkin_proto::data;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use crate::hub::HubHandle;

pub async fn run(socket: UdpSocket, hub: HubHandle, shutdown: CancellationToken) -> io::Result<()> {
    let mut buf = [0u8; 16];
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            received = socket.recv_from(&mut buf) => match received {
                Ok((len, addr)) => {
                    if let Some(token) = data::parse_udp_hello(&buf[..len]) {
                        tracing::debug!(%addr, token, "udp announcement");
                        hub.udp_seen(token, addr).await;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(error) => return Err(error),
            },
        }
    }
}
