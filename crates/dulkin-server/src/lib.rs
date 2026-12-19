//! Dulkin rendezvous server.
//!
//! One task, the hub, owns all state: rooms, address leases, sessions and relay routes. TCP
//! sessions and the UDP discovery socket only hand it commands, so every mutation is
//! sequential by construction and needs no locks.

#![forbid(unsafe_code)]

mod discovery;
mod hub;
mod session;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use dulkin_crypto::Identity;
use dulkin_proto::{DEFAULT_MTU, DEFAULT_PORT};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::info;

pub use hub::HubHandle;

/// Network the room subnets are cut from by default: public address space that is not routed
/// on the Internet, the same choice Hamachi made, so it never collides with a home LAN.
pub const DEFAULT_NETWORK: Ipv4Addr = Ipv4Addr::new(25, 0, 0, 0);
pub const DEFAULT_NETWORK_PREFIX: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerConfig {
    /// TCP and UDP are bound to the same address.
    pub listen: SocketAddr,
    pub network: Ipv4Addr,
    pub network_prefix: u8,
    /// MTU suggested to clients.
    pub mtu: u16,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from((Ipv4Addr::UNSPECIFIED, DEFAULT_PORT)),
            network: DEFAULT_NETWORK,
            network_prefix: DEFAULT_NETWORK_PREFIX,
            mtu: DEFAULT_MTU,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("cryptography: {0}")]
    Crypto(#[from] dulkin_crypto::CryptoError),
    #[error("codec: {0}")]
    Codec(#[from] dulkin_proto::CodecError),
    #[error("address pool: {0}")]
    Pool(#[from] dulkin_proto::pool::PoolError),
    #[error("protocol: {0}")]
    Protocol(String),
}

/// A running server. It stops when [`Server::shutdown`] is called or when it is dropped.
pub struct Server {
    tcp: SocketAddr,
    udp: SocketAddr,
    token: CancellationToken,
    accept: JoinHandle<std::io::Result<()>>,
    helpers: Vec<JoinHandle<()>>,
}

impl Server {
    pub async fn start(identity: Arc<Identity>, config: ServerConfig) -> Result<Self, ServerError> {
        let listener = TcpListener::bind(config.listen).await?;
        let tcp = listener.local_addr()?;
        let udp = UdpSocket::bind(tcp).await?;
        let udp_addr = udp.local_addr()?;
        let (hub, hub_task) = hub::spawn(hub::HubConfig {
            network: config.network,
            network_prefix: config.network_prefix,
            mtu: config.mtu,
        })?;
        let token = CancellationToken::new();
        let discovery = tokio::spawn(run_discovery(udp, hub.clone(), token.child_token()));
        let accept = tokio::spawn(accept_loop(
            listener,
            identity,
            hub,
            udp_addr.port(),
            token.child_token(),
        ));
        info!(%tcp, %udp_addr, "server listening");
        Ok(Self {
            tcp,
            udp: udp_addr,
            token,
            accept,
            helpers: vec![hub_task, discovery],
        })
    }

    /// Address clients connect to.
    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp
    }

    /// Serves until [`Server::shutdown`] is called or the listener fails.
    pub async fn run(self) -> Result<(), ServerError> {
        let Self {
            token,
            accept,
            helpers,
            ..
        } = self;
        let outcome = tokio::select! {
            _ = token.cancelled() => Ok(()),
            result = accept => result
                .map_err(|e| ServerError::Protocol(e.to_string()))?
                .map_err(ServerError::Io),
        };
        token.cancel();
        for helper in helpers {
            helper
                .await
                .map_err(|e| ServerError::Protocol(e.to_string()))?;
        }
        outcome
    }

    pub fn shutdown(&self) {
        self.token.cancel();
    }

    /// The token whose cancellation stops the server.
    pub fn cancellation_token(&self) -> CancellationToken {
        self.token.clone()
    }
}

async fn run_discovery(udp: UdpSocket, hub: HubHandle, shutdown: CancellationToken) {
    if let Err(error) = discovery::run(udp, hub, shutdown).await {
        tracing::error!(%error, "udp discovery stopped");
    }
}

async fn accept_loop(
    listener: TcpListener,
    identity: Arc<Identity>,
    hub: HubHandle,
    udp_port: u16,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    loop {
        let (stream, peer) = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            accepted = listener.accept() => accepted?,
        };
        info!(%peer, "control connection");
        tokio::spawn(session::run(
            stream,
            Arc::clone(&identity),
            hub.clone(),
            udp_port,
            shutdown.child_token(),
        ));
    }
}
