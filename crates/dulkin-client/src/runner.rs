//! Keeps a node in a room: connects, joins, brings the interface up and repeats all of it
//! after a disconnect. The interface and the UDP socket survive reconnects.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dulkin_crypto::Identity;
use dulkin_proto::addr::NetworkAddr;
use dulkin_proto::control::{ClientHello, ClientMessage, RoomView};
use dulkin_proto::{MAX_MTU, MIN_MTU, PROTOCOL_VERSION};
use dulkin_tun::InterfaceConfig;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::control::ControlLink;
use crate::engine::Engine;
use crate::{ClientError, Event, VirtualInterface};

const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A connection that lasted this long resets the backoff.
const STABLE: Duration = Duration::from_secs(30);

/// Everything the runner needs to know up front.
pub struct RunConfig {
    pub identity: Arc<Identity>,
    pub server: NetworkAddr,
    pub room: String,
    pub nick: String,
    pub password: Option<String>,
    /// Overrides the MTU the server suggests.
    pub mtu: Option<u16>,
    /// Local address of the UDP socket that carries direct paths.
    pub udp_bind: SocketAddr,
    /// Uses this interface instead of bringing up the platform one.
    pub interface: Option<Arc<dyn VirtualInterface>>,
}

impl RunConfig {
    pub fn new(
        identity: Arc<Identity>,
        server: NetworkAddr,
        room: impl Into<String>,
        nick: impl Into<String>,
    ) -> Self {
        Self {
            identity,
            server,
            room: room.into(),
            nick: nick.into(),
            password: None,
            mtu: None,
            udp_bind: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            interface: None,
        }
    }
}

/// Runs until `shutdown` is cancelled. Errors that the server caused on purpose, such as a
/// rejected join, end the run; everything else is retried.
pub async fn run(
    config: RunConfig,
    events: mpsc::Sender<Event>,
    shutdown: CancellationToken,
) -> Result<(), ClientError> {
    let server = resolve(config.server.clone()).await?;
    let udp = Arc::new(UdpSocket::bind(config.udp_bind).await?);
    let hello = ClientHello {
        version: PROTOCOL_VERSION,
        nick: config.nick.clone(),
        local_addrs: local_candidates(server, udp.local_addr()?.port()).await,
    };
    let token: u64 = rand::random();
    let mut interface: Option<Arc<dyn VirtualInterface>> = None;
    let mut lease: Option<(Ipv4Addr, u8)> = None;
    let mut backoff = Duration::from_secs(1);
    loop {
        let connected =
            ControlLink::connect(server, &config.server.key, &config.identity, hello.clone()).await;
        let mut link = match connected {
            Ok(link) => link,
            Err(error) => {
                if !pause(&events, &shutdown, &error.to_string(), backoff).await {
                    return Ok(());
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };
        info!(%server, node = %config.identity.node_id(), "connected to the server");
        let _ = events.send(Event::Connected(server)).await;
        let started = Instant::now();
        let room = join(&mut link, &config, token).await;
        let room = match room {
            Ok(room) => room,
            Err(error) if error.is_transient() => {
                if !pause(&events, &shutdown, &error.to_string(), backoff).await {
                    return Ok(());
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
            Err(error) => return Err(error),
        };
        let address = (room.ip, room.prefix_len);
        let mtu = config.mtu.unwrap_or(room.mtu).clamp(MIN_MTU, MAX_MTU);
        let opened = match interface.take() {
            Some(interface) => {
                if lease != Some(address) {
                    interface
                        .set_address(room.ip, room.prefix_len)
                        .await
                        .map_err(ClientError::Tun)?;
                }
                Ok(interface)
            }
            None => match config.interface.clone() {
                Some(interface) => Ok(interface),
                None => dulkin_tun::open(&InterfaceConfig {
                    address: room.ip,
                    prefix_len: room.prefix_len,
                    mtu,
                })
                .await
                .map(Arc::from)
                .map_err(ClientError::Tun),
            },
        };
        let active = match opened {
            Ok(interface) => interface,
            Err(error) => {
                let _ = link.send(ClientMessage::LeaveRoom).await;
                return Err(error);
            }
        };
        interface = Some(Arc::clone(&active));
        lease = Some(address);
        let _ = events
            .send(Event::Joined {
                room: room.name.clone(),
                ip: room.ip,
                prefix_len: room.prefix_len,
                mtu,
                interface: active.name().to_string(),
                members: room.members.clone(),
            })
            .await;
        let engine = Engine::new(
            Arc::clone(&config.identity),
            room,
            Arc::clone(&active),
            Arc::clone(&udp),
            SocketAddr::new(server.ip(), link.server_udp_port),
            token,
            link,
            events.clone(),
        );
        let outcome = engine.run(shutdown.clone()).await;
        if shutdown.is_cancelled() {
            return Ok(());
        }
        let error = outcome.unwrap_err();
        warn!(error = %error, "disconnected from the server");
        if started.elapsed() > STABLE {
            backoff = Duration::from_secs(1);
        }
        if !pause(&events, &shutdown, &error.to_string(), backoff).await {
            return Ok(());
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

async fn join(
    link: &mut ControlLink,
    config: &RunConfig,
    token: u64,
) -> Result<RoomView, ClientError> {
    link.send(ClientMessage::BindUdp { token }).await?;
    link.join_room(&config.room, config.password.clone()).await
}

/// Reports an interruption and waits, unless shutdown is requested; returns `false` then.
async fn pause(
    events: &mpsc::Sender<Event>,
    shutdown: &CancellationToken,
    reason: &str,
    delay: Duration,
) -> bool {
    let _ = events.send(Event::Disconnected(reason.to_string())).await;
    let _ = events.send(Event::Reconnecting { delay }).await;
    tokio::select! {
        _ = tokio::time::sleep(delay) => true,
        _ = shutdown.cancelled() => false,
    }
}

async fn resolve(server: NetworkAddr) -> Result<SocketAddr, ClientError> {
    let mut addresses = tokio::net::lookup_host((server.host.as_str(), server.port)).await?;
    let first = addresses
        .next()
        .ok_or_else(|| ClientError::Protocol(format!("{} resolves to nothing", server.host)))?;
    Ok(match addresses.find(SocketAddr::is_ipv4) {
        Some(v4) => v4,
        None => first,
    })
}

/// Private addresses of this host with the UDP port, for peers that share the LAN.
async fn local_candidates(server: SocketAddr, udp_port: u16) -> Vec<SocketAddr> {
    let probe = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await;
    let Ok(probe) = probe else {
        return Vec::new();
    };
    if probe.connect(server).await.is_err() {
        return Vec::new();
    }
    let local = match probe.local_addr() {
        Ok(SocketAddr::V4(addr)) => *addr.ip(),
        _ => Ipv4Addr::UNSPECIFIED,
    };
    if local.is_unspecified() {
        Vec::new()
    } else {
        vec![SocketAddr::new(IpAddr::V4(local), udp_port)]
    }
}
