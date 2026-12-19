//! End-to-end: a real server, real TCP and UDP sockets on loopback and in-memory interfaces,
//! so no privileges are needed.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use dulkin_client::{ClientError, ControlLink, Engine, Event, PathKind, RunConfig};
use dulkin_crypto::Identity;
use dulkin_proto::addr::{NetworkAddr, NodeId, PublicKey};
use dulkin_proto::{ClientHello, ClientMessage, PROTOCOL_VERSION};
use dulkin_server::{Server, ServerConfig, ServerError};
use dulkin_tun::MemoryInterface;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const WAIT: Duration = Duration::from_secs(10);

fn logs() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

struct TestServer {
    tcp: SocketAddr,
    udp: SocketAddr,
    key: PublicKey,
    identity: Arc<Identity>,
    stop: CancellationToken,
    task: Option<JoinHandle<Result<(), ServerError>>>,
}

impl TestServer {
    fn addr(&self) -> NetworkAddr {
        NetworkAddr {
            host: self.tcp.ip().to_string(),
            port: self.tcp.port(),
            key: self.key,
        }
    }

    async fn launch(identity: Option<Arc<Identity>>, port: u16) -> Self {
        let identity = identity.unwrap_or_else(|| Arc::new(Identity::from_secret(rand::random())));
        let key = *identity.public_key();
        let config = ServerConfig {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            ..ServerConfig::default()
        };
        let server = Server::start(Arc::clone(&identity), config).await.unwrap();
        let (tcp, udp) = (server.tcp_addr(), server.udp_addr());
        let stop = server.cancellation_token();
        let task = Some(tokio::spawn(server.run()));
        Self {
            tcp,
            udp,
            key,
            identity,
            stop,
            task,
        }
    }

    async fn halt(mut self) -> Arc<Identity> {
        self.stop.cancel();
        tokio::time::timeout(WAIT, self.task.take().unwrap())
            .await
            .expect("server stops in time")
            .unwrap()
            .unwrap();
        self.identity
    }
}

struct Node {
    node_id: NodeId,
    vip: Ipv4Addr,
    host: dulkin_tun::MemoryHandle,
    events: mpsc::Receiver<Event>,
    task: Option<JoinHandle<Result<(), ClientError>>>,
    shutdown: CancellationToken,
}

impl Node {
    async fn stop(mut self) {
        self.shutdown.cancel();
        let _ = tokio::time::timeout(WAIT, self.task.take().unwrap()).await;
    }
}

async fn start_node(server: &TestServer, room: &str, nick: &str) -> Node {
    let identity = Arc::new(Identity::from_secret(rand::random()));
    let udp = Arc::new(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap(),
    );
    let hello = ClientHello {
        version: PROTOCOL_VERSION,
        nick: nick.into(),
        local_addrs: vec![udp.local_addr().unwrap()],
    };
    let mut link = ControlLink::connect(server.tcp, &server.key, &identity, hello)
        .await
        .unwrap();
    let token: u64 = rand::random();
    link.send(ClientMessage::BindUdp { token }).await.unwrap();
    let room = link.join_room(room, None).await.unwrap();
    let (interface, host) = MemoryInterface::pair(64);
    let (events, incoming) = mpsc::channel(64);
    let shutdown = CancellationToken::new();
    let engine = Engine::new(
        identity.clone(),
        room.clone(),
        Arc::from(interface),
        udp,
        server.udp,
        token,
        link,
        events,
    );
    let task = tokio::spawn(engine.run(shutdown.clone()));
    Node {
        node_id: identity.node_id(),
        vip: room.ip,
        host,
        events: incoming,
        task: Some(task),
        shutdown,
    }
}

struct Runner {
    _host: dulkin_tun::MemoryHandle,
    task: JoinHandle<Result<(), ClientError>>,
    events: mpsc::Receiver<Event>,
    shutdown: CancellationToken,
}

impl Runner {
    async fn spawn(server: &TestServer, room: &str, nick: &str) -> Self {
        let identity = Arc::new(Identity::from_secret(rand::random()));
        let (interface, host) = MemoryInterface::pair(64);
        let mut config = RunConfig::new(identity, server.addr(), room, nick);
        config.udp_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        config.interface = Some(Arc::from(interface));
        let (events, incoming) = mpsc::channel(64);
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(dulkin_client::run(config, events, shutdown.clone()));
        Self {
            _host: host,
            task,
            events: incoming,
            shutdown,
        }
    }

    async fn stop(self) {
        self.shutdown.cancel();
        tokio::time::timeout(WAIT, self.task)
            .await
            .expect("runner stops in time")
            .unwrap()
            .unwrap();
    }
}

async fn wait_until(events: &mut mpsc::Receiver<Event>, ready: impl Fn(&Event) -> bool) -> Event {
    tokio::time::timeout(WAIT, async {
        loop {
            let event = events.recv().await.expect("engine stopped early");
            if ready(&event) {
                return event;
            }
        }
    })
    .await
    .expect("event arrived in time")
}

async fn ready(node: &mut Node) {
    wait_until(&mut node.events, |event| {
        matches!(event, Event::PeerReady(_))
    })
    .await;
}

fn udp_packet(src: Ipv4Addr, dst: Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
    let total = (20 + udp_len) as u16;
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.extend_from_slice(&4000u16.to_be_bytes());
    packet.extend_from_slice(&dport.to_be_bytes());
    packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);
    packet
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packets_travel_between_two_nodes_through_the_relay() {
    logs();
    let server = TestServer::launch(None, 0).await;
    let mut a = start_node(&server, "lobby", "a").await;
    let mut b = start_node(&server, "lobby", "b").await;
    ready(&mut a).await;
    ready(&mut b).await;

    let packet = udp_packet(a.vip, b.vip, 25565, b"hello");
    a.host.emit(packet.clone()).await;
    let received = tokio::time::timeout(WAIT, b.host.delivered())
        .await
        .expect("relay delivered the packet")
        .expect("interface alive");
    assert_eq!(received, packet);

    let reply = udp_packet(b.vip, a.vip, 4000, b"hi");
    b.host.emit(reply.clone()).await;
    assert_eq!(
        tokio::time::timeout(WAIT, a.host.delivered())
            .await
            .unwrap(),
        Some(reply)
    );

    a.stop().await;
    b.stop().await;
    server.halt().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_upgrade_from_the_relay_to_a_direct_path() {
    let server = TestServer::launch(None, 0).await;
    let mut a = start_node(&server, "lobby", "a").await;
    let mut b = start_node(&server, "lobby", "b").await;
    let (a_id, b_id) = (a.node_id, b.node_id);
    let direct = |peer: NodeId| move |event: &Event| matches!(event, Event::Path { peer: p, path: PathKind::Direct, addr: Some(_) } if *p == peer);
    wait_until(&mut a.events, direct(b_id)).await;
    wait_until(&mut b.events, direct(a_id)).await;

    let packet = udp_packet(a.vip, b.vip, 25565, b"direct");
    a.host.emit(packet.clone()).await;
    let received = tokio::time::timeout(WAIT, b.host.delivered())
        .await
        .expect("direct path delivered the packet")
        .expect("interface alive");
    assert_eq!(received, packet);

    a.stop().await;
    b.stop().await;
    server.halt().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broadcast_reaches_every_peer_and_spoofing_is_dropped() {
    let server = TestServer::launch(None, 0).await;
    let mut a = start_node(&server, "lobby", "a").await;
    let mut b = start_node(&server, "lobby", "b").await;
    let mut c = start_node(&server, "lobby", "c").await;
    for node in [&mut a, &mut b, &mut c] {
        wait_until(&mut node.events, |event| {
            matches!(event, Event::PeerReady(_)) || matches!(event, Event::PeerJoined(_))
        })
        .await;
        wait_until(&mut node.events, |event| {
            matches!(event, Event::PeerReady(_))
        })
        .await;
    }

    let spoofed = udp_packet(b.vip, c.vip, 25565, b"fake");
    a.host.emit(spoofed).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), c.host.delivered())
            .await
            .is_err()
    );

    let honest = udp_packet(a.vip, c.vip, 25565, b"real");
    a.host.emit(honest.clone()).await;
    assert_eq!(
        tokio::time::timeout(WAIT, c.host.delivered())
            .await
            .unwrap(),
        Some(honest)
    );

    let broadcast = udp_packet(a.vip, Ipv4Addr::BROADCAST, 4445, b"lan");
    a.host.emit(broadcast.clone()).await;
    for node in [&mut b, &mut c] {
        assert_eq!(
            tokio::time::timeout(WAIT, node.host.delivered())
                .await
                .unwrap(),
            Some(broadcast.clone())
        );
    }

    a.stop().await;
    b.stop().await;
    c.stop().await;
    server.halt().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runners_rejoin_after_a_server_restart() {
    logs();
    let server = TestServer::launch(None, 0).await;
    let port = server.tcp.port();
    let mut a = Runner::spawn(&server, "lobby", "a").await;
    let mut b = Runner::spawn(&server, "lobby", "b").await;
    for runner in [&mut a, &mut b] {
        wait_until(&mut runner.events, |event| {
            matches!(event, Event::Joined { .. })
        })
        .await;
    }
    for runner in [&mut a, &mut b] {
        wait_until(&mut runner.events, |event| {
            matches!(event, Event::PeerReady(_))
        })
        .await;
    }

    let identity = server.halt().await;
    for runner in [&mut a, &mut b] {
        wait_until(&mut runner.events, |event| {
            matches!(event, Event::Disconnected(_))
        })
        .await;
    }

    let server = TestServer::launch(Some(identity), port).await;
    for runner in [&mut a, &mut b] {
        wait_until(&mut runner.events, |event| {
            matches!(event, Event::Joined { .. })
        })
        .await;
    }
    for runner in [&mut a, &mut b] {
        wait_until(&mut runner.events, |event| {
            matches!(event, Event::PeerReady(_))
        })
        .await;
    }

    a.stop().await;
    b.stop().await;
    server.halt().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_with_another_key_is_refused() {
    let server = TestServer::launch(None, 0).await;
    let mut impostor_addr = server.addr();
    impostor_addr.key = *Identity::from_secret(rand::random()).public_key();
    let identity = Arc::new(Identity::from_secret(rand::random()));
    let (interface, _host) = MemoryInterface::pair(4);
    let mut config = RunConfig::new(identity, impostor_addr, "lobby", "a");
    config.interface = Some(Arc::from(interface));
    let (events, mut incoming) = mpsc::channel(16);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(dulkin_client::run(config, events, shutdown));
    let event = wait_until(&mut incoming, |event| {
        matches!(event, Event::Disconnected(_))
    })
    .await;
    let Event::Disconnected(reason) = event else {
        unreachable!()
    };
    assert!(
        reason.contains("cryptography") || reason.contains("closed"),
        "{reason}"
    );
    task.abort();
    server.halt().await;
}
