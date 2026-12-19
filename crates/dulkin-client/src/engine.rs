//! The packet switch: one task owns all peer state and moves IP packets between the virtual
//! interface, the UDP socket and the control link.
//!
//! Sessions are established through the server and then used from any path, so moving from
//! the relay to a direct UDP path and back needs no further handshake.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dulkin_crypto::{Identity, SessionInitiator, SessionResponder};
use dulkin_proto::addr::NodeId;
use dulkin_proto::control::{Member, RoomView, ServerMessage};
use dulkin_proto::data::{self, DataPacket};
use dulkin_proto::ip;
use dulkin_proto::{ClientMessage, MAX_DATAGRAM, MAX_MTU};
use dulkin_tun::VirtualInterface;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};

use crate::control::ControlLink;
use crate::peer::{self, Established, Handshake, PathKind, Peer, QUEUE_CAP, QUEUE_TTL};
use crate::{ClientError, Event};

const PING_INTERVAL: Duration = Duration::from_secs(10);
const SERVER_TIMEOUT: Duration = Duration::from_secs(40);
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Without any packet for this long, the node in the initiator role rebuilds the session.
const STALE_SESSION: Duration = Duration::from_secs(30);
const SESSION_MAX_PACKETS: u64 = 1 << 32;
const SESSION_LIFETIME: Duration = Duration::from_secs(6 * 60 * 60);
const INTERFACE_BUFFER: usize = MAX_MTU as usize + 64;

/// Everything a packet can leave through.
struct Links {
    tun: Arc<dyn VirtualInterface>,
    udp: Arc<UdpSocket>,
    server_udp: SocketAddr,
    outgoing: mpsc::Sender<ClientMessage>,
    datagram: Vec<u8>,
}

/// The packet switch for one connection to a server. Drive it with [`Engine::run`].
pub struct Engine {
    links: Links,
    identity: Arc<Identity>,
    me: NodeId,
    room: RoomView,
    peers: HashMap<NodeId, Peer>,
    incoming: mpsc::Receiver<ServerMessage>,
    early: Vec<ServerMessage>,
    events: mpsc::Sender<Event>,
    udp_token: u64,
    last_server_rx: Instant,
    next_ping: Instant,
    next_announce: Instant,
    interface_buf: Vec<u8>,
    datagram_buf: Vec<u8>,
    plain_buf: Vec<u8>,
}

enum Step {
    Shutdown,
    Interface(io::Result<usize>),
    Datagram(io::Result<(usize, SocketAddr)>),
    Server(Option<ServerMessage>),
    Tick,
}

impl Engine {
    /// Takes ownership of the link that already joined `room`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identity: Arc<Identity>,
        room: RoomView,
        tun: Arc<dyn VirtualInterface>,
        udp: Arc<UdpSocket>,
        server_udp: SocketAddr,
        udp_token: u64,
        link: ControlLink,
        events: mpsc::Sender<Event>,
    ) -> Self {
        let now = Instant::now();
        let me = identity.node_id();
        let peers = room
            .members
            .iter()
            .filter(|member| member.node_id != me)
            .map(|member| (member.node_id, Peer::new(member.clone(), now)))
            .collect();
        Self {
            links: Links {
                tun,
                udp,
                server_udp,
                outgoing: link.outgoing,
                datagram: Vec::with_capacity(MAX_DATAGRAM),
            },
            me,
            identity,
            room,
            peers,
            incoming: link.incoming,
            early: link.early,
            events,
            udp_token,
            last_server_rx: now,
            next_ping: now + PING_INTERVAL,
            next_announce: now + ANNOUNCE_INTERVAL,
            interface_buf: vec![0u8; INTERFACE_BUFFER],
            datagram_buf: vec![0u8; MAX_DATAGRAM],
            plain_buf: vec![0u8; MAX_DATAGRAM],
        }
    }

    pub fn room(&self) -> &RoomView {
        &self.room
    }

    /// Runs until the server connection breaks or `shutdown` is cancelled.
    pub async fn run(mut self, shutdown: CancellationToken) -> Result<(), ClientError> {
        let early = std::mem::take(&mut self.early);
        for message in early {
            self.on_server(message).await;
        }
        self.announce().await;
        self.open_sessions();
        let mut ticker = time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let step = tokio::select! {
                biased;
                _ = shutdown.cancelled() => Step::Shutdown,
                read = self.links.tun.recv(&mut self.interface_buf) => Step::Interface(read),
                received = self.links.udp.recv_from(&mut self.datagram_buf) => Step::Datagram(received),
                message = self.incoming.recv() => Step::Server(message),
                _ = ticker.tick() => Step::Tick,
            };
            match step {
                Step::Shutdown => {
                    let _ = self.links.outgoing.try_send(ClientMessage::LeaveRoom);
                    return Ok(());
                }
                Step::Interface(Ok(len)) => self.on_interface(len).await,
                Step::Interface(Err(error)) => return Err(ClientError::Tun(error)),
                Step::Datagram(Ok((len, addr))) => self.on_datagram(addr, len).await,
                Step::Datagram(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset => {}
                Step::Datagram(Err(error)) => return Err(ClientError::Io(error)),
                Step::Server(Some(message)) => self.on_server(message).await,
                Step::Server(None) => return Err(ClientError::Disconnected),
                Step::Tick => self.on_tick().await?,
            }
        }
    }

    /// Members that were in the room before this node joined arrive inside the room view
    /// instead of as events, so their sessions start here.
    fn open_sessions(&mut self) {
        let now = Instant::now();
        for node in self.peers.keys().copied().collect::<Vec<_>>() {
            let (links, identity, me) = (&mut self.links, self.identity.as_ref(), self.me);
            if let Some(peer) = self.peers.get_mut(&node) {
                ensure_handshake(links, identity, me, peer, now);
            }
        }
    }

    async fn on_interface(&mut self, len: usize) {
        let Some(header) = ip::parse(&self.interface_buf[..len]) else {
            trace!(len, "dropped a packet that is not IPv4");
            return;
        };
        if header.src != Ipv4Addr::UNSPECIFIED && header.src != self.room.ip {
            trace!(src = %header.src, "dropped a packet with a foreign source address");
            return;
        }
        let flood = flooded(header.dst, &self.room);
        let now = Instant::now();
        let targets: Vec<NodeId> = self
            .peers
            .values()
            .filter(|peer| flood || peer.info.vip == header.dst)
            .map(Peer::id)
            .collect();
        for node in targets {
            let (links, identity, peers) =
                (&mut self.links, self.identity.as_ref(), &mut self.peers);
            if let Some(peer) = peers.get_mut(&node) {
                forward(
                    links,
                    identity,
                    self.me,
                    peer,
                    &self.interface_buf[..header.total_len],
                    now,
                )
                .await;
            }
        }
    }

    async fn on_datagram(&mut self, addr: SocketAddr, len: usize) {
        let Ok(DataPacket::Packet { source, seq, body }) = data::parse(&self.datagram_buf[..len])
        else {
            trace!(%addr, "ignored a datagram that is not a data packet");
            return;
        };
        deliver(
            &mut self.peers,
            self.links.tun.as_ref(),
            &self.room,
            &mut self.plain_buf,
            source,
            Some(addr),
            seq,
            body,
        )
        .await;
    }

    async fn on_server(&mut self, message: ServerMessage) {
        self.last_server_rx = Instant::now();
        match message {
            ServerMessage::Relay { source, payload } => match data::parse(&payload) {
                Ok(DataPacket::HandshakeInit(body)) => self.on_handshake(source, body).await,
                Ok(DataPacket::HandshakeResp(body)) => self.on_handshake_reply(source, body).await,
                Ok(DataPacket::Packet { seq, body, .. }) => {
                    deliver(
                        &mut self.peers,
                        self.links.tun.as_ref(),
                        &self.room,
                        &mut self.plain_buf,
                        source,
                        None,
                        seq,
                        body,
                    )
                    .await
                }
                Err(error) => trace!(%source, %error, "ignored a malformed relay payload"),
            },
            ServerMessage::MemberJoined(member) | ServerMessage::MemberUpdated(member) => {
                self.upsert(member).await;
            }
            ServerMessage::MemberLeft(node) => {
                if self.peers.remove(&node).is_some() {
                    self.emit(Event::PeerLeft(node)).await;
                }
            }
            ServerMessage::Pong { .. } | ServerMessage::Joined(_) | ServerMessage::Rejected(_) => {}
        }
    }

    /// Only the node with the higher id answers handshakes; the lower one starts them.
    async fn on_handshake(&mut self, source: NodeId, body: &[u8]) {
        let Some(peer) = self.peers.get_mut(&source) else {
            return;
        };
        debug!(%source, "session handshake received");
        let Ok(responder) = SessionResponder::accept(&self.identity, body) else {
            debug!(%source, "ignored a malformed session handshake");
            return;
        };
        let Ok(key) = responder.peer_key() else {
            return;
        };
        if key != peer.info.public_key {
            warn!(%source, "refused a session handshake from an unexpected key");
            return;
        }
        let Ok((session, reply)) = responder.reply() else {
            return;
        };
        let mut payload = Vec::with_capacity(data::MAX_HANDSHAKE_LEN + 2);
        data::handshake_resp(&mut payload, &reply);
        let relay = ClientMessage::Relay {
            target: source,
            payload,
        };
        if self.links.outgoing.try_send(relay).is_err() {
            warn!(%source, "control queue full; session reply dropped");
            return;
        }
        let now = Instant::now();
        peer.session = Some(Established::new(session, now));
        peer.handshake = None;
        peer.next_keepalive = now;
        debug!(%source, "session established");
        let (links, identity, me) = (&mut self.links, self.identity.as_ref(), self.me);
        flush_queue(links, identity, me, peer, now).await;
        self.emit(Event::PeerReady(source)).await;
    }

    async fn on_handshake_reply(&mut self, source: NodeId, body: &[u8]) {
        let Some(peer) = self.peers.get_mut(&source) else {
            return;
        };
        let Some(handshake) = peer.handshake.take() else {
            return;
        };
        let now = Instant::now();
        match handshake.finish(&peer.info.public_key, body) {
            Ok(session) => {
                peer.session = Some(Established::new(session, now));
                peer.handshake_failures = 0;
                peer.next_keepalive = now;
                debug!(%source, "session established");
            }
            Err(error) => {
                debug!(%source, %error, "ignored a bad session handshake reply");
                peer.note_handshake_failure(now);
                return;
            }
        }
        let (links, identity, me) = (&mut self.links, self.identity.as_ref(), self.me);
        flush_queue(links, identity, me, peer, now).await;
        self.emit(Event::PeerReady(source)).await;
    }

    async fn on_tick(&mut self) -> Result<(), ClientError> {
        let now = Instant::now();
        if now.duration_since(self.last_server_rx) > SERVER_TIMEOUT {
            return Err(ClientError::ServerTimeout);
        }
        if now >= self.next_ping {
            let ping = ClientMessage::Ping {
                nonce: rand::random(),
            };
            self.links
                .outgoing
                .send(ping)
                .await
                .map_err(|_| ClientError::Disconnected)?;
            self.next_ping = now + PING_INTERVAL;
        }
        if now >= self.next_announce {
            self.announce().await;
            self.next_announce = now + ANNOUNCE_INTERVAL;
        }
        let me = self.me;
        for node in self.peers.keys().copied().collect::<Vec<_>>() {
            let change = match self.peers.get_mut(&node) {
                Some(peer) => {
                    maintain(&mut self.links, self.identity.as_ref(), me, peer, now).await;
                    peer.take_path_change().map(|path| Event::Path {
                        peer: node,
                        path,
                        addr: peer.direct_addr(now),
                    })
                }
                None => continue,
            };
            if let Some(event) = change {
                self.emit(event).await;
            }
        }
        Ok(())
    }

    async fn announce(&self) {
        let mut hello = Vec::with_capacity(9);
        data::udp_hello(&mut hello, self.udp_token);
        if let Err(error) = self.links.udp.send_to(&hello, self.links.server_udp).await {
            debug!(%error, "udp announcement failed");
        }
    }

    /// Registers a peer and, when this node holds the initiator role, starts the session
    /// handshake at once so that the first packet does not have to wait for it.
    async fn upsert(&mut self, member: Member) {
        let node = member.node_id;
        if node == self.me {
            return;
        }
        if let Some(peer) = self.peers.get_mut(&node) {
            peer.info = member;
            return;
        }
        self.peers
            .insert(node, Peer::new(member.clone(), Instant::now()));
        debug!(peer = %node, "peer appeared");
        self.emit(Event::PeerJoined(member)).await;
        let now = Instant::now();
        let (links, identity, me) = (&mut self.links, self.identity.as_ref(), self.me);
        if let Some(peer) = self.peers.get_mut(&node) {
            ensure_handshake(links, identity, me, peer, now);
        }
    }

    async fn emit(&self, event: Event) {
        if self.events.send(event).await.is_err() {
            trace!("event receiver is gone");
        }
    }
}

/// Broadcast and multicast destinations are copied to every peer.
fn flooded(dst: Ipv4Addr, room: &RoomView) -> bool {
    ip::is_limited_broadcast(dst)
        || ip::is_multicast(dst)
        || ip::is_directed_broadcast(dst, room.ip, room.prefix_len)
}

/// Decrypts one data packet and hands the IP packet inside to the local host.
#[allow(clippy::too_many_arguments)]
async fn deliver(
    peers: &mut HashMap<NodeId, Peer>,
    tun: &dyn VirtualInterface,
    room: &RoomView,
    plain: &mut [u8],
    source: NodeId,
    via: Option<SocketAddr>,
    seq: u64,
    body: &[u8],
) {
    let Some(peer) = peers.get_mut(&source) else {
        trace!(%source, "data from an unknown peer");
        return;
    };
    let now = Instant::now();
    let Some(session) = &mut peer.session else {
        trace!(%source, "data before a session exists");
        return;
    };
    let Ok(len) = session.cipher.open(seq, body, plain) else {
        debug!(%source, "dropped a packet that failed to decrypt");
        return;
    };
    if !session.replay.check_and_insert(seq) {
        trace!(%source, seq, "dropped a replayed packet");
        return;
    }
    session.last_rx = now;
    if let Some(addr) = via {
        peer.learn_direct(addr, now);
        peer.set_path(PathKind::Direct);
    }
    if len == 0 {
        return;
    }
    let Some(header) = ip::parse(&plain[..len]) else {
        return;
    };
    if header.src != peer.info.vip {
        debug!(%source, src = %header.src, "dropped a packet with a spoofed source");
        return;
    }
    if header.dst != room.ip && !flooded(header.dst, room) {
        return;
    }
    if let Err(error) = tun.send(&plain[..header.total_len]).await {
        debug!(%source, %error, "interface rejected a packet");
    }
}

/// Carries one IP packet to a peer, queueing it briefly while the session is being set up.
async fn forward(
    links: &mut Links,
    identity: &Identity,
    me: NodeId,
    peer: &mut Peer,
    packet: &[u8],
    now: Instant,
) {
    ensure_handshake(links, identity, me, peer, now);
    let Some(seq) = peer.take_send_seq() else {
        if peer.queue.len() < QUEUE_CAP {
            peer.queue.push_back((now, packet.to_vec()));
        }
        return;
    };
    let sealed = peer.session.as_ref().map(|session| {
        session
            .cipher
            .seal_into(&mut links.datagram, &me, seq, packet)
    });
    match sealed {
        Some(Ok(())) => send_datagram(links, peer, now).await,
        Some(Err(error)) => debug!(%error, "sealing failed"),
        None => {}
    }
}

/// Starts a handshake when this node holds the initiator role and none is in flight.
fn ensure_handshake(
    links: &mut Links,
    identity: &Identity,
    me: NodeId,
    peer: &mut Peer,
    now: Instant,
) {
    if me > peer.id() || peer.handshake.is_some() || now < peer.next_handshake {
        return;
    }
    let healthy = peer
        .session
        .as_ref()
        .is_some_and(|session| !needs_renewal(session, now));
    if healthy {
        return;
    }
    debug!(peer = %peer.id(), "starting a session handshake");
    let Ok((state, message)) = SessionInitiator::start(identity, &peer.info.public_key) else {
        debug!(peer = %peer.id(), "cannot start a session handshake");
        peer.note_handshake_failure(now);
        return;
    };
    let mut payload = Vec::with_capacity(data::MAX_HANDSHAKE_LEN + 2);
    data::handshake_init(&mut payload, &message);
    let relay = ClientMessage::Relay {
        target: peer.id(),
        payload,
    };
    if links.outgoing.try_send(relay).is_err() {
        warn!(peer = %peer.id(), "control queue full; handshake not sent");
        return;
    }
    peer.handshake = Some(Handshake::new(state, now + HANDSHAKE_TIMEOUT));
    peer.next_handshake = now + HANDSHAKE_TIMEOUT;
}

fn needs_renewal(session: &Established, now: Instant) -> bool {
    now.duration_since(session.last_rx) > STALE_SESSION
        || session.send_seq >= SESSION_MAX_PACKETS
        || now.duration_since(session.established_at) > SESSION_LIFETIME
}

/// Prefers a live direct path and falls back to the relay otherwise.
async fn send_datagram(links: &mut Links, peer: &mut Peer, now: Instant) {
    if let Some(addr) = peer.direct_addr(now) {
        if let Err(error) = links.udp.send_to(&links.datagram, addr).await {
            debug!(%addr, %error, "direct send failed");
        }
        peer.set_path(PathKind::Direct);
    } else {
        let relay = ClientMessage::Relay {
            target: peer.id(),
            payload: links.datagram.clone(),
        };
        if links.outgoing.try_send(relay).is_err() {
            trace!(peer = %peer.id(), "control queue full; relayed packet dropped");
        }
        peer.set_path(PathKind::Relay);
    }
}

/// Everything that has to happen to a peer once per second.
async fn maintain(
    links: &mut Links,
    identity: &Identity,
    me: NodeId,
    peer: &mut Peer,
    now: Instant,
) {
    if peer.handshake_expired(now) {
        peer.handshake = None;
        peer.note_handshake_failure(now);
    }
    ensure_handshake(links, identity, me, peer, now);
    if peer.session.is_none() {
        peer.queue
            .retain(|(queued, _)| now.duration_since(*queued) < QUEUE_TTL);
        return;
    }
    if peer.direct_addr(now).is_none() && now >= peer.next_probe {
        probe(links, me, peer, now).await;
    }
    if now >= peer.next_keepalive {
        if let Some(seq) = peer.take_send_seq() {
            let sealed = peer
                .session
                .as_ref()
                .map(|session| session.cipher.seal_into(&mut links.datagram, &me, seq, &[]));
            if matches!(sealed, Some(Ok(()))) {
                send_datagram(links, peer, now).await;
            }
        }
        peer.next_keepalive = now + KEEPALIVE_INTERVAL;
    }
    flush_queue(links, identity, me, peer, now).await;
}

/// Sends an encrypted keepalive to every candidate address. The first one that gets through
/// teaches both sides the direct path: the receiver answers where the packet came from.
async fn probe(links: &mut Links, me: NodeId, peer: &mut Peer, now: Instant) {
    let candidates: Vec<SocketAddr> = peer.candidates().collect();
    if candidates.is_empty() {
        return;
    }
    let Some(seq) = peer.take_send_seq() else {
        return;
    };
    let sealed = peer
        .session
        .as_ref()
        .map(|session| session.cipher.seal_into(&mut links.datagram, &me, seq, &[]));
    if !matches!(sealed, Some(Ok(()))) {
        return;
    }
    let datagram = std::mem::take(&mut links.datagram);
    for addr in candidates {
        let _ = links.udp.send_to(&datagram, addr).await;
    }
    links.datagram = datagram;
    peer.probes += 1;
    peer.next_probe = now + peer::probe_interval(peer.probes);
}

async fn flush_queue(
    links: &mut Links,
    identity: &Identity,
    me: NodeId,
    peer: &mut Peer,
    now: Instant,
) {
    while let Some((_, packet)) = peer.queue.pop_front() {
        forward(links, identity, me, peer, &packet, now).await;
    }
}
