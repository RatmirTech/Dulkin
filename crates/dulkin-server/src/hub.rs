//! The single owner of all server state: rooms, address leases, sessions and relay routes.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use dulkin_proto::addr::{NodeId, PublicKey};
use dulkin_proto::control::{Member, RejectReason, RoomView, ServerMessage};
use dulkin_proto::pool::{AddressPool, SubnetPool};
use dulkin_proto::{
    ClientMessage, MAX_ROOM_MEMBERS, ROOM_PREFIX_LEN, valid_nick, valid_password, valid_room_name,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info};

use crate::ServerError;

/// How long a departed member may reclaim its previous address.
const RESERVATION_TTL: Duration = Duration::from_secs(300);
const COMMAND_QUEUE: usize = 1024;

/// Outbound queue of one session. Relays to a client that falls behind are dropped rather
/// than allowed to stall the hub.
pub const SESSION_QUEUE: usize = 256;

pub struct HubConfig {
    pub network: Ipv4Addr,
    pub network_prefix: u8,
    pub mtu: u16,
}

/// What a session has proven before it may join a room.
pub struct SessionInfo {
    pub node: NodeId,
    pub public_key: PublicKey,
    pub nick: String,
    pub local_addrs: Vec<SocketAddr>,
}

enum Command {
    Attach {
        info: SessionInfo,
        outbox: mpsc::Sender<ServerMessage>,
        reply: oneshot::Sender<u64>,
    },
    Detach {
        node: NodeId,
        generation: u64,
    },
    Join {
        node: NodeId,
        room: String,
        password: Option<String>,
    },
    Leave {
        node: NodeId,
    },
    BindUdp {
        node: NodeId,
        token: u64,
    },
    UdpSeen {
        token: u64,
        addr: SocketAddr,
    },
    Relay {
        from: NodeId,
        to: NodeId,
        payload: Vec<u8>,
    },
}

/// Cloneable sender towards the hub.
#[derive(Clone)]
pub struct HubHandle {
    tx: mpsc::Sender<Command>,
}

impl HubHandle {
    /// Registers a session and returns its generation, which a later detach must present so
    /// that a superseded connection cannot remove its replacement.
    pub async fn attach(&self, info: SessionInfo, outbox: mpsc::Sender<ServerMessage>) -> u64 {
        let (reply, rx) = oneshot::channel();
        let attached = self
            .tx
            .send(Command::Attach {
                info,
                outbox,
                reply,
            })
            .await
            .is_ok();
        if attached { rx.await.unwrap_or(0) } else { 0 }
    }

    pub async fn detach(&self, node: NodeId, generation: u64) {
        let _ = self.tx.send(Command::Detach { node, generation }).await;
    }

    /// Routes one client message; pings are answered by the session and never come here.
    pub async fn dispatch(&self, node: NodeId, message: ClientMessage) {
        let command = match message {
            ClientMessage::Ping { .. } => return,
            ClientMessage::JoinRoom { name, password } => Command::Join {
                node,
                room: name,
                password,
            },
            ClientMessage::LeaveRoom => Command::Leave { node },
            ClientMessage::BindUdp { token } => Command::BindUdp { node, token },
            ClientMessage::Relay { target, payload } => Command::Relay {
                from: node,
                to: target,
                payload,
            },
        };
        let _ = self.tx.send(command).await;
    }

    pub async fn udp_seen(&self, token: u64, addr: SocketAddr) {
        let _ = self.tx.send(Command::UdpSeen { token, addr }).await;
    }
}

/// Spawns the hub task. It ends once the last handle is dropped.
pub fn spawn(config: HubConfig) -> Result<(HubHandle, JoinHandle<()>), ServerError> {
    let state = State::new(config)?;
    let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
    let task = tokio::spawn(async move {
        let mut hub = Hub { rx, state };
        while let Some(command) = hub.rx.recv().await {
            hub.handle(command);
        }
    });
    Ok((HubHandle { tx }, task))
}

struct Hub {
    rx: mpsc::Receiver<Command>,
    state: State,
}

impl Hub {
    fn handle(&mut self, command: Command) {
        match command {
            Command::Attach {
                info,
                outbox,
                reply,
            } => {
                let _ = reply.send(self.state.attach(info, outbox));
            }
            Command::Detach { node, generation } => self.state.detach(node, generation),
            Command::Join {
                node,
                room,
                password,
            } => self.state.join(node, &room, password.as_deref()),
            Command::Leave { node } => self.state.leave(node),
            Command::BindUdp { node, token } => self.state.bind_udp(node, token),
            Command::UdpSeen { token, addr } => self.state.udp_seen(token, addr),
            Command::Relay { from, to, payload } => self.state.relay(from, to, payload),
        }
    }
}

struct SessionEntry {
    outbox: mpsc::Sender<ServerMessage>,
    public_key: PublicKey,
    nick: String,
    local_addrs: Vec<SocketAddr>,
    udp_addr: Option<SocketAddr>,
    generation: u64,
}

struct Room {
    addresses: AddressPool,
    prefix_len: u8,
    password: Option<[u8; 32]>,
    members: HashMap<NodeId, Member>,
    reservations: HashMap<NodeId, (Ipv4Addr, Instant)>,
}

struct State {
    rooms: HashMap<String, Room>,
    sessions: HashMap<NodeId, SessionEntry>,
    udp_tokens: HashMap<u64, NodeId>,
    subnets: SubnetPool,
    mtu: u16,
    next_generation: u64,
}

impl State {
    fn new(config: HubConfig) -> Result<Self, ServerError> {
        Ok(Self {
            rooms: HashMap::new(),
            sessions: HashMap::new(),
            udp_tokens: HashMap::new(),
            subnets: SubnetPool::new(config.network, config.network_prefix, ROOM_PREFIX_LEN)?,
            mtu: config.mtu,
            next_generation: 1,
        })
    }

    fn attach(&mut self, info: SessionInfo, outbox: mpsc::Sender<ServerMessage>) -> u64 {
        let generation = self.next_generation;
        self.next_generation += 1;
        self.udp_tokens.retain(|_, owner| *owner != info.node);
        let replaced = self
            .sessions
            .insert(
                info.node,
                SessionEntry {
                    outbox,
                    public_key: info.public_key,
                    nick: info.nick,
                    local_addrs: info.local_addrs,
                    udp_addr: None,
                    generation,
                },
            )
            .is_some();
        if replaced {
            info!(node = %info.node, "session replaced by a new connection of the same identity");
        }
        generation
    }

    fn detach(&mut self, node: NodeId, generation: u64) {
        if self
            .sessions
            .get(&node)
            .is_some_and(|session| session.generation == generation)
        {
            self.sessions.remove(&node);
            self.udp_tokens.retain(|_, owner| *owner != node);
            self.leave(node);
        }
    }

    /// Answers through the session's outbox, because the hub has no other way to reply.
    fn join(&mut self, node: NodeId, room: &str, password: Option<&str>) {
        let Some(message) = self.try_join(node, room, password) else {
            return;
        };
        if let Some(session) = self.sessions.get(&node) {
            let _ = session.outbox.try_send(message);
        }
    }

    fn try_join(
        &mut self,
        node: NodeId,
        room: &str,
        password: Option<&str>,
    ) -> Option<ServerMessage> {
        let session = self.sessions.get(&node)?;
        let nick = session.nick.clone();
        if !valid_nick(&nick) {
            return Some(ServerMessage::Rejected(RejectReason::InvalidNick));
        }
        if !valid_room_name(room) {
            return Some(ServerMessage::Rejected(RejectReason::InvalidRoomName));
        }
        if password.is_some_and(|password| !valid_password(password)) {
            return Some(ServerMessage::Rejected(RejectReason::InvalidPassword));
        }
        let digest = password.map(password_digest);
        let mismatch = |expected: &[u8; 32]| {
            digest
                .as_ref()
                .is_none_or(|given| !bool::from(given.ct_eq(expected)))
        };
        if let Some(entry) = self.rooms.get(room) {
            if entry.password.as_ref().is_some_and(mismatch) {
                return Some(ServerMessage::Rejected(RejectReason::PasswordMismatch));
            }
            if entry.members.len() >= MAX_ROOM_MEMBERS && !entry.members.contains_key(&node) {
                return Some(ServerMessage::Rejected(RejectReason::RoomFull));
            }
        }
        self.leave(node);
        if !self.rooms.contains_key(room) {
            let Some((subnet, prefix_len)) = self.subnets.allocate() else {
                return Some(ServerMessage::Rejected(RejectReason::TooManyRooms));
            };
            self.rooms.insert(
                room.to_string(),
                Room {
                    addresses: AddressPool::new(subnet, prefix_len).ok()?,
                    prefix_len,
                    password: digest,
                    members: HashMap::new(),
                    reservations: HashMap::new(),
                },
            );
            info!(room, "room opened");
        }
        let session = self.sessions.get(&node)?;
        let (public_key, local_addrs, udp_addr) = (
            session.public_key,
            session.local_addrs.clone(),
            session.udp_addr,
        );
        let entry = self.rooms.get_mut(room)?;
        let Some(vip) = take_address(entry, node) else {
            return Some(ServerMessage::Rejected(RejectReason::RoomFull));
        };
        let member = Member {
            node_id: node,
            nick,
            vip,
            public_key,
            udp_addr,
            local_addrs,
        };
        entry.members.insert(node, member.clone());
        let (prefix_len, members) = (entry.prefix_len, entry.members.values().cloned().collect());
        info!(room, node = %node, %vip, "member joined");
        self.broadcast(room, ServerMessage::MemberJoined(member), Some(node));
        Some(ServerMessage::Joined(RoomView {
            name: room.to_string(),
            prefix_len,
            ip: vip,
            mtu: self.mtu,
            members,
        }))
    }

    fn leave(&mut self, node: NodeId) {
        let room = self
            .rooms
            .iter()
            .find_map(|(name, room)| room.members.contains_key(&node).then(|| name.clone()));
        let Some(room) = room else {
            return;
        };
        let entry = self.rooms.get_mut(&room).expect("room exists");
        if let Some(member) = entry.members.remove(&node) {
            entry.addresses.release(member.vip);
            entry
                .reservations
                .insert(node, (member.vip, Instant::now() + RESERVATION_TTL));
        }
        info!(room = %room, node = %node, "member left");
        self.broadcast(&room, ServerMessage::MemberLeft(node), None);
        let entry = self.rooms.get(&room).expect("room exists");
        if entry.members.is_empty() {
            let subnet = entry.addresses.network();
            self.rooms.remove(&room);
            self.subnets.release(subnet);
            info!(room = %room, "room closed");
        }
    }

    fn bind_udp(&mut self, node: NodeId, token: u64) {
        if self.sessions.contains_key(&node) {
            self.udp_tokens.retain(|_, owner| *owner != node);
            self.udp_tokens.insert(token, node);
        }
    }

    fn udp_seen(&mut self, token: u64, addr: SocketAddr) {
        let Some(node) = self.udp_tokens.get(&token).copied() else {
            debug!(token, "udp announcement for an unknown token");
            return;
        };
        let Some(session) = self.sessions.get_mut(&node) else {
            return;
        };
        if session.udp_addr == Some(addr) {
            return;
        }
        session.udp_addr = Some(addr);
        let found = self
            .rooms
            .iter_mut()
            .find(|(_, room)| room.members.contains_key(&node));
        let Some((room, entry)) = found else {
            return;
        };
        let message = entry
            .members
            .get_mut(&node)
            .map(|member| {
                member.udp_addr = Some(addr);
                ServerMessage::MemberUpdated(member.clone())
            })
            .expect("member found by the same key");
        let room = room.clone();
        self.broadcast(&room, message, None);
    }

    fn relay(&mut self, from: NodeId, to: NodeId, payload: Vec<u8>) {
        let together = self
            .rooms
            .values()
            .any(|room| room.members.contains_key(&from) && room.members.contains_key(&to));
        if !together {
            debug!(%from, %to, "relay refused outside a shared room");
            return;
        }
        if let Some(session) = self.sessions.get(&to) {
            let _ = session.outbox.try_send(ServerMessage::Relay {
                source: from,
                payload,
            });
        }
    }

    fn broadcast(&mut self, room: &str, message: ServerMessage, except: Option<NodeId>) {
        let Some(room) = self.rooms.get(room) else {
            return;
        };
        for node in room.members.keys().filter(|node| Some(**node) != except) {
            if let Some(session) = self.sessions.get(node) {
                let _ = session.outbox.try_send(message.clone());
            }
        }
    }
}

/// Hands back the address the node had before it left, else the lowest free one.
fn take_address(room: &mut Room, node: NodeId) -> Option<Ipv4Addr> {
    room.reservations
        .retain(|_, (_, until)| *until > Instant::now());
    let reserved = room
        .reservations
        .remove(&node)
        .filter(|(vip, _)| room.addresses.reserve(*vip))
        .map(|(vip, _)| vip);
    reserved.or_else(|| room.addresses.allocate())
}

fn password_digest(password: &str) -> [u8; 32] {
    Sha256::digest(password.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> HubConfig {
        HubConfig {
            network: Ipv4Addr::new(25, 0, 0, 0),
            network_prefix: 8,
            mtu: 1280,
        }
    }

    struct Node {
        id: NodeId,
        generation: u64,
        inbox: mpsc::Receiver<ServerMessage>,
    }

    fn attach(state: &mut State, byte: u8, nick: &str) -> Node {
        let id = NodeId::from([byte; 8]);
        let (outbox, inbox) = mpsc::channel(SESSION_QUEUE);
        let info = SessionInfo {
            node: id,
            public_key: [byte; 32],
            nick: nick.into(),
            local_addrs: vec![],
        };
        let generation = state.attach(info, outbox);
        Node {
            id,
            generation,
            inbox,
        }
    }

    fn drain(node: &mut Node) {
        while node.inbox.try_recv().is_ok() {}
    }

    fn joined(node: &mut Node) -> RoomView {
        loop {
            match node.inbox.try_recv().unwrap() {
                ServerMessage::Joined(view) => return view,
                ServerMessage::Rejected(reason) => panic!("rejected: {reason}"),
                _ => {}
            }
        }
    }

    #[test]
    fn members_receive_addresses_and_see_each_other() {
        let mut state = State::new(config()).unwrap();
        let mut alice = attach(&mut state, 1, "alice");
        state.join(alice.id, "lobby", None);
        let view = joined(&mut alice);
        assert_eq!(
            (view.ip, view.prefix_len, view.mtu),
            (Ipv4Addr::new(25, 0, 1, 1), 24, 1280)
        );
        assert_eq!(view.members.len(), 1);

        let mut bob = attach(&mut state, 2, "bob");
        state.join(bob.id, "lobby", None);
        assert_eq!(joined(&mut bob).ip, Ipv4Addr::new(25, 0, 1, 2));
        assert!(
            matches!(alice.inbox.try_recv().unwrap(), ServerMessage::MemberJoined(member) if member.node_id == bob.id)
        );

        state.join(bob.id, "other", None);
        assert!(
            matches!(alice.inbox.try_recv().unwrap(), ServerMessage::MemberLeft(id) if id == bob.id)
        );
        assert_eq!(joined(&mut bob).ip, Ipv4Addr::new(25, 0, 2, 1));
    }

    #[test]
    fn a_returning_member_gets_its_address_back() {
        let mut state = State::new(config()).unwrap();
        let alice = attach(&mut state, 1, "alice");
        let mut bob = attach(&mut state, 2, "bob");
        state.join(alice.id, "lobby", None);
        state.join(bob.id, "lobby", None);
        assert_eq!(joined(&mut bob).ip, Ipv4Addr::new(25, 0, 1, 2));
        state.detach(bob.id, bob.generation);
        let mut bob = attach(&mut state, 2, "bob");
        state.join(bob.id, "lobby", None);
        assert_eq!(joined(&mut bob).ip, Ipv4Addr::new(25, 0, 1, 2));
        state.detach(bob.id, bob.generation);
        let mut carol = attach(&mut state, 3, "carol");
        state.join(carol.id, "lobby", None);
        assert_eq!(joined(&mut carol).ip, Ipv4Addr::new(25, 0, 1, 2));
        let mut bob = attach(&mut state, 2, "bob");
        state.join(bob.id, "lobby", None);
        assert_eq!(joined(&mut bob).ip, Ipv4Addr::new(25, 0, 1, 3));
    }

    #[test]
    fn a_stale_detach_leaves_the_replacement_alone() {
        let mut state = State::new(config()).unwrap();
        let mut alice = attach(&mut state, 1, "alice");
        state.join(alice.id, "lobby", None);
        joined(&mut alice);
        let mut again = attach(&mut state, 1, "alice");
        state.detach(alice.id, alice.generation);
        state.join(again.id, "lobby", None);
        assert_eq!(joined(&mut again).ip, Ipv4Addr::new(25, 0, 1, 1));
        assert_eq!(state.rooms["lobby"].members.len(), 1);
    }

    #[test]
    fn rooms_are_protected_and_closed() {
        let mut state = State::new(config()).unwrap();
        let mut alice = attach(&mut state, 1, "alice");
        state.join(alice.id, "vault", Some("secret"));
        joined(&mut alice);
        let mut mallory = attach(&mut state, 2, "mallory");
        state.join(mallory.id, "vault", Some("wrong"));
        assert!(matches!(
            mallory.inbox.try_recv().unwrap(),
            ServerMessage::Rejected(RejectReason::PasswordMismatch)
        ));
        state.join(mallory.id, "vault", None);
        assert!(matches!(
            mallory.inbox.try_recv().unwrap(),
            ServerMessage::Rejected(RejectReason::PasswordMismatch)
        ));
        state.join(mallory.id, "vault", Some("secret"));
        joined(&mut mallory);
        state.join(mallory.id, "bad name ", None);
        assert!(matches!(
            mallory.inbox.try_recv().unwrap(),
            ServerMessage::Rejected(RejectReason::InvalidRoomName)
        ));
        state.detach(mallory.id, mallory.generation);
        state.detach(alice.id, alice.generation);
        assert!(state.rooms.is_empty());
        state.join(alice.id, "fresh", None);
        assert!(!state.sessions.contains_key(&alice.id));
    }

    #[test]
    fn relay_only_travels_inside_a_room() {
        let mut state = State::new(config()).unwrap();
        let alice = attach(&mut state, 1, "alice");
        let mut bob = attach(&mut state, 2, "bob");
        let mut eve = attach(&mut state, 3, "eve");
        state.join(alice.id, "lobby", None);
        state.join(bob.id, "lobby", None);
        state.join(eve.id, "hideout", None);
        drain(&mut bob);
        drain(&mut eve);
        state.relay(alice.id, bob.id, vec![1]);
        state.relay(alice.id, eve.id, vec![2]);
        assert_eq!(
            bob.inbox.try_recv().unwrap(),
            ServerMessage::Relay {
                source: alice.id,
                payload: vec![1]
            }
        );
        assert!(eve.inbox.try_recv().is_err());
    }

    #[test]
    fn udp_endpoints_require_a_bound_token() {
        let mut state = State::new(config()).unwrap();
        let mut alice = attach(&mut state, 1, "alice");
        let mut bob = attach(&mut state, 2, "bob");
        state.join(alice.id, "lobby", None);
        state.join(bob.id, "lobby", None);
        joined(&mut bob);
        drain(&mut alice);
        drain(&mut bob);
        let addr: SocketAddr = "203.0.113.7:40000".parse().unwrap();
        state.udp_seen(7, addr);
        assert!(alice.inbox.try_recv().is_err());
        state.bind_udp(alice.id, 7);
        state.udp_seen(7, addr);
        assert!(
            matches!(alice.inbox.try_recv().unwrap(), ServerMessage::MemberUpdated(member) if member.udp_addr == Some(addr))
        );
        assert!(
            matches!(bob.inbox.try_recv().unwrap(), ServerMessage::MemberUpdated(member) if member.node_id == alice.id)
        );
        state.udp_seen(7, addr);
        state.udp_seen(9, addr);
        assert!(bob.inbox.try_recv().is_err());
    }
}
