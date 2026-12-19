//! Per-peer state: the end-to-end session, the UDP path being probed and the queue of
//! packets that wait for the session.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use dulkin_crypto::{Session, SessionInitiator};
use dulkin_proto::addr::NodeId;
use dulkin_proto::control::Member;
use dulkin_proto::replay::ReplayWindow;

/// Packets held while a session is being established.
pub const QUEUE_CAP: usize = 64;
pub const QUEUE_TTL: Duration = Duration::from_secs(1);
/// A direct path counts as alive while packets keep arriving over it.
pub const DIRECT_FRESH: Duration = Duration::from_secs(25);
const CANDIDATE_CAP: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Relay,
    Direct,
}

pub struct Established {
    pub cipher: Session,
    pub send_seq: u64,
    pub replay: ReplayWindow,
    pub established_at: Instant,
    pub last_rx: Instant,
}

impl Established {
    pub fn new(cipher: Session, now: Instant) -> Self {
        Self {
            cipher,
            send_seq: 0,
            replay: ReplayWindow::default(),
            established_at: now,
            last_rx: now,
        }
    }
}

/// A session handshake this node started and that has not been answered yet.
pub struct Handshake {
    state: SessionInitiator,
    deadline: Instant,
}

impl Handshake {
    pub fn new(state: SessionInitiator, deadline: Instant) -> Self {
        Self { state, deadline }
    }

    pub fn finish(
        self,
        peer_key: &dulkin_proto::addr::PublicKey,
        reply: &[u8],
    ) -> Result<Session, dulkin_crypto::CryptoError> {
        self.state.finish(peer_key, reply)
    }
}

pub struct Peer {
    pub info: Member,
    pub session: Option<Established>,
    pub handshake: Option<Handshake>,
    pub next_handshake: Instant,
    pub handshake_failures: u32,
    direct: Option<(SocketAddr, Instant)>,
    pub next_probe: Instant,
    pub probes: u32,
    pub next_keepalive: Instant,
    path: Option<PathKind>,
    reported_path: Option<PathKind>,
    pub queue: VecDeque<(Instant, Vec<u8>)>,
}

impl Peer {
    pub fn new(info: Member, now: Instant) -> Self {
        Self {
            info,
            session: None,
            handshake: None,
            next_handshake: now,
            handshake_failures: 0,
            direct: None,
            next_probe: now,
            probes: 0,
            next_keepalive: now,
            path: None,
            reported_path: None,
            queue: VecDeque::new(),
        }
    }

    pub fn id(&self) -> NodeId {
        self.info.node_id
    }

    /// The direct address while packets keep arriving from it.
    pub fn direct_addr(&self, now: Instant) -> Option<SocketAddr> {
        self.direct
            .filter(|(_, seen)| now.saturating_duration_since(*seen) < DIRECT_FRESH)
            .map(|(addr, _)| addr)
    }

    pub fn learn_direct(&mut self, addr: SocketAddr, now: Instant) {
        self.direct = Some((addr, now));
        self.probes = 0;
    }

    /// Public endpoint first, then the peer's own addresses, for when both sit in one LAN.
    pub fn candidates(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        let public = self.info.udp_addr;
        let locals = self.info.local_addrs.iter().copied();
        public
            .into_iter()
            .chain(locals.filter(move |addr| Some(*addr) != public))
            .take(CANDIDATE_CAP)
    }

    pub fn take_send_seq(&mut self) -> Option<u64> {
        self.session.as_mut().map(|session| {
            let seq = session.send_seq;
            session.send_seq += 1;
            seq
        })
    }

    pub fn note_handshake_failure(&mut self, now: Instant) {
        self.handshake_failures = self.handshake_failures.saturating_add(1);
        self.next_handshake = now + handshake_backoff(self.handshake_failures);
    }

    pub fn handshake_expired(&self, now: Instant) -> bool {
        self.handshake
            .as_ref()
            .is_some_and(|handshake| now >= handshake.deadline)
    }

    /// Returns the sending path when it changed since the last call.
    pub fn set_path(&mut self, path: PathKind) {
        self.path = Some(path);
    }

    pub fn take_path_change(&mut self) -> Option<PathKind> {
        if self.path == self.reported_path {
            return None;
        }
        self.reported_path = self.path;
        self.path
    }
}

/// Waits before a retry grow geometrically and cap at sixteen seconds.
pub fn handshake_backoff(failures: u32) -> Duration {
    Duration::from_secs(1 << failures.min(4))
}

/// Probes start fast and settle at one per eight seconds.
pub fn probe_interval(probes: u32) -> Duration {
    Duration::from_secs((1 << probes.min(3)).min(8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn peer() -> Peer {
        let info = Member {
            node_id: NodeId::from([1; 8]),
            nick: "peer".into(),
            vip: Ipv4Addr::new(25, 0, 1, 2),
            public_key: [1; 32],
            udp_addr: Some("203.0.113.7:4000".parse().unwrap()),
            local_addrs: vec![
                "192.168.1.2:4000".parse().unwrap(),
                "203.0.113.7:4000".parse().unwrap(),
            ],
        };
        Peer::new(info, Instant::now())
    }

    #[test]
    fn candidates_deduplicate_and_stay_bounded() {
        assert_eq!(
            peer().candidates().collect::<Vec<_>>(),
            vec![
                "203.0.113.7:4000".parse().unwrap(),
                "192.168.1.2:4000".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn direct_path_expires_without_traffic() {
        let now = Instant::now();
        let mut peer = peer();
        assert_eq!(peer.direct_addr(now), None);
        peer.learn_direct("203.0.113.7:4000".parse().unwrap(), now);
        assert!(
            peer.direct_addr(now + DIRECT_FRESH - Duration::from_secs(1))
                .is_some()
        );
        assert_eq!(peer.direct_addr(now + DIRECT_FRESH), None);
    }

    #[test]
    fn path_changes_are_reported_once() {
        let mut peer = peer();
        assert_eq!(peer.take_path_change(), None);
        peer.set_path(PathKind::Relay);
        peer.set_path(PathKind::Relay);
        assert_eq!(peer.take_path_change(), Some(PathKind::Relay));
        assert_eq!(peer.take_path_change(), None);
        peer.set_path(PathKind::Direct);
        assert_eq!(peer.take_path_change(), Some(PathKind::Direct));
    }

    #[test]
    fn backoffs_grow_and_cap() {
        let now = Instant::now();
        let mut peer = peer();
        peer.note_handshake_failure(now);
        assert_eq!(peer.next_handshake, now + Duration::from_secs(2));
        peer.note_handshake_failure(now);
        peer.note_handshake_failure(now);
        peer.note_handshake_failure(now);
        peer.note_handshake_failure(now);
        assert_eq!(peer.next_handshake, now + Duration::from_secs(16));
        assert_eq!(probe_interval(0), Duration::from_secs(1));
        assert_eq!(probe_interval(9), Duration::from_secs(8));
    }
}
