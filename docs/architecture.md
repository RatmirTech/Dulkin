# Architecture

Dulkin builds a virtual LAN over the internet. A rendezvous server puts nodes into rooms and
hands out virtual addresses; the nodes then exchange encrypted IP packets directly over UDP,
falling back to a relay through the server when NAT traversal fails. This document explains
how the pieces interact and why they were chosen. The wire format is specified separately in
[protocol.md](protocol.md).

## Overview

```
                   rendezvous server
                 ┌─────────────────────────────────────────────┐
                 │  TCP sessions ──► hub                        │
                 │  UDP discovery ─► rooms · leases · relay     │
                 └───────▲─────────────────────────▲───────────┘
        Noise IK control channel        UDP hello (public endpoint)
                         │                           │
       ┌─────────────────┴────────┐    ┌────────────┴──────────────┐
       │ engine A                 │    │ engine B                  │
       │ peers · sessions · paths │◄───│ peers · sessions · paths  │
       └─────────▲────────────────┘    └───────────▲───────────────┘
                 │      direct UDP path, or relayed by the server
      virtual interface (utun, TUN, WinTun)
                 │                                 │
               game A                            game B
```

Every node owns a virtual interface and plays the role of a router for its room: packets the
local host sends to a virtual address are encrypted and carried to the owning peer, packets
from peers are decrypted and written back to the interface.

## Crates

| Crate            | Owns                                                                  | Depends on  |
| ---------------- | --------------------------------------------------------------------- | ----------- |
| `dulkin-proto`   | Wire types, framing, data packets, address pools, replay filter        | serde, sha2 |
| `dulkin-crypto`  | Identity, control channel handshake, peer session handshake           | proto       |
| `dulkin-tun`     | `VirtualInterface` trait and its backends; the only crate with `unsafe` | libc, wintun |
| `dulkin-server`  | Hub, sessions, UDP discovery                                          | proto, crypto |
| `dulkin-client`  | Control link, engine, runner                                          | all of the above |
| `dulkin`         | Command line                                                          | all of the above |

The split keeps the protocol independent of the runtime (`dulkin-proto` has no sockets) and
the cryptography independent of the transport (`dulkin-crypto` produces and consumes byte
buffers only), which is what makes third-party implementations and the in-memory test setup
possible.

## Node lifecycle

1. **Identity.** A node is an X25519 key pair stored in the configuration directory. Its
   `NodeId` is the first eight bytes of the SHA-256 digest of the public key.
2. **Connect.** The client opens a TCP connection and runs a Noise IK handshake whose first
   message carries `ClientHello` and whose reply carries `ServerHello`. The handshake is the
   login: the server learns the client's key, the client has pinned the server's.
3. **Announce.** The client binds a random token to its connection and sends that token from
   its UDP socket to the server. The server remembers the source address as the client's
   public UDP endpoint.
4. **Join.** The client asks to join a room. The server answers with the room view: the
   client's own address, the prefix length, the suggested MTU and every other member with its
   key and endpoints. Other members are told that a new member joined.
5. **Interface.** The runner brings the virtual interface up with the leased address. On a
   reconnect that hands out a different address the interface is readdressed instead of
   recreated.
6. **Sessions.** For every peer the node with the lower `NodeId` starts a Noise IK handshake.
   It travels through the server and completes in one round trip. The role is derived from
   the ids, so it needs no negotiation and cannot collide.
7. **Paths.** Encrypted packets first take the relay. In parallel both sides send encrypted
   keepalives to every candidate address of the peer. The first one that gets through tells
   the receiver where the sender really is, and the receiver answers there: the direct path
   is up. It is abandoned after 25 seconds of silence and probing resumes.
8. **Leave.** The client sends `LeaveRoom` on a clean exit; otherwise the server drops the
   member when the connection closes or stays silent for 90 seconds. A departed member may
   reclaim its address for five minutes.

## Sessions and paths

A session is one pair of ChaCha20-Poly1305 keys with explicit 64-bit sequence numbers. It
does not belong to a path. That is the central design choice of the data plane:

- packets may arrive over UDP in any order, so the receiver keeps a 128-packet sliding window
  instead of a counter;
- packets may arrive from any address, so the receiver updates the peer's direct address from
  the source of any packet that decrypts, in the way WireGuard handles roaming;
- switching between the relay and a direct path is purely a sending decision, made per packet
  in `send_datagram`, and games notice nothing because the keys never change.

The handshake always travels through the server because the control channel is reliable; a
handshake over UDP would need retransmission and duplicate handling for no gain.

The node in the initiator role rebuilds the session when nothing has been received from the
peer for 30 seconds, after 2^32 packets or after six hours. The responder replaces its
session whenever a valid handshake arrives.

### Timers

| Interval                     | Value      | Purpose                                             |
| ---------------------------- | ---------- | --------------------------------------------------- |
| control ping                 | 10 s       | keeps the session alive, measures nothing           |
| server considered lost       | 40 s       | runner starts reconnecting                          |
| UDP announce                 | 10 s       | refreshes the public endpoint after a NAT rebinding |
| keepalive per peer           | 10 s       | keeps NAT mappings and sessions fresh               |
| probe for a direct path      | 1 to 8 s   | backoff while no direct packet has arrived          |
| direct path considered alive | 25 s       | falls back to the relay afterwards                  |
| handshake retry              | 2 to 16 s  | geometric backoff                                   |
| handshake timeout            | 5 s        |                                                     |
| queued packets               | 1 s, max 64 | wait for a session being established                |
| reconnect backoff            | 1 to 30 s  | reset after a connection that lasted 30 s           |

## Server

The server is three kinds of tasks around one hub:

- **Hub.** Owns `rooms`, `sessions` and `udp_tokens`. Every mutation is a `Command` handled
  sequentially, so there are no locks and no ordering questions. It ends when the last
  handle is dropped.
- **Session.** One per TCP connection: performs the handshake, then merges decrypted client
  frames with messages from the hub. Pings are answered on the spot and never reach the hub.
- **Discovery.** One UDP socket; translates hellos into `UdpSeen` commands.

A session carries a generation number. A second connection of the same identity replaces the
first one, and the detached first one cannot remove its replacement because its generation no
longer matches.

Rooms are ephemeral: the first member creates a room and sets its password, the room closes
when the last member leaves. Addresses are the lowest free host address of the room subnet;
a returning member gets its previous address back while nobody else has taken it.

The relay only forwards between two members of the same room, and it drops rather than waits
when a client's outbound queue is full, so one slow client cannot stall the hub.

## Security model

- **Server.** Trusted for membership and addressing, untrusted for content. It sees who is in
  which room and relays ciphertexts; it holds no key that decrypts peer traffic.
- **Peers.** Authenticated by their static keys, which the server distributes. A node refuses
  a session handshake from any key other than the one the server announced for that peer.
- **Clients.** The server's key is pinned in the invitation. A server that does not hold that
  key cannot complete the handshake.
- **Packet hygiene.** Every decrypted packet must carry the source address of the peer it came
  from; anything else is dropped. Replayed sequence numbers are dropped inside a 128-packet
  window.
- **Room passwords.** Stored by the server as SHA-256 digests and compared in constant time.
  They keep strangers out of a named room; they are not a secret from the server.

## Design decisions

- **25.0.0.0/8 for virtual addresses**, configurable with `--network`. It is public address
  space that is not routed on the Internet, the choice Hamachi made, so it never collides with
  a home or office LAN the way `10.0.0.0/8` would.
- **Noise IK over TLS.** One pure-Rust library covers both channels, an identity is just a key
  pair that is pinned by value, and there is no certificate machinery to operate.
- **Explicit sequence numbers on the data plane** through Noise's stateless transport mode,
  because UDP reorders and paths change.
- **TCP relay first.** It works through every network, including those that block UDP, and it
  made the direct path an optimisation instead of a requirement.
- **A hub task instead of shared state**, because the server's logic is inherently sequential
  and locks would spread invariants over every caller.
- **Address reconfiguration over interface recreation** on reconnect, so a running game keeps
  its sockets when only the lease changes.

## Extension points

- `VirtualInterface` for another platform or a user-space network stack.
- `send_datagram` for another path, such as a UDP relay; sessions are unaffected.
- `RunConfig::interface` and `Event` for a launcher or GUI that owns the interface itself.
- The hub's `Command` enum for room features such as persistent rooms, roles or access lists.

## Known limitations

- IPv4 only; IPv6 packets are dropped at the interface.
- Multicast discovery is not routed into the virtual interface. Broadcasts are forwarded, and
  direct connections by virtual address always work.
- The relay shares the TCP control channel, so heavy relayed traffic can delay control
  messages and suffers from TCP head-of-line blocking.
- Symmetric NATs on both sides defeat the hole punch; such pairs stay on the relay.
