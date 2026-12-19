# Protocol

Dulkin uses two channels and one announcement. All integers are big-endian unless stated
otherwise. Structs and enums are encoded with [postcard](https://docs.rs/postcard) from the
serde types in `crates/dulkin-proto/src/control.rs`.

| Channel        | Transport       | Purpose                                       | Default port |
| -------------- | --------------- | --------------------------------------------- | ------------ |
| control        | TCP             | handshake, presence, relayed packets          | 7788         |
| data           | UDP             | peer-to-peer packets and endpoint announcement | 7788         |

The current version is `PROTOCOL_VERSION = 1`. Both sides state their version in the hello
messages and refuse a mismatch.

## Identities

A node is an X25519 key pair. The public key is 32 bytes.

- `NodeId` is the first 8 bytes of `SHA-256(public_key)`. It is a routing handle only.
- A server invitation is `dulkin://host:port#<public key, 64 hex characters>`.
- Handshakes are Noise `Noise_IK_25519_ChaChaPoly_SHA256`. The initiator pins the responder's
  static key; the responder learns the initiator's static key from the first message. The
  transcript is separated per channel by a prologue:

| Channel | Prologue             |
| ------- | -------------------- |
| control | `dulkin-control-v1`  |
| data    | `dulkin-data-v1`     |

## Control channel

### Framing

Every message on the TCP connection is a frame:

```
u32 length | body
```

`length` counts the bytes of `body` and must not exceed 16384. The first frame in each
direction is a handshake message, every later frame is a Noise transport message whose
plaintext is one control message.

### Handshake

```
client ── IK message 1, payload ClientHello ──► server
client ◄─ IK message 2, payload ServerHello ─── server
```

```
ClientHello { version: u8, nick: String, local_addrs: [SocketAddr] }
ServerHello { version: u8, node_id: NodeId, udp_port: u16 }
```

`local_addrs` lists the UDP endpoints of the client on its own networks; `node_id` in
`ServerHello` is the id derived from the server's public key, which lets the client verify
that it reached the server it pinned.

### Control messages

```
ClientMessage
  = Ping { nonce: u64 }
  | JoinRoom { name: String, password: Option<String> }
  | LeaveRoom
  | BindUdp { token: u64 }
  | Relay { target: NodeId, payload: [u8] }

ServerMessage
  = Pong { nonce: u64 }
  | Joined(RoomView)
  | Rejected(RejectReason)
  | MemberJoined(Member)
  | MemberLeft(NodeId)
  | MemberUpdated(Member)
  | Relay { source: NodeId, payload: [u8] }
```

```
Member   { node_id, nick, vip: Ipv4Addr, public_key: [u8; 32],
           udp_addr: Option<SocketAddr>, local_addrs: [SocketAddr] }
RoomView { name: String, prefix_len: u8, ip: Ipv4Addr, mtu: u16, members: [Member] }
```

| Message        | When                                                                    |
| -------------- | ----------------------------------------------------------------------- |
| `BindUdp`      | Sent once per connection before `JoinRoom`; binds `token` to it.        |
| `JoinRoom`     | Join or create a room. The first member sets the password.              |
| `Joined`       | Answer to `JoinRoom`. Sent only to the joiner.                          |
| `MemberJoined` | Broadcast to the other members when someone joins.                      |
| `MemberLeft`   | Broadcast when someone leaves, including after a disconnect.            |
| `MemberUpdated`| Broadcast when a member's public UDP endpoint becomes known or changes. |
| `Relay`        | Carries one data-plane packet to or from a peer.                        |

`RejectReason` is one of `VersionMismatch`, `InvalidNick`, `InvalidRoomName`,
`InvalidPassword`, `PasswordMismatch`, `RoomFull`, `TooManyRooms`.

Limits: nick up to 32 bytes without control characters, room name up to 64 bytes and trimmed,
password up to 128 bytes, 254 members per room.

## UDP announcement

The client sends, from the UDP socket it also uses for peer traffic:

```
0xD2 | u64 token
```

The server replies on the control channel by broadcasting a `MemberUpdated` message with the
source address of the datagram as the member's `udp_addr`. The datagram carries no secret; a
forged one only wastes a lookup, because the token has to be bound to a live connection.

## Data plane

One data packet per UDP datagram or `Relay` payload.

```
u8 magic = 0xD1 | u8 kind | kind-specific body
```

| kind | Name             | Body                                                   |
| ---- | ---------------- | ------------------------------------------------------ |
| 1    | HandshakeInit    | Noise IK message 1 (≤ 128 bytes), empty payload        |
| 2    | HandshakeResp    | Noise IK message 2 (≤ 128 bytes), empty payload        |
| 3    | Packet           | `NodeId source | u64 seq | ciphertext`                  |

For `Packet`, `source` names the sender and only selects the session to try; the AEAD tag
inside `ciphertext` authenticates the real sender. `ciphertext` is the Noise stateless
transport message for sequence number `seq`: an IP packet with a 16-byte tag, or an empty
keepalive.

- The nonce of a packet is its `seq`; keys are directional, so both sides count from zero.
- Receivers accept a `seq` once inside a 128-packet sliding window.
- A new session starts a new window. Sessions are rebuilt by the node with the lower
  `NodeId` after 30 seconds of silence, after 2^32 packets or after six hours.
- Handshakes travel only through the relay. Packets travel over any path: the relay while no
  direct path is known, UDP directly afterwards, and back to the relay after 25 seconds
  without a direct packet.
- The packet inside must carry the sender's `vip` as its IPv4 source; anything else is
  dropped. Broadcast and multicast destinations are copied to every peer.

Sizes: the interface MTU is 1280 by default (576 to 1400 allowed), so the largest data
packet is 18 + 1400 + 16 = 1434 bytes.

## Addressing

The server network defaults to `25.0.0.0/8`. It is cut into `/24` subnets; the first subnet
is kept back. A room receives the lowest free subnet when it is created and releases it when
the last member leaves. Inside a room, addresses are handed out lowest free first, skipping
the network and broadcast addresses. A member that returns within five minutes gets its
previous address back if it is still free.
