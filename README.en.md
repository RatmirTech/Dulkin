# Dulkin

**English** | [Русский](README.md)

**Dulkin** (Дулкын, "wave" in Tatar) is a virtual LAN over the internet: a cross-platform
(Windows, macOS, Linux) successor to Hamachi and Radmin VPN, written in Rust. Two people in
different cities join one room, receive addresses in a shared subnet and play Minecraft and
other games "over the LAN" as if they sat behind the same router.

This repository holds the core: its own protocol, a server and a command line client. A
launcher with a graphical interface is built on the same libraries.

## How it works

- **A rendezvous server** keeps the rooms, hands out virtual addresses (by default from
  `25.0.0.0/8`, one `/24` subnet per room) and tells the players each other's addresses and
  keys.
- **Players** exchange IP packets directly over UDP, punching through NAT. When a direct
  connection is impossible the traffic goes through the server, still encrypted end to end.
- **Encryption** is Noise IK (X25519, ChaCha20-Poly1305) for the channel to the server and
  for every pair of players. A player's identity is their key.

Details: [architecture](docs/architecture.md), [protocol specification](docs/protocol.md).

## Status

The protocol, the server, the client, reconnection and the direct path with fallback to the
relay work and are covered by tests. Limitations of the current version:

- IPv4 only;
- creating the virtual interface needs administrator rights (`sudo` or "Run as
  administrator");
- game discovery through multicast does not work: connect by address instead (see
  [Minecraft](#minecraft));
- the interface backends for macOS, Linux and Windows compile on all three systems but have
  not yet been exercised on real machines: the automatic tests run over an in-memory interface
  and need no privileges.

## Building

A stable Rust toolchain (edition 2024) is all that is needed: no C compiler, no NASM.

```sh
git clone <repository url> Dulkin
cd Dulkin
cargo build --release
```

The binary is `target/release/dulkin`.

## Quick start

### Does this need a server and a domain

No domain: an IP address is enough for an invitation, and `vpn.example.com` in the examples
is only an example. A server that both players can reach is needed, though. For two home
computers the options are:

- **A public IP address of one of the players.** If the ISP provides one, that player runs
  `dulkin serve` at home, forwards port 7788 (TCP and UDP) on the router and hands the other
  player an invitation with their own address.
- **A cheap VPS**, a few dollars a month, no domain needed.
- **A shared server run by the project**, the way Hamachi works: its address is built into
  the client and players only type `dulkin join --room minecraft`. This does not exist yet.

### 1. The server

On a machine with a public address (a VPS or a home server with a forwarded port):

```sh
dulkin serve --advertise vpn.example.com
```

```
Node ID:    fad48665bcb18389
Listening:  0.0.0.0:7788 (TCP) and 0.0.0.0:7788 (UDP)
Invitation: dulkin://vpn.example.com:7788#e996e76d7db218e0a412501be055a8b0b9959fb...
```

`Invitation` is the address of the network: host, port and the server's key. Hand it to the
players. Without `--advertise` the machine's local address is used instead.

Open port **7788, TCP and UDP**, in the firewall.

### 2. Players

macOS and Linux:

```sh
sudo dulkin join --network "dulkin://vpn.example.com:7788#e996...865b" --room minecraft --nick Steve
```

Windows, in a terminal running as administrator. Put `wintun.dll` from the archive at
[wintun.net](https://www.wintun.net/) next to `dulkin.exe`:

```powershell
dulkin join --network "dulkin://vpn.example.com:7788#e996...865b" --room minecraft --nick Steve
```

The player identity (the file `identity.key`) is created on first use. Under `sudo` it is
looked up in the home directory of the person who ran `sudo`.

```
Node ID: 1a2b3c4d5e6f7a8b
Connected to 203.0.113.7:7788.
Room "minecraft": you are 25.0.1.2/24 on utun7, mtu 1280.
  25.0.1.1        Alex
+ 25.0.1.3 Vera joined
= 1a2b3c4d5e6f7a8b: secure session ready
~ 1a2b3c4d5e6f7a8b: direct path 198.51.100.9:51422
```

`direct path` means the traffic flows straight between the players. `through the server`
means it is relayed: slower, but it works through any NAT.

The first member to enter sets the room password with `--password secret`; the others must
give the same one.

### Minecraft

1. The host opens the world: **Open to LAN**. The chat shows the port, for example
   `Local game hosted on port 54321`.
2. Everyone else picks **Multiplayer → Direct Connect** and enters the host's address from
   the room listing: `25.0.1.1:54321`.

The world does not show up in the server list: Minecraft discovers hosts through multicast,
and multicast is not routed into the virtual network. Other games with direct connection by
IP work the same way.

## Commands

| Command        | Purpose                                                        |
| -------------- | -------------------------------------------------------------- |
| `dulkin id`    | Print the identity of this machine, creating it if needed.     |
| `dulkin serve` | Run a server.                                                  |
| `dulkin join`  | Join a room and bring up the virtual interface.                |

Options of `dulkin serve`:

| Option         | Default          | Meaning                                        |
| -------------- | ---------------- | ---------------------------------------------- |
| `--listen`     | `0.0.0.0:7788`   | Address for TCP and UDP.                       |
| `--network`    | `25.0.0.0/8`     | Network the room subnets are cut from.         |
| `--mtu`        | `1280`           | MTU the server suggests to clients.            |
| `--advertise`  | local address    | Host to put into the invitation.               |
| `--config-dir` | see below        | Directory holding the server key `server.key`. |

Options of `dulkin join`:

| Option         | Default          | Meaning                                        |
| -------------- | ---------------- | ---------------------------------------------- |
| `--network`    | required         | Invitation `dulkin://host:port#key`.           |
| `--room`       | required         | Room name.                                     |
| `--nick`       | user name        | Name the others see.                           |
| `--password`   | none             | Room password.                                 |
| `--mtu`        | server's choice  | Override the MTU.                              |
| `--udp-bind`   | `0.0.0.0:0`      | Local address of the UDP socket for direct paths. |
| `--config-dir` | see below        | Directory holding the identity `identity.key`. |

The common option `-v` raises log verbosity on stderr; `RUST_LOG` overrides it.

## Where files live

| System | Directory                              |
| ------ | -------------------------------------- |
| macOS  | `~/Library/Application Support/dulkin` |
| Linux  | `~/.config/dulkin`                     |
| Windows| `%APPDATA%\dulkin`                     |

The directory is set with `--config-dir` or the `DULKIN_CONFIG_DIR` environment variable.
`identity.key` is 32 bytes with mode `0600`, the identity of the machine: do not lose it and
do not publish it.

## Troubleshooting

| Symptom                                        | Cause and fix                                                                         |
| ---------------------------------------------- | ------------------------------------------------------------------------------------- |
| `creating a virtual interface requires root`   | Run `join` with `sudo` or as administrator.                                            |
| `rejected by the server: wrong password`       | The password was already set by the first member.                                      |
| `rejected by the server: the room is full`     | The room has 254 members.                                                              |
| Always `through the server`                    | Both sides sit behind a symmetric NAT or CGNAT. Try `--udp-bind 0.0.0.0:7789` and forward that UDP port on the router. |
| The game does not connect although the session is ready | Check the address and port: the host sees them after Open to LAN.             |
| Addresses clash with another VPN               | Run the server on another network, for example `--network 28.0.0.0/8`.                |
| Lag only through the relay                     | The relay rides TCP; the direct path appears as soon as the NATs allow it.             |

## Security

- The client pins the server key from the invitation: an impostor server cannot complete the
  handshake.
- Players are verified by the keys the server announced; a packet from a foreign key is
  dropped.
- A packet with a spoofed source address is dropped; replays are blocked by a sliding window.
- The server sees who is in which room and relays ciphertext, but holds no key to it.
- Room passwords are stored by the server as hashes; they are not a secret from the server.
  For a private group, run your own server.

## Development

```sh
cargo test --workspace
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
```

The end-to-end tests in `crates/dulkin-client/tests/lan.rs` start a real server and real
clients on loopback with in-memory interfaces, so no root is needed.

```
crates/
  dulkin-proto    wire format: frames, messages, packets, address pools
  dulkin-crypto   identity and Noise channels
  dulkin-tun      interface: utun (macOS), TUN (Linux), WinTun (Windows), memory for tests
  dulkin-server   server: rooms, address leases, presence, relay
  dulkin-client   client: packet switch, NAT traversal, reconnection
  dulkin          command line
docs/
  architecture.md how it fits together and why
  protocol.md     protocol specification
```

## Roadmap

- A UDP relay separate from the control channel.
- Multicast routes so that game discovery works on its own.
- A helper service so that the client does not need administrator rights.
- A launcher with an interface on Windows, macOS and Linux.
- IPv6, persistent rooms and access lists.
