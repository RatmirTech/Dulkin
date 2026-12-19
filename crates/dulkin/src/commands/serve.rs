use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::Result;
use dulkin_proto::addr::NetworkAddr;
use dulkin_server::{Server, ServerConfig};

use crate::cli::ServeArgs;
use crate::config;

pub async fn run(args: ServeArgs) -> Result<()> {
    let dir = config::config_dir(args.config_dir.as_deref())?;
    let identity = Arc::new(dulkin_crypto::Identity::load_or_create(
        &dir.join("server.key"),
    )?);
    let (network, network_prefix) = dulkin_proto::pool::parse_cidr(&args.network)?;
    let server = Server::start(
        Arc::clone(&identity),
        ServerConfig {
            listen: args.listen,
            network,
            network_prefix,
            mtu: args.mtu,
        },
    )
    .await?;
    let (tcp, udp) = (server.tcp_addr(), server.udp_addr());
    let host = args.advertise.unwrap_or_else(|| {
        local_address()
            .map(|addr| addr.ip().to_string())
            .unwrap_or_else(|_| "<your-public-ip>".into())
    });
    let invitation = NetworkAddr {
        host,
        port: tcp.port(),
        key: *identity.public_key(),
    };
    println!("Node ID:    {}", identity.node_id());
    println!("Listening:  {tcp} (TCP) and {udp} (UDP)");
    println!("Invitation: {invitation}");
    println!("Hand the invitation to the players. Ctrl-C stops the server.");

    let stop = server.cancellation_token();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        stop.cancel();
    });
    server.run().await?;
    Ok(())
}

/// The address this host would use to reach the Internet; not necessarily a public one.
fn local_address() -> std::io::Result<SocketAddr> {
    let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    probe.connect((Ipv4Addr::new(1, 1, 1, 1), 53))?;
    probe.local_addr()
}
