//! Command line surface.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{ArgAction, Args, Parser, Subcommand};
use dulkin_proto::DEFAULT_MTU;
use dulkin_proto::addr::NetworkAddr;
use dulkin_server::{DEFAULT_NETWORK, DEFAULT_NETWORK_PREFIX, ServerConfig};

use crate::commands;

#[derive(Parser)]
#[command(
    name = "dulkin",
    version,
    about = "Virtual LAN for playing together over the internet"
)]
pub struct Cli {
    /// Log more: once for info, twice for debug
    #[arg(short, long, global = true, action = ArgAction::Count)]
    pub verbose: u8,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Print the identity of this machine, creating it if needed
    Id(IdArgs),
    /// Run a rendezvous server
    Serve(ServeArgs),
    /// Join a room and bring up the virtual interface
    Join(JoinArgs),
}

#[derive(Args)]
pub struct IdArgs {
    /// Directory that holds identities
    #[arg(long)]
    pub config_dir: Option<PathBuf>,
}

#[derive(Args)]
pub struct ServeArgs {
    /// Address to listen on, for TCP and UDP alike
    #[arg(long, default_value_t = ServerConfig::default().listen)]
    pub listen: SocketAddr,
    /// Network the room subnets are cut from, as CIDR
    #[arg(long, default_value_t = default_network())]
    pub network: String,
    /// MTU suggested to clients
    #[arg(long, default_value_t = DEFAULT_MTU)]
    pub mtu: u16,
    /// Host to put into the printed invitation instead of the detected local address
    #[arg(long)]
    pub advertise: Option<String>,
    /// Directory that holds the server identity
    #[arg(long)]
    pub config_dir: Option<PathBuf>,
}

#[derive(Args)]
pub struct JoinArgs {
    /// Server to join, printed by `dulkin serve`: dulkin://host:port#server-key
    #[arg(long)]
    pub network: NetworkAddr,
    /// Room to create or join
    #[arg(long)]
    pub room: String,
    /// Name other players see
    #[arg(long, default_value_t = default_nick())]
    pub nick: String,
    /// Room password; the first member sets it
    #[arg(long)]
    pub password: Option<String>,
    /// Override the MTU suggested by the server
    #[arg(long)]
    pub mtu: Option<u16>,
    /// Local address for the UDP socket that carries direct paths
    #[arg(long, default_value = "0.0.0.0:0")]
    pub udp_bind: SocketAddr,
    /// Directory that holds the identity
    #[arg(long)]
    pub config_dir: Option<PathBuf>,
}

fn default_network() -> String {
    let prefix = DEFAULT_NETWORK_PREFIX;
    format!("{DEFAULT_NETWORK}/{prefix}")
}

fn default_nick() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "player".into())
}

impl Cli {
    pub async fn run(self) -> Result<()> {
        match self.command {
            Command::Id(args) => commands::id::run(args),
            Command::Serve(args) => commands::serve::run(args).await,
            Command::Join(args) => commands::join::run(args).await,
        }
    }
}
