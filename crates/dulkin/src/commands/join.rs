use std::sync::Arc;

use anyhow::Result;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::cli::JoinArgs;
use crate::config;
use dulkin_client::{Event, PathKind, RunConfig};

pub async fn run(args: JoinArgs) -> Result<()> {
    config::require_privileges()?;
    let dir = config::config_dir(args.config_dir.as_deref())?;
    let path = dir.join("identity.key");
    let identity = Arc::new(dulkin_crypto::Identity::load_or_create(&path)?);
    config::hand_over_to_invoking_user(&path);
    let mut run = RunConfig::new(identity, args.network, args.room, args.nick);
    run.password = args.password;
    run.mtu = args.mtu;
    run.udp_bind = args.udp_bind;
    println!("Node ID: {}", run.identity.node_id());

    let shutdown = CancellationToken::new();
    let (events, incoming) = mpsc::channel(64);
    let mut client = tokio::spawn(dulkin_client::run(run, events, shutdown.clone()));
    let printer = tokio::spawn(report(incoming));
    tokio::select! {
        result = &mut client => {
            printer.abort();
            result??;
        }
        _ = tokio::signal::ctrl_c() => {
            shutdown.cancel();
            let _ = client.await;
            printer.abort();
        }
    }
    Ok(())
}

async fn report(mut incoming: mpsc::Receiver<Event>) {
    while let Some(event) = incoming.recv().await {
        match event {
            Event::Connected(server) => println!("Connected to {server}."),
            Event::Joined {
                room,
                ip,
                prefix_len,
                mtu,
                interface,
                members,
            } => {
                println!("Room \"{room}\": you are {ip}/{prefix_len} on {interface}, mtu {mtu}.");
                for member in members {
                    println!("  {:<15} {}", member.vip, member.nick);
                }
            }
            Event::PeerJoined(member) => println!("+ {} {} joined", member.vip, member.nick),
            Event::PeerReady(peer) => println!("= {peer}: secure session ready"),
            Event::PeerLeft(peer) => println!("- {peer} left"),
            Event::Path { peer, path, addr } => match (path, addr) {
                (PathKind::Direct, Some(addr)) => println!("~ {peer}: direct path {addr}"),
                _ => println!("~ {peer}: through the server"),
            },
            Event::Disconnected(reason) => println!("Connection lost: {reason}."),
            Event::Reconnecting { delay } => {
                println!("Retrying in {} seconds.", delay.as_secs().max(1))
            }
        }
    }
}
