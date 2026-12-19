//! Dulkin command line interface: `dulkin id`, `dulkin serve`, `dulkin join`.

mod cli;
mod commands;
mod config;

use clap::Parser;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = cli::Cli::parse();
    config::init_logging(cli.verbose);
    cli.run().await
}
