use std::sync::Arc;

use anyhow::Result;

use crate::cli::IdArgs;
use crate::config;

pub fn run(args: IdArgs) -> Result<()> {
    let dir = config::config_dir(args.config_dir.as_deref())?;
    let path = dir.join("identity.key");
    let identity = Arc::new(dulkin_crypto::Identity::load_or_create(&path)?);
    config::hand_over_to_invoking_user(&path);
    println!("Identity file: {}", path.display());
    println!("Node ID:       {}", identity.node_id());
    println!("Public key:    {}", hex::encode(identity.public_key()));
    Ok(())
}
