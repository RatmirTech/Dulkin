//! Settings shared by the commands: where identities live, logging, privileges.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};

/// Where a Unix user keeps per-user configuration, below the home directory.
#[cfg(unix)]
const USER_CONFIG: &str = if cfg!(target_os = "macos") {
    "Library/Application Support"
} else {
    ".config"
};

/// `$DULKIN_CONFIG_DIR` when set, else the configuration directory of the person at the
/// keyboard, even when the binary itself runs as root through `sudo`.
pub fn config_dir(override_dir: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(dir) = override_dir {
        return Ok(dir.to_path_buf());
    }
    if let Some(dir) = std::env::var_os("DULKIN_CONFIG_DIR") {
        return Ok(PathBuf::from(dir));
    }
    let base =
        config_base(invoking_user_home()).context("cannot locate the configuration directory")?;
    Ok(base.join("dulkin"))
}

/// Lets the person behind `sudo` keep using an identity that root had to create.
pub fn hand_over_to_invoking_user(path: &Path) {
    #[cfg(unix)]
    {
        let owner = |variable| std::env::var(variable).ok().and_then(|id| id.parse().ok());
        if let (Some(uid), Some(gid)) = (owner("SUDO_UID"), owner("SUDO_GID")) {
            let _ = std::os::unix::fs::chown(path, Some(uid), Some(gid));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(unix)]
fn invoking_user_home() -> Option<PathBuf> {
    use uzers::os::unix::UserExt;

    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let name = std::env::var("SUDO_USER").ok()?;
    let home = uzers::get_user_by_name(&name)?.home_dir().to_path_buf();
    (!home.as_os_str().is_empty()).then_some(home)
}

#[cfg(unix)]
fn config_base(home: Option<PathBuf>) -> Option<PathBuf> {
    home.map(|home| home.join(USER_CONFIG))
        .or_else(dirs::config_dir)
}

#[cfg(not(unix))]
fn config_base(_home: Option<PathBuf>) -> Option<PathBuf> {
    dirs::config_dir()
}

#[cfg(not(unix))]
fn invoking_user_home() -> Option<PathBuf> {
    None
}

/// Logs go to stderr; `RUST_LOG` overrides the verbosity flag.
pub fn init_logging(verbosity: u8) {
    let default = match verbosity {
        0 => "warn",
        1 => "info",
        _ => "debug",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

/// Bringing up a real interface needs elevated privileges on every platform.
pub fn require_privileges() -> anyhow::Result<()> {
    #[cfg(unix)]
    if !unsafe { libc::geteuid() == 0 } {
        bail!("creating a virtual interface requires root; rerun with sudo");
    }
    #[cfg(windows)]
    if !is_elevated::is_elevated() {
        bail!("creating a virtual interface requires an elevated prompt; rerun as Administrator");
    }
    #[cfg(not(any(unix, windows)))]
    {
        bail!("unsupported platform");
    }
    #[cfg(any(unix, windows))]
    {
        Ok(())
    }
}
