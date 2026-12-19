//! Virtual network interface backends: one trait, one implementation per platform and an
//! in-memory implementation for tests and embedding.

mod interface;
pub mod memory;

#[cfg(unix)]
mod command;
#[cfg(target_os = "macos")]
mod darwin;
#[cfg(unix)]
mod fd;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

use std::io;

pub use interface::{InterfaceConfig, VirtualInterface};
pub use memory::{MemoryHandle, MemoryInterface};

/// Brings up the platform interface and configures it.
///
/// Creating and configuring real interfaces needs root on macOS and Linux and an elevated
/// prompt on Windows.
pub async fn open(config: &InterfaceConfig) -> io::Result<Box<dyn VirtualInterface>> {
    config.validate()?;
    #[cfg(target_os = "macos")]
    {
        darwin::open(config).await
    }
    #[cfg(target_os = "linux")]
    {
        linux::open(config).await
    }
    #[cfg(windows)]
    {
        windows::open(config).await
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = config;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no virtual interface backend on this platform",
        ))
    }
}
