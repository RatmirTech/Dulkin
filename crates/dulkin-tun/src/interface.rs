//! The contract every backend fulfils.

use std::io;
use std::net::Ipv4Addr;

use async_trait::async_trait;
use dulkin_proto::{MAX_MTU, MIN_MTU};

/// Address and size of the interface being brought up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub mtu: u16,
}

impl InterfaceConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.address.is_unspecified()
            || self.address.is_multicast()
            || self.address.is_broadcast()
            || !(1..=30).contains(&self.prefix_len)
            || !(MIN_MTU..=MAX_MTU).contains(&self.mtu)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid interface configuration {self:?}"),
            ));
        }
        Ok(())
    }
}

/// An IP-level interface.
///
/// Packages read from it were sent by the local host; packets written to it are delivered to
/// the local host. A backend may be used from several tasks at once.
#[async_trait]
pub trait VirtualInterface: Send + Sync {
    /// Name the operating system uses for the interface.
    fn name(&self) -> &str;

    /// Reads one IP packet into `buf`, waiting until one arrives.
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize>;

    /// Delivers one IP packet to the local host.
    async fn send(&self, packet: &[u8]) -> io::Result<()>;

    /// Moves the interface to a new address, used when a reconnect brings a different lease.
    async fn set_address(&self, address: Ipv4Addr, prefix_len: u8) -> io::Result<()>;
}
