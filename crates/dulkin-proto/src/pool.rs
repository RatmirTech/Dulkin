//! Allocation of virtual addresses: one subnet per room, one address per member.
//!
//! The server network (by default `25.0.0.0/8`) is cut into `/24` room subnets. The network and
//! broadcast addresses of every subnet stay unassigned.

use std::net::Ipv4Addr;

use crate::ip::prefix_mask;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PoolError {
    #[error("prefix length {0} is out of range")]
    BadPrefix(u8),
    #[error("subnets of /{0} do not fit into a /{1} network")]
    SubnetsTooSmall(u8, u8),
    #[error("invalid CIDR `{0}`")]
    BadCidr(String),
}

/// Host addresses of one subnet.
#[derive(Debug, Clone)]
pub struct AddressPool {
    network: u32,
    prefix_len: u8,
    used: Vec<bool>,
}

impl AddressPool {
    pub fn new(subnet: Ipv4Addr, prefix_len: u8) -> Result<Self, PoolError> {
        if !(1..=30).contains(&prefix_len) {
            return Err(PoolError::BadPrefix(prefix_len));
        }
        Ok(Self {
            network: u32::from(subnet) & prefix_mask(prefix_len),
            prefix_len,
            used: vec![false; 1 << (32 - prefix_len as u32)],
        })
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }

    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        u32::from(addr) & prefix_mask(self.prefix_len) == self.network
    }

    /// Lowest free host address.
    pub fn allocate(&mut self) -> Option<Ipv4Addr> {
        let last = self.used.len().checked_sub(2)?;
        let host = (1..=last).find(|&host| !self.used[host])?;
        self.used[host] = true;
        Some(self.address_at(host))
    }

    /// Claims a specific free address, for handing a returning member its previous address.
    pub fn reserve(&mut self, addr: Ipv4Addr) -> bool {
        let Some(host) = self.host_index(addr) else {
            return false;
        };
        if self.used[host] {
            return false;
        }
        self.used[host] = true;
        true
    }

    pub fn release(&mut self, addr: Ipv4Addr) {
        if let Some(host) = self.host_index(addr) {
            self.used[host] = false;
        }
    }

    /// Index of a usable host address; `None` for the network, broadcast or foreign addresses.
    fn host_index(&self, addr: Ipv4Addr) -> Option<usize> {
        if !self.contains(addr) {
            return None;
        }
        let host = (u32::from(addr) & !prefix_mask(self.prefix_len)) as usize;
        (host != 0 && host != self.used.len() - 1).then_some(host)
    }

    fn address_at(&self, host: usize) -> Ipv4Addr {
        Ipv4Addr::from(self.network | host as u32)
    }
}

/// Room subnets cut out of the server network.
#[derive(Debug, Clone)]
pub struct SubnetPool {
    base: u32,
    network_prefix_len: u8,
    subnet_prefix_len: u8,
    used: Vec<bool>,
}

impl SubnetPool {
    pub fn new(
        network: Ipv4Addr,
        prefix_len: u8,
        subnet_prefix_len: u8,
    ) -> Result<Self, PoolError> {
        let spread = subnet_prefix_len.checked_sub(prefix_len);
        if !matches!(spread, Some(1..=16)) {
            return Err(PoolError::SubnetsTooSmall(subnet_prefix_len, prefix_len));
        }
        Ok(Self {
            base: u32::from(network) & prefix_mask(prefix_len),
            network_prefix_len: prefix_len,
            subnet_prefix_len,
            used: vec![false; 1 << spread.expect("checked above")],
        })
    }

    /// Lowest free subnet; the very first one is kept back as a configuration marker.
    pub fn allocate(&mut self) -> Option<(Ipv4Addr, u8)> {
        let index = (1..self.used.len()).find(|&index| !self.used[index])?;
        self.used[index] = true;
        Some((Ipv4Addr::from(self.base_of(index)), self.subnet_prefix_len))
    }

    /// Accepts any address inside the subnet.
    pub fn release(&mut self, subnet: Ipv4Addr) {
        let shift = 32 - self.subnet_prefix_len as u32;
        let inside = u32::from(subnet) & prefix_mask(self.network_prefix_len) == self.base;
        let index = (u32::from(subnet).wrapping_sub(self.base) >> shift) as usize;
        if inside && index < self.used.len() {
            self.used[index] = false;
        }
    }

    fn base_of(&self, index: usize) -> u32 {
        self.base | (index as u32) << (32 - self.subnet_prefix_len as u32)
    }
}

pub fn parse_cidr(text: &str) -> Result<(Ipv4Addr, u8), PoolError> {
    let invalid = || PoolError::BadCidr(text.into());
    let (addr, prefix) = text.trim().split_once('/').ok_or_else(invalid)?;
    let addr: Ipv4Addr = addr.parse().map_err(|_| invalid())?;
    let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
    if prefix > 32 {
        return Err(invalid());
    }
    Ok((addr, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_handled_out_lowest_first_and_reused() {
        let mut pool = AddressPool::new(Ipv4Addr::new(25, 1, 2, 0), 24).unwrap();
        assert_eq!(pool.prefix_len(), 24);
        let a = pool.allocate().unwrap();
        let b = pool.allocate().unwrap();
        assert_eq!(
            (a, b),
            (Ipv4Addr::new(25, 1, 2, 1), Ipv4Addr::new(25, 1, 2, 2))
        );
        pool.release(a);
        assert_eq!(pool.allocate().unwrap(), a);
        assert!(!pool.reserve(a));
        assert!(!pool.reserve(Ipv4Addr::new(25, 1, 2, 0)));
        assert!(!pool.reserve(Ipv4Addr::new(25, 1, 2, 255)));
        assert!(!pool.reserve(Ipv4Addr::new(25, 9, 9, 5)));
        assert!(pool.reserve(Ipv4Addr::new(25, 1, 2, 200)));
        assert_eq!(pool.allocate().unwrap(), Ipv4Addr::new(25, 1, 2, 3));
        pool.release(Ipv4Addr::new(25, 1, 9, 9));
    }

    #[test]
    fn a_full_pool_reports_exhaustion() {
        let mut pool = AddressPool::new(Ipv4Addr::new(10, 0, 0, 0), 30).unwrap();
        assert_eq!(pool.allocate().unwrap(), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(pool.allocate().unwrap(), Ipv4Addr::new(10, 0, 0, 2));
        assert!(pool.allocate().is_none());
        assert!(AddressPool::new(Ipv4Addr::new(10, 0, 0, 0), 31).is_err());
        assert!(AddressPool::new(Ipv4Addr::new(10, 0, 0, 0), 0).is_err());
    }

    #[test]
    fn subnets_are_distinct_and_returned() {
        let mut pool = SubnetPool::new(Ipv4Addr::new(25, 0, 0, 0), 8, 24).unwrap();
        let (first, prefix) = pool.allocate().unwrap();
        let second = pool.allocate().unwrap().0;
        assert_eq!((first, prefix), (Ipv4Addr::new(25, 0, 1, 0), 24));
        assert_eq!(second, Ipv4Addr::new(25, 0, 2, 0));
        pool.release(first);
        assert_eq!(pool.allocate().unwrap().0, first);
        assert_eq!(pool.allocate().unwrap().0, Ipv4Addr::new(25, 0, 3, 0));
        pool.release(Ipv4Addr::new(25, 0, 2, 77));
        assert_eq!(pool.allocate().unwrap().0, second);
        pool.release(Ipv4Addr::new(26, 0, 1, 0));
        assert!(SubnetPool::new(Ipv4Addr::new(25, 0, 0, 0), 24, 24).is_err());
        assert!(SubnetPool::new(Ipv4Addr::new(25, 0, 0, 0), 0, 24).is_err());
    }

    #[test]
    fn cidr_parsing_validates_input() {
        assert_eq!(
            parse_cidr("25.0.0.0/8").unwrap(),
            (Ipv4Addr::new(25, 0, 0, 0), 8)
        );
        assert_eq!(
            parse_cidr(" 10.1.2.3/16 ").unwrap(),
            (Ipv4Addr::new(10, 1, 2, 3), 16)
        );
        assert!(parse_cidr("25.0.0.0").is_err());
        assert!(parse_cidr("25.0.0.0/33").is_err());
        assert!(parse_cidr("cake/8").is_err());
    }
}
