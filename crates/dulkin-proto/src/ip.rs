//! Minimal IPv4 inspection: just enough to route packets between peers.

use std::net::Ipv4Addr;

pub struct Ipv4Header {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub total_len: usize,
}

/// Returns `None` for anything that is not a complete IPv4 packet.
///
/// Bytes past `total_len` are tolerated and callers are expected to ignore them.
pub fn parse(buf: &[u8]) -> Option<Ipv4Header> {
    let header = buf.get(..20)?;
    if header[0] >> 4 != 4 {
        return None;
    }
    let ihl = (header[0] & 0x0f) as usize * 4;
    let total_len = u16::from_be_bytes([header[2], header[3]]) as usize;
    if ihl < 20 || total_len < ihl || total_len > buf.len() {
        return None;
    }
    Some(Ipv4Header {
        src: Ipv4Addr::new(header[12], header[13], header[14], header[15]),
        dst: Ipv4Addr::new(header[16], header[17], header[18], header[19]),
        total_len,
    })
}

pub fn is_limited_broadcast(dst: Ipv4Addr) -> bool {
    dst.is_broadcast()
}

pub fn is_multicast(dst: Ipv4Addr) -> bool {
    dst.is_multicast()
}

pub fn prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len as u32)
    }
}

pub fn network(addr: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(addr) & prefix_mask(prefix_len))
}

pub fn is_directed_broadcast(dst: Ipv4Addr, own: Ipv4Addr, prefix_len: u8) -> bool {
    let mask = prefix_mask(prefix_len);
    let (dst, own) = (u32::from(dst), u32::from(own));
    dst & mask == own & mask && dst & !mask == !mask
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(src: [u8; 4], dst: [u8; 4], total_len: u16) -> Vec<u8> {
        let mut buf = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
        buf[2..4].copy_from_slice(&total_len.to_be_bytes());
        buf.extend_from_slice(&src);
        buf.extend_from_slice(&dst);
        buf.extend_from_slice(&[0; 8]);
        buf
    }

    #[test]
    fn header_fields_are_extracted() {
        let buf = packet([10, 0, 0, 1], [10, 0, 0, 255], 28);
        let header = parse(&buf).unwrap();
        assert_eq!(header.src, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(header.dst, Ipv4Addr::new(10, 0, 0, 255));
        assert_eq!(header.total_len, 28);
        assert!(parse(&buf[..19]).is_none());
        assert!(parse(&buf[..27]).is_none());
        let mut padded = buf.clone();
        padded.extend_from_slice(&[0; 4]);
        assert_eq!(parse(&padded).unwrap().total_len, 28);
    }

    #[test]
    fn only_ipv4_is_accepted() {
        assert!(
            parse(&[
                0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_none()
        );
        let mut bad_ihl = packet([1, 2, 3, 4], [5, 6, 7, 8], 20);
        bad_ihl[0] = 0x41;
        assert!(parse(&bad_ihl).is_none());
    }

    #[test]
    fn broadcast_addresses_are_recognised() {
        assert!(is_limited_broadcast(Ipv4Addr::BROADCAST));
        assert!(is_multicast(Ipv4Addr::new(224, 0, 2, 60)));
        assert!(is_multicast(Ipv4Addr::new(239, 255, 255, 250)));
        assert!(!is_multicast(Ipv4Addr::new(223, 255, 255, 250)));
        let own = Ipv4Addr::new(25, 3, 4, 7);
        assert!(is_directed_broadcast(Ipv4Addr::new(25, 3, 4, 255), own, 24));
        assert!(!is_directed_broadcast(
            Ipv4Addr::new(25, 3, 5, 255),
            own,
            24
        ));
        assert!(!is_directed_broadcast(Ipv4Addr::new(25, 3, 4, 8), own, 24));
    }

    #[test]
    fn masks_and_networks_match_cidr_semantics() {
        assert_eq!(prefix_mask(0), 0);
        assert_eq!(prefix_mask(8), 0xff00_0000);
        assert_eq!(prefix_mask(24), 0xffff_ff00);
        assert_eq!(prefix_mask(32), u32::MAX);
        assert_eq!(
            network(Ipv4Addr::new(25, 3, 4, 7), 24),
            Ipv4Addr::new(25, 3, 4, 0)
        );
    }
}
