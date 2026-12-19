//! Node identity and server address types.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Length of an X25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;
pub type PublicKey = [u8; PUBLIC_KEY_LEN];

const SCHEME: &str = "dulkin://";

/// Compact handle of a node's public key: the first 8 bytes of its SHA-256 digest.
///
/// It orders bytewise, which the client uses to assign handshake roles without negotiation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeId([u8; 8]);

impl NodeId {
    pub fn of(public_key: &PublicKey) -> Self {
        let digest = Sha256::digest(public_key);
        Self(
            digest[..8]
                .try_into()
                .expect("sha256 yields at least 8 bytes"),
        )
    }

    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }
}

impl From<[u8; 8]> for NodeId {
    fn from(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({self})")
    }
}

/// Address of a rendezvous server: where to connect and which key to expect.
#[derive(Clone, PartialEq, Eq)]
pub struct NetworkAddr {
    pub host: String,
    pub port: u16,
    pub key: PublicKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddrParseError {
    #[error("expected 16 hex characters")]
    BadNodeId,
    #[error("expected dulkin://host:port#<64 hex characters of the server key>")]
    BadNetworkAddr,
}

impl FromStr for NodeId {
    type Err = AddrParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(text).map_err(|_| AddrParseError::BadNodeId)?;
        let bytes: [u8; 8] = bytes.try_into().map_err(|_| AddrParseError::BadNodeId)?;
        Ok(Self(bytes))
    }
}

impl FromStr for NetworkAddr {
    type Err = AddrParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let text = text.strip_prefix(SCHEME).unwrap_or(text);
        let (endpoint, key) = text.split_once('#').ok_or(AddrParseError::BadNetworkAddr)?;
        let key = hex::decode(key).map_err(|_| AddrParseError::BadNetworkAddr)?;
        let key: PublicKey = key.try_into().map_err(|_| AddrParseError::BadNetworkAddr)?;
        let (host, port) = endpoint
            .rsplit_once(':')
            .ok_or(AddrParseError::BadNetworkAddr)?;
        if host.is_empty() {
            return Err(AddrParseError::BadNetworkAddr);
        }
        let port = port.parse().map_err(|_| AddrParseError::BadNetworkAddr)?;
        Ok(Self {
            host: host.to_string(),
            port,
            key,
        })
    }
}

impl fmt::Display for NetworkAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{SCHEME}{}:{}#{}",
            self.host,
            self.port,
            hex::encode(self.key)
        )
    }
}

impl fmt::Debug for NetworkAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NetworkAddr({self})")
    }
}

/// Short human-readable form of a public key, for logs and invitations.
pub fn fingerprint(key: &PublicKey) -> String {
    hex::encode(&key[..4])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_id_is_a_stable_digest() {
        let id = NodeId::of(&[7u8; 32]);
        assert_eq!(id, NodeId::of(&[7u8; 32]));
        assert_ne!(id, NodeId::of(&[8u8; 32]));
        assert_eq!(id.to_string().len(), 16);
        assert_eq!(id.to_string().parse::<NodeId>().unwrap(), id);
        assert!("zz".parse::<NodeId>().is_err());
        assert!("0102".parse::<NodeId>().is_err());
    }

    #[test]
    fn network_addr_roundtrips() {
        let key = [0xabu8; 32];
        let addr = NetworkAddr {
            host: "vpn.example.org".into(),
            port: 7788,
            key,
        };
        let text = addr.to_string();
        assert_eq!(
            text,
            format!("dulkin://vpn.example.org:7788#{}", hex::encode(key))
        );
        assert_eq!(text.parse::<NetworkAddr>().unwrap(), addr);
        assert!(
            text.trim_start_matches("dulkin://")
                .parse::<NetworkAddr>()
                .is_ok()
        );
        assert!("vpn.example.org:7788".parse::<NetworkAddr>().is_err());
        assert!(
            "dulkin://vpn.example.org:7788#abcd"
                .parse::<NetworkAddr>()
                .is_err()
        );
        assert!(
            format!("[::1]:7788#{}", hex::encode(key))
                .parse::<NetworkAddr>()
                .is_ok()
        );
    }
}
