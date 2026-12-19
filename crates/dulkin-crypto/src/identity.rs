//! Long-term identity of a node: one X25519 key pair that is both its address and its credential.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use dulkin_proto::addr::{NodeId, PUBLIC_KEY_LEN, PublicKey};
use x25519_dalek::{PublicKey as DalekPublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub struct Identity {
    secret: Secret,
    public: PublicKey,
    node_id: NodeId,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct Secret([u8; PUBLIC_KEY_LEN]);

impl Identity {
    pub fn generate() -> Self {
        Self::from_secret(rand::random())
    }

    pub fn from_secret(secret: [u8; PUBLIC_KEY_LEN]) -> Self {
        let public = DalekPublicKey::from(&StaticSecret::from(secret)).to_bytes();
        let node_id = NodeId::of(&public);
        Self {
            secret: Secret(secret),
            public,
            node_id,
        }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub(crate) fn secret(&self) -> &[u8] {
        &self.secret.0
    }

    /// Loads the key pair stored at `path`, creating it on first use.
    pub fn load_or_create(path: &Path) -> io::Result<Self> {
        if path.exists() {
            let bytes = fs::read(path)?;
            let secret: [u8; PUBLIC_KEY_LEN] = bytes.as_slice().try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{} must hold exactly {PUBLIC_KEY_LEN} bytes",
                        path.display()
                    ),
                )
            })?;
            return Ok(Self::from_secret(secret));
        }
        let identity = Self::generate();
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)?.write_all(&identity.secret.0)?;
        Ok(identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_derived_from_the_secret() {
        let a = Identity::from_secret([1u8; 32]);
        let b = Identity::from_secret([1u8; 32]);
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.node_id(), b.node_id());
        assert_eq!(a.node_id(), NodeId::of(a.public_key()));
        assert_ne!(a.node_id(), Identity::from_secret([2u8; 32]).node_id());
        assert_ne!(a.node_id(), Identity::generate().node_id());
    }

    #[test]
    fn identity_is_persisted_once() {
        let dir = std::env::temp_dir().join(format!("dulkin-identity-{}", std::process::id()));
        let path = dir.join("nested").join("identity.key");
        let _ = std::fs::remove_dir_all(&dir);
        let created = Identity::load_or_create(&path).unwrap();
        let loaded = Identity::load_or_create(&path).unwrap();
        assert_eq!(created.node_id(), loaded.node_id());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::write(&path, [0u8; 5]).unwrap();
        assert!(Identity::load_or_create(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
