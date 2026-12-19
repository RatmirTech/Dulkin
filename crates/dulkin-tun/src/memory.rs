//! In-memory interface for tests and for embedding the client behind a custom packet source.

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::sync::Mutex;

use async_trait::async_trait;
use tokio::sync::mpsc;

use crate::interface::VirtualInterface;

struct State {
    from_host: Mutex<mpsc::Receiver<Vec<u8>>>,
}

/// Interface side seen by the engine.
pub struct MemoryInterface {
    state: Arc<State>,
    to_host: mpsc::Sender<Vec<u8>>,
}

/// Test side: what the local host would see.
#[derive(Clone)]
pub struct MemoryHandle {
    from_host: mpsc::Sender<Vec<u8>>,
    to_host: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
}

impl MemoryInterface {
    /// Creates a connected pair with room for `capacity` packets in each direction.
    pub fn pair(capacity: usize) -> (Box<dyn VirtualInterface>, MemoryHandle) {
        let (emit, from_host) = mpsc::channel(capacity);
        let (to_host, delivered) = mpsc::channel(capacity);
        let state = Arc::new(State {
            from_host: Mutex::new(from_host),
        });
        let interface = Box::new(MemoryInterface {
            state: Arc::clone(&state),
            to_host,
        });
        let handle = MemoryHandle {
            from_host: emit,
            to_host: Arc::new(Mutex::new(delivered)),
        };
        (interface, handle)
    }
}

impl MemoryHandle {
    /// Makes the engine see a packet as if the local host had sent it.
    pub async fn emit(&self, packet: impl Into<Vec<u8>>) {
        let _ = self.from_host.send(packet.into()).await;
    }

    /// Next packet the engine delivered to the local host, if any.
    pub async fn delivered(&self) -> Option<Vec<u8>> {
        self.to_host.lock().await.recv().await
    }
}

#[async_trait]
impl VirtualInterface for MemoryInterface {
    fn name(&self) -> &str {
        "memory0"
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let packet = self
            .state
            .from_host
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("memory interface closed"))?;
        let len = packet.len().min(buf.len());
        buf[..len].copy_from_slice(&packet[..len]);
        Ok(len)
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.to_host
            .send(packet.to_vec())
            .await
            .map_err(|_| io::Error::other("memory interface closed"))
    }

    async fn set_address(&self, _address: Ipv4Addr, _prefix_len: u8) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn packets_travel_in_both_directions() {
        let (interface, handle) = MemoryInterface::pair(4);
        handle.emit(vec![1, 2, 3]).await;
        let mut buf = [0u8; 16];
        assert_eq!(interface.recv(&mut buf).await.unwrap(), 3);
        assert_eq!(buf[..3], [1, 2, 3]);
        interface.send(&[9, 8]).await.unwrap();
        assert_eq!(handle.delivered().await, Some(vec![9, 8]));
        assert_eq!(interface.name(), "memory0");
    }
}
