//! Windows backend: a WinTun adapter driven from a blocking reader thread.
//!
//! `wintun.dll` is looked up next to the executable and then in the working directory.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Mutex as AsyncMutex;

use async_trait::async_trait;
use dulkin_proto::ip::prefix_mask;
use tokio::sync::mpsc;
use wintun::{Adapter, Session};

use crate::InterfaceConfig;
use crate::interface::VirtualInterface;

const ADAPTER: &str = "Dulkin";
const LIBRARY: &str = "wintun.dll";

struct WintunInterface {
    name: String,
    address: Mutex<Ipv4Addr>,
    adapter: Arc<Adapter>,
    session: Arc<Session>,
    inbound: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    closed: Arc<AtomicBool>,
}

pub async fn open(config: &InterfaceConfig) -> io::Result<Box<dyn VirtualInterface>> {
    let library = load_library()?;
    let adapter = match Adapter::open(&library, ADAPTER) {
        Ok(adapter) => adapter,
        Err(_) => Adapter::create(&library, ADAPTER, ADAPTER, None).map_err(to_io)?,
    };
    apply_address(&adapter, config.address, config.prefix_len)?;
    adapter.set_mtu(config.mtu as usize).map_err(to_io)?;
    let session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(to_io)?,
    );
    let (tx, inbound) = mpsc::channel(256);
    let closed = Arc::new(AtomicBool::new(false));
    std::thread::Builder::new()
        .name("dulkin-wintun".into())
        .spawn({
            let session = Arc::clone(&session);
            let closed = Arc::clone(&closed);
            move || read_loop(session, closed, tx)
        })?;
    Ok(Box::new(WintunInterface {
        name: adapter.get_name().map_err(to_io)?,
        address: Mutex::new(config.address),
        adapter,
        session,
        inbound: AsyncMutex::new(inbound),
        closed,
    }))
}

fn load_library() -> io::Result<wintun::Wintun> {
    let beside_executable = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(LIBRARY)));
    let library = match beside_executable {
        Some(path) if path.exists() => unsafe { wintun::load_from_path(path) },
        _ => unsafe { wintun::load() },
    };
    library.map_err(to_io)
}

fn apply_address(adapter: &Adapter, address: Ipv4Addr, prefix_len: u8) -> io::Result<()> {
    adapter
        .set_network_addresses_tuple(
            IpAddr::V4(address),
            IpAddr::V4(Ipv4Addr::from(prefix_mask(prefix_len))),
            None,
        )
        .map_err(to_io)
}

fn read_loop(session: Arc<Session>, closed: Arc<AtomicBool>, inbound: mpsc::Sender<Vec<u8>>) {
    let mut failures = 0;
    loop {
        match session.receive_blocking() {
            Ok(packet) => {
                failures = 0;
                if inbound.blocking_send(packet.bytes().to_vec()).is_err() {
                    return;
                }
            }
            Err(_) if closed.load(Ordering::Acquire) => return,
            Err(_) => {
                failures += 1;
                if failures > 3 {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn to_io(error: wintun::Error) -> io::Error {
    io::Error::other(error.to_string())
}

impl Drop for WintunInterface {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.session.shutdown();
    }
}

#[async_trait]
impl VirtualInterface for WintunInterface {
    fn name(&self) -> &str {
        &self.name
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let packet = self
            .inbound
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("wintun adapter closed"))?;
        let len = packet.len().min(buf.len());
        buf[..len].copy_from_slice(&packet[..len]);
        Ok(len)
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        let mut outgoing = self
            .session
            .allocate_send_packet(packet.len() as u16)
            .map_err(to_io)?;
        outgoing.bytes_mut().copy_from_slice(packet);
        self.session.send_packet(outgoing);
        Ok(())
    }

    async fn set_address(&self, address: Ipv4Addr, prefix_len: u8) -> io::Result<()> {
        apply_address(&self.adapter, address, prefix_len)?;
        *self.address.lock().unwrap() = address;
        Ok(())
    }
}
