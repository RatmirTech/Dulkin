//! Linux backend: a TUN device opened through `/dev/net/tun` and configured with iproute2.

use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::FromRawFd;
use std::sync::Mutex;

use async_trait::async_trait;
use tokio::io::unix::AsyncFd;

use crate::InterfaceConfig;
use crate::command::{locate, run};
use crate::interface::VirtualInterface;

const DEVICE: &[u8] = b"dulk%d";
const IP: [&str; 4] = ["ip", "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"];

struct Tun {
    name: String,
    address: Mutex<Ipv4Addr>,
    device: AsyncFd<File>,
}

pub async fn open(config: &InterfaceConfig) -> io::Result<Box<dyn VirtualInterface>> {
    let (device, name) = create_device()?;
    configure(&name, config.address, config.prefix_len, Some(config.mtu))?;
    Ok(Box::new(Tun {
        name,
        address: Mutex::new(config.address),
        device: crate::fd::register(device)?,
    }))
}

fn create_device() -> io::Result<(File, String)> {
    unsafe {
        let raw = libc::open(
            c"/dev/net/tun".as_ptr(),
            libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
        );
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let device = File::from_raw_fd(raw);
        let mut request: libc::ifreq = std::mem::zeroed();
        for (slot, byte) in request.ifr_name.iter_mut().zip(DEVICE) {
            *slot = *byte as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        let code = libc::ioctl(
            raw,
            libc::TUNSETIFF,
            &mut request as *mut libc::ifreq as *mut libc::c_void,
        );
        if code < 0 {
            return Err(io::Error::last_os_error());
        }
        let name = CStr::from_ptr(request.ifr_name.as_ptr())
            .to_string_lossy()
            .into_owned();
        Ok((device, name))
    }
}

/// Assigns the address; the connected subnet route appears with it.
fn configure(name: &str, address: Ipv4Addr, prefix_len: u8, mtu: Option<u16>) -> io::Result<()> {
    let ip = locate(&IP);
    let cidr = format!("{address}/{prefix_len}");
    if let Some(mtu) = mtu {
        let mtu = mtu.to_string();
        run(&ip, &["link", "set", "dev", name, "mtu", &mtu])?;
    }
    if let Err(error) = run(&ip, &["addr", "add", &cidr, "dev", name]) {
        run(&ip, &["addr", "replace", &cidr, "dev", name]).map_err(|_| error)?;
    }
    run(&ip, &["link", "set", "dev", name, "up"])
}

#[async_trait]
impl VirtualInterface for Tun {
    fn name(&self) -> &str {
        &self.name
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.device.readable().await?;
            return match guard.try_io(|device| device.get_ref().read(buf)) {
                Ok(Ok(0)) => Err(io::Error::other("tun device closed")),
                Ok(Ok(n)) => Ok(n),
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => Err(error),
                Err(_) => continue,
            };
        }
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        loop {
            let mut guard = self.device.writable().await?;
            return match guard.try_io(|device| device.get_ref().write(packet)) {
                Ok(Ok(n)) if n == packet.len() => Ok(()),
                Ok(Ok(_)) => Err(io::Error::other("tun accepted only part of a packet")),
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => Err(error),
                Err(_) => continue,
            };
        }
    }

    async fn set_address(&self, address: Ipv4Addr, prefix_len: u8) -> io::Result<()> {
        let mut current = self.address.lock().unwrap();
        let previous = format!("{}/{prefix_len}", *current);
        let ip = locate(&IP);
        let _ = run(&ip, &["addr", "del", &previous, "dev", &self.name]);
        configure(&self.name, address, prefix_len, None)?;
        *current = address;
        Ok(())
    }
}
