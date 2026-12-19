//! macOS backend: a utun device opened through the kernel control interface.
//!
//! Every packet carries a four byte address family header. Address, MTU and the subnet route
//! are applied with `ifconfig` and `route`.

use std::ffi::CStr;
use std::fs::File;
use std::io::{self, IoSlice, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::Mutex;

use async_trait::async_trait;
use dulkin_proto::MAX_MTU;
use dulkin_proto::ip::{network, prefix_mask};
use tokio::io::unix::AsyncFd;

use crate::InterfaceConfig;
use crate::command::{locate, run};
use crate::interface::VirtualInterface;

const CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";
const IFNAME_OPTION: libc::c_int = 2;
const HEADER_LEN: usize = 4;
const IFCONFIG: [&str; 2] = ["/sbin/ifconfig", "ifconfig"];
const ROUTE: [&str; 2] = ["/sbin/route", "route"];

struct Utun {
    name: String,
    address: Mutex<Ipv4Addr>,
    device: AsyncFd<File>,
}

pub async fn open(config: &InterfaceConfig) -> io::Result<Box<dyn VirtualInterface>> {
    let device = create_device()?;
    let name = interface_name(&device)?;
    configure(&name, config.address, config.prefix_len, Some(config.mtu))?;
    Ok(Box::new(Utun {
        name,
        address: Mutex::new(config.address),
        device: crate::fd::register(device)?,
    }))
}

fn create_device() -> io::Result<File> {
    unsafe {
        let raw = libc::socket(libc::AF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL);
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let device = File::from_raw_fd(raw);
        let mut info: libc::ctl_info = std::mem::zeroed();
        for (slot, byte) in info.ctl_name.iter_mut().zip(CONTROL_NAME) {
            *slot = *byte as libc::c_char;
        }
        if libc::ioctl(raw, libc::CTLIOCGINFO, &mut info) < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut address: libc::sockaddr_ctl = std::mem::zeroed();
        address.sc_len = std::mem::size_of::<libc::sockaddr_ctl>() as u8;
        address.sc_family = libc::AF_SYSTEM as u8;
        address.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
        address.sc_id = info.ctl_id;
        let len = std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t;
        let connected = libc::connect(
            raw,
            &address as *const libc::sockaddr_ctl as *const libc::sockaddr,
            len,
        ) == 0;
        if !connected {
            return Err(io::Error::last_os_error());
        }
        let flags = libc::fcntl(raw, libc::F_GETFL);
        if flags < 0 || libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(device)
    }
}

fn interface_name(device: &File) -> io::Result<String> {
    let mut buf = [0u8; 64];
    let mut len = buf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            device.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            IFNAME_OPTION,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let name = CStr::from_bytes_until_nul(&buf[..])
        .map_err(|_| io::Error::other("utun returned an unreadable name"))?;
    Ok(name.to_string_lossy().into_owned())
}

/// Assigns the address and makes the room subnet route into the interface.
///
/// utun is point-to-point: when a wider mask is refused, a host mask is set instead and the
/// explicit route carries the subnet.
fn configure(name: &str, address: Ipv4Addr, prefix_len: u8, mtu: Option<u16>) -> io::Result<()> {
    let mask = Ipv4Addr::from(prefix_mask(prefix_len)).to_string();
    if let Err(error) = ifconfig_address(name, address, &mask, mtu) {
        ifconfig_address(name, address, "255.255.255.255", mtu).map_err(|_| error)?;
    }
    let subnet = network(address, prefix_len).to_string();
    let _ = run(
        locate(&ROUTE),
        &[
            "-n",
            "add",
            "-net",
            &subnet,
            "-netmask",
            &mask,
            "-interface",
            name,
        ],
    );
    Ok(())
}

fn ifconfig_address(name: &str, address: Ipv4Addr, mask: &str, mtu: Option<u16>) -> io::Result<()> {
    let address = address.to_string();
    let mtu = mtu.map(|mtu| mtu.to_string());
    let mut args = vec![name, "inet", &address, &address, "netmask", mask];
    if let Some(mtu) = &mtu {
        args.extend(["mtu", mtu]);
    }
    args.push("up");
    run(locate(&IFCONFIG), &args)
}

#[async_trait]
impl VirtualInterface for Utun {
    fn name(&self) -> &str {
        &self.name
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.len() <= HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receive buffer too small for utun",
            ));
        }
        let limit = buf.len().min(HEADER_LEN + MAX_MTU as usize);
        loop {
            let mut guard = self.device.readable().await?;
            let n = match guard.try_io(|device| device.get_ref().read(&mut buf[..limit])) {
                Ok(Ok(n)) => n,
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => return Err(error),
                Err(_) => continue,
            };
            if n < HEADER_LEN {
                return Err(io::Error::other("utun closed"));
            }
            let family = u32::from_ne_bytes(buf[..HEADER_LEN].try_into().expect("4 bytes"));
            if family != libc::AF_INET as u32 {
                continue;
            }
            buf.copy_within(HEADER_LEN..n, 0);
            return Ok(n - HEADER_LEN);
        }
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        let header = (libc::AF_INET as u32).to_ne_bytes();
        let parts = [IoSlice::new(&header), IoSlice::new(packet)];
        let expected = HEADER_LEN + packet.len();
        loop {
            let mut guard = self.device.writable().await?;
            return match guard.try_io(|device| device.get_ref().write_vectored(&parts)) {
                Ok(Ok(n)) if n == expected => Ok(()),
                Ok(Ok(_)) => Err(io::Error::other("utun accepted only part of a packet")),
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => Err(error),
                Err(_) => continue,
            };
        }
    }

    async fn set_address(&self, address: Ipv4Addr, prefix_len: u8) -> io::Result<()> {
        let mut current = self.address.lock().unwrap();
        let previous = current.to_string();
        let _ = run(
            locate(&IFCONFIG),
            &[&self.name, "inet", &previous, "delete"],
        );
        configure(&self.name, address, prefix_len, None)?;
        *current = address;
        Ok(())
    }
}
