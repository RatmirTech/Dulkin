//! Integration of raw device files with the async runtime.

use std::fs::File;
use std::io;

use tokio::io::unix::AsyncFd;

/// Registers a device file with the runtime.
///
/// `AsyncFd::register` requires a descriptor that stays valid and open for as long as the
/// registration lives. A `File` owns its descriptor and never swaps it, which satisfies that
/// contract by construction.
pub fn register(device: File) -> io::Result<AsyncFd<File>> {
    match unsafe { AsyncFd::register(device) } {
        Ok(registered) => Ok(registered),
        Err(error) => {
            let (_device, cause) = error.into_parts();
            Err(cause)
        }
    }
}
