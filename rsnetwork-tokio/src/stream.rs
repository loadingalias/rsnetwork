//! A Tokio TCP stream as the socket of [`host::Tcp`](rsnetwork::host::Tcp).
//!
//! Tokio keeps the readiness of each socket that it registered, and clears it only when a read or
//! a write through Tokio moves no byte. So each read and write goes through Tokio, and the next
//! wait sleeps until the socket is ready again. On Linux and macOS, a call that moves only a part of
//! its bytes also clears the readiness, so one event of the socket costs one call.

use core::mem::MaybeUninit;
use core::net::SocketAddr;
use std::io::{self, IoSlice};
use std::net::Shutdown;

use rsnetwork::host::Socket;
use socket2::SockRef;
use tokio::io::Interest;
use tokio::net::TcpStream;

/// A Tokio TCP stream, which [`host::Tcp`](rsnetwork::host::Tcp) reads and writes.
#[derive(Debug)]
pub(crate) struct Stream(pub(crate) TcpStream);

impl Socket for Stream {
    fn open(&mut self) -> io::Result<(SocketAddr, SocketAddr)> {
        // A Tokio stream is nonblocking already.
        self.0.set_nodelay(true)?;
        Ok((self.0.peer_addr()?, self.0.local_addr()?))
    }

    #[expect(
        unsafe_code,
        reason = "recv(2) initialized the first `count` bytes of `spare`, and `count` is at most its length"
    )]
    fn read<'a>(&mut self, spare: &'a mut [MaybeUninit<u8>]) -> io::Result<&'a mut [u8]> {
        let count = self.transfer(Interest::READABLE, spare.len(), || SockRef::from(&self.0).recv(spare))?;
        // SAFETY: the receive that gave `count` wrote each of the first `count` bytes of `spare`.
        Ok(unsafe { spare[..count].assume_init_mut() })
    }

    fn write(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let len = parts.iter().map(|part| part.len()).sum();
        self.transfer(Interest::WRITABLE, len, || match parts {
            // A plain send costs the kernel less than a gather of one part.
            [part] => self.0.try_write(part),
            parts => self.0.try_write_vectored(parts),
        })
    }

    fn shutdown_write(&mut self) -> io::Result<()> {
        SockRef::from(&self.0).shutdown(Shutdown::Write)
    }

    fn reset_at_close(&mut self) -> io::Result<()> {
        self.0.set_zero_linger()
    }
}

impl Stream {
    /// Runs `call`, which moves at most `len` bytes, and gives how many it moved.
    ///
    /// A call that moves only a part took each byte of the socket, or filled it. On epoll and kqueue,
    /// the next byte or the next room gives a new event, as Tokio assumes for its own calls. Tokio
    /// clears the readiness only for `WouldBlock`, so such a call gives it to Tokio, and the next one
    /// makes no system call.
    fn transfer(&self, interest: Interest, len: usize, call: impl FnOnce() -> io::Result<usize>) -> io::Result<usize> {
        let mut part = None;
        let tried = self.0.try_io(interest, || {
            let count = call()?;
            if cfg!(any(target_os = "linux", target_os = "macos")) && (1..len).contains(&count) {
                part = Some(count);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(count)
        });
        part.map_or(tried, Ok)
    }
}
