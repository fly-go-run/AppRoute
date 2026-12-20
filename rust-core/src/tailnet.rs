// Only the native host can supply a tsnet dialer. Imported documents cannot
// register callbacks, and no failed tailnet dial can retry on a normal socket.
use std::{
    ffi::{c_char, CString},
    io,
    net::IpAddr,
    os::fd::FromRawFd,
};
use tokio::net::UnixStream;

pub type Dial = extern "C" fn(u64, *const c_char, u16, i32) -> i32;

#[derive(Clone, Copy)]
pub struct Bridge {
    pub id: u64,
    pub dial: Dial,
}

pub fn contains(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => matches!(v.octets(), [100, 64..=127, _, _]),
        IpAddr::V6(v) => v.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}
impl Bridge {
    pub async fn open(self, host: &str, port: u16, udp: bool) -> io::Result<UnixStream> {
        let ip = host
            .parse::<IpAddr>()
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        if !contains(ip) || port == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let host = CString::new(ip.to_canonical().to_string()).unwrap();
        let socket = tokio::task::spawn_blocking(move || {
            let fd = (self.dial)(self.id, host.as_ptr(), port, i32::from(udp));
            if fd < 0 {
                return Err(io::ErrorKind::NotConnected);
            }
            // The registered host transfers one owned unix stream per call.
            Ok(unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) })
        })
        .await??;
        socket.set_nonblocking(true)?;
        UnixStream::from_std(socket)
    }
}

// Only the host can register this synchronous, local peer-cache lookup.
// 0 means outside the tailnet, negative means unavailable.
pub type Dns = extern "C" fn(u64, *const u8, i32, *mut u8, i32) -> i32;
