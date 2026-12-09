use std::fs::OpenOptions;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::Path;

pub const SECRET_FILE: &str = "telegram-mtproto.secret";

pub fn valid_bind_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback(),
    }
}

pub fn read_secret(path: &Path) -> io::Result<[u8; 16]> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid MTProto secret file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe MTProto secret file",
            ));
        }
    }
    let mut secret = [0; 16];
    file.read_exact(&mut secret)?;
    Ok(secret)
}
