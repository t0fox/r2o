pub const INTERFACE: &str = "r2o-warp";
pub const OUTER_MARK: u32 = 0x0200_0001;

#[cfg(target_os = "linux")]
pub fn mark_outer(socket: &impl std::os::fd::AsRawFd) -> std::io::Result<()> {
    // SAFETY: дескриптор остаётся открытым, а указатель ведёт к целому u32 на всё время вызова.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&OUTER_MARK as *const u32).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}
