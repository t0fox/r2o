use crate::invalid;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub(crate) fn prepare(dir: &Path) -> io::Result<()> {
    let builder = DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    match builder.create(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = dir.symlink_metadata()?;
    if !metadata.is_dir() {
        return Err(invalid("каталог WARP должен быть обычным каталогом"));
    }
    private(&metadata)
}

fn private(metadata: &fs::Metadata) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid не принимает указателей.
        if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "небезопасные права состояния WARP",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;
    Ok(())
}

pub(crate) fn read(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    if !path.symlink_metadata()?.is_file() {
        return Err(invalid("ожидался обычный файл состояния WARP"));
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    private(&metadata)?;
    if !metadata.is_file() {
        return Err(invalid("ожидался обычный файл состояния WARP"));
    }
    if metadata.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "превышен размер файла состояния WARP",
        ));
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "превышен размер файла состояния WARP",
        ));
    }
    Ok(bytes)
}

pub(crate) fn runtime_dir(state: &Path) -> PathBuf {
    std::env::var_os("R2O_WARP_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if state == Path::new("/opt/r2o/state/warp") {
                PathBuf::from("/tmp/r2o/warp")
            } else {
                state.to_owned()
            }
        })
}

pub(crate) fn snapshot(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let path = runtime_dir(dir);
    if path != dir {
        prepare(&path)?;
    }
    write_inner(&path.join(name), bytes, false)
}

pub(crate) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_inner(path, bytes, true)
}

fn write_inner(path: &Path, bytes: &[u8], durable: bool) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| invalid("нет каталога состояния WARP"))?;
    let mut nonce = [0; 8];
    if !r2o_core::random::fill_exact(&mut nonce) {
        return Err(io::Error::other("источник случайных чисел недоступен"));
    }
    let temp = directory.join(format!(".warp-{:016x}.tmp", u64::from_ne_bytes(nonce)));
    let mut file = new_private(&temp)?;
    let result = (|| {
        file.write_all(bytes)?;
        if durable {
            file.sync_all()?;
        }
        drop(file);
        fs::rename(&temp, path)?;
        if durable {
            sync_directory(directory)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

pub(crate) fn new_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

pub(crate) fn remove(path: &Path) -> io::Result<()> {
    fs::remove_file(path)?;
    sync_directory(
        path.parent()
            .ok_or_else(|| invalid("нет каталога состояния WARP"))?,
    )
}

fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(crate) fn lock(dir: &Path) -> io::Result<File> {
    lock_named(dir, "operation.lock")
}

pub(crate) fn lock_named(dir: &Path, name: &str) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = options.open(dir.join(name))?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(invalid("ожидался обычный файл блокировки WARP"));
        }
        private(&metadata)?;
        // SAFETY: file удерживает открытый дескриптор до конца операции.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let file = options.open(dir.join(name))?;
        file.try_lock().map_err(io::Error::from)?;
        Ok(file)
    }
}
