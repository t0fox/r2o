//! Temporarily borrow space from the manager's own, already verified download.
//! Only a suffix is removed. An interrupted update leaves a resumable prefix.
use super::{File, OpenOptions, Path, Read, Seek, SeekFrom, Write, fs, io};

pub(super) struct CacheTail {
    file: File,
    prefix: u64,
    pub(super) bytes: Vec<u8>,
}

impl CacheTail {
    #[cfg(unix)]
    pub(super) fn take(
        root: &Path,
        path: &Path,
        digest: &str,
        verified: &File,
        budget: u64,
    ) -> io::Result<Option<Self>> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let directory = root.join("state/update-download");
        if budget == 0 || path != directory.join(digest) {
            return Ok(None);
        }
        let owner = unsafe { libc::geteuid() };
        for parent in [root.join("state"), directory] {
            let meta = fs::symlink_metadata(parent)?;
            if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o022 != 0 {
                return Ok(None);
            }
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != owner
            || meta.dev() != fs::metadata(root)?.dev()
            || !super::rollback_archive::same_file(&meta, &verified.metadata()?)
        {
            return Ok(None);
        }
        let size = meta.len().min(budget);
        let prefix = meta.len() - size;
        let mut bytes = Vec::new();
        if size == 0 || bytes.try_reserve_exact(size as usize).is_err() {
            return Ok(None);
        }
        bytes.resize(size as usize, 0);
        file.seek(SeekFrom::Start(prefix))?;
        file.read_exact(&mut bytes)?;
        // Do not truncate before the entire suffix is in RAM. The caller
        // hashes the joined stream again before publication.
        file.set_len(prefix)?;
        Ok(Some(Self {
            file,
            prefix,
            bytes,
        }))
    }

    #[cfg(not(unix))]
    pub(super) fn take(_: &Path, _: &Path, _: &str, _: &File, _: u64) -> io::Result<Option<Self>> {
        Ok(None)
    }

    pub(super) fn restore(mut self) -> io::Result<()> {
        if self.file.metadata()?.len() != self.prefix {
            return Err(io::Error::other("размер кэша изменён при распаковке"));
        }
        self.file.seek(SeekFrom::Start(self.prefix))?;
        self.file.write_all(&self.bytes)?;
        self.file.sync_all()
    }
}
