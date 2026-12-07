use super::super::{
    DOWNLOAD_URL, MANIFEST_MAX_BYTES, SIGNATURE_MAX_BYTES, catalog, cleanup_stale_update_work_dirs,
    create_work_dir, download, read_bounded,
};
use super::{Status, signed_manifest};
use crate::install::{ManagerLock, check_elf, sync_directory, write_synced};
use crate::{
    ReleaseAsset, ReleaseManifest, UpdateError, read_install_architecture, verify_archive,
};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod tun;
pub(super) use tun::prepare_dependencies;

const BINARY: &str = "r2o-warp";
const MANIFEST: &str = "warp-release.json";
const SIGNATURE: &str = "warp-release.json.sig";
const ARCHIVE_MAX: u64 = 12 * 1024 * 1024;
const EXPANDED_MAX: u64 = 24 * 1024 * 1024;
const RELEASE_MAX: u64 = 2048;
const STOP_TIMEOUT: Duration = Duration::from_secs(25);
const REQUIRED_FILES: [(&str, u64); 8] = [
    (BINARY, 22 * 1024 * 1024),
    ("LICENSE", 64 * 1024),
    ("THIRD_PARTY_NOTICES.md", 128 * 1024),
    ("cargo-warp-licenses.txt", 1024 * 1024),
    ("SOURCE.txt", 2048),
    ("warp.html", 64 * 1024),
    ("warp.css", 64 * 1024),
    ("warp.js", 128 * 1024),
];
const FLAGS_FILE: (&str, u64) = ("warp-flags.webp", 128 * 1024);

pub(super) enum Source<'a> {
    Remote,
    Local {
        manifest: &'a Path,
        signature: &'a Path,
        archive: &'a Path,
    },
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    release_id: String,
    sequence: u64,
}

impl Revision {
    fn validate(&self) -> Result<(), UpdateError> {
        crate::validate_token(&self.release_id, "release_id", 128)?;
        if self.sequence == 0 {
            return Err(invalid("неверный порядковый номер выпуска WARP"));
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    release_id: String,
    sequence: u64,
    version: String,
    abi: String,
    previous: Option<String>,
}

struct Layout {
    module: PathBuf,
    state: PathBuf,
}

impl Layout {
    fn new(root: &Path) -> Self {
        Self {
            module: root.join("modules/warp"),
            state: root.join("state/warp"),
        }
    }

    fn current(&self) -> Result<Option<Slot>, UpdateError> {
        if !owned_dir(self.module.parent().expect("родитель WARP"))?
            || !owned_dir(&self.module)?
            || !owned_dir(&self.module.join("slots"))?
        {
            return Ok(None);
        }
        let target = match fs::read_link(self.module.join("current")) {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut parts = target.components();
        if parts.next() != Some(Component::Normal("slots".as_ref())) {
            return Err(invalid("некорректная ссылка активного пакета WARP"));
        }
        let Some(Component::Normal(name)) = parts.next() else {
            return Err(invalid("некорректный слот WARP"));
        };
        let id = name
            .to_str()
            .ok_or_else(|| invalid("некорректное имя слота WARP"))?;
        if parts.next().is_some() {
            return Err(invalid("некорректная ссылка активного пакета WARP"));
        }
        self.read_slot(id).and_then(|slot| {
            slot.map(Some)
                .ok_or_else(|| invalid("активный слот WARP отсутствует"))
        })
    }

    fn slots(&self) -> PathBuf {
        self.module.join("slots")
    }

    fn read_slot(&self, id: &str) -> Result<Option<Slot>, UpdateError> {
        crate::validate_token(id, "release_id", 128)?;
        let dir = self.slots().join(id);
        if !owned_dir(&dir)? {
            return Ok(None);
        }
        let bytes = read_local_metadata(&dir.join("release.json"))?;
        let slot: Slot = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        crate::validate_token(&slot.release_id, "release_id", 128)?;
        crate::validate_token(&slot.abi, "architecture", 32)?;
        if let Some(previous) = &slot.previous {
            crate::validate_token(previous, "release_id", 128)?;
        }
        if slot.release_id != id
            || slot.sequence == 0
            || slot.previous.as_deref() == Some(id)
            || slot.version.is_empty()
            || slot.version.len() > 128
        {
            return Err(invalid("повреждены метаданные установленного WARP"));
        }
        let executable = dir.join(BINARY).symlink_metadata()?;
        if !executable.is_file()
            || executable.len() == 0
            || executable.mode() & 0o111 == 0
            || executable.mode() & 0o6022 != 0
            || !owned(&executable)
        {
            return Err(invalid("исполняемый файл WARP повреждён или небезопасен"));
        }
        Ok(Some(slot))
    }

    fn highest(&self) -> Result<Option<Revision>, UpdateError> {
        match read_local_metadata(&self.module.join("highest.json")) {
            Ok(bytes) => {
                let latest: Revision = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
                latest.validate()?;
                Ok(Some(latest))
            }
            Err(UpdateError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn set_current(&self, id: &str, work: &Path) -> Result<(), UpdateError> {
        let pending = work.join("current");
        symlink(Path::new("slots").join(id), &pending)?;
        fs::rename(pending, self.module.join("current"))?;
        sync_directory(&self.module)?;
        Ok(())
    }

    fn stop_and_lock(&self, current: Option<&Slot>) -> Result<Option<File>, UpdateError> {
        let parent = self.state.parent().expect("родитель состояния WARP");
        if !owned_dir(parent)? || !owned_dir(&self.state)? {
            return Ok(None);
        }
        if self.state.symlink_metadata()?.mode() & 0o077 != 0 {
            return Err(invalid("каталог состояния WARP должен иметь права 0700"));
        }
        if let Some(slot) = current {
            run_bounded(
                Command::new(self.slots().join(&slot.release_id).join(BINARY))
                    .arg("stop")
                    .arg(&self.state)
                    .env("R2O_WARP_PRESERVE_CONNECTION", "1"),
                STOP_TIMEOUT,
                "остановка WARP",
            )?;
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.state.join("operation.lock"))?;
        let meta = lock.metadata()?;
        if !meta.is_file() || !owned(&meta) || meta.mode() & 0o077 != 0 {
            return Err(invalid("небезопасный файл блокировки WARP"));
        }
        // SAFETY: дескриптор остаётся открыт, пока менеджер меняет пакет.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(invalid("дождитесь завершения операции WARP и повторите"));
        }
        Ok(Some(lock))
    }

    fn prune(&self, current: &Slot) {
        let Ok(entries) = self.slots().read_dir() else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|id| {
                id != current.release_id
                    && current.previous.as_deref() != Some(id)
                    && crate::validate_token(id, "release_id", 128).is_ok()
            }) && let Err(error) = fs::remove_dir_all(entry.path())
            {
                eprintln!("r2o-manager: очистка старого пакета WARP: {error}");
            }
        }
    }
}

struct Work(PathBuf);

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn status(root: &Path) -> Result<Status, UpdateError> {
    let layout = Layout::new(root);
    let Some(slot) = layout.current()? else {
        return Ok(Status::default());
    };
    let rollback = match slot.previous {
        Some(id) => layout
            .read_slot(&id)?
            .is_some_and(|previous| previous.abi == slot.abi),
        None => false,
    };
    Ok(Status {
        installed: true,
        release: Some(slot.release_id),
        version: Some(slot.version),
        rollback,
    })
}

pub(super) fn install(
    root: &Path,
    source: Source<'_>,
    key: &[u8],
    check: fn(&Path) -> Result<(), UpdateError>,
    prepare: impl FnOnce() -> Result<(), UpdateError>,
) -> Result<Status, UpdateError> {
    let _manager = ManagerLock::acquire(root)?;
    let abi = architecture(root)?;
    let layout = Layout::new(root);
    for dir in [
        layout.module.parent().expect("родитель WARP"),
        &layout.module,
        &layout.slots(),
    ] {
        if !owned_dir(dir)? {
            fs::DirBuilder::new().mode(0o755).create(dir)?;
            sync_directory(dir.parent().expect("родитель каталога пакета"))?;
        }
    }
    let current = layout.current()?;
    cleanup_stale_update_work_dirs(&layout.module);
    let work = Work(create_work_dir(&layout.module)?);
    let (release, local_archive) = match source {
        Source::Local {
            manifest,
            signature,
            archive,
        } => (signed_manifest(manifest, signature, key)?, Some(archive)),
        Source::Remote => (download_manifest(root, &work.0, key)?, None),
    };
    let revision = Revision {
        release_id: release.release_id.clone(),
        sequence: release.sequence(),
    };
    revision.validate()?;
    if let Some(high) = layout.highest()?
        && (high.sequence > revision.sequence
            || high.sequence == revision.sequence && high.release_id != revision.release_id)
    {
        return Err(invalid("пакет WARP старее принятого подписанного выпуска"));
    }
    if let Some(slot) = current
        .as_ref()
        .filter(|slot| slot.release_id == revision.release_id)
    {
        if slot.sequence == revision.sequence && slot.abi == abi {
            prepare()?;
            return status(root);
        }
        return Err(invalid(
            "активный пакет WARP имеет другой ABI или порядковый номер",
        ));
    }
    let asset = release
        .assets
        .get(&abi)
        .ok_or_else(|| invalid("для ABI установленного R2O нет пакета WARP"))?;
    let (archive_size, expanded) = sizes(asset)?;
    reserve(&layout.module, archive_size, expanded)?;
    let archive_path = work.0.join("archive");
    match local_archive {
        Some(path) => copy_local(path, &archive_path, archive_size)?,
        None => download_asset(&release, &abi, &archive_path, archive_size)?,
    }
    let mut archive = File::open(archive_path)?;
    if archive.metadata()?.len() != archive_size {
        return Err(invalid("размер архива WARP не совпадает с манифестом"));
    }
    verify_archive(&mut archive, &asset.sha256)?;
    archive.rewind()?;
    let staging = work.0.join("slot");
    fs::create_dir(&staging)?;
    extract(archive, &staging, expanded)?;
    let executable = staging.join(BINARY);
    check_elf(&mut File::open(&executable)?, &abi)?;
    check(&executable)?;
    prepare()?;

    let _operation = layout.stop_and_lock(current.as_ref())?;
    if !owned_dir(&layout.state)? {
        let parent = layout.state.parent().expect("родитель состояния WARP");
        if !owned_dir(parent)? {
            return Err(invalid("отсутствует каталог состояния R2O"));
        }
        fs::DirBuilder::new().mode(0o700).create(&layout.state)?;
        sync_directory(parent)?;
    }
    let first = current.is_none();
    let previous = current
        .filter(|slot| slot.abi == abi)
        .map(|slot| slot.release_id);
    let slot = Slot {
        release_id: revision.release_id.clone(),
        sequence: revision.sequence,
        version: release.version,
        abi,
        previous,
    };
    let destination = layout.slots().join(&slot.release_id);
    if owned_dir(&destination)? {
        // Каталог мог остаться после сбоя до атомарной смены ссылки.
        fs::remove_dir_all(&destination)?;
    }
    write_metadata(&staging.join("release.json"), &slot)?;
    sync_directory(&staging)?;
    fs::rename(&staging, &destination)?;
    sync_directory(&layout.slots())?;
    let high = work.0.join("highest.json");
    write_metadata(&high, &revision)?;
    fs::rename(high, layout.module.join("highest.json"))?;
    sync_directory(&layout.module)?;
    layout.set_current(&slot.release_id, &work.0)?;
    layout.prune(&slot);
    let status = status(root)?;
    if first {
        queue_games_refresh(root);
    }
    Ok(status)
}

fn queue_games_refresh(root: &Path) {
    let Ok(path) = crate::active_component_path(root, "r2o-telegram") else {
        return;
    };
    let mut refresh = Command::new(path);
    refresh.arg("--refresh-warp-games").env("R2O_DIR", root);
    let log = root.join("log/update-scheduler.log");
    if let Err(error) = super::super::scheduler::spawn_logged(refresh, &log) {
        eprintln!("r2o-manager: запуск первого обновления игровых профилей WARP: {error}");
    }
}

fn download_manifest(root: &Path, work: &Path, key: &[u8]) -> Result<ReleaseManifest, UpdateError> {
    let direct = catalog::github_latest(work)
        .and_then(|tag| download_sidecar(&format!("{DOWNLOAD_URL}/{tag}"), &tag, work, key));
    if direct.is_ok() {
        return direct;
    }
    if let Some(slots) = crate::read_install_slots(root)? {
        let mirror = root
            .join("releases")
            .join(slots.current)
            .join("router/update-r2");
        if let Ok(bytes) = read_bounded(&mirror, 512)
            && let Ok(base) = std::str::from_utf8(&bytes)
        {
            let base = base.trim().trim_end_matches('/');
            let head = work.join("warp-mirror-head");
            if super::super::parse_https_url(base).is_ok()
                && download(&format!("{base}/latest"), &head, 256, "10").is_ok()
            {
                let bytes = read_bounded(&head, 256)?;
                let tag = std::str::from_utf8(&bytes)
                    .map_err(io::Error::other)?
                    .trim();
                crate::validate_token(tag, "release_id", 128)?;
                return download_sidecar(&format!("{base}/{tag}"), tag, work, key);
            }
        }
    }
    direct
}

fn download_sidecar(
    base: &str,
    tag: &str,
    work: &Path,
    key: &[u8],
) -> Result<ReleaseManifest, UpdateError> {
    let manifest = work.join(MANIFEST);
    let signature = work.join(SIGNATURE);
    download(
        &format!("{base}/{MANIFEST}"),
        &manifest,
        MANIFEST_MAX_BYTES,
        "15",
    )?;
    download(
        &format!("{base}/{SIGNATURE}"),
        &signature,
        SIGNATURE_MAX_BYTES,
        "15",
    )?;
    let release = signed_manifest(&manifest, &signature, key)?;
    if release.release_id != tag {
        return Err(invalid("манифест WARP не соответствует тегу выпуска"));
    }
    Ok(release)
}

fn download_asset(
    release: &ReleaseManifest,
    abi: &str,
    destination: &Path,
    bytes: u64,
) -> Result<(), UpdateError> {
    let name = format!("warp-{abi}.tar.gz");
    match download(
        &format!("{DOWNLOAD_URL}/{}/{name}", release.release_id),
        destination,
        bytes,
        "90",
    ) {
        Ok(()) => Ok(()),
        Err(error) => {
            if let Some(base) = release
                .metadata
                .as_ref()
                .and_then(|meta| meta.r2_url.as_deref())
            {
                download(
                    &format!(
                        "{}/{}/{name}",
                        base.trim_end_matches('/'),
                        release.release_id
                    ),
                    destination,
                    bytes,
                    "90",
                )
            } else {
                Err(error)
            }
        }
    }
}

fn reserve(path: &Path, compressed: u64, expanded: u64) -> Result<(), UpdateError> {
    let volume = crate::space::volume(path)?;
    let required =
        volume.bytes(compressed) + volume.bytes(expanded) + crate::space::STAGING_HEADROOM_BYTES;
    if volume.available < required && crate::space::uncompressed_volume(path) {
        return Err(crate::space::shortage(
            "пакет WARP",
            "на диске",
            required,
            Some(volume.available),
            0,
            "резерв предыдущего выпуска сохраняется",
        )
        .into());
    }
    Ok(())
}

fn sizes(asset: &ReleaseAsset) -> Result<(u64, u64), UpdateError> {
    let compressed = asset
        .bytes
        .filter(|bytes| (1..=ARCHIVE_MAX).contains(bytes));
    let expanded = asset
        .expanded
        .filter(|bytes| (1..=EXPANDED_MAX).contains(bytes));
    compressed
        .zip(expanded)
        .ok_or_else(|| invalid("подписанный размер пакета WARP вне допустимого диапазона"))
}

fn copy_local(path: &Path, destination: &Path, max: u64) -> Result<(), UpdateError> {
    let source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = source.metadata()?;
    if !meta.is_file() || meta.len() != max {
        return Err(invalid(
            "локальный пакет WARP должен быть обычным файлом подписанного размера",
        ));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)?;
    if io::copy(&mut source.take(max + 1), &mut file)? != max {
        return Err(invalid("локальный пакет WARP изменился при чтении"));
    }
    Ok(())
}

fn extract(file: File, staging: &Path, expanded: u64) -> Result<(), UpdateError> {
    let mut archive = tar::Archive::new(GzDecoder::new(file));
    let files = REQUIRED_FILES.iter().copied().chain([FLAGS_FILE]);
    let mut seen = [false; REQUIRED_FILES.len() + 1];
    let mut size = 0u64;
    for entry in archive.entries()?.raw(true) {
        let mut entry = entry?;
        let name = entry.path_bytes();
        let (index, (name, limit)) = files
            .clone()
            .enumerate()
            .find(|(_, (expected, _))| name.as_ref() == expected.as_bytes())
            .ok_or_else(|| invalid("в архиве WARP обнаружен неизвестный путь"))?;
        let bytes = entry.size();
        if seen[index]
            || !entry.header().entry_type().is_file()
            || !(1..=limit).contains(&bytes)
            || bytes > expanded.saturating_sub(size)
        {
            return Err(invalid(
                "недопустимый тип, размер или повтор файла в архиве WARP",
            ));
        }
        let mode = if name == BINARY { 0o755 } else { 0o644 };
        let mut target = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(staging.join(name))?;
        if io::copy(&mut entry, &mut target)? != bytes {
            return Err(invalid("архив WARP оборван"));
        }
        target.set_permissions(fs::Permissions::from_mode(mode))?;
        target.sync_all()?;
        seen[index] = true;
        size += bytes;
    }
    if size != expanded || seen[..REQUIRED_FILES.len()].contains(&false) {
        return Err(invalid("состав архива WARP не совпадает с манифестом"));
    }
    let mut trailer = Vec::new();
    // После первой нулевой записи tar проверяем вторую запись, дополнение и CRC gzip.
    archive
        .into_inner()
        .take(20 * 1024 + 1)
        .read_to_end(&mut trailer)?;
    if trailer.len() < 512 || trailer.len() > 20 * 1024 || trailer.iter().any(|&byte| byte != 0) {
        return Err(invalid("некорректное завершение архива WARP"));
    }
    Ok(())
}

pub(super) fn rollback(
    root: &Path,
    check: fn(&Path) -> Result<(), UpdateError>,
) -> Result<Status, UpdateError> {
    let _manager = ManagerLock::acquire(root)?;
    let layout = Layout::new(root);
    let current = layout
        .current()?
        .ok_or_else(|| invalid("WARP не установлен"))?;
    let id = current
        .previous
        .as_deref()
        .ok_or_else(|| invalid("нет предыдущего выпуска WARP"))?;
    let previous = layout
        .read_slot(id)?
        .ok_or_else(|| invalid("нет предыдущего выпуска WARP"))?;
    if previous.abi != architecture(root)? {
        return Err(invalid("ABI предыдущего пакета WARP не подходит"));
    }
    let executable = layout.slots().join(id).join(BINARY);
    check_elf(&mut File::open(&executable)?, &previous.abi)?;
    check(&executable)?;
    let _operation = layout.stop_and_lock(Some(&current))?;
    cleanup_stale_update_work_dirs(&layout.module);
    let work = Work(create_work_dir(&layout.module)?);
    layout.set_current(id, &work.0)?;
    layout.prune(&previous);
    status(root)
}

pub(super) fn remove(root: &Path) -> Result<Status, UpdateError> {
    let runtime = std::env::var_os("R2O_WARP_RUNTIME_DIR")
        .map_or_else(|| PathBuf::from("/tmp/r2o/warp"), PathBuf::from);
    remove_with_runtime(root, &runtime)
}

fn remove_with_runtime(root: &Path, runtime: &Path) -> Result<Status, UpdateError> {
    let _manager = ManagerLock::acquire(root)?;
    let layout = Layout::new(root);
    let current = layout.current()?;
    let _operation = layout.stop_and_lock(current.as_ref())?;
    purge_runtime(runtime)?;
    // Сначала убираем точку запуска. При сбое оставшиеся файлы удалит повторная операция.
    if current.is_some() {
        fs::remove_file(layout.module.join("current"))?;
        sync_directory(&layout.module)?;
    }
    if owned_dir(layout.state.parent().expect("родитель состояния WARP"))?
        && owned_dir(&layout.state)?
    {
        fs::remove_dir_all(&layout.state)?;
        sync_directory(layout.state.parent().expect("родитель состояния WARP"))?;
    }
    if owned_dir(layout.module.parent().expect("родитель WARP"))? && owned_dir(&layout.module)?
    {
        fs::remove_dir_all(&layout.module)?;
        sync_directory(layout.module.parent().expect("родитель WARP"))?;
    }
    Ok(Status::default())
}

fn purge_runtime(runtime: &Path) -> Result<(), UpdateError> {
    if !runtime.is_absolute()
        || runtime.file_name().and_then(|name| name.to_str()) != Some("warp")
        || runtime
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(invalid("некорректный временный каталог WARP"));
    }
    if !owned_dir(runtime)? {
        return Ok(());
    }
    if runtime.symlink_metadata()?.mode() & 0o077 != 0 {
        return Err(invalid("временный каталог WARP должен иметь права 0700"));
    }
    for entry in runtime.read_dir()? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let temporary = name
            .strip_prefix(".warp-")
            .and_then(|rest| rest.strip_suffix(".tmp"))
            .is_some_and(|nonce| {
                nonce.len() == 16 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
        if (temporary || matches!(name, "scan.json" | "tunnel.json"))
            && entry.file_type()?.is_file()
        {
            fs::remove_file(entry.path())?;
        }
    }
    match fs::remove_dir(runtime) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn runtime_check(executable: &Path) -> Result<(), UpdateError> {
    run_bounded(
        Command::new(executable).arg("--version"),
        Duration::from_secs(5),
        "проверка запуска WARP",
    )
}

fn run_bounded(command: &mut Command, limit: Duration, action: &str) -> Result<(), UpdateError> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!("{action}: {status}")).into())
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{action}: истекло время ожидания"),
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn architecture(root: &Path) -> Result<String, UpdateError> {
    read_install_architecture(root)?
        .ok_or_else(|| invalid("нет активного выпуска R2O с известным ABI"))
}

fn owned_dir(path: &Path) -> Result<bool, UpdateError> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_dir() && owned(&meta) && meta.mode() & 0o022 == 0 => Ok(true),
        Ok(_) => {
            Err(io::Error::other(format!("небезопасный каталог WARP: {}", path.display())).into())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn owned(meta: &fs::Metadata) -> bool {
    // SAFETY: geteuid не принимает указателей.
    meta.uid() == unsafe { libc::geteuid() }
}

fn read_local_metadata(path: &Path) -> Result<Vec<u8>, UpdateError> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || !owned(&metadata) || metadata.mode() & 0o022 != 0 {
        return Err(invalid("небезопасный файл метаданных WARP"));
    }
    read_bounded(path, RELEASE_MAX)
}

fn write_metadata(path: &Path, value: &impl Serialize) -> Result<(), UpdateError> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    write_synced(path, &bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

fn invalid(message: &'static str) -> UpdateError {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests;
