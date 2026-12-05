use super::*;

use crate::space;

pub(super) fn cache_path(root: &Path, asset: &crate::ReleaseAsset) -> Result<PathBuf, UpdateError> {
    let disk = root.join("state/update-download");
    let local = inspect_cache(root, &disk, &asset.sha256)?;
    let ram = archive_ram_directory(root);
    let suitable_ram = ram.as_ref().filter(|directory| {
        let Ok(existing) = inspect_cache(root, directory, &asset.sha256) else {
            return false;
        };
        let size = asset.bytes.unwrap_or(0);
        let remaining = size.saturating_sub(existing);
        size != 0
            && (existing == size
                || space::memory().is_some_and(|memory| memory.archive_fits(remaining)))
            && space::volume(directory.parent().expect("tmpfs"))
                .is_ok_and(|volume| volume.available >= volume.bytes(remaining))
    });
    let directory = if local != 0 {
        &disk
    } else {
        suitable_ram.unwrap_or(&disk)
    };
    create_cache(root, directory)?;
    if directory == &disk
        && let Some(ram) = &ram
        && check_cache_directory(root, ram).is_ok()
    {
        let path = ram.join(&asset.sha256);
        if fs::symlink_metadata(&path)
            .is_ok_and(|meta| meta.is_file() && Some(meta.len()) != asset.bytes)
        {
            fs::remove_file(path)?;
        }
        let _ = fs::remove_dir(ram);
    }
    Ok(directory.join(&asset.sha256))
}

pub(super) fn cached_complete(root: &Path, asset: &crate::ReleaseAsset) -> Option<PathBuf> {
    let size = asset.bytes?;
    let disk = root.join("state/update-download");
    std::iter::once(disk)
        .chain(archive_ram_directory(root))
        .find_map(|directory| {
            check_cache_directory(root, &directory).ok()?;
            let path = directory.join(&asset.sha256);
            let metadata = fs::symlink_metadata(&path).ok()?;
            (metadata.is_file() && metadata.len() == size).then_some(path)
        })
}

pub(super) fn discard_cached(root: &Path, asset: &crate::ReleaseAsset) {
    let disk = root.join("state/update-download");
    for directory in std::iter::once(disk).chain(archive_ram_directory(root)) {
        if check_cache_directory(root, &directory).is_err() {
            continue;
        }
        let path = directory.join(&asset.sha256);
        if fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()) {
            let _ = fs::remove_file(path);
        }
        let _ = fs::remove_dir(directory);
    }
}

pub(super) fn disk_cache_path(root: &Path, sha256: &str) -> Result<PathBuf, UpdateError> {
    let disk = root.join("state/update-download");
    inspect_cache(root, &disk, sha256)?;
    create_cache(root, &disk)?;
    Ok(disk.join(sha256))
}

fn check_cache_directory(root: &Path, directory: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(directory)?;
    if !meta.is_dir() {
        return Err(io::Error::other("небезопасный каталог загрузки"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() }
            || (!directory.starts_with(root) && meta.mode() & 0o077 != 0)
        {
            return Err(io::Error::other(
                "посторонний владелец или права каталога загрузки",
            ));
        }
    }
    Ok(())
}

fn inspect_cache(root: &Path, directory: &Path, sha256: &str) -> io::Result<u64> {
    match check_cache_directory(root, directory) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    }
    let mut existing = 0;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == std::ffi::OsStr::new(sha256) {
            if !entry.file_type()?.is_file() {
                return Err(io::Error::other("небезопасный файл загрузки"));
            }
            existing = entry.metadata()?.len();
        } else if name.as_encoded_bytes().len() == 64
            && name
                .as_encoded_bytes()
                .iter()
                .all(|&b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            && entry.file_type()?.is_file()
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(existing)
}

fn create_cache(root: &Path, directory: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(directory) {
        Ok(()) => crate::install::sync_directory(directory.parent().expect("каталог загрузки"))?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    check_cache_directory(root, directory)
}

#[cfg(target_os = "linux")]
fn archive_ram_directory(root: &Path) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;

    let directory = Path::new("/tmp");
    let file = File::open(directory).ok()?;
    let mut data = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), data.as_mut_ptr()) } != 0
        || unsafe { data.assume_init() }.f_type as u64 != 0x0102_1994
    {
        return None;
    }
    let name = root.as_os_str().as_encoded_bytes();
    // На MIPS короткое имя каталога быстрее хешируется через sha2.
    #[cfg(target_arch = "mips")]
    let digest = {
        use sha2::{Digest, Sha256};

        format!("{:x}", Sha256::digest(name))
    };
    #[cfg(not(target_arch = "mips"))]
    let digest = {
        use ring::digest::{SHA256, digest};

        crate::to_hex(digest(&SHA256, name).as_ref())
    };
    Some(directory.join(format!("r2o-update-download-{digest}")))
}

#[cfg(not(target_os = "linux"))]
fn archive_ram_directory(_root: &Path) -> Option<PathBuf> {
    None
}

pub(super) fn is_ram_cache(root: &Path, path: &Path) -> bool {
    !path.starts_with(root.join("state/update-download"))
}

pub(super) struct Route {
    name: &'static str,
    prefix: String,
    r2: bool,
}

impl Route {
    pub(super) fn url(&self, github: &str) -> String {
        if self.r2 {
            format!(
                "{}/{}",
                self.prefix,
                github
                    .strip_prefix(DOWNLOAD_URL)
                    .expect("адрес ресурса")
                    .trim_start_matches('/')
            )
        } else if self.prefix.contains("{url}") {
            self.prefix.replacen("{url}", github, 1)
        } else if self.prefix.contains("{encoded_url}") {
            self.prefix.replacen(
                "{encoded_url}",
                &github.replace(':', "%3A").replace('/', "%2F"),
                1,
            )
        } else {
            format!("{}{github}", self.prefix)
        }
    }
}

pub(super) fn github_routes(_preferred: Option<&str>) -> Vec<Route> {
    let configured = std::env::var("R2O_GITHUB_MIRRORS").unwrap_or_default();
    let mut routes: Vec<Route> = configured_routes(&configured).collect();
    // Проверенные подписи и хеши обязательны независимо от источника.
    // Удаляем повторы, если пользователь уже добавил один из этих адресов.
    for (name, prefix) in [
        ("gh-proxy", "https://gh-proxy.com/"),
        ("ghproxy", "https://ghproxy.net/"),
        ("ghfast", "https://ghfast.top/"),
    ] {
        if !routes.iter().any(|route| route.prefix == prefix) {
            routes.push(Route {
                name,
                prefix: prefix.to_owned(),
                r2: false,
            });
        }
    }
    routes
}

fn configured_routes(value: &str) -> impl Iterator<Item = Route> + '_ {
    value
        .split_whitespace()
        .filter(|url| !url.contains(['#', '@']) && url.len() <= 512 && parse_https_url(url).is_ok())
        .take(4)
        .map(|url| Route {
            name: "configured",
            prefix: if url.contains("{url}") || url.contains("{encoded_url}") {
                url.to_owned()
            } else {
                format!("{}/", url.trim_end_matches('/'))
            },
            r2: false,
        })
}

#[cfg(test)]
#[test]
fn builtin_github_mirrors_are_available_automatically() {
    let routes = github_routes(None);
    for prefix in [
        "https://ghfast.top/",
        "https://ghproxy.net/",
        "https://gh-proxy.com/",
    ] {
        assert!(routes.iter().any(|route| route.prefix == prefix));
    }
}

#[cfg(test)]
#[test]
fn configured_proxy_templates_preserve_the_canonical_signature_url() {
    let routes: Vec<_> = configured_routes(
        "http://invalid.test https://user@invalid.test/ https://proxy.test/ \
         https://raw.test/get/{url} https://encoded.test/get?target={encoded_url}",
    )
    .collect();
    let source = "https://github.com/t0fox/r2o/releases/latest/download/catalog.json.sig";
    assert_eq!(routes.len(), 3);
    assert_eq!(
        routes[0].url(source),
        format!("https://proxy.test/{source}")
    );
    assert_eq!(
        routes[1].url(source),
        format!("https://raw.test/get/{source}")
    );
    assert_eq!(
        routes[2].url(source),
        "https://encoded.test/get?target=https%3A%2F%2Fgithub.com%2Ft0fox%2Fr2o%2Freleases%2Flatest%2Fdownload%2Fcatalog.json.sig"
    );
}

pub(super) fn configured_host(host: &str) -> bool {
    let value = std::env::var("R2O_GITHUB_MIRRORS").unwrap_or_default();
    configured_routes(&value).any(|route| download_url_host(&route.prefix).as_deref() == Some(host))
}

pub(super) fn routes(
    manifest: &crate::ReleaseManifest,
    preferred: Option<&str>,
) -> Result<Vec<Route>, UpdateError> {
    let mut routes = vec![Route {
        name: "github",
        prefix: String::new(),
        r2: false,
    }];
    if let Some(url) = manifest
        .metadata
        .as_ref()
        .and_then(|meta| meta.r2_url.as_ref())
    {
        let url = url.trim_end_matches('/');
        let (_, path) = parse_https_url(url)?;
        if path.contains(['?', '#', '%']) || path.split('/').any(|part| matches!(part, "." | ".."))
        {
            return Err(catalog::invalid("недопустимый URL зеркала R2"));
        }
        routes.push(Route {
            name: "r2",
            prefix: url.to_owned(),
            r2: true,
        });
    }
    routes.extend(github_routes(preferred));
    if let Some(source) = preferred.filter(|source| *source != "auto") {
        let index = routes
            .iter()
            .position(|route| route.name == source)
            .ok_or_else(|| io::Error::other("неизвестный источник загрузки"))?;
        routes.swap(0, index);
    }
    Ok(routes)
}

pub(super) fn metadata<'a>(
    routes: &'a [Route],
    url: &str,
    body: &Path,
    signature: &Path,
    expected: &crate::ReleaseManifest,
) -> Result<(Vec<u8>, Vec<u8>, &'a Route), UpdateError> {
    let mut last = catalog::invalid("манифест недоступен");
    for route in routes {
        let result = (|| {
            download(&route.url(url), body, MANIFEST_MAX_BYTES, "10")?;
            download(
                &route.url(&format!("{url}.sig")),
                signature,
                SIGNATURE_MAX_BYTES,
                "10",
            )?;
            let bytes = read_bounded(body, MANIFEST_MAX_BYTES)?;
            let sig = read_bounded(signature, SIGNATURE_MAX_BYTES)?;
            if verify_manifest(&bytes, &sig, PUBLIC_KEY)? != *expected {
                return Err(catalog::invalid(
                    "манифест отличается от подписанного каталога",
                ));
            }
            Ok((bytes, sig, route))
        })();
        let _ = fs::remove_file(body);
        let _ = fs::remove_file(signature);
        match result {
            Ok(pair) => return Ok(pair),
            Err(error) => last = error,
        }
    }
    Err(last)
}

pub(super) fn archive(
    routes: &[Route],
    url: &str,
    destination: &Path,
    asset: &crate::ReleaseAsset,
    root: &Path,
    state: &mut Value,
    metadata_source: &Route,
) -> Result<(), UpdateError> {
    let total = asset
        .bytes
        .ok_or_else(|| catalog::invalid("размер архива не подписан"))?;
    if asset.expanded.is_none() {
        return Err(catalog::invalid("размер распаковки не подписан"));
    }
    let ram = is_ram_cache(root, destination);
    let mut existing = fs::metadata(destination).map_or(0, |meta| meta.len());
    if existing >= total {
        if existing == total
            && crate::verify_archive(&mut File::open(destination)?, &asset.sha256).is_ok()
        {
            return Ok(());
        }
        fs::remove_file(destination)?;
        existing = 0;
    }
    let directory = destination.parent().expect("каталог загрузки");
    let volume = space::volume(directory)?;
    let required = download_space(volume, total, existing, ram);
    if required > volume.available {
        return Err(space::shortage(
            "загрузка",
            if ram { "tmpfs" } else { "Flash" },
            required,
            Some(volume.available),
            0,
            "не помещается остаток подписанного архива",
        )
        .into());
    }
    // Источник манифеста уже ответил по HTTPS. Начинаем загрузку сразу.
    let order = std::iter::once(metadata_source).chain(
        routes
            .iter()
            .filter(|route| !std::ptr::eq(*route, metadata_source)),
    );
    let mut attempts = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(600);
    for route in order {
        for _ in 0..2 {
            if read_cancel(root)? {
                return Err(cancelled());
            }
            state["transfer"] = transfer(
                route.name,
                total,
                fs::metadata(destination).map_or(0, |m| m.len()),
                0,
            );
            write_state(root, state)?;
            let remaining = deadline.saturating_duration_since(Instant::now()).as_secs();
            if remaining == 0 {
                return Err(
                    io::Error::new(io::ErrorKind::TimedOut, "истёк срок загрузки архива").into(),
                );
            }
            let result = download_rust(
                &route.url(url),
                destination,
                total,
                &remaining.min(90).to_string(),
                &[],
                RequestKind::Archive {
                    total,
                    root,
                    source: route.name,
                    ram,
                },
            );
            if let Err(UpdateError::Io(error)) = &result {
                if error.kind() == io::ErrorKind::StorageFull {
                    let free = space::volume(directory).ok();
                    let completed = fs::metadata(destination).map_or(existing, |meta| meta.len());
                    let required = free.map_or(total.saturating_sub(completed), |volume| {
                        download_space(volume, total, completed, ram)
                    });
                    return Err(space::shortage(
                        "загрузка",
                        if ram { "tmpfs" } else { "Flash" },
                        required,
                        free.map(|volume| volume.available),
                        0,
                        "файловая система отказала в записи архива",
                    )
                    .into());
                }
                if error.kind() == io::ErrorKind::OutOfMemory {
                    return result.map(|_| ());
                }
            }
            if fs::metadata(destination).is_ok_and(|m| m.len() == total) {
                if result.is_ok()
                    && crate::verify_archive(&mut File::open(destination)?, &asset.sha256).is_ok()
                {
                    state["transfer"] = transfer(route.name, total, total, 0);
                    return Ok(());
                }
                fs::remove_file(destination)?;
            }
            let cause = result.err().map_or_else(
                || "SHA-256 не совпадает".to_owned(),
                |error| error.to_string(),
            );
            attempts.push(format!("{}: {cause}", route.name));
        }
    }
    Err(UpdateError::Download(attempts.join("; ")))
}

fn download_space(volume: space::Volume, total: u64, existing: u64, ram: bool) -> u64 {
    let pending = volume.bytes(total).saturating_sub(volume.bytes(existing));
    let reserve = if ram {
        volume.block
    } else {
        volume.bytes(space::STAGING_HEADROOM_BYTES)
    };
    pending.saturating_add(reserve)
}

fn transfer(source: &str, total: u64, done: u64, speed: u64) -> Value {
    json!({"source":source,"bytes":done,"total":total,"speed":speed,
        "eta":total.saturating_sub(done).checked_div(speed)})
}

pub(super) struct Progress<'a> {
    pub(super) file: File,
    kind: RequestKind<'a>,
    offset: u64,
    last_offset: u64,
    updated: Instant,
}

impl<'a> Progress<'a> {
    pub(super) fn new(file: File, kind: RequestKind<'a>, offset: u64) -> Self {
        Self {
            file,
            kind,
            offset,
            last_offset: offset,
            updated: Instant::now(),
        }
    }
}

impl Write for Progress<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let RequestKind::Archive {
            total,
            root,
            source,
            ram,
        } = self.kind
        {
            let elapsed = self.updated.elapsed().as_secs();
            if elapsed > 0 || ram && self.offset == 0 {
                if read_cancel(root).map_err(io::Error::other)? {
                    return Err(io::Error::other("Обновление отменено"));
                }
                if ram
                    && !space::memory().is_some_and(|memory| {
                        memory.archive_fits(total.saturating_sub(self.offset))
                    })
                {
                    return Err(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        "этап загрузки: запас RAM для tmpfs исчерпан",
                    ));
                }
                let speed = (self.offset - self.last_offset)
                    .checked_div(elapsed)
                    .unwrap_or(0);
                write_json(
                    root,
                    "update-transfer.json",
                    &transfer(source, total, self.offset, speed),
                )
                .map_err(io::Error::other)?;
                self.last_offset = self.offset;
                self.updated = Instant::now();
            }
        }
        let count = self.file.write(bytes)?;
        self.offset += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn disk_preflight_charges_only_the_archive_remainder_and_metadata() {
        let flash = space::Volume {
            available: 35_196_928,
            block: 4096,
        };
        let full = 10_847_624;
        assert!(download_space(flash, full, 0, false) < flash.available);
        assert_eq!(
            download_space(flash, full, full - 4097, false),
            space::STAGING_HEADROOM_BYTES + 4096
        );
    }
}
