//! Установка отдельного подписанного пакета WARP.

use super::{MANIFEST_MAX_BYTES, PUBLIC_KEY, SIGNATURE_MAX_BYTES, read_bounded};
use crate::{ReleaseManifest, UpdateError, verify_manifest};
use serde::Serialize;
use std::io;
use std::path::Path;

#[cfg(unix)]
mod lifecycle;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Status {
    installed: bool,
    release: Option<String>,
    version: Option<String>,
    rollback: bool,
}

const DESCRIPTION: &str = "R2O-WARP-PACKAGE-1";

fn signed_manifest(
    path: &Path,
    signature: &Path,
    key: &[u8],
) -> Result<ReleaseManifest, UpdateError> {
    let manifest = read_bounded(path, MANIFEST_MAX_BYTES)?;
    let signature = read_bounded(signature, SIGNATURE_MAX_BYTES)?;
    let release = verify_manifest(&manifest, &signature, key)?;
    if release.notes != DESCRIPTION
        || !release
            .metadata
            .as_ref()
            .is_some_and(|meta| meta.title == DESCRIPTION)
    {
        return Err(io::Error::other("подписанный манифест не относится к WARP").into());
    }
    Ok(release)
}

pub fn status(root: &Path) -> Result<Status, UpdateError> {
    #[cfg(unix)]
    return lifecycle::status(root);
    #[cfg(not(unix))]
    {
        let _ = root;
        Ok(Status::default())
    }
}

pub fn install(root: &Path) -> Result<Status, UpdateError> {
    #[cfg(unix)]
    return lifecycle::install(
        root,
        lifecycle::Source::Remote,
        PUBLIC_KEY,
        lifecycle::runtime_check,
        lifecycle::prepare_dependencies,
    );
    #[cfg(not(unix))]
    {
        let _ = root;
        Err(unsupported())
    }
}

pub fn install_local(
    root: &Path,
    manifest: &Path,
    signature: &Path,
    archive: &Path,
) -> Result<Status, UpdateError> {
    #[cfg(unix)]
    return lifecycle::install(
        root,
        lifecycle::Source::Local {
            manifest,
            signature,
            archive,
        },
        PUBLIC_KEY,
        lifecycle::runtime_check,
        lifecycle::prepare_dependencies,
    );
    #[cfg(not(unix))]
    {
        let _ = (root, archive);
        signed_manifest(manifest, signature, PUBLIC_KEY)?;
        Err(unsupported())
    }
}

pub fn rollback(root: &Path) -> Result<Status, UpdateError> {
    #[cfg(unix)]
    return lifecycle::rollback(root, lifecycle::runtime_check);
    #[cfg(not(unix))]
    {
        let _ = root;
        Err(unsupported())
    }
}

pub fn remove(root: &Path) -> Result<Status, UpdateError> {
    #[cfg(unix)]
    return lifecycle::remove(root);
    #[cfg(not(unix))]
    {
        let _ = root;
        Err(unsupported())
    }
}

#[cfg(not(unix))]
fn unsupported() -> UpdateError {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "пакет WARP устанавливается на Unix",
    )
    .into()
}
