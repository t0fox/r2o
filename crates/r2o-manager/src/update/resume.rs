use super::*;
use serde::{Deserialize, Serialize};

const RECORD: &str = "update-download-resume.json";
const RECORD_LIMIT: u64 = 2 * MANIFEST_MAX_BYTES + 2048;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    architecture: String,
    manifest: String,
    signature: Vec<u8>,
}

pub(super) struct VerifiedDownload {
    pub(super) manifest: crate::ReleaseManifest,
    pub(super) manifest_bytes: Vec<u8>,
    pub(super) signature: Vec<u8>,
    pub(super) archive_path: PathBuf,
    pub(super) asset_key: String,
}

pub(super) fn save(
    root: &Path,
    asset_key: &str,
    manifest: &[u8],
    signature: &[u8],
) -> Result<(), UpdateError> {
    // Записываем только после сверки с подписанным каталогом. На диске
    // лежит точный текст подписи, а не восстановленный serde-манифест.
    let record = Record {
        // Старый менеджер сопоставляет полный архив по имени ABI. Запись
        // компактного архива он пропустит и заново выберет полный.
        architecture: asset_key.to_owned(),
        manifest: std::str::from_utf8(manifest)
            .map_err(io::Error::other)?
            .to_owned(),
        signature: signature.to_vec(),
    };
    write_json(
        root,
        RECORD,
        &serde_json::to_value(record).map_err(io::Error::other)?,
    )
}

fn read(root: &Path) -> Option<(Record, crate::ReleaseManifest)> {
    let path = root.join("state").join(RECORD);
    if !fs::symlink_metadata(&path).ok()?.is_file() {
        return None;
    }
    let record: Record = serde_json::from_slice(&read_bounded(&path, RECORD_LIMIT).ok()?).ok()?;
    let manifest =
        verify_manifest(record.manifest.as_bytes(), &record.signature, PUBLIC_KEY).ok()?;
    Some((record, manifest))
}

pub(super) fn complete(
    root: &Path,
    architecture: &str,
    requested: Option<&str>,
) -> Option<VerifiedDownload> {
    let (record, manifest) = read(root)?;
    if crate::install::ReleaseAssetKind::from_key(architecture, &record.architecture).is_none()
        || !matches_selection(root, &manifest, requested)
    {
        return None;
    }
    let asset = manifest.assets.get(&record.architecture)?;
    let archive_path = mirrors::cached_complete(root, asset)?;
    // Длина нужна только для выбора пути. prepare_download проверит
    // целиком SHA-256 до использования данных из архива.
    Some(VerifiedDownload {
        manifest,
        manifest_bytes: record.manifest.into_bytes(),
        signature: record.signature,
        archive_path,
        asset_key: record.architecture,
    })
}

fn matches_selection(
    root: &Path,
    manifest: &crate::ReleaseManifest,
    requested: Option<&str>,
) -> bool {
    let head = root.join("state/update-catalog-head.json");
    read_bounded(&head, 1024)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|head| {
            let Some(sequence) = head["catalog_sequence"].as_u64() else {
                return false;
            };
            if !catalog::installed_sequence(root).is_ok_and(|installed| sequence >= installed) {
                return false;
            }
            match requested {
                Some(id) => id == manifest.release_id && manifest.sequence() <= sequence,
                None => {
                    head["catalog_tag"] == manifest.release_id && sequence == manifest.sequence()
                }
            }
        })
}

pub(super) fn discard(root: &Path, release: &str) {
    let Some((record, manifest)) = read(root) else {
        return;
    };
    if manifest.release_id != release {
        return;
    }
    if let Some(asset) = manifest.assets.get(&record.architecture) {
        mirrors::discard_cached(root, asset);
    }
    let _ = fs::remove_file(root.join("state").join(RECORD));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_selection_requires_the_cached_release_or_verified_head() {
        let temp = super::super::tests::TestDir::new();
        let root = &temp.0;
        let manifest = crate::ReleaseManifest {
            release_id: "r2o-cached".into(),
            version: String::new(),
            notes: String::new(),
            assets: Default::default(),
            metadata: Some(crate::ReleaseMetadata {
                format: 1,
                state_format: 1,
                config_format: 1,
                commit: String::new(),
                title: String::new(),
                created_utc: 0,
                sequence: 123,
                r2_url: None,
            }),
        };
        assert!(!matches_selection(root, &manifest, Some("r2o-cached")));
        assert!(!matches_selection(root, &manifest, None));
        write_json(
            root,
            "update-catalog-head.json",
            &json!({"catalog_tag":"r2o-cached","catalog_sequence":124}),
        )
        .unwrap();
        assert!(!matches_selection(root, &manifest, None));
        assert!(matches_selection(root, &manifest, Some("r2o-cached")));
        assert!(!matches_selection(root, &manifest, Some("r2o-other")));
        write_json(
            root,
            "update-catalog-head.json",
            &json!({"catalog_tag":"r2o-cached","catalog_sequence":123}),
        )
        .unwrap();
        assert!(matches_selection(root, &manifest, None));
        let router = root.join("releases/r2o-newer/router");
        fs::create_dir_all(&router).unwrap();
        fs::write(router.join("update-sequence"), b"125\n").unwrap();
        fs::write(
            root.join("release-slots"),
            b"R2O-RELEASE-SLOTS-1\nr2o-newer\n-\n",
        )
        .unwrap();
        assert!(!matches_selection(root, &manifest, None));
        assert!(!matches_selection(root, &manifest, Some("r2o-cached")));
    }
}
