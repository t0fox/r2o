use super::*;
use flate2::{Compression, write::GzEncoder};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;
use sha2::{Digest, Sha256};

const ABI: &str = "x86_64-musl";

struct Fixture {
    temp: PathBuf,
    root: PathBuf,
    signer: Ed25519KeyPair,
}

impl Fixture {
    fn new() -> Self {
        let mut nonce = [0; 8];
        assert!(r2o_core::random::fill_exact(&mut nonce));
        let temp =
            std::env::temp_dir().join(format!("r2o-warp-fixture-{:x}", u64::from_ne_bytes(nonce)));
        let root = temp.join("r2o");
        let active = root.join("releases/test-core");
        fs::create_dir_all(&active).unwrap();
        fs::create_dir(root.join("state")).unwrap();
        fs::write(
            root.join("release-slots"),
            b"R2O-RELEASE-SLOTS-1\ntest-core\n-\n",
        )
        .unwrap();
        fs::write(active.join("release-architecture"), ABI).unwrap();
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        Self { temp, root, signer }
    }

    fn release(&self, sequence: u64, marker: &str, abi: &str, extra_file: bool) -> PathBuf {
        let directory = self.temp.join(format!("fixture-{sequence}"));
        fs::create_dir(&directory).unwrap();
        let archive = directory.join("archive.tar.gz");
        let mut tar = tar::Builder::new(GzEncoder::new(
            File::create(&archive).unwrap(),
            Compression::fast(),
        ));
        let mut expanded = 0;
        for (name, _) in REQUIRED_FILES
            .into_iter()
            .chain((sequence > 1).then_some(FLAGS_FILE))
        {
            let bytes = if name == BINARY {
                elf()
            } else {
                b"test license".to_vec()
            };
            append(&mut tar, name, &bytes);
            expanded += bytes.len();
        }
        if extra_file {
            append(&mut tar, "foreign.sh", b"test");
            expanded += 4;
        }
        tar.into_inner().unwrap().finish().unwrap();
        let compressed = fs::read(&archive).unwrap();
        let manifest = serde_json::to_vec(&json!({
            "release_id": format!("warp-{sequence}"),
            "version": sequence.to_string(),
            "notes": marker,
            "metadata": {
                "format": 2, "state_format": 1, "config_format": 1,
                "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "title": marker, "created_utc": 1, "sequence": sequence,
            },
            "assets": {
                abi: { "sha256": crate::to_hex(&Sha256::digest(&compressed)),
                    "bytes": compressed.len(), "expanded": expanded }
            },
        }))
        .unwrap();
        fs::write(directory.join(MANIFEST), &manifest).unwrap();
        fs::write(
            directory.join(SIGNATURE),
            self.signer.sign(&manifest).as_ref(),
        )
        .unwrap();
        directory
    }

    fn install(
        &self,
        directory: &Path,
        check: fn(&Path) -> Result<(), UpdateError>,
    ) -> Result<Status, UpdateError> {
        self.install_with_dependencies(directory, check, || Ok(()))
    }

    fn install_with_dependencies(
        &self,
        directory: &Path,
        check: fn(&Path) -> Result<(), UpdateError>,
        prepare: impl FnOnce() -> Result<(), UpdateError>,
    ) -> Result<Status, UpdateError> {
        install(
            &self.root,
            Source::Local {
                manifest: &directory.join(MANIFEST),
                signature: &directory.join(SIGNATURE),
                archive: &directory.join("archive.tar.gz"),
            },
            self.signer.public_key().as_ref(),
            check,
            prepare,
        )
    }

    fn state(&self) -> PathBuf {
        self.root.join("state/warp")
    }
}

#[test]
fn dependency_failure_preserves_active_release() {
    let fixture = Fixture::new();
    let first = fixture.release(10, super::super::DESCRIPTION, ABI, false);
    let next = fixture.release(11, super::super::DESCRIPTION, ABI, false);
    let initial = fixture.install(&first, runtime_check).unwrap();
    for package in [&first, &next] {
        let error = fixture
            .install_with_dependencies(package, runtime_check, || Err(invalid("kmod-tun")))
            .unwrap_err();
        assert!(error.to_string().contains("kmod-tun"));
        assert_eq!(status(&fixture.root).unwrap(), initial);
    }
    let archive = next.join("archive.tar.gz");
    let mut tampered = fs::read(&archive).unwrap();
    tampered[0] ^= 1;
    fs::write(archive, tampered).unwrap();
    assert!(
        fixture
            .install_with_dependencies(&next, runtime_check, || panic!("пакет не проверен"))
            .is_err()
    );
    assert_eq!(status(&fixture.root).unwrap(), initial);
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp);
    }
}

fn append(tar: &mut tar::Builder<GzEncoder<File>>, name: &str, bytes: &[u8]) {
    let mut entry = tar::Header::new_ustar();
    entry.set_mode(0o755);
    entry.set_size(bytes.len() as u64);
    entry.set_entry_type(tar::EntryType::Regular);
    entry.set_cksum();
    tar.append_data(&mut entry, name, bytes).unwrap();
}

fn elf() -> Vec<u8> {
    // Статический ELF для стенда. Его единственное действие — выход с кодом 0.
    let mut file = vec![0; 129];
    file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    file[16..18].copy_from_slice(&2u16.to_le_bytes());
    file[18..20].copy_from_slice(&62u16.to_le_bytes());
    file[20..24].copy_from_slice(&1u32.to_le_bytes());
    file[24..32].copy_from_slice(&0x0040_0078u64.to_le_bytes());
    file[32..40].copy_from_slice(&64u64.to_le_bytes());
    file[52..54].copy_from_slice(&64u16.to_le_bytes());
    file[54..56].copy_from_slice(&56u16.to_le_bytes());
    file[56..58].copy_from_slice(&1u16.to_le_bytes());
    file[64..68].copy_from_slice(&1u32.to_le_bytes());
    file[68..72].copy_from_slice(&5u32.to_le_bytes());
    file[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    file[96..104].copy_from_slice(&129u64.to_le_bytes());
    file[104..112].copy_from_slice(&129u64.to_le_bytes());
    file[112..120].copy_from_slice(&4096u64.to_le_bytes());
    file[120..129].copy_from_slice(&[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
    file
}

#[test]
fn signed_install_update_rollback_and_purge() {
    let fixture = Fixture::new();
    let first = fixture.release(10, super::super::DESCRIPTION, ABI, false);
    let next = fixture.release(11, super::super::DESCRIPTION, ABI, false);
    let builds = fixture.root.join("releases/test-core/builds");
    fs::create_dir(&builds).unwrap();
    fs::create_dir(fixture.root.join("log")).unwrap();
    let telegram = builds.join(format!("r2o-telegram-linux-{ABI}"));
    fs::write(
        &telegram,
        b"#!/bin/sh\nset -eu\ntest \"$1\" = --refresh-warp-games\ntest -x \"$R2O_DIR/modules/warp/current/r2o-warp\"\nprintf ready > \"$R2O_DIR/state/warp/games-fixture.txt\"\n",
    )
    .unwrap();
    fs::set_permissions(telegram, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(status(&fixture.root).unwrap(), Status::default());
    let initial = fixture.install(&first, runtime_check).unwrap();
    assert_eq!(initial.release.as_deref(), Some("warp-10"));
    assert!(!initial.rollback);
    assert_eq!(fixture.state().metadata().unwrap().mode() & 0o777, 0o700);
    let first_refresh = fixture.state().join("games-fixture.txt");
    let deadline = Instant::now() + Duration::from_secs(3);
    while !fs::read(&first_refresh).is_ok_and(|bytes| bytes == b"ready") {
        assert!(
            Instant::now() < deadline,
            "не запущено первое обновление каталогов WARP"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let ui_asset = Layout::new(&fixture.root).module.join("current/warp.js");
    assert_eq!(fs::read(&ui_asset).unwrap(), b"test license");
    assert_eq!(ui_asset.metadata().unwrap().mode() & 0o777, 0o644);
    let account = fixture.state().join("account.json");
    fs::write(&account, b"private fixture").unwrap();

    assert!(
        fixture
            .install(&next, |_| Err(invalid("imitation of launch failure")))
            .is_err()
    );
    assert_eq!(status(&fixture.root).unwrap(), initial);
    let lock = Layout::new(&fixture.root)
        .stop_and_lock(None)
        .unwrap()
        .unwrap();
    assert!(fixture.install(&next, runtime_check).is_err());
    assert_eq!(status(&fixture.root).unwrap(), initial);
    drop(lock);

    let updated = fixture.install(&next, runtime_check).unwrap();
    assert_eq!(updated.release.as_deref(), Some("warp-11"));
    assert!(updated.rollback);
    assert_eq!(fs::read(&account).unwrap(), b"private fixture");
    assert!(fixture.install(&first, runtime_check).is_err());
    assert_eq!(rollback(&fixture.root, runtime_check).unwrap(), initial);
    assert!(fixture.install(&first, runtime_check).is_err());
    assert_eq!(fs::read(&account).unwrap(), b"private fixture");
    assert_eq!(fixture.install(&next, runtime_check).unwrap(), updated);
    let runtime = fixture.temp.join("runtime/warp");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&runtime)
        .unwrap();
    fs::write(runtime.join("scan.json"), b"fixture").unwrap();
    fs::write(runtime.join(".warp-0123456789abcdef.tmp"), b"fixture").unwrap();
    let sibling = runtime.parent().unwrap().join("keep.json");
    fs::write(&sibling, b"preserved").unwrap();
    assert_eq!(
        remove_with_runtime(&fixture.root, &runtime).unwrap(),
        Status::default()
    );
    assert_eq!(
        remove_with_runtime(&fixture.root, &runtime).unwrap(),
        Status::default()
    );
    assert!(!runtime.exists());
    assert!(sibling.exists());
    assert!(!account.exists());
    assert!(!Layout::new(&fixture.root).module.exists());
}

#[test]
fn rejects_signature_domain_abi_digest_and_unexpected_archive_entries() {
    let fixture = Fixture::new();
    let marker = super::super::DESCRIPTION;
    let wrong_domain = fixture.release(20, "R2O main release", ABI, false);
    let bad_abi = fixture.release(21, marker, "mipsel", false);
    let bad_signature = fixture.release(22, marker, ABI, false);
    let bad_digest = fixture.release(23, marker, ABI, false);
    let bad_archive = fixture.release(24, marker, ABI, true);
    fs::write(
        bad_signature.join(SIGNATURE),
        [0; SIGNATURE_MAX_BYTES as usize],
    )
    .unwrap();
    let mut bytes = fs::read(bad_digest.join("archive.tar.gz")).unwrap();
    bytes[10] ^= 1;
    fs::write(bad_digest.join("archive.tar.gz"), bytes).unwrap();
    for invalid in [
        wrong_domain,
        bad_abi,
        bad_signature,
        bad_digest,
        bad_archive,
    ] {
        assert!(fixture.install(&invalid, runtime_check).is_err());
        assert_eq!(status(&fixture.root).unwrap(), Status::default());
    }
}

#[test]
fn rejects_foreign_module_symlink() {
    let fixture = Fixture::new();
    let release = fixture.release(30, super::super::DESCRIPTION, ABI, false);
    let outside = fixture.temp.join("foreign");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("sentinel"), b"foreign").unwrap();
    symlink(&outside, fixture.root.join("modules")).unwrap();
    assert!(fixture.install(&release, runtime_check).is_err());
    assert!(remove_with_runtime(&fixture.root, &fixture.temp.join("warp")).is_err());
    assert_eq!(fs::read(outside.join("sentinel")).unwrap(), b"foreign");
}
