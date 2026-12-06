use super::super::{FetchFuture, FetchResponse, ListPaths};
use super::*;
use serde_json::json;
use std::collections::VecDeque;
use std::fs;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "r2o-games-tests-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Expect {
    url: String,
    etag: Option<&'static str>,
    response: FetchResponse,
}

#[derive(Default)]
struct Fixture(Mutex<VecDeque<Expect>>);

impl Fixture {
    fn enqueue(&self, url: String, etag: Option<&'static str>, response: FetchResponse) {
        self.0.lock().unwrap().push_back(Expect {
            url,
            etag,
            response,
        });
    }

    fn tree(
        &self,
        revision: u8,
        etag: &'static str,
        prior: Option<&'static str>,
        files: &[(&str, &[u8])],
    ) {
        let tree: Vec<_> = files
            .iter()
            .map(|(path, bytes)| {
                json!({
                    "path": path, "mode": "100644", "type": "blob", "size": bytes.len(),
                    "sha": blob_sha(bytes)
                })
            })
            .collect();
        let body = serde_json::to_vec(&json!({
            "sha": format!("{revision:02x}").repeat(20),
            "truncated": false,
            "tree": tree
        }))
        .unwrap();
        self.enqueue(
            TREE_URL.into(),
            prior,
            FetchResponse {
                status: 200,
                body,
                etag: Some(etag.into()),
            },
        );
    }

    fn raw(&self, path: &str, body: &[u8]) {
        self.enqueue(
            format!("{RAW_BASE}/{path}"),
            None,
            FetchResponse {
                status: 200,
                body: body.to_vec(),
                etag: None,
            },
        );
    }

    fn drained(&self) {
        assert!(self.0.lock().unwrap().is_empty());
    }
}

impl ListFetch for Fixture {
    fn get<'a>(&'a self, url: &'a str, max: usize, etag: Option<&'a str>) -> FetchFuture<'a> {
        Box::pin(async move {
            let item = self
                .0
                .lock()
                .unwrap()
                .pop_front()
                .expect("лишний HTTP-запрос");
            assert_eq!(item.url, url);
            assert_eq!(item.etag, etag);
            assert!(item.response.body.len() <= max);
            Ok(item.response)
        })
    }
}

fn updater(path: &Path) -> ListUpdater<Fixture> {
    ListUpdater::new(
        Fixture::default(),
        ListPaths {
            r2o_dir: path.to_owned(),
            dir: path.join("state/lists"),
            log: path.join("log/lists.log"),
        },
    )
}

const INDEX: &[u8] = br#"{"game_map":{"Steam":["steam"],"FirstGame":["first game"]}}"#;
const FIRST: &[u8] =
    b"*.API.Test\n*.api.test.\napi.test\n104.16.0.7/12\n104.16.0.0/12\n2606:4700:4710::3/48\n";
const STEAM: &[u8] = b"steampowered.com\n";

fn seed(updater: &ListUpdater<Fixture>) {
    updater.fetch.tree(
        1,
        "W/\"first\"",
        None,
        &[
            ("sources.json", INDEX),
            ("games/Steam.txt", STEAM),
            ("games/FirstGame.txt", FIRST),
        ],
    );
    updater.fetch.raw("sources.json", INDEX);
    updater.fetch.raw("games/FirstGame.txt", FIRST);
    updater.fetch.raw("games/Steam.txt", STEAM);
}

#[tokio::test]
async fn warp_games_discovers_profiles_and_reuses_etag_and_unchanged_files() {
    let dir = TempDir::new();
    let updater = updater(&dir.0);
    seed(&updater);
    let first = updater.update_game_catalog(&dir.0).await.unwrap();
    assert!(first.changed);
    assert_eq!((first.profiles, first.entries), (2, 5));
    let path = dir.0.join("games.json");
    let original = fs::read(&path).unwrap();
    let catalog = read_catalog(&path).unwrap();
    assert_eq!(catalog.profiles[0].domains, ["*.api.test", "api.test"]);
    assert_eq!(
        catalog.profiles[0].prefixes,
        ["104.16.0.0/12", "2606:4700:4710::/48"]
    );
    assert!(catalog.profiles[0].broad);
    assert_eq!(catalog.profiles[1].kind, ProfileKind::Platform);

    updater.fetch.enqueue(
        TREE_URL.into(),
        Some("W/\"first\""),
        FetchResponse {
            status: 304,
            body: vec![],
            etag: None,
        },
    );
    let same = updater.update_game_catalog(&dir.0).await.unwrap();
    assert!(!same.changed);
    assert_eq!(fs::read(&path).unwrap(), original);

    let new_index =
        br#"{"game_map":{"Steam":["steam"],"FirstGame":["first game"],"Another":["new game"]}}"#;
    let new_list = b"play.test\n";
    updater.fetch.tree(
        2,
        "\"second\"",
        Some("W/\"first\""),
        &[
            ("sources.json", new_index),
            ("games/Steam.txt", STEAM),
            ("games/FirstGame.txt", FIRST),
            ("games/Another.txt", new_list),
        ],
    );
    updater.fetch.raw("sources.json", new_index);
    updater.fetch.raw("games/Another.txt", new_list);
    let newer = updater.update_game_catalog(&dir.0).await.unwrap();
    assert!(newer.changed);
    assert_eq!((newer.profiles, newer.entries), (3, 6));
    let newer = read_catalog(&path).unwrap();
    assert_eq!(newer.profiles[0].title, "New game");
    updater.fetch.drained();
}

#[tokio::test]
async fn warp_games_keeps_last_good_after_digest_mismatch_and_invalid_prefix() {
    let dir = TempDir::new();
    let updater = updater(&dir.0);
    seed(&updater);
    updater.update_game_catalog(&dir.0).await.unwrap();
    let path = dir.0.join("games.json");
    let original = fs::read(&path).unwrap();

    let new_profile = b"game.test\n";
    updater.fetch.tree(
        2,
        "\"second\"",
        Some("W/\"first\""),
        &[
            ("sources.json", INDEX),
            ("games/Steam.txt", STEAM),
            ("games/FirstGame.txt", new_profile),
        ],
    );
    updater.fetch.raw("sources.json", INDEX);
    updater.fetch.raw("games/FirstGame.txt", b"bait.test\n");
    assert!(
        updater
            .update_game_catalog(&dir.0)
            .await
            .unwrap_err()
            .contains("не соответствует")
    );
    assert_eq!(fs::read(&path).unwrap(), original);

    let invalid = b"10.0.0.1/8\n";
    updater.fetch.tree(
        3,
        "\"third\"",
        Some("W/\"first\""),
        &[
            ("sources.json", INDEX),
            ("games/Steam.txt", STEAM),
            ("games/FirstGame.txt", invalid),
        ],
    );
    updater.fetch.raw("sources.json", INDEX);
    updater.fetch.raw("games/FirstGame.txt", invalid);
    assert!(
        updater
            .update_game_catalog(&dir.0)
            .await
            .unwrap_err()
            .contains("недопустимая запись")
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    updater.fetch.drained();
}

#[tokio::test]
async fn warp_games_refuses_fetch_without_module_and_serializes_installed_refreshes() {
    let dir = TempDir::new();
    let updater = updater(&dir.0);
    assert!(
        updater
            .refresh_warp_games()
            .await
            .unwrap_err()
            .contains("не установлен")
    );
    updater.fetch.drained();
    let active = dir.0.join("modules/warp/current");
    fs::create_dir_all(&active).unwrap();
    fs::write(active.join("r2o-warp"), b"fixture").unwrap();
    fs::create_dir(dir.0.join("state")).unwrap();
    let path = dir.0.join("state/warp");
    provision_state(&path);
    let state = StateDirectory::open(&dir.0).unwrap();
    let locked = state.lock().unwrap();
    assert!(
        updater
            .refresh_warp_games()
            .await
            .unwrap_err()
            .contains("состояние игровых профилей")
    );
    updater.fetch.drained();
    drop(locked);
    seed(&updater);
    updater.refresh_warp_games().await.unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(dir.0.join("state/warp"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(dir.0.join("state/warp/games.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn warp_games_never_recreates_removed_state_or_writes_into_a_new_install() {
    let dir = TempDir::new();
    fs::create_dir(dir.0.join("state")).unwrap();
    let path = dir.0.join("state/warp");
    assert!(StateDirectory::open(&dir.0).is_err());
    assert!(!path.exists());
    provision_state(&path);
    let previous = StateDirectory::open(&dir.0).unwrap();
    fs::remove_dir(&path).unwrap();
    assert!(atomic_write(&previous.path.join("games.json"), b"fixture").is_err());
    assert!(!path.exists());
    provision_state(&path);
    assert!(atomic_write(&previous.path.join("games.json"), b"fixture").is_err());
    assert!(!path.join("games.json").exists());
}

fn provision_state(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    #[cfg(not(unix))]
    fs::create_dir(path).unwrap();
}

#[tokio::test]
#[ignore = "требуется checkout источника в R2O_WARP_GAMES_FIXTURE"]
async fn warp_games_upstream_checkout_matches_validation() {
    let root = PathBuf::from(std::env::var_os("R2O_WARP_GAMES_FIXTURE").unwrap());
    let target = TempDir::new();
    let updater = updater(&target.0);
    let mut files = BTreeMap::new();
    files.insert(
        "sources.json".to_string(),
        fs::read(root.join("sources.json")).unwrap(),
    );
    for file in fs::read_dir(root.join("games")).unwrap() {
        let path = file.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("txt") {
            continue;
        }
        let name = path.file_name().unwrap().to_str().unwrap();
        files.insert(format!("games/{name}"), fs::read(&path).unwrap());
    }
    let entries: Vec<_> = files
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    updater.fetch.tree(1, "\"checkout\"", None, &entries);
    updater
        .fetch
        .raw("sources.json", &files.remove("sources.json").unwrap());
    for (path, body) in &files {
        updater.fetch.raw(path, body);
    }

    let start = std::time::Instant::now();
    let summary = updater.update_game_catalog(&target.0).await.unwrap();
    let milliseconds = start.elapsed().as_millis();
    assert_eq!(summary.profiles, files.len());
    assert!(summary.entries > 0 && summary.entries <= MAX_CATALOG_DOMAINS + MAX_CATALOG_PREFIXES);
    assert!(read_catalog(&target.0.join("games.json")).is_some());
    println!(
        "профилей: {}, записей: {}, байт: {}, обновление на стенде: {milliseconds} мс",
        summary.profiles,
        summary.entries,
        fs::metadata(target.0.join("games.json")).unwrap().len()
    );
    updater.fetch.drained();
}
