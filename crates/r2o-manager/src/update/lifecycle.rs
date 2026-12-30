use super::*;
use std::io::{Seek, SeekFrom};
use std::process::{Command, Stdio};

const JOURNAL: &str = "update-pending.json";
const RECOVERY_RESERVE: &str = ".r2o-update-recovery";
const STARTUP_LOGS: [&str; 6] = [
    "r2o-datapath.log",
    "r2o-datapath4.log",
    "r2o-datapath6.log",
    "r2o-controller.log",
    "r2o-controller4.log",
    "r2o-controller6.log",
];
const STARTUP_LOG_LIMIT: u64 = 8 * 1024;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Transaction {
    version: u32,
    old: String,
    #[serde(default)]
    old_previous: Option<String>,
    target: String,
    #[serde(default)]
    committed: bool,
}

fn pending(root: &Path) -> Result<Option<Transaction>, UpdateError> {
    let path = root.join("state").join(JOURNAL);
    let bytes = match read_bounded(&path, 1024) {
        Ok(bytes) => bytes,
        Err(UpdateError::Io(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let tx: Transaction = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if tx.version != 1 {
        return Err(io::Error::other("неподдерживаемая версия журнала обновления").into());
    }
    Ok(Some(tx))
}

fn clear(root: &Path) -> Result<(), UpdateError> {
    let state = root.join("state");
    fs::remove_file(state.join(JOURNAL))?;
    File::open(state)?.sync_all()?;
    Ok(())
}

fn release_recovery_space(root: &Path) -> Result<(), UpdateError> {
    for directory in [root.to_owned(), root.join("state")] {
        let path = directory.join(RECOVERY_RESERVE);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => {
                fs::remove_file(path)?;
                crate::install::sync_directory(&directory)?;
            }
            Ok(_) => return Err(io::Error::other("небезопасный файл резерва отката").into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn reserve_recovery_space(root: &Path) -> Result<(), UpdateError> {
    use crate::space;
    use ring::rand::{SecureRandom, SystemRandom};

    for directory in [root.to_owned(), root.join("state")] {
        let result = (|| {
            let volume = space::volume(&directory)?;
            let size = volume.bytes(space::TRANSACTION_BYTES / 2);
            if size > volume.available {
                return Err(space::shortage(
                    "подготовка отката",
                    "Flash",
                    size,
                    Some(volume.available),
                    0,
                    "нужно сохранить место для атомарного возврата слотов",
                ));
            }
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(directory.join(RECOVERY_RESERVE))?;
            // Нули не резервируют физические блоки на сжимаемых ФС.
            let mut data = [0; 4096];
            let random = SystemRandom::new();
            let mut remaining = size;
            while remaining != 0 {
                let length = remaining.min(data.len() as u64) as usize;
                random
                    .fill(&mut data[..length])
                    .map_err(|_| io::Error::other("источник случайных данных недоступен"))?;
                file.write_all(&data[..length])?;
                remaining -= length as u64;
            }
            file.sync_all()?;
            crate::install::sync_directory(&directory)
        })();
        if let Err(error) = result {
            let error =
                if error.kind() == io::ErrorKind::StorageFull && error.raw_os_error().is_some() {
                    let volume = space::volume(&directory).ok();
                    space::shortage(
                        "подготовка отката",
                        "Flash",
                        volume.map_or(space::TRANSACTION_BYTES / 2, |volume| {
                            volume.bytes(space::TRANSACTION_BYTES / 2)
                        }),
                        volume.map(|volume| volume.available),
                        0,
                        "накопитель заполнился при записи резерва для возврата слотов",
                    )
                } else {
                    error
                };
            // Установленные слоты ещё не менялись. Освобождаем частичный резерв.
            let _ = release_recovery_space(root);
            return Err(error.into());
        }
    }
    Ok(())
}

/// Вызов адаптера ограничен, даже если дочерняя служба зависла.
fn service(root: &Path, adapter: &Path, action: &str) -> Result<(), UpdateError> {
    let mut command = Command::new(adapter);
    command.arg(action).stdin(Stdio::null());
    // Встроенные пути определяет адаптер запускаемого слота, включая старые выпуски.
    let releases = root.join("releases");
    for (variable, relative) in [
        ("R2O_FIREWALL", "router/r2o-firewall.sh"),
        ("R2O_PPE_ADAPTER", "router/r2o-ppe-deoffload.sh"),
    ] {
        if std::env::var_os(variable).is_some_and(|value| {
            let path = Path::new(&value);
            path.starts_with(&releases) && path.ends_with(relative)
        }) {
            command.env_remove(variable);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
        #[cfg(target_os = "linux")]
        {
            let owner = std::process::id();
            // Адаптер не должен продолжить фазу остановки после гибели владельца журнала.
            unsafe {
                command.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() as u32 != owner {
                        return Err(io::Error::from_raw_os_error(libc::ECHILD));
                    }
                    Ok(())
                });
            }
        }
    }
    let mut child = command.spawn()?;
    // На медленных MIPS-роутерах запуск и остановка служб занимают десятки секунд.
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else if action == "update-finish" && status.code() == Some(2) {
                // Старый S99r2o возвращает 2 для неизвестной команды.
                service(root, adapter, "update-start")
            } else {
                Err(io::Error::other(format!("{action}: {status}")).into())
            };
        }
        if Instant::now() >= deadline {
            #[cfg(unix)]
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            #[cfg(not(unix))]
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, action.to_owned()).into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn health(root: &Path, adapter: &Path, target: &str) -> Result<(), UpdateError> {
    // Три последовательных update-health на MIPS сами по себе занимают около
    // полуминуты, поэтому запас должен покрывать медленный запуск служб.
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut consecutive = 0;
    loop {
        let current = read_install_slots(root)?.ok_or(crate::InstallError::NoActiveRelease)?;
        if current.current != target {
            return Err(io::Error::other("активный слот изменился во время проверки").into());
        }
        if service(root, adapter, "update-health").is_ok() {
            consecutive += 1;
            if consecutive == 3 {
                return Ok(());
            }
        } else {
            consecutive = 0;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("службы не прошли проверку готовности").into());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn startup_log_size(path: &Path) -> Option<u64> {
    let metadata = fs::symlink_metadata(path).ok()?;
    metadata.is_file().then(|| metadata.len())
}

fn report_failed_start(root: &Path, offsets: [u64; STARTUP_LOGS.len()]) {
    let log_dir = root.join("log");
    let mut stderr = io::stderr().lock();
    for (name, offset) in STARTUP_LOGS.into_iter().zip(offsets) {
        let path = log_dir.join(name);
        let Some(size) = startup_log_size(&path) else {
            continue;
        };
        // При ротации новый файл может начинаться с нулевого смещения.
        let start = if size < offset { 0 } else { offset };
        let start = start.max(size.saturating_sub(STARTUP_LOG_LIMIT));
        if size == start {
            continue;
        }
        let mut bytes = Vec::new();
        let result = File::open(path).and_then(|mut file| {
            file.seek(SeekFrom::Start(start))?;
            file.take(size - start).read_to_end(&mut bytes)
        });
        if result.is_ok() && !bytes.is_empty() {
            let _ = writeln!(
                stderr,
                "r2o: {name}, ошибка запуска до отката:\n{}",
                String::from_utf8_lossy(&bytes).trim_end()
            );
        }
    }
}

fn recover(root: &Path, tx: &Transaction, reason: &str) -> Result<(), UpdateError> {
    let _lock = UpdateLock::acquire(root)?;
    let slots = read_install_slots(root)?.ok_or(crate::InstallError::NoActiveRelease)?;
    if tx.committed {
        return finalize(root, tx);
    }
    release_recovery_space(root)?;
    let switched = slots.current == tx.target && slots.previous.as_deref() == Some(tx.old.as_str());
    if switched {
        crate::install::restore_update_slots(
            root,
            &tx.target,
            &InstallSlots {
                current: tx.old.clone(),
                previous: tx.old_previous.clone(),
            },
        )?;
    } else if slots.current != tx.old {
        return Err(io::Error::other("активный слот не совпадает с журналом обновления").into());
    }
    clear_staged(root);
    crate::install::discard_unreferenced_releases(root)?;
    if switched {
        resume::discard(root, &tx.target);
        if let Err(error) = write_json(
            root,
            &rejected_file(&tx.target)?,
            &json!({"utc":now_epoch()}),
        ) {
            eprintln!("r2o-manager: не удалось записать отказ кандидата: {error}");
        }
    }
    let mut state = read_state(root)?;
    state["busy"] = json!("");
    state["current"] = json!(tx.old);
    state["previous"] = json!(read_install_slots(root)?.and_then(|slots| slots.previous));
    state["last_utc"] = json!(now_epoch());
    state["last_ok"] = json!(false);
    state["last_release"] = json!(tx.target);
    state["last_message"] = json!(short_error(reason));
    record(&mut state, &tx.target, false, reason);
    if release_rejected(root, &tx.target)? {
        state["bad_release"] = json!(tx.target);
    }
    write_state(root, &state)?;
    let _ = fs::remove_file(root.join("state/update-transfer.json"));
    clear(root)
}

pub(super) fn record(state: &mut Value, release: &str, healthy: bool, message: &str) {
    if !state["history"].is_array() {
        state["history"] = json!([]);
    }
    let history = state["history"].as_array_mut().expect("массив истории");
    if history.len() >= 8 {
        history.drain(..history.len() - 7);
    }
    history.push(json!({
        "release_id": release, "healthy": healthy, "utc": now_epoch(), "message": message.chars().take(160).collect::<String>(),
    }));
}

fn recover_idle(root: &Path) -> Result<(), UpdateError> {
    let _lock = UpdateLock::named(root, "update.lock", true)?;
    release_recovery_space(root)?;
    let mut state = read_state(root)?;
    if state["busy"].as_str().is_some_and(|busy| !busy.is_empty())
        || state["install_stage"] == 2 && state["last_ok"] == true
        || staged_file(root).try_exists()?
    {
        state["busy"] = json!("");
        state["last_utc"] = json!(now_epoch());
        state["last_ok"] = json!(false);
        state["last_message"] = json!("Операция обновления прервана");
        clear_staged(root);
        crate::install::recover_interrupted_extraction(root)?;
        let _ = fs::remove_file(root.join("state/update-transfer.json"));
        write_state(root, &state)?;
    }
    Ok(())
}

pub fn recover_router_update(root: &Path) -> Result<(), UpdateError> {
    let _guard = UpdateLock::named(root, "update-router.lock", true)?;
    match pending(root)? {
        Some(tx) => recover(
            root,
            &tx,
            "Прерванная установка отменена, рабочий выпуск восстановлен",
        ),
        None => recover_idle(root),
    }
}

pub fn compact_install_rollback(root: &Path) -> Result<(), UpdateError> {
    let _guard = UpdateLock::named(root, "update-router.lock", true)?;
    if pending(root)?.is_some() {
        return Err(crate::InstallError::Busy.into());
    }
    let _lock = UpdateLock::acquire(root)?;
    crate::install::cleanup_releases(root)?;
    let mut state = read_state(root)?;
    state["previous"] = Value::Null;
    write_state(root, &state)
}

pub(super) fn maintain_committed_release(root: &Path, adapter: &Path) -> Result<(), UpdateError> {
    // Планировщик уже запущен. Ждём, пока менеджер завершит проверку служб и смену слота.
    let _guard = UpdateLock::named(root, "update-router.lock", false)?;
    if pending(root)?.is_some() {
        return Ok(());
    }
    let Some(slots) = read_install_slots(root)? else {
        return Ok(());
    };
    if slots.previous.is_some() {
        let _lock = UpdateLock::acquire(root)?;
        let mut state = read_state(root)?;
        if state["phase"] == "commit"
            && state["last_ok"] == true
            && state["current"] == slots.current
        {
            crate::install::cleanup_releases(root)?;
            state["previous"] = Value::Null;
            write_state(root, &state)?;
        }
    }
    let integration = root
        .join("releases")
        .join(&slots.current)
        .join("router/integration.sh");
    if fs::symlink_metadata(integration).is_ok_and(|metadata| metadata.is_file()) {
        service(root, adapter, "update-save-recovery")?;
    }
    Ok(())
}

pub fn watch_router_update(root: &Path, adapter: &Path) -> Result<(), UpdateError> {
    let _guard = UpdateLock::named(root, "update-router.lock", false)?;
    let Some(tx) = pending(root)? else {
        return recover_idle(root);
    };
    recover_running(
        root,
        adapter,
        &tx,
        "Процесс обновления прерван, рабочий выпуск восстановлен",
    )
}

fn recover_running(
    root: &Path,
    adapter: &Path,
    tx: &Transaction,
    reason: &str,
) -> Result<(), UpdateError> {
    if !tx.committed
        && read_install_slots(root)?.is_some_and(|slots| slots.current == tx.target)
        && let Err(error) = service(root, adapter, "update-stop")
    {
        // Ошибка остановки кандидата не должна оставлять его активным.
        eprintln!("r2o-manager: остановка при восстановлении: {error}");
    }
    let recovery = recover(root, tx, reason);
    let expected = if tx.committed { &tx.target } else { &tx.old };
    if recovery.is_ok() || read_install_slots(root)?.is_some_and(|slots| slots.current == *expected)
    {
        service(root, adapter, "update-start")?;
        service(root, adapter, "update-finish")?;
    }
    recovery
}

fn watch_command(root: &Path, adapter: &Path) -> Result<std::process::Child, UpdateError> {
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("update-watch")
        .arg(root)
        .arg(adapter)
        .stdin(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    Ok(cmd.spawn()?)
}

/// Транзакция работает в самостоятельном процессе и переживает перезапуск панели.
pub fn run_router_update(
    root: &Path,
    adapter: &Path,
    architecture: &str,
    automatic: bool,
    release: Option<&str>,
    source: Option<&str>,
    previous: bool,
) -> Result<Value, UpdateError> {
    let _guard = UpdateLock::named(root, "update-router.lock", true)?;
    if let Some(tx) = pending(root)? {
        recover_running(root, adapter, &tx, "Прерванная установка отменена")?;
    } else {
        release_recovery_space(root)?;
    }
    let preflight = (|| {
        let old = read_install_slots(root)?.ok_or(crate::InstallError::NoActiveRelease)?;
        check_compatible_slot(root, &old.current)?;
        if read_install_architecture(root)?.as_deref() != Some(architecture) {
            return Err(UpdateError::InvalidArchitecture);
        }
        check_catalog_schema(root)?;
        Ok((old, watch_command(root, adapter)?))
    })();
    let (old, _watch) = report_preflight(root, release, preflight)?;
    {
        let _gate = UpdateLock::named(root, "update-cancel.lock", false)?;
        reset_cancel(root)?;
    }
    let result = if previous {
        report_preflight(
            root,
            old.previous.as_deref(),
            stage_previous(root, architecture, &old),
        )?
    } else {
        stage_update_with_policy(root, architecture, automatic, release, source)?
    };
    if result["staged"] != true {
        return Ok(result);
    }
    let target = result["release_id"]
        .as_str()
        .ok_or(UpdateError::NoStagedRelease)?;
    let mut tx = Transaction {
        version: 1,
        old: old.current,
        old_previous: old.previous,
        target: target.to_owned(),
        committed: false,
    };
    let before_stop = (|| {
        let _gate = UpdateLock::named(root, "update-cancel.lock", false)?;
        let _lock = UpdateLock::acquire(root)?;
        if read_cancel(root)? {
            return Err(cancelled());
        }
        if read_install_slots(root)?.is_none_or(|slots| slots.current != tx.old) {
            return Err(io::Error::other("исходный слот изменился при подготовке выпуска").into());
        }
        let mut state = read_state(root)?;
        state["busy"] = json!("activating");
        state["phase"] = json!("activate");
        write_state(root, &state)?;
        reserve_recovery_space(root)?;
        if let Err(error) = save(root, &tx) {
            let _ = release_recovery_space(root);
            return Err(error);
        }
        Ok(())
    })();
    if let Err(error) = before_stop {
        if let Ok(_lock) = UpdateLock::acquire(root) {
            clear_staged(root);
        }
        return report_preflight(root, Some(&tx.target), Err(error));
    }

    let mut startup_log_offsets = None;
    let outcome: Result<Value, UpdateError> = (|| {
        service(root, adapter, "update-stop")?;
        let activated = activate_staged_update(root)?;
        let log_dir = root.join("log");
        startup_log_offsets = Some(
            STARTUP_LOGS.map(|name| startup_log_size(&log_dir.join(name)).unwrap_or_default()),
        );
        service(root, adapter, "update-start")?;
        health(root, adapter, &tx.target)?;
        let _lock = UpdateLock::acquire(root)?;
        tx.committed = true;
        save(root, &tx)?;
        finalize(root, &tx)?;
        service(root, adapter, "update-finish")?;
        let mut result = activated;
        result["previous"] = Value::Null;
        Ok(result)
    })();
    match outcome {
        Ok(result) => Ok(result),
        Err(error) if pending(root)?.is_some_and(|tx| !tx.committed) => {
            if let Some(offsets) = startup_log_offsets {
                report_failed_start(root, offsets);
            }
            recover_running(root, adapter, &tx, &error.to_string())?;
            health(root, adapter, &tx.old)?;
            Err(error)
        }
        Err(error) => Err(error),
    }
}

fn report_preflight<T>(
    root: &Path,
    release: Option<&str>,
    result: Result<T, UpdateError>,
) -> Result<T, UpdateError> {
    if let Err(error) = &result {
        let persisted = (|| {
            let _lock = UpdateLock::acquire(root)?;
            let mut state = read_state(root)?;
            state["busy"] = json!("");
            state["phase"] = json!("check");
            state["install_stage"] = json!(0);
            state["last_utc"] = json!(now_epoch());
            state["last_ok"] = json!(false);
            state["last_release"] = json!(release);
            state["last_message"] = json!(short_error(&error.to_string()));
            write_state(root, &state)
        })();
        if let Err(write_error) = persisted {
            eprintln!("r2o-manager: {write_error}");
        }
    }
    result
}

fn save(root: &Path, tx: &Transaction) -> Result<(), UpdateError> {
    write_json(
        root,
        JOURNAL,
        &serde_json::to_value(tx).map_err(io::Error::other)?,
    )
}

fn finalize(root: &Path, tx: &Transaction) -> Result<(), UpdateError> {
    if read_install_slots(root)?.is_none_or(|slots| slots.current != tx.target) {
        return Err(
            io::Error::other("активный слот не совпадает с зафиксированным выпуском").into(),
        );
    }
    release_recovery_space(root)?;
    resume::discard(root, &tx.target);
    let mut state = read_state(root)?;
    state["busy"] = json!("");
    state["phase"] = json!("commit");
    state["install_stage"] = json!(4);
    state["previous"] = Value::Null;
    state["last_utc"] = json!(now_epoch());
    state["last_ok"] = json!(true);
    state["last_message"] = json!("Выпуск установлен, обязательные службы готовы");
    if let Some(blocked) = state["bad_releases"].as_object_mut() {
        blocked.remove(&tx.target);
    }
    if state["bad_release"] == tx.target {
        state["bad_release"] = json!("");
    }
    if state["history"]
        .as_array()
        .and_then(|history| history.last())
        .is_none_or(|last| last["release_id"] != tx.target || last["healthy"] != true)
    {
        record(&mut state, &tx.target, true, "Проверка служб пройдена");
    }
    write_state(root, &state)?;
    clear_rejected(root, &tx.target)?;
    crate::install::cleanup_releases(root)?;
    crate::install::refresh_launcher(root)?;
    clear(root)?;
    Ok(())
}

fn rejected_file(release: &str) -> Result<String, UpdateError> {
    crate::validate_token(release, "release_id", 128)?;
    Ok(format!("update-rejected-{release}.json"))
}

pub(super) fn release_rejected(root: &Path, release: &str) -> Result<bool, UpdateError> {
    Ok(root
        .join("state")
        .join(rejected_file(release)?)
        .try_exists()?)
}

pub(super) fn prune_rejected<'a>(
    root: &Path,
    catalog_ids: impl IntoIterator<Item = &'a str>,
) -> Result<(), UpdateError> {
    if pending(root)?.is_some() {
        return Ok(());
    }
    let published: std::collections::HashSet<_> = catalog_ids.into_iter().collect();
    let state_dir = root.join("state");
    let mut removed = false;
    for entry in fs::read_dir(&state_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(release) = name
            .to_str()
            .and_then(|name| name.strip_prefix("update-rejected-"))
            .and_then(|name| name.strip_suffix(".json"))
        else {
            continue;
        };
        if !published.contains(release)
            && rejected_file(release).is_ok()
            && entry.file_type()?.is_file()
        {
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        crate::install::sync_directory(&state_dir)?;
    }
    Ok(())
}

fn clear_rejected(root: &Path, release: &str) -> Result<(), UpdateError> {
    let state_dir = root.join("state");
    match fs::remove_file(state_dir.join(rejected_file(release)?)) {
        Ok(()) => Ok(crate::install::sync_directory(&state_dir)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn check_catalog_schema(root: &Path) -> Result<(), UpdateError> {
    #[derive(serde::Deserialize)]
    struct Schema {
        schema: Option<u32>,
    }
    let path = root.join("state/catalog.json");
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 64 * 1024 * 1024 {
        return Err(io::Error::other("небезопасный обученный каталог").into());
    }
    let schema: Schema = serde_json::from_reader(BufReader::new(file.take(64 * 1024 * 1024 + 1)))
        .map_err(io::Error::other)?;
    if schema.schema.is_some_and(|version| version != 1) {
        return Err(io::Error::other("версия обученного каталога не поддерживается").into());
    }
    Ok(())
}

fn stage_previous(
    root: &Path,
    architecture: &str,
    slots: &InstallSlots,
) -> Result<Value, UpdateError> {
    let _lock = UpdateLock::acquire(root)?;
    clear_staged(root);
    let previous = slots
        .previous
        .as_deref()
        .ok_or(crate::InstallError::NoPreviousRelease)?;
    check_compatible_slot(root, previous)?;
    crate::install::prepare_previous_builds(root, previous)?;
    write_staged(
        root,
        &json!({"release_id":previous,"architecture":architecture,"kind":"previous"}),
    )?;
    Ok(json!({"staged":true,"release_id":previous}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn idle_recovery_reclaims_the_transaction_reserve() {
        let temp = super::super::tests::TestDir::new();
        let root = &temp.0;
        let state = root.join("state");
        fs::create_dir_all(&state).unwrap();
        let user_file = root.join("config");
        fs::write(&user_file, "MODE=observe\n").unwrap();
        reserve_recovery_space(root).unwrap();
        for directory in [root, &state] {
            let reserve = fs::metadata(directory.join(RECOVERY_RESERVE)).unwrap();
            assert!(reserve.len() >= crate::space::TRANSACTION_BYTES / 2);
        }
        recover_idle(root).unwrap();
        assert!(!root.join(RECOVERY_RESERVE).exists());
        assert!(!state.join(RECOVERY_RESERVE).exists());
        assert_eq!(fs::read_to_string(&user_file).unwrap(), "MODE=observe\n");
    }

    #[test]
    #[cfg(unix)]
    fn recovery_files_are_saved_only_after_the_transaction_finishes() {
        use std::os::unix::fs::PermissionsExt;

        let temp = super::super::tests::TestDir::new();
        let root = &temp.0;
        let router = root.join("releases/r2o-target/router");
        fs::create_dir_all(&router).unwrap();
        fs::create_dir(root.join("state")).unwrap();
        fs::write(
            root.join("release-slots"),
            "R2O-RELEASE-SLOTS-1\nr2o-target\n-\n",
        )
        .unwrap();
        let adapter = router.join("S99r2o");
        let action = router.join("action");
        fs::write(
            &adapter,
            "#!/bin/sh\nprintf '%s\\n' \"$1\" > \"${0%/*}/action\"\n",
        )
        .unwrap();
        fs::set_permissions(&adapter, fs::Permissions::from_mode(0o755)).unwrap();
        maintain_committed_release(root, &adapter).unwrap();
        assert!(!action.exists());

        fs::write(router.join("integration.sh"), "#!/bin/sh\n").unwrap();
        let mut tx = Transaction {
            version: 1,
            old: "r2o-old".into(),
            old_previous: None,
            target: "r2o-target".into(),
            committed: false,
        };
        for committed in [false, true] {
            tx.committed = committed;
            save(root, &tx).unwrap();
            maintain_committed_release(root, &adapter).unwrap();
            assert!(!action.exists());
        }

        clear(root).unwrap();
        maintain_committed_release(root, &adapter).unwrap();
        assert_eq!(
            fs::read_to_string(action).unwrap(),
            "update-save-recovery\n"
        );
    }

    #[test]
    #[cfg(unix)]
    fn only_legacy_adapter_repeats_start_after_finish() {
        use std::os::unix::fs::PermissionsExt;
        let temp = super::super::tests::TestDir::new();
        let root = &temp.0;
        let adapter = root.join("adapter");
        for (code, expected) in [(1, false), (2, true)] {
            fs::write(&adapter, format!("#!/bin/sh\ncase \"$1\" in update-finish) exit {code};; update-start) exit 0;; *) exit 99;; esac\n")).unwrap();
            fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(service(root, &adapter, "update-finish").is_ok(), expected);
        }
    }

    #[test]
    #[cfg(unix)]
    fn ten_healthy_updates_leave_one_slot() {
        use std::os::unix::fs::PermissionsExt;
        let temp = super::super::tests::TestDir::new();
        let root = &temp.0.join("root");
        let bundle = temp.0.join("bundle");
        fs::create_dir_all(bundle.join("builds")).unwrap();
        for component in [
            "datapath",
            "controller",
            "panel",
            "telegram",
            "manager",
            "fetch",
        ] {
            let file = bundle
                .join("builds")
                .join(format!("r2o-{component}-linux-mipsel"));
            fs::write(&file, component).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let catalog = b"{\"schema\":1,\"boxes\":[]}";
        fs::create_dir_all(root.join("state")).unwrap();
        fs::write(root.join("config"), "MODE=observe\n").unwrap();
        fs::write(root.join("state/catalog.json"), catalog).unwrap();
        crate::activate_bundle(root, &bundle, "r2o-0", "mipsel").unwrap();
        for step in 1..=10 {
            let tx = Transaction {
                version: 1,
                old: format!("r2o-{}", step - 1),
                old_previous: None,
                target: format!("r2o-{step}"),
                committed: false,
            };
            let slots = crate::activate_bundle(root, &bundle, &tx.target, "mipsel").unwrap();
            assert_eq!(slots.previous.as_deref(), Some(tx.old.as_str()));
            let tx = Transaction {
                committed: true,
                ..tx
            };
            save(root, &tx).unwrap();
            recover_router_update(root).unwrap();
            let slots = read_install_slots(root).unwrap().unwrap();
            assert_eq!(slots.current, tx.target);
            assert_eq!(slots.previous, None);
            assert!(read_state(root).unwrap()["previous"].is_null());
            assert_eq!(fs::read_dir(root.join("releases")).unwrap().count(), 1);
            assert!(!root.join("state").join(JOURNAL).exists());
        }
        assert_eq!(fs::read(root.join("config")).unwrap(), b"MODE=observe\n");
        assert_eq!(fs::read(root.join("state/catalog.json")).unwrap(), catalog);
    }
}
