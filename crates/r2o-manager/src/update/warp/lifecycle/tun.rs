use crate::UpdateError;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const PACKAGE_TIMEOUT: Duration = Duration::from_secs(180);

pub(in super::super) fn prepare_dependencies() -> Result<(), UpdateError> {
    if !Path::new("/etc/openwrt_release").is_file() {
        return Ok(());
    }

    if tun_available() || load_tun() {
        return Ok(());
    }

    let result = if let Some(apk) = system_command("apk") {
        super::run_bounded(
            command(apk).args(["-U", "add", "kmod-tun"]),
            PACKAGE_TIMEOUT,
            "apk -U add kmod-tun",
        )
    } else if let Some(opkg) = system_command("opkg") {
        super::run_bounded(command(&opkg).arg("update"), PACKAGE_TIMEOUT, "opkg update").and_then(
            |()| {
                super::run_bounded(
                    command(opkg).args(["install", "kmod-tun"]),
                    PACKAGE_TIMEOUT,
                    "opkg install kmod-tun",
                )
            },
        )
    } else {
        Err(io::Error::other("не найден штатный apk или opkg").into())
    };
    result.map_err(|error| {
        io::Error::other(format!(
            "не удалось установить kmod-tun. Проверьте репозитории прошивки и совместимость пакета с текущим ядром. {error}"
        ))
    })?;

    if tun_available() || load_tun() {
        return Ok(());
    }
    Err(io::Error::other("пакет kmod-tun установлен, но /dev/net/tun недоступен").into())
}

fn tun_available() -> bool {
    let path = Path::new("/dev/net/tun");
    File::open(path)
        .and_then(|file| file.metadata())
        .is_ok_and(|metadata| metadata.file_type().is_char_device())
}

fn load_tun() -> bool {
    if let Some(modprobe) = system_command("modprobe") {
        let _ = super::run_bounded(
            command(modprobe).arg("tun"),
            Duration::from_secs(5),
            "загрузка модуля tun",
        );
    }
    tun_available()
}

fn system_command(name: &str) -> Option<std::path::PathBuf> {
    SYSTEM_PATH
        .split(':')
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.is_file())
}

fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command.env("PATH", SYSTEM_PATH);
    command
}
