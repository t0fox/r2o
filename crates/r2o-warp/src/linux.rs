mod fw4;
mod gaming;
mod xtables;

use crate::{MTU, games::Plan, invalid, routing::Routing};
use std::cell::Cell;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use r2o_core::warp::INTERFACE as TUN;
const TABLE: &str = "r2o_warp";
const OWNER: &str = "comment \"r2o-warp-managed\"";
const MARK: &str = "0x2000002";
const ROUTE: &str = "242";
const PRIORITY: &str = "32765";
const NET_TIMEOUT: Duration = Duration::from_secs(2);
const BYPASS4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/3",
];
const BYPASS6: &[&str] = &["::/96", "fc00::/7", "fe80::/10", "ff00::/8"];

pub(crate) struct Routes {
    tun: File,
    ipv4_rule: bool,
    ipv6_rule: bool,
    firewall: Option<Firewall>,
}

enum Firewall {
    Nft {
        last_forward_check: Cell<Instant>,
        games: gaming::NftGames,
    },
    Xtables(xtables::Rules),
}

pub(crate) fn check(settings: &Routing) -> io::Result<()> {
    if settings.lan.is_empty() {
        return Err(invalid("укажите входной LAN-интерфейс в настройках WARP"));
    }
    if !Path::new("/dev/net/tun").exists() {
        if Path::new("/etc/openwrt_release").is_file() {
            return Err(io::Error::other(
                "устройство /dev/net/tun недоступно. Проверьте kmod-tun для текущего ядра OpenWrt",
            ));
        }
        return Err(io::Error::other("платформа не предоставляет /dev/net/tun"));
    }
    if settings
        .lan
        .iter()
        .any(|lan| !Path::new("/sys/class/net").join(lan).exists())
    {
        return Err(invalid("один из выбранных LAN-интерфейсов отсутствует"));
    }
    if !use_nft() {
        xtables::check(false)?;
    }
    Ok(())
}

fn use_nft() -> bool {
    let openwrt = Path::new("/etc/openwrt_release").is_file();
    let keenetic = Path::new("/usr/bin/ndmc").exists() || Path::new("/bin/ndmc").exists();
    (!keenetic || openwrt)
        && command("nft", &["list", "tables"], None).is_ok_and(|output| output.status.success())
}

impl Routes {
    pub fn open(
        settings: &Routing,
        endpoint: SocketAddr,
        ipv4: Ipv4Addr,
        ipv6: Option<Ipv6Addr>,
        domains: &[IpAddr],
    ) -> io::Result<Self> {
        if settings
            .lan
            .iter()
            .any(|lan| !Path::new("/sys/class/net").join(lan).exists())
        {
            return Err(invalid("один из выбранных LAN-интерфейсов отсутствует"));
        }
        let use_nft = use_nft();
        let ipv6 = if !use_nft && xtables::check(true).is_err() {
            None
        } else {
            ipv6
        };
        let tun = tun()?;
        let mut routes = Self {
            tun,
            ipv4_rule: false,
            ipv6_rule: false,
            firewall: None,
        };
        if use_nft && existing_table()? {
            nft(&format!("delete table inet {TABLE}\n"))?;
        }
        // После закрытия TUN ядро удалит его маршруты даже при аварийном завершении.
        ip(&["link", "set", "dev", TUN, "mtu", &MTU.to_string(), "up"])?;
        for (family, address) in [("-4", Some(IpAddr::V4(ipv4))), ("-6", ipv6.map(IpAddr::V6))] {
            let Some(address) = address else { continue };
            let mask = if address.is_ipv4() { 32 } else { 128 };
            ip(&[
                family,
                "address",
                "add",
                &format!("{address}/{mask}"),
                "dev",
                TUN,
            ])?;
            let rule = rule_text(family)?;
            let table = ip(&[family, "route", "show", "table", ROUTE]);
            if table.as_ref().is_ok_and(|text| !text.trim().is_empty()) {
                return Err(io::Error::other("таблица policy routing WARP занята"));
            }
            ip(&[
                family, "route", "add", "default", "dev", TUN, "table", ROUTE,
            ])?;
            if !rule {
                ip(&[
                    family, "rule", "add", "pref", PRIORITY, "fwmark", MARK, "lookup", ROUTE,
                ])?;
            }
            if address.is_ipv4() {
                routes.ipv4_rule = true;
            } else {
                routes.ipv6_rule = true;
            }
        }
        if use_nft {
            nft(&rules(settings, endpoint, ipv4, ipv6, domains))?;
            routes.firewall = Some(Firewall::Nft {
                last_forward_check: Cell::new(Instant::now()),
                games: gaming::NftGames::default(),
            });
            fw4::allow()?;
        } else {
            routes.firewall = Some(Firewall::Xtables(xtables::Rules::open(
                settings, endpoint, ipv4, ipv6, domains,
            )?));
        }
        Ok(routes)
    }

    pub fn profiles(&mut self, settings: &Routing, plan: &Plan) -> io::Result<()> {
        match &mut self.firewall {
            Some(Firewall::Nft { games, .. }) => games.replace(plan, self.ipv6_rule),
            Some(Firewall::Xtables(rules)) => rules.profiles(settings, plan),
            None => Err(io::Error::other("правила WARP ещё не активированы")),
        }
    }

    pub fn tun(&mut self) -> &mut File {
        &mut self.tun
    }

    pub fn lease(&self, settings: &Routing, domains: Option<&[IpAddr]>) -> io::Result<()> {
        if let Some(Firewall::Xtables(rules)) = &self.firewall {
            return rules.lease(settings, domains);
        }
        let mut batch = String::new();
        add_set_update(
            &mut batch,
            "active_lan",
            settings
                .lan
                .iter()
                .map(|name| format!("\"{name}\" timeout 12s")),
        );
        if let Some(Firewall::Nft {
            last_forward_check, ..
        }) = &self.firewall
            && last_forward_check.get().elapsed() >= Duration::from_secs(15)
        {
            fw4::allow()?;
            last_forward_check.set(Instant::now());
        }
        if let Some(domains) = domains {
            add_set_update(
                &mut batch,
                "domains4",
                domains.iter().filter(|ip| ip.is_ipv4()),
            );
            add_set_update(
                &mut batch,
                "domains6",
                domains.iter().filter(|ip| ip.is_ipv6()),
            );
        }
        nft(&batch)
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        if let Some(firewall) = self.firewall.take() {
            if matches!(firewall, Firewall::Nft { .. }) {
                let _ = fw4::remove();
                let _ = nft(&format!("delete table inet {TABLE}\n"));
            }
            drop(firewall);
        }
        for (family, enabled) in [("-4", self.ipv4_rule), ("-6", self.ipv6_rule)] {
            if enabled {
                let _ = ip(&[
                    family, "rule", "del", "pref", PRIORITY, "fwmark", MARK, "lookup", ROUTE,
                ]);
            }
        }
    }
}

pub(crate) fn clean_stale() -> io::Result<()> {
    if Path::new("/sys/class/net").join(TUN).exists() {
        return Err(io::Error::other(
            "интерфейс WARP используется другим процессом",
        ));
    }
    if use_nft() {
        fw4::remove()?;
        if existing_table()? {
            nft(&format!("delete table inet {TABLE}\n"))?;
        }
    } else {
        xtables::clean()?;
    }
    for family in ["-4", "-6"] {
        if rule_text(family).unwrap_or(false) {
            ip(&[
                family, "rule", "del", "pref", PRIORITY, "fwmark", MARK, "lookup", ROUTE,
            ])?;
        }
    }
    Ok(())
}

fn existing_table() -> io::Result<bool> {
    let output = command("nft", &["-s", "-n", "list", "table", "inet", TABLE], None)?;
    if !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("No such file or directory")
    {
        return Ok(false);
    }
    let text = checked("nft", output)?;
    if text.lines().nth(1).map(str::trim) != Some(OWNER) {
        return Err(io::Error::other(
            "таблица nftables WARP принадлежит другому сервису",
        ));
    }
    Ok(true)
}

fn rule_text(family: &str) -> io::Result<bool> {
    let rules = ip(&[family, "rule", "show"])?;
    let mut owned = false;
    for line in rules.lines() {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        let is_ours = fields
            == [
                format!("{PRIORITY}:").as_str(),
                "from",
                "all",
                "fwmark",
                MARK,
                "lookup",
                ROUTE,
            ];
        if is_ours {
            owned = true;
        } else if line.starts_with(&format!("{PRIORITY}:"))
            || fields.windows(2).any(|fields| fields == ["lookup", ROUTE])
        {
            return Err(io::Error::other(
                "приоритет или таблица policy routing WARP уже используются",
            ));
        }
    }
    Ok(owned)
}

fn add_set_update<T: std::fmt::Display>(
    batch: &mut String,
    set: &str,
    values: impl IntoIterator<Item = T>,
) {
    let mut values = values.into_iter();
    writeln!(batch, "flush set inet {TABLE} {set}").unwrap();
    let Some(value) = values.next() else { return };
    write!(batch, "add element inet {TABLE} {set} {{ {value}").unwrap();
    for value in values {
        write!(batch, ", {value}").unwrap();
    }
    writeln!(batch, " }}").unwrap();
}

fn rules(
    settings: &Routing,
    endpoint: SocketAddr,
    ipv4: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
    domains: &[IpAddr],
) -> String {
    let mut batch = format!(
        "add table inet {TABLE} {{ {OWNER}; }}\n\
         add set inet {TABLE} active_lan {{ type ifname; flags timeout; size 8; }}\n\
         add chain inet {TABLE} select_route {{ type filter hook prerouting priority dstnat + 5; policy accept; }}\n\
         add chain inet {TABLE} nat_out {{ type nat hook postrouting priority srcnat - 5; policy accept; }}\n\
         add chain inet {TABLE} forward_mss {{ type filter hook forward priority mangle - 5; policy accept; }}\n\
         add chain inet {TABLE} gaming\n\
         add chain inet {TABLE} manual\n\
         add rule inet {TABLE} select_route iifname != @active_lan return\n\
         add rule inet {TABLE} select_route meta mark != 0 return\n\
         add rule inet {TABLE} select_route ct direction reply return\n\
         add rule inet {TABLE} select_route fib daddr type {{ local, broadcast, multicast }} return\n\
         add rule inet {TABLE} select_route ct status dnat return\n\
         add rule inet {TABLE} select_route meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} return\n"
    );
    for (family, addresses) in [("ip", BYPASS4), ("ip6", BYPASS6)] {
        writeln!(
            batch,
            "add rule inet {TABLE} select_route {family} daddr {{ {} }} return",
            addresses.join(", ")
        )
        .unwrap();
    }
    let (version, address) = if endpoint.is_ipv4() {
        ("ip", endpoint.ip())
    } else {
        ("ip6", endpoint.ip())
    };
    writeln!(
        batch,
        "add rule inet {TABLE} select_route {version} daddr {address} return"
    )
    .unwrap();
    writeln!(batch, "add rule inet {TABLE} select_route goto gaming").unwrap();
    writeln!(batch, "add rule inet {TABLE} gaming goto manual").unwrap();
    for (number, version, kind, active) in [
        (4, "ip", "ipv4_addr", true),
        (6, "ip6", "ipv6_addr", ipv6.is_some()),
    ] {
        for (name, flags) in [
            ("destination", "flags interval; auto-merge;"),
            ("domains", ""),
            ("device", ""),
        ] {
            writeln!(
                batch,
                "add set inet {TABLE} {name}{number} {{ type {kind}; {flags} size 1024; }}"
            )
            .unwrap();
        }
        add_set_update(
            &mut batch,
            &format!("destination{number}"),
            settings
                .destinations
                .iter()
                .filter(|value| value.contains(':') == (number == 6)),
        );
        add_set_update(
            &mut batch,
            &format!("domains{number}"),
            domains
                .iter()
                .filter(|value| value.is_ipv6() == (number == 6)),
        );
        add_set_update(
            &mut batch,
            &format!("device{number}"),
            settings
                .devices
                .iter()
                .filter(|value| value.is_ipv6() == (number == 6)),
        );
        if active {
            let maximum = if number == 4 { MTU - 40 } else { MTU - 60 };
            for interface in ["iifname", "oifname"] {
                writeln!(batch, "add rule inet {TABLE} forward_mss {interface} \"{TUN}\" meta nfproto {kind} tcp flags & (syn | rst) == syn tcp option maxseg size > {maximum} tcp option maxseg size set {maximum}", kind = if number == 4 { "ipv4" } else { "ipv6" }).unwrap();
            }
            for (field, name) in [
                ("daddr", "destination"),
                ("daddr", "domains"),
                ("saddr", "device"),
            ] {
                writeln!(batch, "add rule inet {TABLE} manual {version} {field} @{name}{number} meta mark set {MARK} return").unwrap();
            }
        }
    }
    writeln!(batch, "add rule inet {TABLE} nat_out oifname \"{TUN}\" meta mark {MARK} meta nfproto ipv4 snat ip to {ipv4}").unwrap();
    if let Some(address) = ipv6 {
        writeln!(batch, "add rule inet {TABLE} nat_out oifname \"{TUN}\" meta mark {MARK} meta nfproto ipv6 snat ip6 to {address}").unwrap();
    }
    batch
}

fn tun() -> io::Result<File> {
    tun_device(TUN, libc::IFF_TUN)
}

fn tun_device(name: &str, mode: libc::c_int) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open("/dev/net/tun")?;
    // SAFETY: ifreq является C-структурой с допустимым нулевым заполнением.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (out, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *out = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (mode | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
    // SAFETY: дескриптор открыт, ядру передаётся указатель на живой ifreq.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

pub(crate) fn wait(
    tun: RawFd,
    outer: RawFd,
    dns: Option<RawFd>,
    timeout: Duration,
) -> io::Result<(bool, bool, bool)> {
    let mut descriptors = [
        libc::pollfd {
            fd: tun,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: outer,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: dns.unwrap_or(-1),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    // SAFETY: массив pollfd остаётся доступен ядру до возврата.
    let result = unsafe {
        libc::poll(
            descriptors.as_mut_ptr(),
            descriptors.len() as _,
            timeout.as_millis() as libc::c_int,
        )
    };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok((false, false, false));
        }
        return Err(error);
    }
    if descriptors[..2]
        .iter()
        .any(|fd| fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0)
    {
        return Err(io::Error::other(
            "сетевой интерфейс WARP закрыт или недоступен",
        ));
    }
    Ok((
        descriptors[0].revents & libc::POLLIN != 0,
        descriptors[1].revents & libc::POLLIN != 0,
        descriptors[2].revents != 0,
    ))
}

fn nft(batch: &str) -> io::Result<()> {
    checked("nft", command("nft", &["-f", "-"], Some(batch))?).map(drop)
}

pub(crate) fn neighbours() -> io::Result<String> {
    ip(&["neigh", "show"])
}

pub(crate) fn ipv4_interfaces() -> io::Result<String> {
    ip(&["-o", "-4", "addr", "show"])
}

pub(crate) fn keenetic_hosts() -> Option<String> {
    let path = Path::new("/bin/ndmc");
    if !path.is_file() {
        return None;
    }
    let output = command(path, &["-c", "show ip hotspot"], None).ok()?;
    checked("ndmc", output).ok()
}

fn ip(args: &[&str]) -> io::Result<String> {
    checked("ip", command("ip", args, None)?)
}

fn checked(program: &str, output: std::process::Output) -> io::Result<String> {
    if !output.status.success() {
        let reason = String::from_utf8_lossy(&output.stderr);
        let reason: String = reason.trim().chars().take(240).collect();
        return Err(io::Error::other(format!("{program}: {reason}")));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn command(
    program: impl AsRef<OsStr>,
    args: &[&str],
    input: Option<&str>,
) -> io::Result<std::process::Output> {
    let staged = input.is_some_and(|text| text.len() > 8 * 1024);
    let stdin = match input {
        Some(text) if staged => Stdio::from(stage_batch(text)?),
        Some(_) => Stdio::piped(),
        None => Stdio::null(),
    };
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Команды получают ограниченный пакет из проверенных адресов и имён.
    if let Some(input) = input.filter(|_| !staged)
        && let Err(error) = child
            .stdin
            .take()
            .expect("stdin nft")
            .write_all(input.as_bytes())
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let deadline = Instant::now() + NET_TIMEOUT;
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    child.wait_with_output()
}

fn stage_batch(input: &str) -> io::Result<File> {
    let mut nonce = [0; 8];
    if !r2o_core::random::fill_exact(&mut nonce) {
        return Err(io::Error::other("источник случайных чисел недоступен"));
    }
    let path = Path::new("/tmp").join(format!(
        ".r2o-warp-rules-{:016x}",
        u64::from_ne_bytes(nonce)
    ));
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    // Имя удаляется до заполнения. Дескриптор остаётся только у команды firewall.
    std::fs::remove_file(path)?;
    file.write_all(input.as_bytes())?;
    file.rewind()?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Routing, SocketAddr, Ipv4Addr) {
        let interface = if Path::new("/sys/class/net/br-lan").is_dir() {
            "br-lan"
        } else {
            "lo"
        };
        let settings = Routing {
            lan: vec![interface.into()],
            domains: vec!["example.com".into()],
            destinations: vec!["203.0.113.0/24".into()],
            devices: vec!["192.168.1.10".parse().unwrap()],
        };
        let endpoint = "162.159.192.1:2408".parse().unwrap();
        let ipv4 = Ipv4Addr::new(172, 16, 0, 2);
        (settings, endpoint, ipv4)
    }

    #[test]
    #[ignore = "требуется отдельная Linux VM с /dev/net/tun и NET_ADMIN"]
    fn kernel_routes_expire_and_are_removed() {
        let (settings, endpoint, ipv4) = fixture();
        let interface = &settings.lan[0];
        let mut routes = Routes::open(
            &settings,
            endpoint,
            ipv4,
            Some("fd01::2".parse().unwrap()),
            &[],
        )
        .unwrap();
        assert!(Path::new("/sys/class/net").join(TUN).exists());
        assert!(
            ip(&["-4", "route", "show", "table", ROUTE])
                .unwrap()
                .contains(TUN)
        );
        assert!(rule_text("-4").unwrap());
        routes
            .lease(
                &settings,
                Some(&[
                    "203.0.113.17".parse().unwrap(),
                    "2001:db8::17".parse().unwrap(),
                ]),
            )
            .unwrap();
        if matches!(routes.firewall, Some(Firewall::Nft { .. })) {
            let active = checked(
                "nft",
                command("nft", &["list", "set", "inet", TABLE, "active_lan"], None).unwrap(),
            )
            .unwrap();
            assert!(active.contains(interface));
            std::thread::sleep(Duration::from_secs(13));
            let expired = checked(
                "nft",
                command("nft", &["list", "set", "inet", TABLE, "active_lan"], None).unwrap(),
            )
            .unwrap();
            assert!(!expired.contains(interface));
        }
        let _ = routes.tun();
        drop(routes);
        assert!(!Path::new("/sys/class/net").join(TUN).exists());
        assert!(!rule_text("-4").unwrap());
    }
    #[test]
    #[ignore = "требуется отдельная Linux VM с /dev/net/tun и NET_ADMIN"]
    fn kernel_default_route_returns_after_sigkill() {
        if std::env::var_os("R2O_WARP_ROUTE_TEST_CHILD").is_some() {
            let (settings, endpoint, ipv4) = fixture();
            let routes = Routes::open(&settings, endpoint, ipv4, None, &[]).unwrap();
            routes.lease(&settings, None).unwrap();
            std::thread::sleep(Duration::from_secs(8));
            return;
        }

        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "linux::tests::kernel_default_route_returns_after_sigkill",
            ])
            .env("R2O_WARP_ROUTE_TEST_CHILD", "1")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut installed = false;
        while Instant::now() < deadline {
            if rule_text("-4").unwrap_or(false)
                && (!use_nft()
                    || checked(
                        "nft",
                        command("nft", &["list", "set", "inet", TABLE, "active_lan"], None)
                            .unwrap(),
                    )
                    .is_ok_and(|set| set.contains("elements = {")))
            {
                installed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let result = child.wait().unwrap();
        assert!(!result.success());
        assert!(installed);
        assert!(
            ip(&["-4", "route", "show", "table", ROUTE]).is_ok_and(|routes| !routes.contains(TUN))
        );
        assert!(!Path::new("/sys/class/net").join(TUN).exists());
        clean_stale().unwrap();
        assert!(!rule_text("-4").unwrap());
    }
    #[test]
    #[ignore = "требуется отдельная Linux VM с /dev/net/tun и NET_ADMIN"]
    fn kernel_switches_gaming_profiles_without_recreating_tun() {
        use crate::games::{DeviceRules, Mode, Targets};
        let (settings, endpoint, ipv4) = fixture();
        let mut routes = Routes::open(
            &settings,
            endpoint,
            ipv4,
            Some("fd01::2".parse().unwrap()),
            &[],
        )
        .unwrap();
        routes.lease(&settings, None).unwrap();
        let before = std::fs::read_to_string("/sys/class/net/r2o-warp/ifindex").unwrap();
        let profile = Plan {
            targets: vec![Targets {
                prefixes: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
                addresses: [
                    "203.0.113.9".parse().unwrap(),
                    "2001:db8::9".parse().unwrap(),
                ]
                .into_iter()
                .collect(),
                domains: vec![],
            }],
            selected: vec![0],
            devices: vec![
                DeviceRules {
                    mac: "02:1a:2b:3c:4d:01".into(),
                    mode: Mode::Direct,
                    profiles: vec![],
                },
                DeviceRules {
                    mac: "02:1a:2b:3c:4d:02".into(),
                    mode: Mode::Profiles,
                    profiles: vec![0],
                },
                DeviceRules {
                    mac: "02:1a:2b:3c:4d:03".into(),
                    mode: Mode::All,
                    profiles: vec![],
                },
            ],
        };
        routes.profiles(&settings, &profile).unwrap();
        if matches!(routes.firewall, Some(Firewall::Nft { .. })) {
            let list = |kind, name| {
                checked(
                    "nft",
                    command("nft", &["list", kind, "inet", TABLE, name], None).unwrap(),
                )
            };
            let chain = list("chain", "gaming").unwrap();
            assert!(chain.contains("ether saddr 02:1a:2b:3c:4d:01 return"));
            assert!(chain.contains("ether saddr 02:1a:2b:3c:4d:02 jump game0"));
            assert!(
                chain.contains("ether saddr 02:1a:2b:3c:4d:03 meta nfproto ipv6 meta mark set")
            );
            assert!(list("set", "game0_4").unwrap().contains("203.0.113.0/24"));
            assert!(list("set", "game0_6").unwrap().contains("2001:db8::/32"));
        }
        routes.profiles(&settings, &Plan::default()).unwrap();
        assert_eq!(
            std::fs::read_to_string("/sys/class/net/r2o-warp/ifindex").unwrap(),
            before
        );
        assert!(rule_text("-4").unwrap());
    }
    #[test]
    #[ignore = "требуется отдельная Linux VM с TUN, NET_ADMIN и включённым форвардингом"]
    fn kernel_routes_packets_after_lan_address_change() {
        let interface = "warp-test-lan";
        let mut tap = tun_device(interface, libc::IFF_TAP).unwrap();
        ip(&["link", "set", "dev", interface, "up"]).unwrap();
        ip(&["-4", "address", "add", "10.77.0.1/24", "dev", interface]).unwrap();
        ip(&["-6", "address", "add", "fd77::1/64", "dev", interface]).unwrap();
        let settings = Routing {
            lan: vec![interface.into()],
            ..Routing::default()
        };
        let endpoint = "162.159.192.1:2408".parse().unwrap();
        let mut routes = Routes::open(
            &settings,
            endpoint,
            "172.16.0.2".parse().unwrap(),
            Some("fd01::2".parse().unwrap()),
            &[],
        )
        .unwrap();
        let profile = Plan {
            targets: vec![crate::games::Targets {
                prefixes: vec!["198.18.12.0/24".into(), "2001:db8:18::/64".into()],
                ..Default::default()
            }],
            selected: vec![0],
            devices: vec![
                crate::games::DeviceRules {
                    mac: "02:1a:2b:3c:4d:01".into(),
                    mode: crate::games::Mode::Direct,
                    profiles: vec![],
                },
                crate::games::DeviceRules {
                    mac: "02:1a:2b:3c:4d:02".into(),
                    mode: crate::games::Mode::Profiles,
                    profiles: vec![0],
                },
                crate::games::DeviceRules {
                    mac: "02:1a:2b:3c:4d:03".into(),
                    mode: crate::games::Mode::All,
                    profiles: vec![],
                },
            ],
        };
        routes.profiles(&settings, &profile).unwrap();
        routes.lease(&settings, None).unwrap();
        let address =
            std::fs::read_to_string(format!("/sys/class/net/{interface}/address")).unwrap();
        let destination_mac = address
            .trim()
            .split(':')
            .map(|value| u8::from_str_radix(value, 16).unwrap())
            .collect::<Vec<_>>();
        let mut send = |source: &str, destination: &str, device: u8, expect: bool| {
            let frame = udp_frame(
                &destination_mac,
                source.parse().unwrap(),
                destination.parse().unwrap(),
                device,
            );
            tap.write_all(&frame).unwrap();
            let deadline = Instant::now() + Duration::from_millis(650);
            let mut found = false;
            let mut packet = [0; MTU];
            let destination_ip: IpAddr = destination.parse().unwrap();
            while Instant::now() < deadline {
                let left = deadline.saturating_duration_since(Instant::now());
                if !wait(routes.tun().as_raw_fd(), -1, None, left).unwrap().0 {
                    break;
                }
                let size = std::io::Read::read(routes.tun(), &mut packet).unwrap();
                // После создания TUN ядро может отправить собственные пакеты IPv6.
                if r2o_core::packet::PacketView::parse(&packet[..size]).is_some_and(|view| {
                    view.protocol == 17
                        && IpAddr::from(view.dst) == destination_ip
                        && packet[..size].ends_with(&[b'w', b'a', b'r', b'p', device])
                }) {
                    found = true;
                    break;
                }
            }
            assert_eq!(
                found, expect,
                "путь {source} -> {destination}, MAC {device}"
            );
        };
        send("10.77.0.7", "198.18.12.8", 1, false);
        send("10.77.0.7", "198.18.12.8", 2, true);
        send("10.77.0.9", "198.18.12.8", 2, true);
        send("10.77.0.9", "198.18.20.8", 2, false);
        send("10.77.0.9", "198.18.20.8", 3, true);
        send("fd77::7", "2001:db8:18::8", 1, false);
        send("fd77::9", "2001:db8:18::8", 2, true);
    }

    fn udp_frame(
        destination_mac: &[u8],
        source: IpAddr,
        destination: IpAddr,
        device: u8,
    ) -> Vec<u8> {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{
            IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr,
        };
        let ipv6 = source.is_ipv6();
        let header = if ipv6 { 40 } else { 20 };
        let data = [b'w', b'a', b'r', b'p', device];
        let mut frame = vec![0; 14 + header + 8 + data.len()];
        frame[..6].copy_from_slice(destination_mac);
        frame[6..12].copy_from_slice(&[0x02, 0x1a, 0x2b, 0x3c, 0x4d, device]);
        frame[12..14].copy_from_slice(if ipv6 { &[0x86, 0xdd] } else { &[0x08, 0] });
        let (ip, udp) = frame[14..].split_at_mut(header);
        let caps = ChecksumCapabilities::default();
        match (source, destination) {
            (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) => Ipv4Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Udp,
                payload_len: udp.len(),
                hop_limit: 64,
            }
            .emit(&mut Ipv4Packet::new_unchecked(ip), &caps),
            (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => Ipv6Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Udp,
                payload_len: udp.len(),
                hop_limit: 64,
            }
            .emit(&mut Ipv6Packet::new_unchecked(ip)),
            _ => panic!("семейства тестового пакета различаются"),
        }
        let repr = UdpRepr {
            src_port: 51000 + u16::from(device),
            dst_port: 52000,
        };
        repr.emit(
            &mut UdpPacket::new_unchecked(udp),
            &source.into(),
            &destination.into(),
            data.len(),
            |buf| buf.copy_from_slice(&data),
            &caps,
        );
        frame
    }
}
