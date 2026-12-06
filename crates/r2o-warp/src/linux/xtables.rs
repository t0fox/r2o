use super::{BYPASS4, BYPASS6, MARK, TUN, checked, command};
use crate::{
    games::{Mode, Plan},
    routing::Routing,
};
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const OWNER: &str = "r2o-warp-managed";
const LEASE_SECONDS: &str = "12";
const EMPTY_PLAN: Plan = Plan {
    targets: Vec::new(),
    selected: Vec::new(),
    devices: Vec::new(),
};

const SET_NAMES: [(&str, &str); 6] = [
    ("owner", "hash:ip"),
    ("lease", "hash:net"),
    ("dst", "hash:net"),
    ("dns", "hash:ip"),
    ("swap", "hash:ip"),
    ("src", "hash:ip"),
];

#[derive(Clone, Copy)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn is_v6(self) -> bool {
        matches!(self, Self::V6)
    }

    fn program(self) -> &'static str {
        match self {
            Self::V4 => "iptables",
            Self::V6 => "ip6tables",
        }
    }

    fn restore(self) -> &'static str {
        match self {
            Self::V4 => "iptables-restore",
            Self::V6 => "ip6tables-restore",
        }
    }

    fn set(self, role: &str) -> String {
        let version = if self.is_v6() { 6 } else { 4 };
        format!("r2o_warp_xt_{role}{version}")
    }

    fn set_family(self) -> &'static str {
        if self.is_v6() { "inet6" } else { "inet" }
    }

    fn owner_address(self) -> &'static str {
        if self.is_v6() { "::1" } else { "127.0.0.1" }
    }

    fn interval(self) -> [&'static str; 2] {
        // hash:net поддерживает префиксы от /1. Два префикса покрывают семейство.
        if self.is_v6() {
            ["::/1", "8000::/1"]
        } else {
            ["0.0.0.0/1", "128.0.0.0/1"]
        }
    }
}

struct Table {
    name: &'static str,
    parent: &'static str,
    chain: &'static str,
}

const TABLES: [Table; 3] = [
    Table {
        name: "nat",
        parent: "POSTROUTING",
        chain: "R2O_WARP_NAT",
    },
    Table {
        name: "filter",
        parent: "FORWARD",
        chain: "R2O_WARP_FWD",
    },
    Table {
        name: "mangle",
        parent: "PREROUTING",
        chain: "R2O_WARP_ROUTE",
    },
];

pub(super) struct Rules {
    v4: FamilyRules,
    v6: Option<FamilyRules>,
}

impl Rules {
    pub(super) fn open(
        settings: &Routing,
        endpoint: SocketAddr,
        ipv4: Ipv4Addr,
        ipv6: Option<Ipv6Addr>,
        domains: &[IpAddr],
    ) -> io::Result<Self> {
        check(ipv6.is_some())?;
        let v4 = FamilyRules::open(Family::V4, settings, endpoint, ipv4.into(), domains)?;
        let v6 = ipv6
            .map(|address| {
                FamilyRules::open(Family::V6, settings, endpoint, address.into(), domains)
            })
            .transpose()?;
        let rules = Self { v4, v6 };
        rules.lease(settings, None)?;
        Ok(rules)
    }

    pub(super) fn profiles(&mut self, settings: &Routing, plan: &Plan) -> io::Result<()> {
        self.v4.profiles(settings, plan)?;
        if let Some(v6) = &mut self.v6 {
            v6.profiles(settings, plan)?;
        }
        Ok(())
    }

    pub(super) fn lease(&self, _settings: &Routing, domains: Option<&[IpAddr]>) -> io::Result<()> {
        let mut batch = String::new();
        for rules in [Some(&self.v4), self.v6.as_ref()].into_iter().flatten() {
            rules.renew(&mut batch, domains)?;
        }
        sets(&batch)
    }
}

pub(super) fn check(ipv6: bool) -> io::Result<()> {
    checked("ipset", command("ipset", &["--version"], None)?)?;
    for family in [Family::V4, Family::V6]
        .into_iter()
        .take(if ipv6 { 2 } else { 1 })
    {
        let program = family.program();
        checked(program, command(program, &["--version"], None)?)?;
        let program = family.restore();
        let addr = if family.is_v6() {
            "2001:db8::1"
        } else {
            "192.0.2.1"
        };
        // Проверяем поддержку семейств, SNAT и обязательных расширений ядра без применения правил.
        let batch = format!(
            "*nat\n:R2O_WARP_PROBE - [0:0]\n-A R2O_WARP_PROBE -o {TUN} -j SNAT --to-source {addr}\nCOMMIT\n\
             *mangle\n:R2O_WARP_PROBE - [0:0]\n-A R2O_WARP_PROBE -m addrtype --dst-type LOCAL -m conntrack --ctstate INVALID,UNTRACKED,DNAT -j RETURN\nCOMMIT\n",
        );
        checked(
            program,
            command(program, &["--noflush", "--test"], Some(&batch))?,
        )?;
    }
    Ok(())
}

pub(super) fn clean() -> io::Result<()> {
    for family in [Family::V4, Family::V6] {
        match command(family.program(), &["--version"], None) {
            Ok(output) if output.status.success() && owns_sets(family)? => clear_stale(family)?,
            Ok(output) if output.status.success() => continue,
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

struct FamilyRules {
    family: Family,
    created: usize,
    chains: bool,
    endpoint: SocketAddr,
    game_bank: bool,
}

impl FamilyRules {
    fn open(
        family: Family,
        settings: &Routing,
        endpoint: SocketAddr,
        source: IpAddr,
        domains: &[IpAddr],
    ) -> io::Result<Self> {
        clear_stale(family)?;
        let mut rules = Self {
            family,
            created: 0,
            chains: false,
            endpoint,
            game_bank: false,
        };
        for (role, kind) in SET_NAMES {
            let name = family.set(role);
            let mut args = vec![
                "create",
                &name,
                kind,
                "family",
                family.set_family(),
                "hashsize",
                "64",
                "maxelem",
                "1024",
            ];
            match role {
                "lease" => args.extend(["timeout", LEASE_SECONDS]),
                "owner" => args.push("comment"),
                _ => {}
            }
            checked("ipset", command("ipset", &args, None)?)?;
            rules.created += 1;
            if role == "owner" {
                let stamp = ["add", &name, family.owner_address(), "comment", OWNER];
                checked("ipset", command("ipset", &stamp, None)?)?;
            }
        }
        sets(&initial_sets(family, settings, domains))?;
        rules.chains = true;
        restore(family, &ruleset(family, settings, endpoint, source))?;
        Ok(rules)
    }

    fn profiles(&mut self, settings: &Routing, plan: &Plan) -> io::Result<()> {
        let next = !self.game_bank;
        forget_game_sets(self.family, Some(next))?;
        let prepared = (|| {
            let mut batch = String::new();
            for (index, target) in plan.targets.iter().enumerate() {
                let name = game_set(self.family, next, index);
                writeln!(
                    batch,
                    "create {name} hash:net family {} hashsize 64 maxelem 32768",
                    self.family.set_family()
                )
                .unwrap();
                for prefix in target
                    .prefixes
                    .iter()
                    .filter(|prefix| prefix.contains(':') == self.family.is_v6())
                {
                    writeln!(batch, "add {name} {prefix}").unwrap();
                }
                for address in target
                    .addresses
                    .iter()
                    .filter(|address| address.is_ipv6() == self.family.is_v6())
                {
                    writeln!(batch, "add {name} {address}").unwrap();
                }
            }
            sets(&batch)?;
            restore(
                self.family,
                &route_rules(self.family, settings, self.endpoint, plan, next, false),
            )
        })();
        if let Err(error) = prepared {
            let _ = forget_game_sets(self.family, Some(next));
            return Err(error);
        }
        self.game_bank = next;
        forget_game_sets(self.family, Some(!next))
    }

    fn renew(&self, batch: &mut String, domains: Option<&[IpAddr]>) -> io::Result<()> {
        if let Some(domains) = domains {
            // При перезагрузке firewall повторяем проверку состояния перед продлением.
            for table in &TABLES {
                if !has_chain(self.family, table)? || !has_hook(self.family, table)? {
                    return Err(io::Error::other(
                        "правила WARP удалены при перезагрузке firewall",
                    ));
                }
            }
            let swap = self.family.set("swap");
            let active = self.family.set("dns");
            writeln!(batch, "flush {swap}").unwrap();
            for ip in domains
                .iter()
                .filter(|ip| ip.is_ipv6() == self.family.is_v6())
            {
                writeln!(batch, "add {swap} {ip}").unwrap();
            }
            writeln!(batch, "swap {swap} {active}\nflush {swap}").unwrap();
        }
        let lease = self.family.set("lease");
        for prefix in self.family.interval() {
            writeln!(batch, "add {lease} {prefix} timeout {LEASE_SECONDS}").unwrap();
        }
        Ok(())
    }
}

impl Drop for FamilyRules {
    fn drop(&mut self) {
        if self.created > 1 {
            let _ = revoke_lease(self.family);
        }
        if self.chains {
            let _ = remove_chains(self.family);
        }
        let _ = forget_game_sets(self.family, None);
        let _ = destroy(self.family, self.created);
    }
}

fn initial_sets(family: Family, settings: &Routing, domains: &[IpAddr]) -> String {
    let v6 = family.is_v6();
    let mut batch = String::new();
    let dst = family.set("dst");
    for cidr in settings
        .destinations
        .iter()
        .filter(|cidr| cidr.contains(':') == v6)
    {
        writeln!(batch, "add {dst} {cidr}").unwrap();
    }
    for (role, values) in [("dns", domains), ("src", &settings.devices)] {
        let name = family.set(role);
        for address in values.iter().filter(|address| address.is_ipv6() == v6) {
            writeln!(batch, "add {name} {address}").unwrap();
        }
    }
    batch
}

fn ruleset(family: Family, settings: &Routing, endpoint: SocketAddr, source: IpAddr) -> String {
    let mut batch = String::new();
    let nat = &TABLES[0];
    add_chain(&mut batch, nat);
    writeln!(
        batch,
        "-A {} -o {TUN} -m mark --mark {MARK}/0xffffffff -j SNAT --to-source {source}",
        nat.chain
    )
    .unwrap();
    finish_chain(&mut batch, nat, false);

    let filter = &TABLES[1];
    add_chain(&mut batch, filter);
    for lan in &settings.lan {
        writeln!(batch,
            "-A {} -i {lan} -o {TUN} -m mark --mark {MARK}/0xffffffff -m conntrack --ctdir ORIGINAL -j ACCEPT\n\
             -A {} -i {TUN} -o {lan} -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT",
            filter.chain, filter.chain,
        ).unwrap();
    }
    finish_chain(&mut batch, filter, true);

    batch.push_str(&route_rules(
        family,
        settings,
        endpoint,
        &EMPTY_PLAN,
        false,
        true,
    ));
    batch
}

fn route_rules(
    family: Family,
    settings: &Routing,
    endpoint: SocketAddr,
    plan: &Plan,
    bank: bool,
    install_hook: bool,
) -> String {
    let route = &TABLES[2];
    let chain = route.chain;
    let mut batch = String::new();
    add_chain(&mut batch, route);
    writeln!(
        batch,
        "-A {chain} -m mark ! --mark 0/0xffffffff -j RETURN\n\
         -A {chain} -m conntrack --ctdir REPLY -j RETURN\n\
         -A {chain} -m conntrack --ctstate INVALID,UNTRACKED,DNAT -j RETURN\n\
         -A {chain} -m addrtype --dst-type LOCAL -j RETURN",
    )
    .unwrap();
    for protocol in ["tcp", "udp"] {
        for port in [53, 853] {
            writeln!(batch, "-A {chain} -p {protocol} --dport {port} -j RETURN").unwrap();
        }
    }
    let bypass = if family.is_v6() { BYPASS6 } else { BYPASS4 };
    for prefix in bypass {
        writeln!(batch, "-A {chain} -d {prefix} -j RETURN").unwrap();
    }
    if endpoint.is_ipv6() == family.is_v6() {
        writeln!(batch, "-A {chain} -d {} -j RETURN", endpoint.ip()).unwrap();
    }
    let lease = family.set("lease");
    for lan in &settings.lan {
        let eligible = format!("-A {chain} -i {lan} -m set --match-set {lease} dst");
        for device in &plan.devices {
            let mac = &device.mac;
            let source = format!("{eligible} -m mac --mac-source {mac}");
            match device.mode {
                Mode::Direct => {}
                Mode::All => {
                    writeln!(batch, "{source} -j MARK --set-xmark {MARK}/0xffffffff").unwrap()
                }
                Mode::Profiles => {
                    for &index in &device.profiles {
                        let set = game_set(family, bank, index);
                        writeln!(batch, "{source} -m set --match-set {set} dst -j MARK --set-xmark {MARK}/0xffffffff").unwrap();
                    }
                }
            }
            writeln!(batch, "{source} -j RETURN").unwrap();
        }
        for &index in &plan.selected {
            let set = game_set(family, bank, index);
            writeln!(
                batch,
                "{eligible} -m set --match-set {set} dst -j MARK --set-xmark {MARK}/0xffffffff"
            )
            .unwrap();
        }
        for (role, field) in [("dst", "dst"), ("dns", "dst"), ("src", "src")] {
            let selector = family.set(role);
            writeln!(batch,
                "-A {chain} -i {lan} -m set --match-set {lease} dst -m set --match-set {selector} {field} -j MARK --set-xmark {MARK}/0xffffffff",
            ).unwrap();
        }
    }
    if install_hook {
        finish_chain(&mut batch, route, false);
    } else {
        writeln!(
            batch,
            "-A {chain} -m comment --comment {OWNER} -j RETURN\nCOMMIT"
        )
        .unwrap();
    }
    batch
}

fn add_chain(batch: &mut String, table: &Table) {
    writeln!(batch, "*{}\n:{} - [0:0]", table.name, table.chain).unwrap();
}

fn finish_chain(batch: &mut String, table: &Table, first: bool) {
    let Table { parent, chain, .. } = table;
    let hook = if first {
        format!("-I {parent} 1")
    } else {
        format!("-A {parent}")
    };
    writeln!(
        batch,
        "-A {chain} -m comment --comment {OWNER} -j RETURN\n\
         {hook} -m comment --comment {OWNER} -j {chain}\nCOMMIT",
    )
    .unwrap();
}

fn clear_stale(family: Family) -> io::Result<()> {
    // Маркер ipset сохраняется, даже если платформа сбросила цепочки firewall.
    let owned = owns_sets(family)?;
    if owned {
        revoke_lease(family)?;
    }
    remove_chains(family)?;
    if owned {
        forget_game_sets(family, None)?;
        destroy(family, SET_NAMES.len())?;
    }
    Ok(())
}

fn game_set(family: Family, bank: bool, index: usize) -> String {
    let prefix = family.set(if bank { "gb" } else { "ga" });
    format!("{prefix}_{index}")
}

fn forget_game_sets(family: Family, bank: Option<bool>) -> io::Result<()> {
    let prefix_a = family.set("ga") + "_";
    let prefix_b = family.set("gb") + "_";
    let listing = checked("ipset", command("ipset", &["list", "-name"], None)?)?;
    let mut batch = String::new();
    for name in listing.lines() {
        let index = match bank {
            Some(false) => name.strip_prefix(&prefix_a),
            Some(true) => name.strip_prefix(&prefix_b),
            None => name
                .strip_prefix(&prefix_a)
                .or_else(|| name.strip_prefix(&prefix_b)),
        };
        if index.is_some_and(|index| index.parse::<u8>().is_ok()) {
            writeln!(batch, "destroy {name}").unwrap();
        }
    }
    sets(&batch)
}

fn owns_sets(family: Family) -> io::Result<bool> {
    let owner = family.set("owner");
    let output = match command("ipset", &["save", &owner], None) {
        Ok(output) => output,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if missing_set(&output)
        || (!output.status.success()
            && String::from_utf8_lossy(&output.stderr).contains("Protocol not supported"))
    {
        return Ok(false);
    }
    let listing = checked("ipset", output)?;
    let sentinel = format!("add {owner} {} comment \"{OWNER}\"", family.owner_address());
    if !listing.lines().any(|line| line == sentinel) {
        return Err(io::Error::other(
            "набор учёта WARP принадлежит другому сервису",
        ));
    }
    Ok(true)
}

fn missing_set(output: &std::process::Output) -> bool {
    !output.status.success()
        && String::from_utf8_lossy(&output.stderr)
            .contains("The set with the given name does not exist")
}

fn has_chain(family: Family, table: &Table) -> io::Result<bool> {
    let program = family.program();
    let output = command(program, &["-w", "-t", table.name, "-S", table.chain], None)?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        if error.contains("No chain/target/match by that name")
            || (error.contains("Chain '") && error.contains("does not exist"))
            || error.contains("Table does not exist")
        {
            return Ok(false);
        }
    }
    let listing = checked(program, output)?;
    let sentinel = format!("-A {} -m comment --comment {OWNER} -j RETURN", table.chain);
    if !listing
        .lines()
        .any(|line| line == sentinel || line.replace('"', "") == sentinel)
    {
        return Err(io::Error::other(format!(
            "цепочка {} принадлежит другому сервису",
            table.chain
        )));
    }
    Ok(true)
}

fn has_hook(family: Family, table: &Table) -> io::Result<bool> {
    let program = family.program();
    let args = [
        "-w",
        "-t",
        table.name,
        "-C",
        table.parent,
        "-m",
        "comment",
        "--comment",
        OWNER,
        "-j",
        table.chain,
    ];
    let output = command(program, &args, None)?;
    if output.status.success() {
        return Ok(true);
    }
    let error = String::from_utf8_lossy(&output.stderr);
    if error.contains("Bad rule") || error.contains("does a matching rule exist") {
        return Ok(false);
    }
    checked(program, output).map(|_| false)
}

fn remove_chains(family: Family) -> io::Result<()> {
    let mut batch = String::new();
    for table in TABLES.iter().rev() {
        if !has_chain(family, table)? {
            continue;
        }
        let Table {
            name,
            parent,
            chain,
        } = table;
        writeln!(batch, "*{name}").unwrap();
        if has_hook(family, table)? {
            writeln!(batch, "-D {parent} -m comment --comment {OWNER} -j {chain}").unwrap();
        }
        writeln!(batch, "-F {chain}\n-X {chain}\nCOMMIT").unwrap();
    }
    restore(family, &batch)
}

fn revoke_lease(family: Family) -> io::Result<()> {
    let output = command("ipset", &["flush", &family.set("lease")], None)?;
    if missing_set(&output) {
        return Ok(());
    }
    checked("ipset", output).map(drop)
}

fn destroy(family: Family, count: usize) -> io::Result<()> {
    for (role, _) in SET_NAMES.iter().take(count).rev() {
        let output = command("ipset", &["destroy", &family.set(role)], None)?;
        if !missing_set(&output) {
            checked("ipset", output)?;
        }
    }
    Ok(())
}

fn sets(batch: &str) -> io::Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    checked(
        "ipset",
        command("ipset", &["-exist", "restore"], Some(batch))?,
    )
    .map(drop)
}

fn restore(family: Family, batch: &str) -> io::Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let program = family.restore();
    checked(program, command(program, &["--noflush"], Some(batch))?).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_rules_are_scoped_by_family_ingress_and_live_tunnel() {
        let endpoint = "162.159.192.2:2408".parse().unwrap();
        let settings = Routing {
            lan: vec!["lan0".into()],
            domains: vec!["example.com".into()],
            destinations: vec!["8.0.0.0/8".into(), "2001:4860::/32".into()],
            devices: vec!["192.168.1.11".parse().unwrap(), "fd01::11".parse().unwrap()],
        };
        let v4 = ruleset(
            Family::V4,
            &settings,
            endpoint,
            "172.16.0.2".parse().unwrap(),
        );
        assert!(v4.contains("-i lan0 -m set --match-set r2o_warp_xt_lease4 dst -m set --match-set r2o_warp_xt_src4 src -j MARK"));
        assert!(v4.contains("-m conntrack --ctstate INVALID,UNTRACKED,DNAT -j RETURN"));
        assert!(v4.contains("-d 162.159.192.2 -j RETURN"));
        assert!(v4.contains("-A PREROUTING -m comment"));
        assert!(v4.contains("-I FORWARD 1 -m comment"));
        assert!(v4.contains("-j SNAT --to-source 172.16.0.2"));
        assert!(!v4.contains("POSTROUTING 1"));
        let v6 = ruleset(Family::V6, &settings, endpoint, "fd01::2".parse().unwrap());
        assert!(v6.contains("r2o_warp_xt_lease6 dst"));
        assert!(v6.contains("-d fc00::/7 -j RETURN"));
        assert!(!v6.contains("162.159.192.2"));
        let sets = initial_sets(
            Family::V6,
            &settings,
            &["2001:db8::1".parse().unwrap(), "1.1.1.1".parse().unwrap()],
        );
        assert!(sets.contains("add r2o_warp_xt_dns6 2001:db8::1\n"));
        assert!(!sets.contains("1.1.1.1"));
    }
}
