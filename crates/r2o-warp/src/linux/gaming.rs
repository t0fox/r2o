use super::{MARK, TABLE, add_set_update, nft};
use crate::games::{Mode, Plan};
use std::fmt::Write as _;
use std::io;

#[derive(Default)]
pub(super) struct NftGames {
    installed: usize,
}

impl NftGames {
    pub fn replace(&mut self, plan: &Plan, ipv6: bool) -> io::Result<()> {
        let mut batch = format!("flush chain inet {TABLE} gaming\n");
        for index in 0..self.installed {
            writeln!(
                batch,
                "flush chain inet {TABLE} game{index}\ndelete chain inet {TABLE} game{index}"
            )
            .unwrap();
            for version in families(ipv6) {
                writeln!(
                    batch,
                    "delete set inet {TABLE} game{index}_{}",
                    version.number
                )
                .unwrap();
            }
        }
        for (index, target) in plan.targets.iter().enumerate() {
            writeln!(batch, "add chain inet {TABLE} game{index}").unwrap();
            for version in families(ipv6) {
                let set = format!("game{index}_{}", version.number);
                writeln!(batch, "add set inet {TABLE} {set} {{ type {}; flags interval; auto-merge; size 32768; }}", version.address_type).unwrap();
                let prefixes = target
                    .prefixes
                    .iter()
                    .filter(|value| value.contains(':') == version.ipv6)
                    .map(String::as_str);
                let addresses = target
                    .addresses
                    .iter()
                    .filter(|value| value.is_ipv6() == version.ipv6)
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                add_set_update(
                    &mut batch,
                    &set,
                    prefixes.chain(addresses.iter().map(String::as_str)),
                );
                writeln!(
                    batch,
                    "add rule inet {TABLE} game{index} {} daddr @{set} meta mark set {MARK} return",
                    version.expression
                )
                .unwrap();
            }
        }
        for device in &plan.devices {
            let mac = &device.mac;
            match device.mode {
                Mode::Direct => {}
                Mode::All => {
                    for version in families(ipv6) {
                        writeln!(batch, "add rule inet {TABLE} gaming ether saddr {mac} meta nfproto {} meta mark set {MARK} return", version.protocol).unwrap();
                    }
                }
                Mode::Profiles => {
                    for index in &device.profiles {
                        writeln!(
                            batch,
                            "add rule inet {TABLE} gaming ether saddr {mac} jump game{index}"
                        )
                        .unwrap();
                        writeln!(
                            batch,
                            "add rule inet {TABLE} gaming meta mark {MARK} return"
                        )
                        .unwrap();
                    }
                }
            }
            writeln!(
                batch,
                "add rule inet {TABLE} gaming ether saddr {mac} return"
            )
            .unwrap();
        }
        for index in &plan.selected {
            writeln!(batch, "add rule inet {TABLE} gaming jump game{index}\nadd rule inet {TABLE} gaming meta mark {MARK} return").unwrap();
        }
        writeln!(batch, "add rule inet {TABLE} gaming goto manual").unwrap();
        nft(&batch)?;
        self.installed = plan.targets.len();
        Ok(())
    }
}

struct Family {
    number: u8,
    ipv6: bool,
    expression: &'static str,
    protocol: &'static str,
    address_type: &'static str,
}

const FAMILIES: [Family; 2] = [
    Family {
        number: 4,
        ipv6: false,
        expression: "ip",
        protocol: "ipv4",
        address_type: "ipv4_addr",
    },
    Family {
        number: 6,
        ipv6: true,
        expression: "ip6",
        protocol: "ipv6",
        address_type: "ipv6_addr",
    },
];

fn families(ipv6: bool) -> impl Iterator<Item = &'static Family> {
    FAMILIES.iter().take(if ipv6 { 2 } else { 1 })
}
