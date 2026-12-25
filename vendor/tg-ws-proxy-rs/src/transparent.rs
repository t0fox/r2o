//! Linux сохраняет исходное место назначения в сокете TPROXY. Ярлык TCP запоминается для этого
//! адреса и порта, которые могут различаться даже внутри контроллера домена.

use std::net::IpAddr;

use crate::config::Config;
use crate::inbound::socks::DC_IPS;

mod firewall;
mod health;
pub(crate) mod relay;

pub(crate) use firewall::{Firewall, validate};
pub(crate) use health::{Health, check, monitor};

fn mapped_destinations(config: &Config) -> impl Iterator<Item = (i16, IpAddr)> + '_ {
    DC_IPS.iter().copied().chain(
        config
            .socks_dc
            .iter()
            .map(|mapping| (mapping.dc, mapping.ip)),
    )
}
