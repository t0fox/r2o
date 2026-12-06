use crate::{
    Protocol, invalid, state,
    wireguard::{JUNK_COUNT, JUNK_MAX, JUNK_MIN},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const REGISTRATION: &str = "https://api.devices.cloudflare.com/v0a4005/reg";
const MAX_RESPONSE: u64 = 32 * 1024;
const CLIENT_VERSION: &str = "a-6.11-2223";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Account {
    pub id: String,
    token: ZeroizingToken,
    keys: Keys,
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub reserved: [u8; 3],
    pub endpoint: Option<SocketAddr>,
}

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(transparent)]
struct ZeroizingToken(String);

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
struct Keys {
    secret: [u8; 32],
    peer: [u8; 32],
}

impl Account {
    pub fn load(dir: &Path) -> io::Result<Self> {
        let bytes = Zeroizing::new(state::read(&dir.join("account.json"), MAX_RESPONSE)?);
        let account: Self =
            serde_json::from_slice(&bytes).map_err(|_| invalid("некорректная запись аккаунта"))?;
        account.validate()?;
        Ok(account)
    }

    fn validate(&self) -> io::Result<()> {
        if self.id.is_empty()
            || self.id.len() > 128
            || !self
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || self.token.0.is_empty()
            || self.token.0.len() > 2048
            || !self.token.0.bytes().all(|byte| byte.is_ascii_graphic())
            || self.keys.secret == [0; 32]
            || self.keys.peer == [0; 32]
            || self.ipv4.is_unspecified()
            || self.ipv4.is_loopback()
            || self.ipv4.is_multicast()
            || self.ipv4.is_broadcast()
            || self
                .ipv6
                .is_some_and(|ip| ip.is_unspecified() || ip.is_loopback() || ip.is_multicast())
        {
            return Err(invalid("аккаунт WARP содержит недопустимые поля"));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fixture(secret: [u8; 32], peer: PublicKey) -> Self {
        Self {
            id: "local-fixture".into(),
            token: ZeroizingToken("local".into()),
            keys: Keys {
                secret,
                peer: *peer.as_bytes(),
            },
            ipv4: Ipv4Addr::new(192, 0, 2, 1),
            ipv6: None,
            reserved: [42, 18, 7],
            endpoint: None,
        }
    }

    pub fn secret(&self) -> StaticSecret {
        StaticSecret::from(self.keys.secret)
    }

    pub fn peer(&self) -> PublicKey {
        PublicKey::from(self.keys.peer)
    }

    pub fn register(dir: &Path) -> io::Result<()> {
        Self::register_using(dir, &agent(), REGISTRATION)
    }

    fn register_using(dir: &Path, agent: &ureq::Agent, url: &str) -> io::Result<()> {
        if dir.join("account.json").symlink_metadata().is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "аккаунт уже сохранён",
            ));
        }
        let mut secret = Zeroizing::new([0; 32]);
        if !r2o_core::random::fill_exact(&mut *secret) {
            return Err(io::Error::other("источник случайных чисел недоступен"));
        }
        let public = PublicKey::from(&StaticSecret::from(*secret));
        let reply = agent
            .post(url)
            .header("User-Agent", "okhttp/3.12.1")
            .header("CF-Client-Version", CLIENT_VERSION)
            .send_json(json!({ "key": STANDARD.encode(public.as_bytes()) }))
            .map_err(api_error)?
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE)
            .read_json::<Reply>()
            .map_err(api_error)?;
        let account = reply.account(*secret)?;
        // Сохраняем идентификатор до PATCH, чтобы включение можно было повторить.
        let bytes = Zeroizing::new(serde_json::to_vec(&account).map_err(io::Error::other)?);
        state::write(&dir.join("account.json"), &bytes)?;
        account.enable(agent, url)
    }

    fn enable(&self, agent: &ureq::Agent, url: &str) -> io::Result<()> {
        agent
            .patch(&format!("{url}/{}", self.id))
            .header("User-Agent", "okhttp/3.12.1")
            .header("CF-Client-Version", CLIENT_VERSION)
            .header("Authorization", format!("Bearer {}", self.token.0))
            .send_json(json!({ "warp_enabled": true }))
            .map_err(api_error)?;
        Ok(())
    }

    pub fn retry_enable(&self) -> io::Result<()> {
        self.enable(&agent(), REGISTRATION)
    }

    pub fn revoke(&self, dir: &Path) -> io::Result<()> {
        self.revoke_using(dir, &agent(), REGISTRATION)
    }

    fn revoke_using(&self, dir: &Path, agent: &ureq::Agent, url: &str) -> io::Result<()> {
        match agent
            .delete(&format!("{url}/{}", self.id))
            .header("User-Agent", "okhttp/3.12.1")
            .header("CF-Client-Version", CLIENT_VERSION)
            .header("Authorization", format!("Bearer {}", self.token.0))
            .call()
        {
            Ok(_) | Err(ureq::Error::StatusCode(404)) => state::remove(&dir.join("account.json")),
            Err(error) => Err(api_error(error)),
        }
    }

    pub fn export(&self, endpoint: SocketAddr, protocol: Protocol) -> Zeroizing<String> {
        use std::fmt::Write as _;
        let secret = Zeroizing::new(STANDARD.encode(self.keys.secret));
        let mut contents = Zeroizing::new(format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}/32",
            secret.as_str(),
            self.ipv4,
        ));
        if let Some(ipv6) = self.ipv6 {
            let _ = write!(contents, ", {ipv6}/128");
        }
        let _ = writeln!(
            contents,
            "\nMTU = 1280\n{}\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {endpoint}\nPersistentKeepalive = 25",
            if protocol == Protocol::AmneziaWg {
                format!("Jc = {JUNK_COUNT}\nJmin = {JUNK_MIN}\nJmax = {JUNK_MAX}\n")
            } else {
                String::new()
            },
            STANDARD.encode(self.keys.peer),
        );
        contents
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .max_redirects(0)
            .proxy(None)
            .build(),
    )
}

fn api_error(error: ureq::Error) -> io::Error {
    let description = match error {
        ureq::Error::StatusCode(status) => format!("API регистрации WARP вернул HTTP {status}"),
        ureq::Error::Timeout(_) => "истекло время обращения к API регистрации WARP".into(),
        _ => "ошибка обмена с API регистрации WARP".into(),
    };
    io::Error::other(description)
}

#[derive(Deserialize)]
struct Reply {
    id: String,
    token: ZeroizingToken,
    config: ReplyConfig,
}

#[derive(Deserialize)]
struct ReplyConfig {
    peers: Vec<ReplyPeer>,
    interface: Interface,
    #[serde(default)]
    client_id: Option<String>,
}

#[derive(Deserialize)]
struct Interface {
    addresses: Addresses,
}

#[derive(Deserialize)]
struct Addresses {
    #[serde(deserialize_with = "crate::registration::ipv4")]
    v4: Ipv4Addr,
    #[serde(default, deserialize_with = "crate::registration::ipv6")]
    v6: Option<Ipv6Addr>,
}

#[derive(Deserialize)]
struct ReplyPeer {
    public_key: String,
    endpoint: Option<ReplyEndpoint>,
}

#[derive(Deserialize)]
struct ReplyEndpoint {
    v4: Option<String>,
    v6: Option<String>,
}

impl Reply {
    fn account(self, secret: [u8; 32]) -> io::Result<Account> {
        let peer = self
            .config
            .peers
            .first()
            .ok_or_else(|| invalid("API WARP не вернул peer"))?;
        let account = Account {
            id: self.id,
            token: self.token,
            keys: Keys {
                secret,
                peer: decode(&peer.public_key)?,
            },
            ipv4: self.config.interface.addresses.v4,
            ipv6: self.config.interface.addresses.v6,
            reserved: self
                .config
                .client_id
                .as_deref()
                .filter(|value| !value.is_empty())
                .map(decode)
                .transpose()?
                .unwrap_or_default(),
            endpoint: peer.endpoint.as_ref().and_then(|endpoint| {
                parse_endpoint(endpoint.v4.as_deref())
                    .filter(SocketAddr::is_ipv4)
                    .or_else(|| parse_endpoint(endpoint.v6.as_deref()).filter(SocketAddr::is_ipv6))
            }),
        };
        account.validate()?;
        Ok(account)
    }
}

fn parse_endpoint(value: Option<&str>) -> Option<SocketAddr> {
    let value = value?;
    value.parse().ok().or_else(|| {
        value
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 0))
    })
}

fn decode<const N: usize>(value: &str) -> io::Result<[u8; N]> {
    STANDARD
        .decode(value)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| invalid("API WARP вернул ключ или идентификатор неверной длины"))
}

#[cfg(test)]
#[path = "account_tests.rs"]
mod tests;
