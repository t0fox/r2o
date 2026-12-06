use super::Protocol;
use crate::{invalid, state};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const REGISTRATION: &str = "https://api.devices.cloudflare.com/v0a4471/reg";
const ACCOUNT_FILE: &str = "masque-account.json";
const MAX_RESPONSE: u64 = 32 * 1024;
const CLIENT_VERSION: &str = "a-6.35-4471";
const USER_AGENT: &str = "WARP for Android";

pub(crate) struct Account {
    pub id: String,
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub(super) private_pkcs8: Zeroizing<Vec<u8>>,
    pub(super) peer_spki: Vec<u8>,
    token: Token,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredAccount {
    id: String,
    token: Token,
    secret: Secret,
    assigned: Option<Assigned>,
}

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(transparent)]
struct Token(String);

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(transparent)]
struct Secret(String);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Assigned {
    ipv4: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
    peer_spki: String,
}

#[derive(Deserialize)]
struct Identity {
    id: String,
    token: Token,
}

#[derive(Deserialize)]
struct Enrollment {
    config: EnrollmentConfig,
}

#[derive(Deserialize)]
struct EnrollmentConfig {
    peers: Vec<Peer>,
    interface: Interface,
}

#[derive(Deserialize)]
struct Peer {
    public_key: String,
}

#[derive(Deserialize)]
struct Interface {
    addresses: InterfaceAddresses,
}

#[derive(Deserialize)]
struct InterfaceAddresses {
    #[serde(deserialize_with = "crate::registration::ipv4")]
    v4: Ipv4Addr,
    #[serde(default, deserialize_with = "crate::registration::ipv6")]
    v6: Option<Ipv6Addr>,
}

impl Account {
    pub fn load(dir: &Path) -> io::Result<Self> {
        StoredAccount::load(dir)?.into_account()
    }

    pub fn retry_enable(dir: &Path) -> io::Result<()> {
        let stored = StoredAccount::load(dir)?;
        if stored.assigned.is_some() {
            stored.into_account().map(drop)
        } else {
            Self::register(dir)
        }
    }

    pub fn register(dir: &Path) -> io::Result<()> {
        Self::register_using(dir, &api(), REGISTRATION, false).map(drop)
    }

    #[cfg(target_os = "linux")]
    pub fn load_or_register(dir: &Path) -> io::Result<Self> {
        Self::register_using(dir, &api(), REGISTRATION, true)?.into_account()
    }

    fn register_using(
        dir: &Path,
        api: &ureq::Agent,
        registration: &str,
        accept_enrolled: bool,
    ) -> io::Result<StoredAccount> {
        let mut stored = match StoredAccount::load(dir) {
            Ok(stored) if stored.assigned.is_none() => stored,
            Ok(stored) if accept_enrolled => return Ok(stored),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "аккаунт MASQUE уже сохранён",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let stored = create_device(api, registration)?;
                // После POST повторяем только PATCH той же регистрации и с тем же ключом.
                stored.save(dir)?;
                stored
            }
            Err(error) => return Err(error),
        };
        let key = stored.key()?;
        let reply = api
            .patch(&format!("{registration}/{}", stored.id))
            .header("User-Agent", USER_AGENT)
            .header("CF-Client-Version", CLIENT_VERSION)
            .header("Authorization", format!("Bearer {}", stored.token.0))
            .send_json(json!({
                "key": STANDARD.encode(key.public_key_der()),
                "key_type": "secp256r1",
                "tunnel_type": "masque",
                "name": "R2O"
            }))
            .map_err(|error| api_error("подключение MASQUE", error))?
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE)
            .read_json::<Enrollment>()
            .map_err(|error| api_error("чтение параметров MASQUE", error))?;
        stored.assigned = Some(reply.assigned()?);
        stored.save(dir)?;
        Ok(stored)
    }

    pub fn revoke(&self, dir: &Path) -> io::Result<()> {
        revoke(dir, &self.id, &self.token)
    }

    pub fn revoke_pending(dir: &Path) -> io::Result<()> {
        let stored = StoredAccount::load(dir)?;
        revoke(dir, &stored.id, &stored.token)
    }

    pub fn export(
        &self,
        endpoint: SocketAddr,
        protocol: Protocol,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        #[derive(Serialize)]
        struct Usque<'a> {
            private_key: &'a str,
            endpoint_v4: String,
            endpoint_v6: String,
            endpoint_h2_v4: String,
            endpoint_h2_v6: String,
            endpoint_pub_key: String,
            id: &'a str,
            access_token: &'a str,
            ipv4: Ipv4Addr,
            ipv6: String,
        }

        let private = p256::SecretKey::from_pkcs8_der(&self.private_pkcs8)
            .map_err(|_| invalid("некорректный закрытый ключ MASQUE"))?;
        let private = private.to_sec1_der().map_err(io::Error::other)?;
        let private = Zeroizing::new(STANDARD.encode(&*private));
        let peer = STANDARD.encode(&self.peer_spki);
        let mut peer_pem = String::from("-----BEGIN PUBLIC KEY-----\n");
        for line in peer.as_bytes().chunks(64) {
            peer_pem.push_str(std::str::from_utf8(line).map_err(io::Error::other)?);
            peer_pem.push('\n');
        }
        peer_pem.push_str("-----END PUBLIC KEY-----\n");
        let mut result = Usque {
            private_key: &private,
            endpoint_v4: "162.159.198.1".into(),
            endpoint_v6: "2606:4700:103::1".into(),
            endpoint_h2_v4: "162.159.198.2".into(),
            endpoint_h2_v6: String::new(),
            endpoint_pub_key: peer_pem,
            id: &self.id,
            access_token: &self.token.0,
            ipv4: self.ipv4,
            ipv6: self
                .ipv6
                .map_or_else(String::new, |address| address.to_string()),
        };
        let host = endpoint.ip().to_string();
        match (protocol, endpoint.is_ipv4()) {
            (Protocol::H2, true) => result.endpoint_h2_v4 = host,
            (Protocol::H2, false) => result.endpoint_h2_v6 = host,
            (Protocol::H3, true) => result.endpoint_v4 = host,
            (Protocol::H3, false) => result.endpoint_v6 = host,
        }
        // Формат usque хранит адрес; порт передаётся параметром -P.
        serde_json::to_vec_pretty(&result)
            .map(Zeroizing::new)
            .map_err(io::Error::other)
    }
}

impl StoredAccount {
    fn load(dir: &Path) -> io::Result<Self> {
        let bytes = Zeroizing::new(state::read(&dir.join(ACCOUNT_FILE), MAX_RESPONSE)?);
        let stored: Self = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("некорректная запись аккаунта MASQUE"))?;
        validate_identity(&stored.id, &stored.token)?;
        Ok(stored)
    }

    fn save(&self, dir: &Path) -> io::Result<()> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(io::Error::other)?);
        state::write(&dir.join(ACCOUNT_FILE), &bytes)
    }

    fn private_der(&self) -> io::Result<Zeroizing<Vec<u8>>> {
        STANDARD
            .decode(&self.secret.0)
            .map(Zeroizing::new)
            .map_err(|_| invalid("некорректный закрытый ключ MASQUE"))
    }

    fn key(&self) -> io::Result<rcgen::KeyPair> {
        rcgen::KeyPair::from_der_and_sign_algo(&self.private_der()?, &rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|_| invalid("некорректный закрытый ключ MASQUE"))
    }

    fn into_account(self) -> io::Result<Account> {
        let private_pkcs8 = self.private_der()?;
        p256::SecretKey::from_pkcs8_der(&private_pkcs8)
            .map_err(|_| invalid("некорректный закрытый ключ MASQUE"))?;
        let assigned = self
            .assigned
            .ok_or_else(|| io::Error::other("регистрация MASQUE не завершена"))?;
        let peer_spki = parse_peer(&assigned.peer_spki)?;
        validate_addresses(assigned.ipv4, assigned.ipv6)?;
        Ok(Account {
            id: self.id,
            ipv4: assigned.ipv4,
            ipv6: assigned.ipv6,
            token: self.token,
            private_pkcs8,
            peer_spki,
        })
    }
}

impl Enrollment {
    fn assigned(self) -> io::Result<Assigned> {
        let addresses = self.config.interface.addresses;
        validate_addresses(addresses.v4, addresses.v6)?;
        let peer = self
            .config
            .peers
            .first()
            .ok_or_else(|| invalid("API MASQUE не вернул peer"))?;
        let spki = parse_peer(&peer.public_key)?;
        Ok(Assigned {
            ipv4: addresses.v4,
            ipv6: addresses.v6,
            peer_spki: STANDARD.encode(spki),
        })
    }
}

fn create_device(api: &ureq::Agent, registration: &str) -> io::Result<StoredAccount> {
    let masque_key =
        rcgen::KeyPair::generate(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(io::Error::other)?;
    let private = Secret(STANDARD.encode(Zeroizing::new(masque_key.serialize_der()).as_slice()));
    let mut random = Zeroizing::new([0_u8; 40]);
    if !r2o_core::random::fill_exact(&mut *random) {
        return Err(io::Error::other("источник случайных чисел недоступен"));
    }
    let timestamp = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(io::Error::other)?;
    let identity = api
        .post(registration)
        .header("User-Agent", USER_AGENT)
        .header("CF-Client-Version", CLIENT_VERSION)
        .send_json(json!({
            "key": STANDARD.encode(&random[..32]),
            "install_id": "",
            "fcm_token": "",
            "tos": timestamp,
            "model": "PC",
            "serial_number": STANDARD.encode(&random[32..]),
            "os_version": "10",
            "key_type": "curve25519",
            "tunnel_type": "wireguard",
            "locale": "en_US"
        }))
        .map_err(|error| api_error("создание устройства", error))?
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE)
        .read_json::<Identity>()
        .map_err(|error| api_error("чтение регистрации устройства", error))?;
    validate_identity(&identity.id, &identity.token)?;
    Ok(StoredAccount {
        id: identity.id,
        token: identity.token,
        secret: private,
        assigned: None,
    })
}

fn revoke(dir: &Path, id: &str, token: &Token) -> io::Result<()> {
    match api()
        .delete(&device_url(id))
        .header("User-Agent", USER_AGENT)
        .header("CF-Client-Version", CLIENT_VERSION)
        .header("Authorization", format!("Bearer {}", token.0))
        .call()
    {
        Ok(_) | Err(ureq::Error::StatusCode(404)) => state::remove(&dir.join(ACCOUNT_FILE)),
        Err(error) => Err(api_error("удаление устройства", error)),
    }
}

fn validate_identity(id: &str, token: &Token) -> io::Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || token.0.is_empty()
        || token.0.len() > 2048
        || !token.0.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(invalid(
            "аккаунт MASQUE содержит недопустимый идентификатор или токен",
        ));
    }
    Ok(())
}

fn validate_addresses(ipv4: Ipv4Addr, ipv6: Option<Ipv6Addr>) -> io::Result<()> {
    if ipv4.is_unspecified()
        || ipv4.is_loopback()
        || ipv4.is_multicast()
        || ipv4.is_broadcast()
        || ipv6.is_some_and(|ip| ip.is_unspecified() || ip.is_loopback() || ip.is_multicast())
    {
        return Err(invalid("API MASQUE вернул недопустимый адрес туннеля"));
    }
    Ok(())
}

fn parse_peer(peer: &str) -> io::Result<Vec<u8>> {
    let peer = peer.trim();
    let data = if let Some(pem) = peer
        .strip_prefix("-----BEGIN PUBLIC KEY-----")
        .and_then(|pem| pem.strip_suffix("-----END PUBLIC KEY-----"))
    {
        pem.split_ascii_whitespace().collect()
    } else {
        peer.to_owned()
    };
    let der = STANDARD
        .decode(data)
        .map_err(|_| invalid("некорректный ключ сервера MASQUE"))?;
    p256::PublicKey::from_public_key_der(&der)
        .map_err(|_| invalid("ожидался ключ сервера MASQUE P-256"))?;
    Ok(der)
}

fn device_url(id: &str) -> String {
    format!("{REGISTRATION}/{id}")
}

fn api() -> ureq::Agent {
    ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .max_redirects(0)
            .proxy(None)
            .build(),
    )
}

fn api_error(stage: &str, error: ureq::Error) -> io::Error {
    let (kind, description) = match error {
        ureq::Error::StatusCode(status) => (io::ErrorKind::Other, format!("ответ HTTP {status}")),
        ureq::Error::Timeout(_) => (io::ErrorKind::TimedOut, "истекло время ожидания".into()),
        ureq::Error::HostNotFound => (
            io::ErrorKind::NotFound,
            "DNS не вернул адрес сервера".into(),
        ),
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => {
            (io::ErrorKind::InvalidData, "ошибка TLS".into())
        }
        ureq::Error::Io(error) => (
            error.kind(),
            format!("ошибка ввода-вывода ({})", error.kind()),
        ),
        ureq::Error::Json(error) if error.is_io() => (
            io::ErrorKind::UnexpectedEof,
            "не удалось прочитать тело ответа".into(),
        ),
        ureq::Error::Json(_) => (io::ErrorKind::InvalidData, "некорректный ответ JSON".into()),
        ureq::Error::Protocol(_) => (io::ErrorKind::InvalidData, "некорректный обмен HTTP".into()),
        ureq::Error::BodyExceedsLimit(_) => {
            (io::ErrorKind::InvalidData, "ответ превышает лимит".into())
        }
        _ => (io::ErrorKind::Other, "ошибка обмена".into()),
    };
    io::Error::new(
        kind,
        format!("API регистрации MASQUE ({stage}): {description}"),
    )
}

#[cfg(test)]
impl Account {
    pub(crate) fn fixture_client_spki(&self) -> Vec<u8> {
        rcgen::KeyPair::from_der_and_sign_algo(&self.private_pkcs8, &rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .public_key_der()
    }

    pub(crate) fn fixture(peer_spki: Vec<u8>) -> Self {
        let key = rcgen::KeyPair::generate(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        Self {
            id: "local-endpoint".into(),
            ipv4: Ipv4Addr::new(10, 0, 0, 2),
            ipv6: Some("2001:db8:1::2".parse().unwrap()),
            private_pkcs8: Zeroizing::new(key.serialize_der()),
            peer_spki,
            token: Token("local-token".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    #[test]
    fn automatic_enrollment_resumes_saved_identity_and_key() {
        let mut nonce = [0; 8];
        assert!(r2o_core::random::fill_exact(&mut nonce));
        let dir = std::env::temp_dir().join(format!(
            "r2o-masque-resume-{:016x}",
            u64::from_ne_bytes(nonce)
        ));
        state::prepare(&dir).unwrap();
        let key = rcgen::KeyPair::generate(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pending = StoredAccount {
            id: "local-device".into(),
            token: Token("test-token".into()),
            secret: Secret(STANDARD.encode(key.serialize_der())),
            assigned: None,
        };
        pending.save(&dir).unwrap();
        let expected_key = STANDARD.encode(key.public_key_der());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/reg", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim_end(), "PATCH /reg/local-device HTTP/1.1");
            let mut length = 0;
            let mut authorized = false;
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 || line.trim().is_empty() {
                    break;
                }
                if let Some((header, value)) = line.trim_end().split_once(':') {
                    if header.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse::<usize>().unwrap();
                    }
                    if header.eq_ignore_ascii_case("authorization") {
                        authorized = value.trim() == "Bearer test-token";
                    }
                }
            }
            assert!(authorized && length <= 4096);
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["key"], expected_key);
            let reply = json!({"config": {
                "interface": {"addresses": {"v4": "172.16.0.5/32"}},
                "peers": [{"public_key": expected_key}]
            }});
            let reply = reply.to_string();
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
        });
        let account = Account::register_using(&dir, &api(), &url, true)
            .and_then(StoredAccount::into_account)
            .unwrap();
        server.join().unwrap();
        assert_eq!(account.id, pending.id);
        assert_eq!(account.private_pkcs8.as_slice(), key.serialize_der());
        assert_eq!(
            Account::register_using(&dir, &api(), &url, true)
                .unwrap()
                .id,
            pending.id
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn registration_error_reports_stage_without_response_data() {
        let error = api_error(
            "создание устройства",
            ureq::Error::Io(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "private-response-value",
            )),
        );
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(error.to_string().contains("создание устройства"));
        assert!(!error.to_string().contains("private-response-value"));
    }

    #[test]
    fn usque_export_uses_sec1_and_preserves_pinned_key() {
        let key = rcgen::KeyPair::generate(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let account = Account::fixture(key.public_key_der());
        let target = "[2606:4700:103::2]:443".parse().unwrap();
        let output = account.export(target, Protocol::H2).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        let private = STANDARD
            .decode(value["private_key"].as_str().unwrap())
            .unwrap();
        assert!(p256::SecretKey::from_sec1_der(&private).is_ok());
        assert_eq!(
            parse_peer(value["endpoint_pub_key"].as_str().unwrap()).unwrap(),
            account.peer_spki
        );
        assert_eq!(value["endpoint_h2_v6"], "2606:4700:103::2");
    }
}
