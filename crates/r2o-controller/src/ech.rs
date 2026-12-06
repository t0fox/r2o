//! Разрешение HTTPS-записей и выбор совместимой конфигурации ECH.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use hpke::aead::{AeadCtxR, AeadCtxS, AesGcm128};
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as HpkeKem, OpModeR, OpModeS, Serializable};
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
use rustls::internal::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem as RustlsHpkeKem};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;

const R2O_ECH_DNS_TIMEOUT: Duration = Duration::from_millis(1500);
const R2O_ECH_DNS_PACKET_MAX: usize = 4096;
const R2O_ECH_CONFIG_WIRE_MAX: usize = 512;
const R2O_SO_MARK: libc::c_int = 36;

static R2O_ECH_HPKE: R2oEchHpke = R2oEchHpke;
static R2O_ECH_HPKE_SUITES: [&'static dyn Hpke; 1] = [&R2O_ECH_HPKE];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oEchConfig {
    pub public_name: String,
    pub origin_name: String,
    pub config_list: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum R2oEchDnsAnswer {
    Config { config: R2oEchConfig, ttl: Duration },
    NoConfig { ttl: Duration },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oEchDnsContext {
    resolver: SocketAddr,
    mark: Option<u32>,
}

impl R2oEchDnsContext {
    pub fn new(resolver: SocketAddr, mark: Option<u32>) -> Self {
        Self {
            resolver,
            mark: mark.filter(|mark| *mark != 0),
        }
    }

    pub fn system(mark: Option<u32>) -> Result<Self, String> {
        Ok(Self::new(r2o_ech_system_resolver()?, mark))
    }

    pub fn query(self, name: &str) -> Result<R2oEchDnsAnswer, String> {
        r2o_ech_query_resolver(name, self.resolver, self.mark)
    }
}

#[derive(Default)]
pub struct R2oEchProbeResolver {
    answer: Option<CachedEchAnswer>,
}

struct CachedEchAnswer {
    name: String,
    context: R2oEchDnsContext,
    expires: Instant,
    answer: R2oEchDnsAnswer,
}

impl R2oEchProbeResolver {
    pub fn resolve(&mut self, name: &str, mark: Option<u32>) -> Result<R2oEchConfig, String> {
        let name = r2o_ech_normalize_name(name)?;
        let resolver = r2o_ech_system_resolver()?;
        self.resolve_with(name, resolver, mark, Instant::now(), r2o_ech_query_resolver)?
            .into_config()
    }

    pub fn invalidate(&mut self) {
        self.answer = None;
    }

    fn resolve_with(
        &mut self,
        name: String,
        resolver: SocketAddr,
        mark: Option<u32>,
        started: Instant,
        lookup: impl FnOnce(&str, SocketAddr, Option<u32>) -> Result<R2oEchDnsAnswer, String>,
    ) -> Result<R2oEchDnsAnswer, String> {
        let context = R2oEchDnsContext::new(resolver, mark);
        if let Some(cached) = &self.answer
            && cached.name == name
            && cached.context == context
            && started < cached.expires
        {
            return Ok(cached.answer.clone());
        }
        self.invalidate();
        let answer = lookup(&name, resolver, context.mark)?;
        let ttl = answer.ttl();
        if !ttl.is_zero()
            && let Some(expires) = started.checked_add(ttl)
        {
            self.answer = Some(CachedEchAnswer {
                name,
                context,
                expires,
                answer: answer.clone(),
            });
        }
        Ok(answer)
    }
}

#[derive(Debug)]
struct R2oEchHpke;

struct R2oEchHpkeSealer(AeadCtxS<AesGcm128, HkdfSha256, X25519HkdfSha256>);

struct R2oEchHpkeOpener(AeadCtxR<AesGcm128, HkdfSha256, X25519HkdfSha256>);

impl std::fmt::Debug for R2oEchHpkeSealer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("R2oEchHpkeSealer")
    }
}

impl std::fmt::Debug for R2oEchHpkeOpener {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("R2oEchHpkeOpener")
    }
}

impl HpkeSealer for R2oEchHpkeSealer {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.0.seal(plaintext, aad).map_err(r2o_ech_hpke_error)
    }
}

impl HpkeOpener for R2oEchHpkeOpener {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.0.open(ciphertext, aad).map_err(r2o_ech_hpke_error)
    }
}

impl Hpke for R2oEchHpke {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), rustls::Error> {
        let (enc, mut sealer) = self.setup_sealer(info, pub_key)?;
        Ok((enc, sealer.seal(aad, plaintext)?))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), rustls::Error> {
        let pub_key = <X25519HkdfSha256 as HpkeKem>::PublicKey::from_bytes(&pub_key.0)
            .map_err(r2o_ech_hpke_error)?;
        let (enc, sealer) = hpke::setup_sender::<AesGcm128, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &pub_key,
            info,
        )
        .map_err(r2o_ech_hpke_error)?;
        Ok((
            EncapsulatedSecret(enc.to_bytes().to_vec()),
            Box::new(R2oEchHpkeSealer(sealer)),
        ))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, rustls::Error> {
        self.setup_opener(enc, info, secret_key)?
            .open(aad, ciphertext)
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener + 'static>, rustls::Error> {
        let enc = <X25519HkdfSha256 as HpkeKem>::EncappedKey::from_bytes(&enc.0)
            .map_err(r2o_ech_hpke_error)?;
        let secret_key =
            <X25519HkdfSha256 as HpkeKem>::PrivateKey::from_bytes(secret_key.secret_bytes())
                .map_err(r2o_ech_hpke_error)?;
        let opener = hpke::setup_receiver::<AesGcm128, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &secret_key,
            &enc,
            info,
        )
        .map_err(r2o_ech_hpke_error)?;
        Ok(Box::new(R2oEchHpkeOpener(opener)))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), rustls::Error> {
        let (secret_key, public_key) = X25519HkdfSha256::gen_keypair();
        Ok((
            HpkePublicKey(public_key.to_bytes().to_vec()),
            HpkePrivateKey::from(secret_key.to_bytes().to_vec()),
        ))
    }

    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: RustlsHpkeKem::DHKEM_X25519_HKDF_SHA256,
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::HKDF_SHA256,
                aead_id: HpkeAead::AES_128_GCM,
            },
        }
    }
}

/// C `hpke_extract`: HPKE-v1 labeled HKDF-Extract (совместимость с C-векторами;
/// production-путь использует crate `hpke`).
#[allow(dead_code)]
fn r2o_hpke_extract(salt: &[u8], suite: &[u8], label: &str, ikm: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(7 + suite.len() + label.len() + ikm.len());
    input.extend_from_slice(b"HPKE-v1");
    input.extend_from_slice(suite);
    input.extend_from_slice(label.as_bytes());
    input.extend_from_slice(ikm);
    crate::r2o_tls::r2o_hmac_sha256(salt, &input)
}

/// C `hpke_expand`: HPKE-v1 labeled HKDF-Expand, out_len 1..32.
#[allow(dead_code)]
fn r2o_hpke_expand(
    prk: &[u8; 32],
    suite: &[u8],
    label: &str,
    info: &[u8],
    out_len: usize,
) -> Option<Vec<u8>> {
    if out_len == 0 || out_len > 32 {
        return None;
    }
    let mut input = Vec::with_capacity(2 + 7 + suite.len() + label.len() + info.len() + 1);
    input.extend_from_slice(&(out_len as u16).to_be_bytes());
    input.extend_from_slice(b"HPKE-v1");
    input.extend_from_slice(suite);
    input.extend_from_slice(label.as_bytes());
    input.extend_from_slice(info);
    input.push(1);
    let block = crate::r2o_tls::r2o_hmac_sha256(prk, &input);
    Some(block[..out_len].to_vec())
}

/// C `ech_hpke`: X25519/HPKE schedule для ECH-конфигурации.
#[allow(dead_code)]
fn r2o_ech_hpke(
    wire: &[u8],
    config_public_key: &[u8; 32],
    private_key: &[u8; 32],
) -> Option<([u8; 32], [u8; 16], [u8; 12])> {
    let suite: [u8; 10] = [b'H', b'P', b'K', b'E', 0, 0x20, 0, 1, 0, 1];
    let private = <X25519HkdfSha256 as HpkeKem>::PrivateKey::from_bytes(private_key).ok()?;
    let peer = <X25519HkdfSha256 as HpkeKem>::EncappedKey::from_bytes(config_public_key).ok()?;
    let enc = <X25519HkdfSha256 as HpkeKem>::sk_to_pk(&private).to_bytes();
    let shared = <X25519HkdfSha256 as HpkeKem>::decap(&private, None, &peer).ok()?;
    let shared = shared.0.as_slice();
    let mut info = Vec::with_capacity(8 + wire.len());
    info.extend_from_slice(b"tls ech\0");
    info.extend_from_slice(wire);
    let psk_hash = r2o_hpke_extract(&[], &suite, "psk_id_hash", &[]);
    let info_hash = r2o_hpke_extract(&[], &suite, "info_hash", &info);
    let secret = r2o_hpke_extract(shared, &suite, "secret", &[]);
    let mut schedule = Vec::with_capacity(65);
    schedule.push(0);
    schedule.extend_from_slice(&psk_hash);
    schedule.extend_from_slice(&info_hash);
    let key = r2o_hpke_expand(&secret, &suite, "key", &schedule, 16)?;
    let nonce = r2o_hpke_expand(&secret, &suite, "base_nonce", &schedule, 12)?;
    Some((
        enc.as_slice().try_into().ok()?,
        key.try_into().ok()?,
        nonce.try_into().ok()?,
    ))
}

fn r2o_ech_hpke_error(error: impl std::fmt::Display) -> rustls::Error {
    rustls::Error::General(format!("ошибка ECH HPKE: {error}"))
}

/// Разобрать DNS-конфигурацию ECH тем же HPKE-набором, что и донор.
pub fn r2o_ech_tls_config(config: &R2oEchConfig) -> Result<rustls::client::EchConfig, String> {
    let list = rustls::pki_types::EchConfigListBytes::from(config.config_list.clone());
    rustls::client::EchConfig::new(list, &R2O_ECH_HPKE_SUITES)
        .map_err(|error| format!("не удалось выбрать конфигурацию ECH: {error}"))
}

pub(crate) fn r2o_ech_grease_mode() -> Result<rustls::client::EchMode, String> {
    let (placeholder, _) = R2O_ECH_HPKE
        .generate_key_pair()
        .map_err(|error| format!("не удалось создать ключ ECH GREASE: {error}"))?;
    Ok(rustls::client::EchGreaseConfig::new(&R2O_ECH_HPKE, placeholder).into())
}

/// Найти в HTTPS RR конфигурацию, совместимую с TLS-клиентом донора.
pub fn resolve_ech_config(name: &str, mark: Option<u32>) -> Result<R2oEchConfig, String> {
    resolve_ech_dns(name, mark)?.into_config()
}

impl R2oEchDnsAnswer {
    pub fn ttl(&self) -> Duration {
        match self {
            Self::Config { ttl, .. } | Self::NoConfig { ttl } => *ttl,
        }
    }

    fn into_config(self) -> Result<R2oEchConfig, String> {
        match self {
            Self::Config { config, .. } => Ok(config),
            Self::NoConfig { .. } => {
                Err("HTTPS RR не содержит совместимой ECH-конфигурации".into())
            }
        }
    }
}

pub fn resolve_ech_dns(name: &str, mark: Option<u32>) -> Result<R2oEchDnsAnswer, String> {
    let name = r2o_ech_normalize_name(name)?;
    R2oEchDnsContext::system(mark)?.query(&name)
}

fn r2o_ech_system_resolver() -> Result<SocketAddr, String> {
    let contents = std::fs::read_to_string("/etc/resolv.conf")
        .map_err(|error| format!("не удалось прочитать /etc/resolv.conf: {error}"))?;
    let address = contents
        .lines()
        .filter_map(|line| line.split('#').next())
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()? == "nameserver")
                .then(|| fields.next())
                .flatten()
        })
        .ok_or_else(|| "в /etc/resolv.conf нет DNS-сервера".to_owned())?
        .parse::<IpAddr>()
        .map_err(|error| format!("адрес DNS-сервера в /etc/resolv.conf неверен: {error}"))?;
    Ok(SocketAddr::new(address, 53))
}

fn r2o_ech_query_resolver(
    name: &str,
    resolver: SocketAddr,
    mark: Option<u32>,
) -> Result<R2oEchDnsAnswer, String> {
    let mut transaction_id = [0_u8; 2];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut transaction_id)
        .map_err(|_| "не удалось создать DNS transaction ID".to_owned())?;
    let query = r2o_ech_https_query(name, transaction_id)?;
    let bind = match resolver {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let socket =
        UdpSocket::bind(bind).map_err(|error| format!("не удалось открыть DNS-сокет: {error}"))?;
    if let Some(mark) = mark.filter(|mark| *mark != 0) {
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                R2O_SO_MARK,
                (&mark as *const u32).cast(),
                std::mem::size_of_val(&mark) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(format!(
                "не удалось назначить DNS-сокету SO_MARK: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    socket
        .connect(resolver)
        .map_err(|error| format!("не удалось выбрать DNS-сервер {resolver}: {error}"))?;
    socket
        .set_read_timeout(Some(R2O_ECH_DNS_TIMEOUT))
        .map_err(|error| format!("не удалось настроить срок DNS-ответа: {error}"))?;
    socket
        .set_write_timeout(Some(R2O_ECH_DNS_TIMEOUT))
        .map_err(|error| format!("не удалось настроить срок DNS-запроса: {error}"))?;
    socket
        .send(&query)
        .map_err(|error| format!("не удалось отправить HTTPS-запрос DNS: {error}"))?;
    let mut reply = [0_u8; R2O_ECH_DNS_PACKET_MAX];
    let length = socket
        .recv(&mut reply)
        .map_err(|error| format!("не получен HTTPS-ответ DNS: {error}"))?;
    r2o_ech_parse_https_reply(name, transaction_id, &reply[..length])
}

pub fn r2o_ech_normalize_name(name: &str) -> Result<String, String> {
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return Err("имя ECH должно быть ASCII-именем длиной до 253 байт".into());
    }
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    if name.is_empty()
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err("имя ECH содержит недопустимую DNS-метку".into());
    }
    Ok(name)
}

fn r2o_ech_https_query(name: &str, transaction_id: [u8; 2]) -> Result<Vec<u8>, String> {
    let name = r2o_ech_normalize_name(name)?;
    let mut query = Vec::with_capacity(12 + name.len() + 6);
    query.extend_from_slice(&transaction_id);
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 65, 0, 1]);
    Ok(query)
}

fn r2o_ech_parse_https_reply(
    expected_name: &str,
    transaction_id: [u8; 2],
    reply: &[u8],
) -> Result<R2oEchDnsAnswer, String> {
    if reply.len() < 12
        || reply[..2] != transaction_id
        || reply[2] & 0x80 == 0
        || reply[2] & 0x7a != 0
        || reply[3] & 15 != 0
        || r2o_ech_u16(reply, 4)? != 1
    {
        return Err("ответ HTTPS DNS имеет неверный заголовок".into());
    }
    let expected_name = r2o_ech_normalize_name(expected_name)?;
    let mut cursor = 12;
    let (question, next) = r2o_ech_dns_name(reply, cursor)?;
    cursor = next;
    if question != expected_name
        || r2o_ech_u16(reply, cursor)? != 65
        || r2o_ech_u16(reply, cursor + 2)? != 1
    {
        return Err("ответ HTTPS DNS не соответствует запросу".into());
    }
    cursor += 4;
    let answers = usize::from(r2o_ech_u16(reply, 6)?);
    if answers > 64 {
        return Err("ответ HTTPS DNS превышает предел в 64 записи".into());
    }
    if answers == 0 {
        return r2o_ech_nodata_ttl(reply, cursor, &expected_name)
            .map(|ttl| R2oEchDnsAnswer::NoConfig { ttl })
            .ok_or_else(|| "отсутствие HTTPS RR не подтверждено записью SOA".into());
    }
    let mut names = Vec::new();
    let mut services = Vec::new();
    for _ in 0..answers {
        let (owner, next) = r2o_ech_dns_name(reply, cursor)?;
        cursor = next;
        let data_length = usize::from(r2o_ech_u16(reply, cursor + 8)?);
        let record_end = cursor
            .checked_add(10)
            .and_then(|start| start.checked_add(data_length))
            .filter(|end| *end <= reply.len())
            .ok_or_else(|| "запись HTTPS выходит за границы DNS-ответа".to_owned())?;
        let record_type = r2o_ech_u16(reply, cursor)?;
        let class = r2o_ech_u16(reply, cursor + 2)?;
        let ttl = Duration::from_secs(
            u32::from_be_bytes(
                reply[cursor + 4..cursor + 8]
                    .try_into()
                    .expect("размер заголовка RR проверен"),
            )
            .into(),
        );
        cursor += 10;
        match (record_type, class) {
            (5, 1) => {
                let (alias, end) = r2o_ech_dns_name(reply, cursor)?;
                if alias.is_empty() || end != record_end {
                    return Err("некорректная запись CNAME в ответе HTTPS".into());
                }
                names.push((owner, alias, ttl));
            }
            (65, 1) => services.push((owner, ttl, cursor..record_end)),
            _ => {}
        }
        cursor = record_end;
    }
    let mut owner = expected_name.as_str();
    let mut alias_ttl = Duration::MAX;
    let mut hops = 0;
    while let Some((_, alias, ttl)) = names.iter().find(|(name, _, _)| name == owner) {
        hops += 1;
        if hops > names.len()
            || names
                .iter()
                .any(|(name, other, _)| name == owner && other != alias)
            || services.iter().any(|(name, _, _)| name == owner)
        {
            return Err("противоречивая цепочка CNAME в ответе HTTPS".into());
        }
        alias_ttl = alias_ttl.min(*ttl);
        owner = alias;
    }
    let mut no_ech_ttl = None::<Duration>;
    let mut ambiguous = false;
    for (name, ttl, data) in services {
        if name != owner {
            continue;
        }
        let record_end = data.end;
        let mut cursor = data.start;
        let ttl = ttl.min(alias_ttl);
        if data.len() < 3 || r2o_ech_u16(reply, cursor)? == 0 {
            ambiguous = true;
            continue;
        }
        cursor += 2;
        let (target, next) = r2o_ech_dns_name(reply, cursor)?;
        cursor = next;
        if cursor > record_end {
            return Err("имя цели HTTPS выходит за границы записи".into());
        }
        if !target.is_empty() && target != owner {
            ambiguous = true;
            continue;
        }
        let mut last_key = None;
        let mut compatible_port = true;
        let mut config = None;
        let mut ech_param_seen = false;
        while cursor < record_end {
            if record_end - cursor < 4 {
                return Err("параметр HTTPS обрезан".into());
            }
            let key = r2o_ech_u16(reply, cursor)?;
            let length = usize::from(r2o_ech_u16(reply, cursor + 2)?);
            cursor += 4;
            let end = cursor
                .checked_add(length)
                .filter(|end| *end <= record_end)
                .ok_or_else(|| "значение параметра HTTPS выходит за границы".to_owned())?;
            if last_key.is_some_and(|previous| key <= previous) {
                return Err("параметры HTTPS не отсортированы или повторяются".into());
            }
            last_key = Some(key);
            if key == 3 && (length != 2 || r2o_ech_u16(reply, cursor)? != 443) {
                compatible_port = false;
            }
            if key == 5 {
                ech_param_seen = true;
                config = r2o_ech_select_config(&reply[cursor..end]);
            }
            cursor = end;
        }
        if compatible_port {
            if let Some(mut config) = config {
                config.origin_name = expected_name.clone();
                return Ok(R2oEchDnsAnswer::Config { config, ttl });
            }
            if ech_param_seen {
                ambiguous = true;
            } else {
                no_ech_ttl = Some(no_ech_ttl.map_or(ttl, |prior| prior.min(ttl)));
            }
        }
    }
    if let Some(ttl) = no_ech_ttl.filter(|_| !ambiguous) {
        return Ok(R2oEchDnsAnswer::NoConfig { ttl });
    }
    Err("HTTPS RR не содержит совместимой ECH-конфигурации".into())
}

fn r2o_ech_nodata_ttl(reply: &[u8], mut cursor: usize, expected_name: &str) -> Option<Duration> {
    let records = r2o_ech_u16(reply, 8).ok()?;
    if records > 64 {
        return None;
    }
    let mut negative_ttl: Option<u32> = None;
    for _ in 0..records {
        let (owner, header) = r2o_ech_dns_name(reply, cursor).ok()?;
        let length = usize::from(r2o_ech_u16(reply, header + 8).ok()?);
        let data = header + 10;
        cursor = data.checked_add(length).filter(|&end| end <= reply.len())?;
        if r2o_ech_u16(reply, header).ok()? != 6
            || r2o_ech_u16(reply, header + 2).ok()? != 1
            || owner.is_empty()
            || !(expected_name == owner
                || expected_name
                    .strip_suffix(&owner)
                    .is_some_and(|prefix| prefix.ends_with('.')))
        {
            continue;
        }
        let (_, contact) = r2o_ech_dns_name(reply, data).ok()?;
        let (_, fields) = r2o_ech_dns_name(reply, contact).ok()?;
        if fields.checked_add(20)? != cursor {
            return None;
        }
        let rr_ttl = u32::from_be_bytes(reply.get(header + 4..header + 8)?.try_into().ok()?);
        let minimum = u32::from_be_bytes(reply.get(fields + 16..cursor)?.try_into().ok()?);
        let ttl = rr_ttl.min(minimum);
        negative_ttl = Some(negative_ttl.map_or(ttl, |known| known.min(ttl)));
    }
    negative_ttl.map(|ttl| Duration::from_secs(u64::from(ttl)))
}

fn r2o_ech_select_config(configs: &[u8]) -> Option<R2oEchConfig> {
    if configs.len() < 2 || usize::from(r2o_ech_u16(configs, 0).ok()?) != configs.len() - 2 {
        return None;
    }
    let mut cursor = 2;
    while cursor < configs.len() {
        let start = cursor;
        if configs.len() - cursor < 4 {
            return None;
        }
        let version = r2o_ech_u16(configs, cursor).ok()?;
        let config_end = cursor
            .checked_add(4)
            .and_then(|offset| {
                offset.checked_add(usize::from(r2o_ech_u16(configs, cursor + 2).ok()?))
            })
            .filter(|end| *end <= configs.len())?;
        cursor += 4;
        if version != 0xfe0d {
            cursor = config_end;
            continue;
        }
        if config_end - cursor < 5 {
            return None;
        }
        cursor += 1;
        let kem = r2o_ech_u16(configs, cursor).ok()?;
        cursor += 2;
        let key_length = usize::from(r2o_ech_u16(configs, cursor).ok()?);
        cursor += 2;
        let key_end = cursor
            .checked_add(key_length)
            .filter(|end| *end <= config_end)?;
        cursor = key_end;
        let suites_length = usize::from(r2o_ech_u16(configs, cursor).ok()?);
        cursor += 2;
        if suites_length == 0 || suites_length % 4 != 0 {
            return None;
        }
        let suites_end = cursor
            .checked_add(suites_length)
            .filter(|end| *end <= config_end)?;
        let compatible_suite = configs[cursor..suites_end]
            .chunks_exact(4)
            .any(|suite| suite == [0, 1, 0, 1]);
        cursor = suites_end;
        if config_end - cursor < 2 {
            return None;
        }
        cursor += 1;
        let name_length = usize::from(configs[cursor]);
        cursor += 1;
        let name_end = cursor
            .checked_add(name_length)
            .filter(|end| *end <= config_end)?;
        let public_name = std::str::from_utf8(&configs[cursor..name_end]).ok()?;
        let public_name = r2o_ech_public_name(public_name)?;
        cursor = name_end;
        if config_end - cursor < 2 {
            return None;
        }
        let extensions_length = usize::from(r2o_ech_u16(configs, cursor).ok()?);
        cursor += 2;
        if extensions_length != config_end - cursor {
            return None;
        }
        let mut mandatory_unknown = false;
        while cursor < config_end {
            if config_end - cursor < 4 {
                return None;
            }
            let extension = r2o_ech_u16(configs, cursor).ok()?;
            let length = usize::from(r2o_ech_u16(configs, cursor + 2).ok()?);
            cursor += 4;
            cursor = cursor
                .checked_add(length)
                .filter(|end| *end <= config_end)?;
            mandatory_unknown |= extension & 0x8000 != 0;
        }
        if kem == 0x20
            && key_length == 32
            && compatible_suite
            && !mandatory_unknown
            && config_end - start <= R2O_ECH_CONFIG_WIRE_MAX
        {
            let wire = &configs[start..config_end];
            let mut config_list = Vec::with_capacity(wire.len() + 2);
            config_list.extend_from_slice(&(wire.len() as u16).to_be_bytes());
            config_list.extend_from_slice(wire);
            return Some(R2oEchConfig {
                public_name,
                origin_name: String::new(),
                config_list,
            });
        }
        cursor = config_end;
    }
    None
}

fn r2o_ech_public_name(name: &str) -> Option<String> {
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return None;
    }
    if name.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return None;
    }
    Some(name.to_owned())
}

fn r2o_ech_dns_name(message: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut cursor = start;
    let mut after = None;
    let mut labels = Vec::new();
    let mut jumps = 0;
    loop {
        let length = *message
            .get(cursor)
            .ok_or_else(|| "имя DNS выходит за границы ответа".to_owned())?;
        cursor += 1;
        if length == 0 {
            return Ok((labels.join("."), after.unwrap_or(cursor)));
        }
        if length & 0xc0 == 0xc0 {
            let low = *message
                .get(cursor)
                .ok_or_else(|| "указатель DNS обрезан".to_owned())?;
            let target = (usize::from(length & 0x3f) << 8) | usize::from(low);
            after.get_or_insert(cursor + 1);
            jumps += 1;
            if target >= message.len() || target >= cursor - 1 {
                return Err("указатель DNS зациклен или выходит за границы".into());
            }
            if jumps > 16 {
                return Err("имя DNS превышает предел переходов по указателям".into());
            }
            cursor = target;
            continue;
        }
        if length & 0xc0 != 0 || length > 63 {
            return Err("DNS-метка имеет неверный тип".into());
        }
        let end = cursor
            .checked_add(usize::from(length))
            .filter(|end| *end <= message.len())
            .ok_or_else(|| "DNS-метка выходит за границы ответа".to_owned())?;
        let label = &message[cursor..end];
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return Err("DNS-имя содержит недопустимый символ".into());
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        if labels.len() > 127 {
            return Err("DNS-имя содержит слишком много меток".into());
        }
        cursor = end;
    }
}

fn r2o_ech_u16(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| "поле DNS обрезано".to_owned())?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[cfg(test)]
mod tests {
    use super::{
        Hpke, R2O_ECH_HPKE, R2oEchConfig, R2oEchDnsAnswer, r2o_ech_dns_name, r2o_ech_hpke,
        r2o_ech_https_query, r2o_ech_parse_https_reply, r2o_ech_public_name,
        r2o_ech_query_resolver, r2o_ech_select_config, r2o_ech_u16, r2o_hpke_expand,
        r2o_hpke_extract,
    };
    use std::net::UdpSocket;
    use std::thread;
    use std::time::Duration;

    const CONFIG_HEX: &str = "0045fe0d004137002000200d1bbf3935b6317f6bc0a07894ba03bb3c32dc86758dcf67fef797a98360c97b0004000100010012636c6f7564666c6172652d6563682e636f6d0000";

    fn r2o_hex(input: &str) -> Vec<u8> {
        input
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn rustls_принимает_донорскую_конфигурацию_ech() {
        let config = r2o_ech_select_config(&r2o_hex(CONFIG_HEX)).unwrap();
        assert_eq!(config.public_name, "cloudflare-ech.com");
        assert!(super::r2o_ech_tls_config(&config).is_ok());
    }

    #[test]
    fn r2o_собирает_ech_clienthello_для_автоклассификатора() {
        let mut config = r2o_ech_select_config(&r2o_hex(CONFIG_HEX)).unwrap();
        config.origin_name = config.public_name.clone();
        let ech = super::r2o_ech_tls_config(&config).unwrap();
        let hello = crate::r2o_tls::r2o_tls_ech_client_hello(&config.public_name, ech).unwrap();
        let shape = r2o_core::tls::parse(&hello);

        assert!(shape.is_client_hello);
        assert!(shape.is_tls13);
        assert!(shape.ech_offer);
        assert_eq!(
            shape.sni_range.as_ref().map(|range| &hello[range.clone()]),
            Some(config.public_name.as_bytes())
        );
        assert!(crate::classify::Trigger::tls_client_hello(&config.public_name, &hello).is_ok());
    }

    #[test]
    fn чисто_rust_hpke_отправляет_и_принимает_сообщение() {
        let (public_key, private_key) = R2O_ECH_HPKE.generate_key_pair().unwrap();
        let (enc, ciphertext) = R2O_ECH_HPKE
            .seal(b"ECH test", b"aad", b"ClientHelloInner", &public_key)
            .unwrap();
        let plaintext = R2O_ECH_HPKE
            .open(&enc, b"ECH test", b"aad", &ciphertext, &private_key)
            .unwrap();
        assert_eq!(plaintext, b"ClientHelloInner");
    }

    fn r2o_dns_reply(query: &[u8], config: &[u8]) -> Vec<u8> {
        let mut reply = query.to_vec();
        reply[2..4].copy_from_slice(&[0x81, 0x80]);
        reply[6..8].copy_from_slice(&1_u16.to_be_bytes());
        reply[8..12].fill(0);
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 0, 60]);
        let data_length = 2 + 1 + 4 + config.len();
        reply.extend_from_slice(&(data_length as u16).to_be_bytes());
        reply.extend_from_slice(&[0, 1, 0]);
        reply.extend_from_slice(&[0, 5]);
        reply.extend_from_slice(&(config.len() as u16).to_be_bytes());
        reply.extend_from_slice(config);
        reply
    }

    #[test]
    fn hpke_extract_expand_match_c_vectors() {
        const SUITE: [u8; 10] = [b'H', b'P', b'K', b'E', 0, 0x20, 0, 1, 0, 1];
        let salt: Vec<u8> = (0..32u8).collect();
        let ikm: Vec<u8> = (0..32u8).map(|value| 0x40 + value).collect();
        let info: Vec<u8> = (0..32u8).map(|value| 0x60 + value).collect();
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let prk = r2o_hpke_extract(&salt, &SUITE, "test label", &ikm);
        assert_eq!(
            hex(&prk),
            "4f0d402c6bc11f7969b48b3fc87e9babf40d13a2da816d3863ea7adfd64500c8"
        );
        let expanded = r2o_hpke_expand(&prk, &SUITE, "test label", &info, 32).unwrap();
        assert_eq!(
            hex(&expanded),
            "843a4dd9ef4c651f977b9b3b301888c6dd9ea0294d71a62aa8316c5e842ffd63"
        );
        let empty = r2o_hpke_extract(&[], &SUITE, "eae_prk", &[]);
        assert_eq!(
            hex(&empty),
            "dd53614a4e5dff8b7ab8b7a4a22657aa8b408e2fa2846aaff005cfddbc7a8c03"
        );
    }

    #[test]
    fn ech_hpke_matches_c_vector() {
        let mut private_key = [0_u8; 32];
        for (index, byte) in private_key.iter_mut().enumerate() {
            *byte = (index + 1) as u8;
        }
        let public_key: [u8; 32] = [
            0x07, 0xa3, 0x7c, 0xbc, 0x14, 0x20, 0x93, 0xc8, 0xb7, 0x55, 0xdc, 0x1b, 0x10, 0xe8,
            0x6c, 0xb4, 0x26, 0x37, 0x4a, 0xd1, 0x6a, 0xa8, 0x53, 0xed, 0x0b, 0xdf, 0xc0, 0xb2,
            0xb8, 0x6d, 0x1c, 0x7c,
        ];
        let (enc, key, nonce) = r2o_ech_hpke(&[1, 2, 3, 4], &public_key, &private_key).unwrap();
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            hex(&enc),
            "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"
        );
        assert_eq!(hex(&key), "a8dbf80171850a5f38481165890895a2");
        assert_eq!(hex(&nonce), "f46cd1836045cfa732e86e78");
    }

    #[test]
    fn ech_host_ok_matches_c() {
        assert_eq!(
            r2o_ech_public_name("example.com"),
            Some("example.com".to_owned())
        );
        assert_eq!(
            r2o_ech_public_name("EXAMPLE.com"),
            Some("EXAMPLE.com".to_owned())
        );
        for invalid in [
            "",
            "-a.com",
            "a-.com",
            "a..com",
            "a_b.com",
            "example.com.",
            "é.example",
        ] {
            assert!(
                r2o_ech_public_name(invalid).is_none(),
                "accepted {invalid:?}"
            );
        }
        assert!(r2o_ech_public_name(&"a".repeat(254)).is_none());
        assert!(r2o_ech_public_name(&format!("{}.com", "a".repeat(64))).is_none());
    }

    #[test]
    fn r2o_выбирает_первую_валидную_конфигурацию_ech() {
        let config = r2o_hex(CONFIG_HEX);
        let body = &config[2..];
        let mut unsupported = body.to_vec();
        unsupported[..2].copy_from_slice(&0xfe0eu16.to_be_bytes());
        let mut list = Vec::with_capacity(2 + 2 * body.len());
        list.extend_from_slice(&((2 * body.len()) as u16).to_be_bytes());
        list.extend_from_slice(&unsupported);
        list.extend_from_slice(body);
        let selected = r2o_ech_select_config(&list).unwrap();
        assert_eq!(selected.public_name, "cloudflare-ech.com");
        assert_eq!(selected.config_list, config);
    }

    #[test]
    fn r2o_выбирает_совместимую_конфигурацию_из_записи_донора() {
        let config = r2o_ech_select_config(&r2o_hex(CONFIG_HEX)).unwrap();
        assert_eq!(config.public_name, "cloudflare-ech.com");
        assert_eq!(config.config_list, r2o_hex(CONFIG_HEX));
    }

    #[test]
    fn r2o_отклоняет_обрезанные_и_неподдерживаемые_конфигурации() {
        let config = r2o_hex(CONFIG_HEX);
        for end in 0..config.len() {
            assert!(r2o_ech_select_config(&config[..end]).is_none());
        }
        let mut unsupported = config;
        unsupported[7] = 0;
        unsupported[8] = 0x21;
        assert!(r2o_ech_select_config(&unsupported).is_none());
    }

    #[test]
    fn r2o_проверяет_dns_запрос_владельца_и_ech_ответа() {
        let config = r2o_hex(CONFIG_HEX);
        let query = r2o_ech_https_query("Witness.Example.", [0x12, 0x34]).unwrap();
        assert_eq!(&query[..2], &[0x12, 0x34]);
        assert_eq!(&query[query.len() - 4..], &[0, 65, 0, 1]);
        let reply = r2o_dns_reply(&query, &config);
        let result = r2o_ech_parse_https_reply("witness.example", [0x12, 0x34], &reply).unwrap();
        assert_eq!(
            result,
            R2oEchDnsAnswer::Config {
                config: R2oEchConfig {
                    public_name: "cloudflare-ech.com".into(),
                    origin_name: "witness.example".into(),
                    config_list: config,
                },
                ttl: Duration::from_secs(60),
            }
        );
        assert!(r2o_ech_parse_https_reply("other.example", [0x12, 0x34], &reply).is_err());
        assert!(r2o_ech_parse_https_reply("witness.example", [0, 1], &reply).is_err());
    }

    #[test]
    fn dns_ответ_без_ech_отличается_от_алиаса_и_неподдерживаемого_ech() {
        let name = "test.example";
        let id = [0x12, 0x34];
        let query = r2o_ech_https_query(name, id).unwrap();
        let rr_start = query.len();
        let with_ech = r2o_dns_reply(&query, &[]);
        assert!(r2o_ech_parse_https_reply(name, id, &with_ech).is_err());
        let mut without_ech = with_ech[..with_ech.len() - 4].to_vec();
        without_ech[rr_start + 10..rr_start + 12].copy_from_slice(&3_u16.to_be_bytes());
        assert_eq!(
            r2o_ech_parse_https_reply(name, id, &without_ech).unwrap(),
            R2oEchDnsAnswer::NoConfig {
                ttl: Duration::from_secs(60)
            }
        );
        without_ech[rr_start + 13] = 0;
        assert!(r2o_ech_parse_https_reply(name, id, &without_ech).is_err());
    }

    #[test]
    fn https_ответ_учитывает_cname_и_его_ttl() {
        let name = "edge.example";
        let id = [1, 2];
        let query = r2o_ech_https_query(name, id).unwrap();
        let canonical = b"\x05cache\x07example\0";
        let record = |owner: &[u8], kind: u16, ttl: u32, data: &[u8]| {
            let mut bytes = owner.to_vec();
            bytes.extend_from_slice(&kind.to_be_bytes());
            bytes.extend_from_slice(&1_u16.to_be_bytes());
            bytes.extend_from_slice(&ttl.to_be_bytes());
            bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
            bytes.extend_from_slice(data);
            bytes
        };
        let reply = |service: &[u8], alias: &[u8]| {
            let mut bytes = query.clone();
            bytes[2..4].copy_from_slice(&[0x81, 0x80]);
            bytes[6..8].copy_from_slice(&2_u16.to_be_bytes());
            bytes.extend(record(canonical, 65, 120, service));
            bytes.extend(record(&[0xc0, 0x0c], 5, 30, alias));
            bytes
        };
        assert_eq!(
            r2o_ech_parse_https_reply(name, id, &reply(&[0, 1, 0], canonical)),
            Ok(R2oEchDnsAnswer::NoConfig {
                ttl: Duration::from_secs(30),
            })
        );
        assert!(r2o_ech_parse_https_reply(name, id, &reply(&[0, 1, 0], &[0xc0, 0x0c])).is_err());
        assert!(
            r2o_ech_parse_https_reply(name, id, &reply(&[0, 1, 0], b"\x05other\x07example\0"))
                .is_err()
        );

        let config = r2o_hex(CONFIG_HEX);
        let mut service = vec![0, 1, 0, 0, 5];
        service.extend_from_slice(&(config.len() as u16).to_be_bytes());
        service.extend_from_slice(&config);
        let R2oEchDnsAnswer::Config { config, ttl } =
            r2o_ech_parse_https_reply(name, id, &reply(&service, canonical)).unwrap()
        else {
            panic!("ожидалась ECH-конфигурация канонического имени");
        };
        assert_eq!(config.origin_name, name);
        assert_eq!(ttl, Duration::from_secs(30));
    }

    #[test]
    fn r2o_ограничивает_dns_указатели_сжатия() {
        assert!(r2o_ech_dns_name(&[0xc0, 0], 0).is_err());
        assert!(r2o_ech_dns_name(&[0xc0, 2, 0], 0).is_err());
    }

    #[test]
    fn dns16_matches_c_big_endian() {
        // C `dns16`: (p[0]<<8)|p[1] без проверки границ.
        assert_eq!(r2o_ech_u16(&[0x12, 0x34], 0).unwrap(), 0x1234);
        assert_eq!(r2o_ech_u16(&[0xff, 0xff], 0).unwrap(), u16::MAX);
        assert!(r2o_ech_u16(&[0x12], 0).is_err());
        assert!(r2o_ech_u16(&[0x12, 0x34], 1).is_err());
    }

    #[test]
    fn r2o_получает_https_rr_через_ограниченный_udp_запрос() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let resolver = server.local_addr().unwrap();
        let config = r2o_hex(CONFIG_HEX);
        let worker = thread::spawn(move || {
            let mut query = [0_u8; 512];
            let (length, peer) = server.recv_from(&mut query).unwrap();
            let query = &query[..length];
            assert_eq!(&query[query.len() - 4..], &[0, 65, 0, 1]);
            server
                .send_to(&r2o_dns_reply(query, &config), peer)
                .unwrap();
        });
        let result = r2o_ech_query_resolver("witness.example", resolver, None).unwrap();
        worker.join().unwrap();
        let R2oEchDnsAnswer::Config { config, ttl } = result else {
            panic!("ожидалась ECH-конфигурация");
        };
        assert_eq!(config.public_name, "cloudflare-ech.com");
        assert_eq!(ttl, Duration::from_secs(60));
    }
    #[test]
    fn probe_resolver_reuses_until_ttl_and_refreshes_on_mark_change_or_rejection() {
        let mut cache = super::R2oEchProbeResolver::default();
        let resolver = "192.0.2.53:53".parse().unwrap();
        let now = std::time::Instant::now();
        let ttl = Duration::from_secs(2);
        let calls = std::cell::Cell::new(0);
        let query = |_: &str, _, _| {
            calls.set(calls.get() + 1);
            Ok(R2oEchDnsAnswer::NoConfig { ttl })
        };
        for (offset, mark, expected_calls) in [(0, 45, 1), (1, 45, 1), (2, 45, 2), (2, 46, 3)] {
            assert_eq!(
                cache.resolve_with(
                    "one.example".into(),
                    resolver,
                    Some(mark),
                    now + Duration::from_secs(offset),
                    query
                ),
                Ok(R2oEchDnsAnswer::NoConfig { ttl })
            );
            assert_eq!(calls.get(), expected_calls);
        }
        cache.invalidate();
        let ask_at = now + ttl;
        let timeout = cache.resolve_with(
            "one.example".into(),
            resolver,
            Some(46),
            ask_at,
            |_, _, _| Err("DNS timeout".into()),
        );
        assert_eq!(timeout, Err("DNS timeout".into()));
        cache
            .resolve_with("one.example".into(), resolver, Some(46), ask_at, query)
            .unwrap();
        assert_eq!(calls.get(), 4);
    }
}
#[test]
fn пустой_https_ответ_требует_soa_и_учитывает_его_срок() {
    let id = [1, 2];
    let mut reply = r2o_ech_https_query("a.example", id).unwrap();
    reply[2..4].copy_from_slice(&[0x81, 0x80]);
    assert!(r2o_ech_parse_https_reply("a.example", id, &reply).is_err());
    reply[9] = 1;
    reply.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 90, 0, 22, 0, 0]);
    reply.extend_from_slice(&[0; 19]);
    reply.push(60);
    assert_eq!(
        r2o_ech_parse_https_reply("a.example", id, &reply).unwrap(),
        R2oEchDnsAnswer::NoConfig {
            ttl: Duration::from_secs(60)
        }
    );
}
