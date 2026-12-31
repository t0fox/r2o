//! Наблюдение ответного направления TLS 1.2 и обработка вердиктов.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::classify::{
    Accept, ProbeError, ProbeOutcome, ProbeTarget, Trigger, split_offsets_checked, trigger_accepts,
};
use crate::hello::legacy_client_hello;
use serde::{Deserialize, Serialize};

const PROBE_SEND_TIMEOUT: Duration = Duration::from_secs(8);
pub(crate) const PROBE_CANCEL_INTERVAL: Duration = Duration::from_millis(100);
/// После опустевшей очереди отправки даём ответу шанс дойти до сокета,
/// прежде чем считать исход чистым TCP ACK. Окно совпадает с шагом отмены:
/// ответ, пришедший позже, для этой пробы уже неотличим от молчания.
const CLIENT_HELLO_ACK_SETTLE: Duration = PROBE_CANCEL_INTERVAL;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scan12 {
    NeedMore,
    ServerHello,
    ServerHelloDone,
    FatalAlert,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseVerdict {
    NotApplicable,
    Clear,
    Blocked,
    Flaky,
}

impl ResponseVerdict {
    /// Точные строки ответного вердикта.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Blocked => "blocked",
            Self::Flaky => "flaky",
            Self::NotApplicable => "not_applicable",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResponseResult {
    pub verdict: ResponseVerdict,
    pub reason: String,
    pub target: i32,
    pub control: i32,
    pub probes: usize,
}

/// Ограничения одного замера ответного направления для цели и контроля.
#[derive(Clone, Copy, Debug)]
pub struct ResponseOptions {
    pub repeats: usize,
    pub timeout: Duration,
    /// `None` включает `R2O_BYPASS_MARK`; `Some(0)` отключает маркировку.
    pub mark: Option<u32>,
}

impl Default for ResponseOptions {
    fn default() -> Self {
        Self {
            repeats: 3,
            timeout: Duration::from_secs(3),
            mark: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Trial {
    Done,
    Failed,
    Unmeasured,
}

const RESPONSE_CAP: usize = 65_536;
const SO_MARK: libc::c_int = 36;
const BYPASS_MARK: u32 = 0x2d;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HttpsProbeState {
    Served,
    TlsBlocked,
    Closed,
    OtherName,
    Unconfirmed,
}

/// Исход соединения зонда HTTPS, как в C `r2o_https_classify`:
/// 0 — соединился, 1 — отказ/недостижимо, 2 — тишина/местная ошибка.
pub const HTTPS_CONNECTED: i32 = 0;
pub const HTTPS_REFUSED: i32 = 1;
pub const HTTPS_NO_ANSWER: i32 = 2;

/// Факты одного зонда → состояние. Побайтный перенос `r2o_https_classify`.
pub fn classify_https_probe(
    connect_result: i32,
    server_tls: bool,
    tls_ok: bool,
    peer_name: i32,
) -> HttpsProbeState {
    if connect_result == HTTPS_REFUSED {
        return HttpsProbeState::Closed;
    }
    if connect_result != HTTPS_CONNECTED {
        return HttpsProbeState::Unconfirmed;
    }
    if !server_tls {
        return HttpsProbeState::TlsBlocked;
    }
    if !tls_ok {
        return HttpsProbeState::Unconfirmed;
    }
    match peer_name {
        1 => HttpsProbeState::Served,
        0 => HttpsProbeState::OtherName,
        _ => HttpsProbeState::Unconfirmed,
    }
}

impl HttpsProbeState {
    /// Имя состояния в кэше на диске — как у C `r2o_https_state_name`.
    pub const fn stored_name(self) -> &'static str {
        match self {
            Self::Served => "served",
            Self::TlsBlocked => "tls-blocked",
            Self::Closed => "closed",
            Self::OtherName => "other-name",
            Self::Unconfirmed => "unconfirmed",
        }
    }

    /// Разобрать имя состояния из кэша на диске; `unknown`/`probing` не
    /// сохраняются (как в C `stored[]`).
    pub fn from_stored_name(name: &str) -> Option<Self> {
        match name {
            "served" => Some(Self::Served),
            "tls-blocked" => Some(Self::TlsBlocked),
            "closed" => Some(Self::Closed),
            "other-name" => Some(Self::OtherName),
            "unconfirmed" => Some(Self::Unconfirmed),
            _ => None,
        }
    }

    pub const fn ttl_seconds(self) -> u32 {
        match self {
            Self::Served => 6 * 60 * 60,
            Self::TlsBlocked => 60 * 60,
            Self::Closed | Self::OtherName => 30 * 60,
            Self::Unconfirmed => 2 * 60,
        }
    }

    pub const fn should_redirect(self) -> bool {
        matches!(self, Self::Served | Self::TlsBlocked)
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Served => "TLS подтверждён, имя совпало с сертификатом",
            Self::TlsBlocked => "443 принимает соединение, но не отвечает TLS",
            Self::Closed => "порт 443 закрыт или недоступен",
            Self::OtherName => "сертификат TLS выдан для другого имени",
            Self::Unconfirmed => "HTTPS не удалось подтвердить",
        }
    }
}

fn response_timeout(timeout: Duration) -> Duration {
    let maximum = Duration::from_secs(3);
    if !timeout.is_zero() && timeout < maximum {
        timeout
    } else {
        maximum
    }
}

fn not_applicable(reason: String, target: i32, control: i32, probes: usize) -> ResponseResult {
    ResponseResult {
        verdict: ResponseVerdict::NotApplicable,
        reason,
        target,
        control,
        probes,
    }
}

fn resolve_address(target: &ProbeTarget) -> Result<SocketAddr, String> {
    let ipv6 = target.host.contains(':');
    (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|error| format!("не удалось разрешить адрес зонда: {error}"))?
        .find(|address| {
            address.is_ipv6() == ipv6
                && !crate::discovery::probe_excluded(&target.tls_name, address.ip())
        })
        .ok_or_else(|| "для зонда не найден адрес нужного семейства IP".to_owned())
}

fn set_socket_option(
    fd: libc::c_int,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn connect_socket(fd: libc::c_int, address: SocketAddr) -> io::Result<libc::c_int> {
    match address {
        SocketAddr::V4(address) => {
            let raw = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: address.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            Ok(unsafe {
                libc::connect(
                    fd,
                    (&raw as *const libc::sockaddr_in).cast(),
                    std::mem::size_of_val(&raw) as libc::socklen_t,
                )
            })
        }
        SocketAddr::V6(address) => {
            let raw = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: address.port().to_be(),
                sin6_flowinfo: address.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: address.ip().octets(),
                },
                sin6_scope_id: address.scope_id(),
            };
            Ok(unsafe {
                libc::connect(
                    fd,
                    (&raw as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of_val(&raw) as libc::socklen_t,
                )
            })
        }
    }
}

fn connect_until(
    fd: libc::c_int,
    address: SocketAddr,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> io::Result<bool> {
    if connect_socket(fd, address)? == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if !matches!(
        error.raw_os_error(),
        Some(libc::EINPROGRESS | libc::EALREADY | libc::EINTR)
    ) {
        return Err(error);
    }
    let deadline = Instant::now() + timeout;
    if !poll_until(fd, libc::POLLOUT, deadline, cancel)? {
        return Ok(false);
    }
    let mut socket_error: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&socket_error) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut socket_error as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if socket_error != 0 {
        return Err(io::Error::from_raw_os_error(socket_error));
    }
    Ok(true)
}

fn require_mark_failed(require_mark: bool, mark: u32, marked: bool) -> bool {
    require_mark && mark != 0 && !marked
}

/// `setsockopt(SO_MARK, int mark)`.
/// Вне Linux/без SO_MARK C возвращает -1; Rust на неподдерживаемой платформе
/// получит ошибку `setsockopt`/константы.
fn r2o_mark_real(fd: libc::c_int, mark: u32) -> io::Result<()> {
    set_socket_option(fd, libc::SOL_SOCKET, SO_MARK, mark as libc::c_int)
}

fn probe_socket_with_mark(
    address: SocketAddr,
    mark: u32,
    require_mark: bool,
) -> io::Result<OwnedFd> {
    let domain = if address.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let raw_fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = owned_fd.as_raw_fd();
    let marked = r2o_mark_real(fd, mark).is_ok();
    if require_mark_failed(require_mark, mark, marked) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "transport control: SO_MARK",
        ));
    }
    let _ = set_socket_option(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1);
    Ok(owned_fd)
}

fn probe_socket(address: SocketAddr, mark: u32) -> io::Result<OwnedFd> {
    probe_socket_with_mark(address, mark, false)
}

pub fn probe_https_name(host: &str, address: SocketAddr, mark: Option<u32>) -> bool {
    probe_https_state(host, address, mark) == HttpsProbeState::Served
}

fn https_client_config() -> std::sync::Arc<rustls::ClientConfig> {
    let verifier = HttpsProbeVerifier {
        algorithms: crate::ring_provider().signature_verification_algorithms,
    };
    let config =
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(crate::ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(verifier))
            .with_no_client_auth();
    std::sync::Arc::new(config)
}

#[derive(Debug)]
struct HttpsProbeVerifier {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for HttpsProbeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Донор классифицирует конечные сети SAN без хранилища доверенных сертификатов; Подписи TLS
        // остаются проверенными.
        if !https_certificate_der_is_parseable(end_entity.as_ref()) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn https_connection(
    config: std::sync::Arc<rustls::ClientConfig>,
    host: &str,
) -> Result<rustls::ClientConnection, HttpsProbeState> {
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| HttpsProbeState::Unconfirmed)?;
    rustls::ClientConnection::new(config, server_name).map_err(|_| HttpsProbeState::Unconfirmed)
}

fn https_certificate_der_is_parseable(der: &[u8]) -> bool {
    matches!(
        x509_parser::parse_x509_certificate(der),
        Ok((remaining, _)) if remaining.is_empty()
    )
}

pub(crate) fn https_certificate_name_matches(der: &[u8], host: &str) -> Option<bool> {
    const SUBJECT_ALT_NAME_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x11];
    let host = host.split('\0').next().unwrap_or_default();
    if host.is_empty() {
        return None;
    }
    let host_ip = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => address.octets().to_vec(),
        Ok(IpAddr::V6(address)) => address.octets().to_vec(),
        Err(_) => Vec::new(),
    };

    for offset in memchr::memmem::find_iter(der, &SUBJECT_ALT_NAME_OID) {
        let Some(mut value_offset) = offset.checked_add(SUBJECT_ALT_NAME_OID.len()) else {
            continue;
        };
        if value_offset
            .checked_add(3)
            .is_some_and(|end| end <= der.len())
            && der[value_offset] == 0x01
            && der[value_offset + 1] == 0x01
        {
            value_offset += 3;
        }
        if der.get(value_offset) != Some(&0x04) {
            continue;
        }
        let (extension_len, extension_header) =
            https_der_length(der.get(value_offset + 1..).unwrap_or_default());
        if extension_len == 0 {
            continue;
        }
        let Some(general_names_start) = value_offset
            .checked_add(1)
            .and_then(|offset| offset.checked_add(extension_header))
        else {
            continue;
        };
        let Some(general_names_end) = general_names_start.checked_add(extension_len) else {
            continue;
        };
        let Some(general_names) = der.get(general_names_start..general_names_end) else {
            continue;
        };
        if general_names.len() < 2 || general_names[0] != 0x30 {
            continue;
        }
        let (names_len, names_header) =
            https_der_length(general_names.get(1..).unwrap_or_default());
        if names_len == 0 {
            continue;
        }
        let Some(names_start) = 1_usize.checked_add(names_header) else {
            continue;
        };
        let Some(names_end) = names_start.checked_add(names_len) else {
            continue;
        };
        let Some(mut names) = general_names.get(names_start..names_end) else {
            continue;
        };
        let (mut saw_dns, mut saw_ip) = (false, false);
        while names.len() >= 2 {
            let tag = names[0];
            let (name_len, name_header) = https_der_length(&names[1..]);
            let Some(entry_size) = 1_usize
                .checked_add(name_header)
                .and_then(|size| size.checked_add(name_len))
            else {
                break;
            };
            if entry_size > names.len() {
                break;
            }
            let name = &names[1 + name_header..entry_size];
            if tag == 0x82 {
                saw_dns = true;
                if host_ip.is_empty() && https_dns_name_bytes_match(name, host.as_bytes()) {
                    return Some(true);
                }
            } else if tag == 0x87 {
                saw_ip = true;
                if name == host_ip.as_slice() {
                    return Some(true);
                }
            }
            names = &names[entry_size..];
        }
        return (saw_dns || saw_ip).then_some(false);
    }
    None
}

fn https_der_length(bytes: &[u8]) -> (usize, usize) {
    let Some(&first) = bytes.first() else {
        return (0, 0);
    };
    if first < 0x80 {
        return (usize::from(first), 1);
    }
    let length_bytes = usize::from(first & 0x7f);
    if length_bytes == 0 || length_bytes > 4 || bytes.len() < length_bytes + 1 {
        return (0, 0);
    }
    let value = bytes[1..=length_bytes]
        .iter()
        .fold(0_usize, |value, byte| (value << 8) | usize::from(*byte));
    (value, length_bytes + 1)
}

#[cfg(test)]
fn https_dns_name_matches(pattern: &str, host: &str) -> bool {
    https_dns_name_bytes_match(pattern.as_bytes(), host.as_bytes())
}

fn https_dns_name_bytes_match(pattern: &[u8], host: &[u8]) -> bool {
    fn lower_ascii(byte: u8) -> u8 {
        if byte.is_ascii_uppercase() {
            byte + (b'a' - b'A')
        } else {
            byte
        }
    }

    // C `name_matches` (`tls13core.c:73-102`): FQDN с точкой на конце — то же
    // имя (RFC 1035 §3.1). Точки снимаются и с шаблона, и с хоста ДО пустой
    // проверки и wildcard-сравнения.
    fn trim_trailing_dots(mut value: &[u8]) -> &[u8] {
        while value.last() == Some(&b'.') {
            value = &value[..value.len() - 1];
        }
        value
    }
    let pattern = trim_trailing_dots(pattern);
    let host = trim_trailing_dots(host);

    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    if pattern.len() > 2 && pattern.starts_with(b"*.") {
        let Some(dot) = host.iter().position(|byte| *byte == b'.') else {
            return false;
        };
        if dot == 0 {
            return false;
        }
        let suffix = &host[dot + 1..];
        return suffix.len() == pattern.len() - 2
            && suffix
                .iter()
                .zip(&pattern[2..])
                .all(|(host, pattern)| lower_ascii(*host) == lower_ascii(*pattern));
    }
    pattern.len() == host.len()
        && host
            .iter()
            .zip(pattern)
            .all(|(host, pattern)| lower_ascii(*host) == lower_ascii(*pattern))
}

fn https_socket(
    address: SocketAddr,
    expected_mark: u32,
    timeout: Duration,
) -> Result<TcpStream, HttpsProbeState> {
    let socket = probe_socket(address, expected_mark).map_err(|_| HttpsProbeState::Unconfirmed)?;
    if get_socket_mark(socket.as_raw_fd()).ok() != Some(expected_mark as libc::c_int) {
        return Err(HttpsProbeState::Unconfirmed);
    }
    let stream = TcpStream::from(socket);
    match connect_until(stream.as_raw_fd(), address, timeout, None) {
        Ok(true) => {}
        Ok(false) => return Err(HttpsProbeState::Unconfirmed),
        Err(error) => {
            return Err(
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ECONNREFUSED | libc::EHOSTUNREACH | libc::ENETUNREACH)
                ) {
                    HttpsProbeState::Closed
                } else {
                    HttpsProbeState::Unconfirmed
                },
            );
        }
    }
    if stream.set_nonblocking(false).is_err() || stream.set_nodelay(true).is_err() {
        return Err(HttpsProbeState::Unconfirmed);
    }
    Ok(stream)
}

/// C `first_flight` (`httpsprobe.c:171-200`): донорское `modern` приветствие,
/// отдельное соединение, первый байт ответа.
///
/// `None` — приветствие не собралось (C возвращает -1 → Unconfirmed);
/// `Some(false)` — отправка/чтение не дали TLS-записи (TlsBlocked);
/// `Some(true)` — пришла запись TLS/alert.
fn receives_tls_record(stream: &mut TcpStream, host: &str) -> Option<bool> {
    let hello = crate::hello::modern_client_hello(host).ok()?;
    if stream
        .set_write_timeout(Some(Duration::from_millis(2000)))
        .is_err()
        || stream.write_all(&hello).is_err()
    {
        return Some(false);
    }
    if stream
        .set_read_timeout(Some(Duration::from_millis(2000)))
        .is_err()
    {
        return Some(false);
    }
    let mut prefix = [0; 2];
    let length = match stream.read(&mut prefix) {
        Ok(length) => length,
        Err(_) => return Some(false),
    };
    Some(length > 0 && matches!(prefix[0], 0x15 | 0x16) && (length < 2 || prefix[1] == 0x03))
}

pub fn probe_https_state(host: &str, address: SocketAddr, mark: Option<u32>) -> HttpsProbeState {
    if rustls::pki_types::ServerName::try_from(host.to_owned()).is_err() {
        return HttpsProbeState::Unconfirmed;
    }
    let expected_mark = mark.unwrap_or(BYPASS_MARK);
    let config = https_client_config();
    let mut first_stream = match https_socket(address, expected_mark, Duration::from_millis(1500)) {
        Ok(stream) => stream,
        Err(state) => return state,
    };
    match receives_tls_record(&mut first_stream, host) {
        None => return HttpsProbeState::Unconfirmed,
        Some(false) => return HttpsProbeState::TlsBlocked,
        Some(true) => {}
    }
    drop(first_stream);

    let deadline = Instant::now() + Duration::from_millis(2500);
    let connect_timeout = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_millis(1500));
    if connect_timeout.is_zero() {
        return HttpsProbeState::Unconfirmed;
    }
    let mut stream = match https_socket(address, expected_mark, connect_timeout) {
        Ok(stream) => stream,
        Err(_) => return HttpsProbeState::Unconfirmed,
    };
    let mut connection = match https_connection(config, host) {
        Ok(connection) => connection,
        Err(state) => return state,
    };
    while connection.is_handshaking() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero()
            || stream.set_read_timeout(Some(remaining)).is_err()
            || stream.set_write_timeout(Some(remaining)).is_err()
        {
            return HttpsProbeState::Unconfirmed;
        }
        match connection.complete_io(&mut stream) {
            Ok((0, 0)) => return HttpsProbeState::Unconfirmed,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                // EAGAIN от SO_RCVTIMEO — не отказ рукопожатия; ждём дедлайн.
                if Instant::now() >= deadline {
                    return HttpsProbeState::Unconfirmed;
                }
                continue;
            }
            Err(error) => {
                let invalid_name = error
                    .get_ref()
                    .and_then(|cause| cause.downcast_ref::<rustls::Error>())
                    .is_some_and(|cause| {
                        matches!(
                            cause,
                            rustls::Error::InvalidCertificate(
                                rustls::CertificateError::NotValidForName
                            )
                        )
                    });
                return if invalid_name {
                    HttpsProbeState::OtherName
                } else {
                    HttpsProbeState::Unconfirmed
                };
            }
            Ok(_) => {}
        }
    }
    let Some(leaf) = connection
        .peer_certificates()
        .and_then(|certificates| certificates.first())
    else {
        return HttpsProbeState::Unconfirmed;
    };
    match https_certificate_name_matches(leaf.as_ref(), host) {
        Some(true) => HttpsProbeState::Served,
        Some(false) => HttpsProbeState::OtherName,
        None => HttpsProbeState::Unconfirmed,
    }
}

fn get_socket_mark(fd: libc::c_int) -> io::Result<libc::c_int> {
    let mut mark: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&mark) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_MARK,
            (&mut mark as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result == 0 {
        Ok(mark)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Текст ошибки без хвоста `(os error N)`: эталон печатает Go-текст
/// (`Connection refused`), а `std::io::Error` добавляет числовой код.
fn io_error_text(error: &std::io::Error) -> String {
    let text = error.to_string();
    text.split(" (os error ")
        .next()
        .unwrap_or(&text)
        .to_string()
}

/// Разложить ошибку `connect`/`socket` на локальную и удалённую причины.
/// Локальный маршрут и ресурсы процесса не должны выглядеть как отказ
/// удалённой стороны: классификатор иначе ставит `Unreachable`.
fn probe_error_from_io(error: &io::Error, endpoint: &str) -> ProbeError {
    let message = format!("dial tcp {endpoint}: {}", io_error_text(error));
    if matches!(
        error.kind(),
        io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
    ) || matches!(
        error.raw_os_error(),
        Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT)
    ) {
        return ProbeError::NoRoute(message);
    }
    if matches!(error.kind(), io::ErrorKind::PermissionDenied)
        || matches!(
            error.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::EACCES | libc::EPERM)
        )
    {
        return ProbeError::Local(message);
    }
    ProbeError::Transport(message)
}

#[allow(dead_code)]
fn dial_marked_mode(
    target: &ProbeTarget,
    timeout: Duration,
    mark: Option<u32>,
    require_mark: bool,
) -> Result<(OwnedFd, SocketAddr), ProbeError> {
    dial_probe_target_mode(target, timeout, mark, require_mark, None)
}

/// C `dial_marked`: режим без обязательной метки.
#[allow(dead_code)]
fn dial_marked(
    target: &ProbeTarget,
    timeout: Duration,
    mark: Option<u32>,
) -> Result<(OwnedFd, SocketAddr), ProbeError> {
    dial_probe_target_mode(target, timeout, mark, false, None)
}

fn dial_probe_target(
    target: &ProbeTarget,
    timeout: Duration,
    mark: Option<u32>,
    cancel: Option<&AtomicBool>,
) -> Result<(OwnedFd, SocketAddr), ProbeError> {
    dial_probe_target_mode(target, timeout, mark, false, cancel)
}

/// C `dial_marked_mode`: `require_mark` различает отказ `SO_MARK` от отказа
/// соединения.
fn dial_probe_target_mode(
    target: &ProbeTarget,
    timeout: Duration,
    mark: Option<u32>,
    require_mark: bool,
    cancel: Option<&AtomicBool>,
) -> Result<(OwnedFd, SocketAddr), ProbeError> {
    let cancelled = || cancel.is_some_and(|flag| flag.load(Ordering::Relaxed));
    if cancelled() {
        return Err(ProbeError::Local("context canceled".into()));
    }
    let ipv6 = target.host.contains(':');
    let addresses = (&target.host[..], target.port)
        .to_socket_addrs()
        .map_err(|error| ProbeError::Local(format!("dial tcp: {error}")))?;
    let mut last_failure = None;
    for address in addresses.filter(|address| {
        address.is_ipv6() == ipv6
            && !crate::discovery::probe_excluded(&target.tls_name, address.ip())
    }) {
        if cancelled() {
            return Err(ProbeError::Local("context canceled".into()));
        }
        let socket =
            match probe_socket_with_mark(address, mark.unwrap_or(BYPASS_MARK), require_mark) {
                Ok(socket) => socket,
                Err(error) => {
                    last_failure = Some(Err(error));
                    continue;
                }
            };
        let connected = connect_until(socket.as_raw_fd(), address, timeout, cancel);
        if cancelled() {
            return Err(ProbeError::Local("context canceled".into()));
        }
        match connected {
            Ok(true) => return Ok((socket, address)),
            Ok(false) => last_failure = Some(Ok(())),
            Err(error) => last_failure = Some(Err(error)),
        }
    }
    let endpoint = format!("{}:{}", target.host, target.port);
    match last_failure {
        Some(Ok(())) => Err(ProbeError::DialTimeout(format!(
            "dial tcp {endpoint}: i/o timeout"
        ))),
        Some(Err(error)) => Err(probe_error_from_io(&error, &endpoint)),
        None => Err(ProbeError::NoRoute(format!(
            "dial tcp {endpoint}: no address found"
        ))),
    }
}

/// C `nap_us` (`core/meas.c:52-55`): `nanosleep` на точное число
/// микросекунд, результат прерывания игнорируется (как и в C).
#[cfg(unix)]
pub(crate) fn r2o_nap_us(microseconds: u32) {
    if microseconds == 0 {
        return;
    }
    // `as _`: на 32-bit musl `libc::time_t` — deprecated alias (musl 1.2
    // переходит на 64-bit); тип поля выводится из `libc::timespec`.
    let request = libc::timespec {
        tv_sec: (microseconds / 1_000_000) as _,
        tv_nsec: ((microseconds % 1_000_000) * 1_000) as _,
    };
    unsafe {
        libc::nanosleep(&request, std::ptr::null_mut());
    }
}

#[cfg(not(unix))]
pub(crate) fn r2o_nap_us(microseconds: u32) {
    std::thread::sleep(Duration::from_micros(u64::from(microseconds)));
}

pub(crate) fn r2o_nap(duration: Duration) {
    r2o_nap_us(duration.as_micros().min(u32::MAX as u128) as u32);
}

pub(crate) fn probe_tcp_control_peer(
    peer: SocketAddr,
    tls_name: &str,
    timeout: Duration,
    mark: Option<u32>,
    cancel: Option<&AtomicBool>,
) -> Result<(), ProbeError> {
    let target = ProbeTarget::new(peer.ip().to_string(), peer.port()).with_tls_name(tls_name);
    let _ = dial_probe_target(&target, timeout, mark, cancel)?;
    Ok(())
}

/// Отправить один триггер по программе разрезания TCP и правилу принятия эталона.
pub(crate) fn probe_trigger(
    target: &ProbeTarget,
    trigger: &Trigger,
    cuts: &[usize],
    gap: Duration,
    timeout: Duration,
    mark: Option<u32>,
    no_raw: bool,
    client_tcp_has_timestamps: Option<bool>,
    cancel: Option<&AtomicBool>,
) -> Result<ProbeOutcome, ProbeError> {
    // C `r2o_meas_once` (`core/meas.c:179`) отвергает пустое приветствие до
    // сокета. Без этой проверки Rust просто ждал бы ответа и выдал бы
    // SILENT вместо ошибки опыта.
    if trigger.payload.is_empty() {
        return Err(ProbeError::Local("empty measurement trigger".into()));
    }
    if target.host.is_empty() {
        return Err(ProbeError::Local("empty measurement target".into()));
    }

    #[cfg(target_os = "linux")]
    if raw_split_enabled(cuts, no_raw, crate::raw_probe::raw_supported) {
        return crate::raw_probe::probe_tcp_split(
            target,
            trigger,
            cuts,
            gap,
            timeout,
            mark,
            client_tcp_has_timestamps,
            cancel,
        );
    }

    // У разрезанной пробы отмена между фрагментами сохраняет уже отправленную часть.
    let connect_cancel = if cuts.is_empty() { cancel } else { None };
    let (socket, _) = dial_probe_target(target, timeout, mark, connect_cancel)?;
    let fd = socket.as_raw_fd();
    let expected_mark = mark.unwrap_or(BYPASS_MARK);
    let marked =
        expected_mark == 0 || get_socket_mark(fd).ok() == Some(expected_mark as libc::c_int);
    let deadline = Instant::now() + timeout;
    let Some(spans) = split_offsets_checked(cuts, trigger.payload.len()) else {
        return Err(ProbeError::Local("invalid cut".into()));
    };
    for span in spans {
        let mut offset = span.from;
        while offset < span.to {
            let sent = unsafe {
                libc::send(
                    fd,
                    trigger.payload[offset..span.to].as_ptr().cast(),
                    span.to - offset,
                    libc::MSG_NOSIGNAL,
                )
            };
            if sent > 0 {
                offset += sent as usize;
                continue;
            }
            if sent == 0 {
                return Err(ProbeError::Local(
                    "send зонда завершился без передачи данных".into(),
                ));
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                return Err(ProbeError::Transport(format!("write: {error}")));
            }
            if would_block(&error) {
                match poll_once(fd, libc::POLLOUT, Instant::now() + PROBE_SEND_TIMEOUT) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(ProbeError::Transport(format!(
                            "write: {}",
                            io::Error::new(io::ErrorKind::TimedOut, "operation timed out")
                        )));
                    }
                    Err(error) => {
                        return Err(ProbeError::Transport(format!("write: {error}")));
                    }
                }
                continue;
            }
            return Err(ProbeError::Transport(format!("write: {error}")));
        }
        if span.to < trigger.payload.len() {
            if Instant::now() + gap > deadline {
                return Err(ProbeError::Transport("context deadline exceeded".into()));
            }
            if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err(ProbeError::Local("context canceled".into()));
            }
            if !gap.is_zero() {
                r2o_nap(gap);
            }
        }
    }

    // Собираем только префикс, необходимый для распознавания. Полный обмен проверяется отдельно.
    let needed = match trigger.accept {
        Accept::Any => 1,
        Accept::TlsRecord => 3,
        Accept::ServerHello => 6,
    };
    let mut bytes = [0_u8; 512];
    let mut received = 0;
    while received < needed {
        // Прямая проба завершает чтение при EINTR.
        let readiness = if cancel.is_some() {
            poll_until(fd, libc::POLLIN, deadline, cancel)
        } else {
            poll_once(fd, libc::POLLIN, deadline)
        };
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(ProbeError::Local("context canceled".into()));
        }
        match readiness {
            Ok(true) => {}
            Ok(false) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => break,
            Err(error) => {
                return Err(ProbeError::Local(format!(
                    "ошибка ожидания ответа: {error}"
                )));
            }
        }
        let remaining = &mut bytes[received..];
        let count = unsafe { libc::recv(fd, remaining.as_mut_ptr().cast(), remaining.len(), 0) };
        if count < 0 {
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted if cancel.is_some() => continue,
                io::ErrorKind::Interrupted | io::ErrorKind::ConnectionReset => break,
                _ if would_block(&error) => continue,
                _ => return Err(ProbeError::Transport(format!("read: {error}"))),
            }
        }
        if count == 0 {
            break;
        }
        received += count as usize;
        if received >= needed {
            break;
        }
        let possible_tls_type =
            bytes[0] == 0x16 || (trigger.accept == Accept::TlsRecord && bytes[0] == 0x15);
        if !possible_tls_type || (received >= 2 && bytes[1] != 0x03) {
            break;
        }
    }
    let outcome = if received == 0 {
        ProbeOutcome::Rejected
    } else if trigger_accepts(trigger.accept, &bytes[..received]) {
        ProbeOutcome::Accepted
    } else {
        ProbeOutcome::Unproven
    };
    Ok(outcome.with_mark_status(marked))
}

fn raw_split_enabled(cuts: &[usize], no_raw: bool, raw_supported: impl FnOnce() -> bool) -> bool {
    // В Linux r2o предполагает полную поддержку; ошибка разрешения — это ошибка локального зонда, а
    // не повод для повторной интерпретации измеренного разделения при записи сокета.
    !cuts.is_empty() && !no_raw && (cfg!(target_os = "linux") || raw_supported())
}

/// Подтвердить, что обычный байт данных TCP дошёл до стека TCP узла.
pub(crate) fn probe_neutral_ack(
    target: &ProbeTarget,
    timeout: Duration,
    mark: Option<u32>,
    cancel: Option<&AtomicBool>,
) -> Result<bool, ProbeError> {
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (target, timeout, mark, cancel);
        return Err(ProbeError::Unsupported(
            "подтверждение TCP-данных не наблюдается на этой платформе".into(),
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let (socket, _) = dial_probe_target(target, timeout, mark, None)?;
        let fd = socket.as_raw_fd();
        unacked_bytes(fd)
            .map_err(|error| ProbeError::Local(format!("очередь отправки не читается: {error}")))?;
        let sent = unsafe { libc::send(fd, b"x".as_ptr().cast(), 1, libc::MSG_NOSIGNAL) };
        if sent != 1 {
            return Err(ProbeError::Transport(format!(
                "write: {}",
                io::Error::last_os_error()
            )));
        }
        let deadline = Instant::now() + timeout;
        loop {
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
                return Err(ProbeError::Local("context canceled".into()));
            }
            if unacked_bytes(fd).map_err(|error| {
                ProbeError::Local(format!("очередь отправки не читается: {error}"))
            })? == 0
            {
                return Ok(true);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            if poll_until(
                fd,
                libc::POLLIN,
                Instant::now() + remaining.min(Duration::from_millis(20)),
                None,
            )
            .map_err(|error| ProbeError::Local(format!("ошибка ожидания TCP ACK: {error}")))?
            {
                return Ok(true);
            }
        }
    }
}

/// Исход проверки, что сервер подтвердил именно ClientHello, а не любой байт.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientHelloAck {
    /// TCP подтвердил данные, но ответных байтов и закрытия не видно.
    Acked,
    /// Получено корректное начало TLS-рукопожатия (ServerHello).
    Replied,
    /// Сервер прислал TLS alert в ответ на ClientHello.
    TlsAlert,
    /// Первые байты ответа не являются корректной TLS-записью.
    OtherProtocol,
    /// Получены только байты частичного заголовка/записи до тайм-аута или закрытия.
    Incomplete,
    /// Сервер закрыл соединение или прислал RST вместо ACK.
    Closed,
    /// За отведённое время подтверждения не получено.
    NotAcked,
}

/// Разобрать накопленный ответ на ClientHello с учётом фрагментации TCP и
/// TLS-записей. `ServerHello` принимается только после полного тела и его
/// структурной проверки общим TLS-парсером; девяти байт заголовков и
/// последующего FIN недостаточно для подтверждения рукопожатия.
fn scan_client_hello_reply(bytes: &[u8]) -> r2o_core::tls::ServerHelloReplyScan {
    r2o_core::tls::scan_server_hello_reply(bytes)
}

/// Отправить настоящий ClientHello и дождаться, пока TCP-очередь отправки
/// опустеет. Это не завершает TLS-рукопожатие и не читает ответ: важен только
/// ACK данных сервером. `NotAcked` — таймаут, а не ошибка транспорта.
pub(crate) fn probe_client_hello_ack(
    target: &ProbeTarget,
    hello: &[u8],
    timeout: Duration,
    mark: Option<u32>,
    cancel: Option<&AtomicBool>,
) -> Result<ClientHelloAck, ProbeError> {
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (target, hello, timeout, mark, cancel);
        return Err(ProbeError::Unsupported(
            "подтверждение ACK ClientHello не наблюдается на этой платформе".into(),
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if hello.is_empty() {
            return Err(ProbeError::Local("пустой ClientHello для ACK-пробы".into()));
        }
        let (socket, _) = dial_probe_target(target, timeout, mark, cancel)?;
        let fd = socket.as_raw_fd();
        unacked_bytes(fd)
            .map_err(|error| ProbeError::Local(format!("очередь отправки не читается: {error}")))?;
        let deadline = Instant::now() + timeout;
        let mut sent = 0;
        while sent < hello.len() {
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
                return Err(ProbeError::Local("context canceled".into()));
            }
            let count = unsafe {
                libc::send(
                    fd,
                    hello[sent..].as_ptr().cast(),
                    hello.len() - sent,
                    libc::MSG_NOSIGNAL,
                )
            };
            if count > 0 {
                sent += count as usize;
                continue;
            }
            if count == 0 {
                return Err(ProbeError::Transport(
                    "send ClientHello завершился без передачи данных".into(),
                ));
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if !would_block(&error) {
                return Err(ProbeError::Transport(format!("write: {error}")));
            }
            match poll_once(fd, libc::POLLOUT, deadline) {
                Ok(true) => {}
                Ok(false) => return Ok(ClientHelloAck::NotAcked),
                Err(error) => {
                    return Err(ProbeError::Transport(format!("write: {error}")));
                }
            }
        }
        let mut reply = [0_u8; r2o_core::tls::SERVER_HELLO_REPLY_CAP];
        let mut have = 0_usize;
        loop {
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
                return Err(ProbeError::Local("context canceled".into()));
            }
            if have < reply.len() {
                let count = unsafe {
                    libc::recv(
                        fd,
                        reply[have..].as_mut_ptr().cast(),
                        reply.len() - have,
                        libc::MSG_DONTWAIT,
                    )
                };
                if count > 0 {
                    have += count as usize;
                    match scan_client_hello_reply(&reply[..have]) {
                        r2o_core::tls::ServerHelloReplyScan::ServerHello => {
                            return Ok(ClientHelloAck::Replied);
                        }
                        r2o_core::tls::ServerHelloReplyScan::TlsAlert => {
                            return Ok(ClientHelloAck::TlsAlert);
                        }
                        r2o_core::tls::ServerHelloReplyScan::OtherProtocol => {
                            return Ok(ClientHelloAck::OtherProtocol);
                        }
                        r2o_core::tls::ServerHelloReplyScan::NeedMore => {
                            if have == reply.len() {
                                return Ok(ClientHelloAck::Incomplete);
                            }
                        }
                    }
                } else if count == 0 {
                    return Ok(if have == 0 {
                        ClientHelloAck::Closed
                    } else {
                        ClientHelloAck::Incomplete
                    });
                } else {
                    let error = io::Error::last_os_error();
                    match error.raw_os_error() {
                        Some(code)
                            if code == libc::EAGAIN
                                || code == libc::EWOULDBLOCK
                                || code == libc::EINTR => {}
                        Some(code)
                            if code == libc::ECONNRESET
                                || code == libc::ENOTCONN
                                || code == libc::EPIPE =>
                        {
                            return Ok(if have == 0 {
                                ClientHelloAck::Closed
                            } else {
                                ClientHelloAck::Incomplete
                            });
                        }
                        _ => {
                            return Err(ProbeError::Local(format!(
                                "чтение ответа ClientHello: {error}"
                            )));
                        }
                    }
                }
            }
            let mut socket_error: libc::c_int = 0;
            let mut length = std::mem::size_of_val(&socket_error) as libc::socklen_t;
            let result = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut socket_error as *mut libc::c_int).cast(),
                    &mut length,
                )
            };
            if result != 0 {
                return Err(ProbeError::Local(format!(
                    "состояние сокета ClientHello не читается: {}",
                    io::Error::last_os_error()
                )));
            }
            if socket_error != 0 {
                return Ok(if have == 0 {
                    ClientHelloAck::Closed
                } else {
                    ClientHelloAck::Incomplete
                });
            }
            if have == 0
                && unacked_bytes(fd).map_err(|error| {
                    ProbeError::Local(format!("очередь отправки не читается: {error}"))
                })? == 0
            {
                let settle = deadline
                    .saturating_duration_since(Instant::now())
                    .min(CLIENT_HELLO_ACK_SETTLE);
                if !settle.is_zero()
                    && poll_until(fd, libc::POLLIN, Instant::now() + settle, None).map_err(
                        |error| {
                            ProbeError::Local(format!(
                                "ошибка ожидания ответа после ACK ClientHello: {error}"
                            ))
                        },
                    )?
                {
                    continue;
                }
                return Ok(ClientHelloAck::Acked);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(if have == 0 {
                    ClientHelloAck::NotAcked
                } else {
                    ClientHelloAck::Incomplete
                });
            }
            poll_until(
                fd,
                libc::POLLIN,
                Instant::now() + remaining.min(Duration::from_millis(20)),
                None,
            )
            .map_err(|error| {
                ProbeError::Local(format!("ошибка ожидания ACK ClientHello: {error}"))
            })?;
        }
    }
}

#[cfg(target_os = "linux")]
fn unacked_bytes(fd: libc::c_int) -> io::Result<libc::c_int> {
    let mut bytes = 0;
    if unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &mut bytes) } == 0 {
        Ok(bytes)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn unacked_bytes(fd: libc::c_int) -> io::Result<libc::c_int> {
    const SO_NWRITE: libc::c_int = 0x1024;
    let mut bytes = 0;
    let mut length = std::mem::size_of_val(&bytes) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_NWRITE,
            (&mut bytes as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result == 0 {
        Ok(bytes)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn poll_until(
    fd: libc::c_int,
    events: libc::c_short,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
) -> io::Result<bool> {
    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Ok(false);
        }
        let wait_until = cancel.map_or(deadline, |_| {
            deadline.min(Instant::now() + PROBE_CANCEL_INTERVAL)
        });
        match poll_once(fd, events, wait_until) {
            Ok(false) if wait_until < deadline => continue,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn poll_once(fd: libc::c_int, events: libc::c_short, deadline: Instant) -> io::Result<bool> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Ok(false);
    }
    let millis = remaining
        .as_millis()
        .saturating_add(1)
        .min(i32::MAX as u128) as i32;
    let mut descriptor = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
    if result == 0 {
        return Ok(false);
    }
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if descriptor.revents & libc::POLLNVAL != 0 {
        return Err(io::Error::other("poll reported an invalid socket"));
    }
    Ok(true)
}

fn would_block(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK
    )
}

fn handshake(
    address: SocketAddr,
    sni: &str,
    options: ResponseOptions,
    cancel: Option<&AtomicBool>,
) -> Result<Trial, String> {
    let hello = legacy_client_hello(sni)
        .map_err(|error| format!("не удалось собрать TLS-зонд: {error}"))?;
    let mark = options
        .mark
        .filter(|mark| *mark != 0)
        .unwrap_or(BYPASS_MARK);
    let Ok(socket) = probe_socket(address, mark) else {
        return Ok(Trial::Failed);
    };
    let fd = socket.as_raw_fd();
    let timeout = response_timeout(options.timeout);
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
        || !connect_until(fd, address, timeout, cancel).unwrap_or(false)
        || !poll_until(fd, libc::POLLOUT, Instant::now() + timeout, cancel).unwrap_or(false)
    {
        return Ok(Trial::Failed);
    }

    let sent = unsafe { libc::send(fd, hello.as_ptr().cast(), hello.len(), libc::MSG_NOSIGNAL) };
    if sent != hello.len() as libc::ssize_t {
        return Ok(Trial::Failed);
    }

    let deadline = Instant::now() + timeout;
    let mut bytes = vec![0_u8; RESPONSE_CAP];
    let mut have = 0;
    loop {
        // Прямой CLI сохраняет завершение прерванного чтения.
        let readable = if cancel.is_some() {
            poll_until(fd, libc::POLLIN, deadline, cancel)
        } else {
            poll_once(fd, libc::POLLIN, deadline)
        };
        if !readable.unwrap_or(false) || cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            break;
        }
        let result = unsafe {
            libc::recv(
                fd,
                bytes[have..].as_mut_ptr().cast(),
                RESPONSE_CAP - have,
                0,
            )
        };
        if result == 0 {
            break;
        }
        if result < 0 {
            break;
        }
        have += result as usize;
        let scanned = scan12(&bytes[..have]);
        match scanned {
            Scan12::ServerHelloDone => return Ok(Trial::Done),
            Scan12::ServerHello | Scan12::NeedMore => {}
            Scan12::FatalAlert => return Ok(Trial::Failed),
        }
        if have == RESPONSE_CAP {
            return Ok(Trial::Unmeasured);
        }
    }
    Ok(Trial::Failed)
}

fn count_handshakes(
    target: &ProbeTarget,
    sni: &str,
    options: ResponseOptions,
    unmeasured: &mut i32,
    probes: &mut usize,
    cancel: Option<&AtomicBool>,
) -> Result<i32, String> {
    let mut done = 0;
    for _ in 0..options.repeats {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            break;
        }
        *probes = (*probes).saturating_add(1);
        // R2O разрешает каждую попытку и считает неудачные попытки поиска неудачными рукопожатиями.
        let Ok(address) = resolve_address(target) else {
            continue;
        };
        match handshake(address, sni, options, cancel)? {
            Trial::Done => done += 1,
            Trial::Failed => {}
            Trial::Unmeasured => *unmeasured += 1,
        }
    }
    Ok(done)
}

fn read_random_bytes(reader: &mut impl std::io::Read, out: &mut [u8]) -> bool {
    let mut filled = 0;
    while filled < out.len() {
        match reader.read(&mut out[filled..]) {
            Ok(0) => return false,
            Ok(length) => filled += length,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    true
}

fn neutral_sni_fallback(sec: u64, nsec: u32, pid: u32, counter: u64) -> [u8; 10] {
    let mut state = (u64::from(nsec) << 20)
        ^ sec
        ^ (u64::from(pid) << 40)
        ^ counter.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    state |= 1;
    let mut random = [0_u8; 10];
    for byte in &mut random {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state >> 24) as u8;
    }
    random
}

fn neutral_sni() -> String {
    let mut random = [0_u8; 10];
    let random_ok = File::open("/dev/urandom")
        .map(|mut file| read_random_bytes(&mut file, &mut random))
        .unwrap_or(false);
    if !random_ok {
        static COUNTER: std::sync::Mutex<u64> = std::sync::Mutex::new(0);
        let counter = COUNTER
            .lock()
            .map(|mut counter| {
                *counter = counter.wrapping_add(1);
                *counter
            })
            .unwrap_or(1);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        random = neutral_sni_fallback(
            now.as_secs(),
            now.subsec_nanos(),
            std::process::id(),
            counter,
        );
    }
    let suffix: String = random
        .iter()
        .map(|byte| char::from(b"0123456789abcdef"[(byte & 0x0f) as usize]))
        .collect();
    format!("z{suffix}.example.com")
}

/// Проверить видимость ответов TLS 1.2 для целевого и нейтрального SNI.
pub fn probe_response(
    host: &str,
    port: u16,
    sni: &str,
    options: ResponseOptions,
) -> ResponseResult {
    probe_response_cancellable(host, port, sni, options, None)
}

pub(crate) fn probe_response_cancellable(
    host: &str,
    port: u16,
    sni: &str,
    options: ResponseOptions,
    cancel: Option<&AtomicBool>,
) -> ResponseResult {
    let repeats = match i32::try_from(options.repeats) {
        Ok(repeats) if repeats > 0 => repeats,
        _ => {
            return not_applicable(
                "число повторов TLS-зонда должно быть положительным и представимым".into(),
                0,
                0,
                0,
            );
        }
    };
    if let Err(error) = legacy_client_hello(sni) {
        return not_applicable(format!("недопустимое имя для TLS-зонда: {error}"), 0, 0, 0);
    }
    let mut options = options;
    options.timeout = response_timeout(options.timeout);
    let mut probes = 0;
    let mut unmeasured = 0;
    let endpoint = ProbeTarget::new(host.into(), port).with_tls_name(sni);
    let target = match count_handshakes(
        &endpoint,
        sni,
        options,
        &mut unmeasured,
        &mut probes,
        cancel,
    ) {
        Ok(count) => count,
        Err(error) => return not_applicable(error, 0, 0, probes),
    };
    let cancelled = || cancel.is_some_and(|flag| flag.load(Ordering::Relaxed));
    if cancelled() {
        return not_applicable(
            "проверка ответного направления отменена".into(),
            target,
            0,
            probes,
        );
    }
    let neutral = neutral_sni();
    let control = match count_handshakes(
        &endpoint,
        &neutral,
        options,
        &mut unmeasured,
        &mut probes,
        cancel,
    ) {
        Ok(count) => count,
        Err(error) => return not_applicable(error, target, 0, probes),
    };
    if cancelled() {
        return not_applicable(
            "проверка ответного направления отменена".into(),
            target,
            control,
            probes,
        );
    }
    let mut result = decide(target, control, unmeasured, repeats);
    result.probes = probes;
    result
}

/// Найти ServerHelloDone TLS 1.2 или фатальное оповещение в полных записях TLS.
/// Сообщения рукопожатия рассматриваются как один поток, даже если они разбиты по записям.
pub fn scan12(bytes: &[u8]) -> Scan12 {
    let mut position = 0;
    let mut header = [0_u8; 4];
    let mut header_bytes = 0;
    let mut body_bytes = 0_usize;

    while bytes.len() - position >= 5 {
        let record_len = usize::from(u16::from_be_bytes([
            bytes[position + 3],
            bytes[position + 4],
        ]));
        let record_end = position + 5 + record_len;
        if record_end > bytes.len() {
            break;
        }

        match bytes[position] {
            0x15 => return Scan12::FatalAlert,
            0x16 => {
                for byte in &bytes[position + 5..record_end] {
                    if body_bytes != 0 {
                        body_bytes -= 1;
                        continue;
                    }
                    header[header_bytes] = *byte;
                    header_bytes += 1;
                    if header_bytes == header.len() {
                        header_bytes = 0;
                        body_bytes = (usize::from(header[1]) << 16)
                            | (usize::from(header[2]) << 8)
                            | usize::from(header[3]);
                        if header[0] == 14 && body_bytes == 0 {
                            return Scan12::ServerHelloDone;
                        }
                    }
                }
            }
            _ => {}
        }
        position = record_end;
    }
    Scan12::NeedMore
}

/// Применить правило `r2o_accept_serverhello` эталона к первой записи TLS.
pub fn scan_server_hello(bytes: &[u8]) -> Scan12 {
    if bytes.len() >= 6 && bytes[0] == 0x16 && bytes[1] == 0x03 && bytes[5] == 2 {
        Scan12::ServerHello
    } else if bytes.len() >= 3 && bytes[0] == 0x15 && bytes[1] == 0x03 {
        Scan12::FatalAlert
    } else {
        Scan12::NeedMore
    }
}

/// Классифицировать доступность ответов по контрольным счётчикам TLS 1.2 на одном адресе.
pub fn decide(target: i32, control: i32, unmeasured: i32, repeats: i32) -> ResponseResult {
    let (verdict, reason) = if unmeasured > 0 {
        (
            ResponseVerdict::NotApplicable,
            format!(
                "ответ сервера не поместился в локальный предел буфера (64 КБ) в {unmeasured} прогонах — про ответное направление вывода нет"
            ),
        )
    } else if control == 0 {
        (
            ResponseVerdict::NotApplicable,
            "контрольное рукопожатие по TLS 1.2 не завершается — сервер его не поддерживает или мешает что-то ещё; про ответное направление вывода нет".into(),
        )
    } else if target == repeats {
        (
            ResponseVerdict::Clear,
            "рукопожатие TLS 1.2 доходит до конца — сертификат не режут".into(),
        )
    } else if target == 0 {
        (
            ResponseVerdict::Blocked,
            "запрос проходит, а рукопожатие не завершается: с нейтральным именем на тот же адрес оно завершается каждый раз. Значит режут ОТВЕТ — сертификат в TLS 1.2 идёт открытым текстом".into(),
        )
    } else {
        (
            ResponseVerdict::Flaky,
            format!("рукопожатий дошло {target} из {repeats} — не воспроизводится"),
        )
    };
    ResponseResult {
        verdict,
        reason,
        target,
        control,
        probes: 0,
    }
}

#[cfg(test)]
mod x509_tests {
    use super::{
        https_certificate_der_is_parseable, https_certificate_name_matches, https_dns_name_matches,
    };

    #[test]
    fn r2o_tls_измеритель_разбирает_сертификат_через_x509_parser() {
        let certificate =
            rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        let der = certificate.serialize_der().unwrap();

        assert!(https_certificate_der_is_parseable(&der));
        assert!(!https_certificate_der_is_parseable(&der[..der.len() - 1]));
        assert!(!https_certificate_der_is_parseable(&[]));
    }

    #[test]
    fn https_probe_matches_only_a_single_donor_wildcard_label() {
        assert!(https_dns_name_matches("*.example.test", "a.example.test"));
        assert!(!https_dns_name_matches("*.example.test", "example.test"));
        assert!(!https_dns_name_matches(
            "*.example.test",
            "a.b.example.test"
        ));
        assert!(https_dns_name_matches("EXAMPLE.test", "example.TEST"));
    }

    #[test]
    fn https_probe_normalizes_trailing_fqdn_dots_like_donor() {
        // C `name_matches` снимает все завершающие точки с pattern и host.
        assert!(https_dns_name_matches("example.test", "example.test."));
        assert!(https_dns_name_matches("example.test.", "example.test"));
        assert!(https_dns_name_matches("example.test.", "example.test."));
        assert!(https_dns_name_matches("example.test..", "example.test..."));
        assert!(https_dns_name_matches("*.example.test", "a.example.test."));
        assert!(https_dns_name_matches("*.example.test.", "a.example.test."));
        assert!(https_dns_name_matches(
            "*.example.test..",
            "a.example.test..."
        ));
        assert!(!https_dns_name_matches("*.example.test.", "example.test."));
        assert!(!https_dns_name_matches(".", "."));
        assert!(!https_dns_name_matches("", "example.test"));
        assert!(!https_dns_name_matches("example.test", ""));
        assert!(!https_dns_name_matches("*.", "a."));

        let certificate =
            rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        let der = certificate.serialize_der().unwrap();
        assert_eq!(
            https_certificate_name_matches(&der, "example.test."),
            Some(true)
        );
    }

    #[test]
    fn tls_name_normalization_matches_current_donor_vectors() {
        let cases = [
            ("exact", "example.test", "example.test", true),
            ("host-dot", "example.test", "example.test.", true),
            ("pattern-dot", "example.test.", "example.test", true),
            ("both-dot", "example.test.", "example.test.", true),
            ("many-dots", "example.test..", "example.test...", true),
            ("wildcard", "*.example.test", "a.example.test", true),
            (
                "wildcard-host-dot",
                "*.example.test",
                "a.example.test.",
                true,
            ),
            (
                "wildcard-pattern-dot",
                "*.example.test.",
                "a.example.test.",
                true,
            ),
            (
                "wildcard-both-dot",
                "*.example.test..",
                "a.example.test...",
                true,
            ),
            (
                "wildcard-no-label",
                "*.example.test.",
                "example.test.",
                false,
            ),
            (
                "wildcard-two-labels",
                "*.example.test",
                "a.b.example.test",
                false,
            ),
            ("empty-pattern", "", "example.test", false),
            ("empty-host", "example.test", "", false),
            ("only-dots", ".", ".", false),
            ("short-wildcard", "*.", "a.", false),
            ("case-insensitive", "EXAMPLE.TEST.", "example.TEST.", true),
        ];
        let mut output = String::new();
        for (name, pattern, host, expected) in cases {
            let matched = https_dns_name_matches(pattern, host);
            output.push_str(&format!("case={name} match={}\n", u8::from(matched)));
            assert_eq!(matched, expected, "case={name}");
        }
        if let Ok(path) = std::env::var("R2O_TLS_NAME_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn https_probe_matches_ip_subject_alternative_names() {
        let mut parameters = rcgen::CertificateParams::default();
        parameters.subject_alt_names =
            vec![rcgen::SanType::IpAddress("192.0.2.1".parse().unwrap())];
        let certificate = rcgen::Certificate::from_params(parameters).unwrap();
        let der = certificate.serialize_der().unwrap();

        assert_eq!(
            https_certificate_name_matches(&der, "192.0.2.1"),
            Some(true)
        );
        assert_eq!(
            https_certificate_name_matches(&der, "192.0.2.2"),
            Some(false)
        );
        assert_eq!(
            https_certificate_name_matches(&der, "example.test"),
            Some(false)
        );
    }
}

#[cfg(test)]
mod tcp_split_transport_tests {
    #[cfg(target_os = "linux")]
    use super::{get_socket_mark, probe_socket};
    use super::{probe_trigger, raw_split_enabled};
    use crate::classify::{Accept, ProbeError, ProbeOutcome, ProbeTarget, Trigger};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    #[cfg(target_os = "linux")]
    fn split_probes_follow_the_donor_linux_gate_without_cap_net_raw() {
        assert!(raw_split_enabled(&[1], false, || true));
        assert!(!raw_split_enabled(&[], false, || panic!("no cuts")));
        assert!(!raw_split_enabled(&[1], true, || panic!("raw disabled")));
        assert!(raw_split_enabled(&[1], false, || false));
        if let Ok(path) = std::env::var("R2O_RAW_SPLIT_SUPPORT_DIFF_OUTPUT") {
            std::fs::write(
                path,
                format!(
                    "raw_split={}\n",
                    u8::from(raw_split_enabled(&[1], false, || false))
                ),
            )
            .unwrap();
        }
    }

    #[test]
    fn socket_probe_collects_a_fragmented_tls_prefix() {
        for (accept, first, rest, expected) in [
            (
                Accept::ServerHello,
                &b"\x16"[..],
                &b"\x03\x03\x00\x02\x02\x00"[..],
                ProbeOutcome::Accepted,
            ),
            (
                Accept::TlsRecord,
                &b"\x15\x03"[..],
                &b"\x03\x00\x02\x02\x28"[..],
                ProbeOutcome::Accepted,
            ),
            (
                Accept::ServerHello,
                &b"\x16\x03\x03\x00\x02"[..],
                &b""[..],
                ProbeOutcome::Unproven,
            ),
            (
                Accept::ServerHello,
                &b"HTTP/1.1 403 Forbidden"[..],
                &b""[..],
                ProbeOutcome::Unproven,
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let target =
                ProbeTarget::new("127.0.0.1".into(), listener.local_addr().unwrap().port());
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_nodelay(true).unwrap();
                let mut request = [0; 4];
                stream.read_exact(&mut request).unwrap();
                stream.write_all(first).unwrap();
                if !rest.is_empty() {
                    thread::sleep(Duration::from_millis(120));
                    let _ = stream.write_all(rest);
                }
            });
            let trigger = Trigger {
                name: "fragmented-tls".into(),
                payload: b"PING".to_vec(),
                accept,
            };
            let started = Instant::now();
            let result = probe_trigger(
                &target,
                &trigger,
                &[],
                Duration::ZERO,
                Duration::from_secs(2),
                Some(0),
                true,
                None,
                None,
            )
            .unwrap();
            println!(
                "TLS_PREFIX {accept:?} {result:?} {} мкс",
                started.elapsed().as_micros()
            );
            server.join().unwrap();
            assert_eq!(result, expected);
        }
    }

    #[test]
    fn socket_probe_honors_configured_timeout_beyond_five_seconds() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).unwrap();
            thread::sleep(Duration::from_millis(5_500));
            let _ = stream.write_all(b"\x16\x03\x03\x00\x02\x02\x00");
        });
        let target = ProbeTarget::new("127.0.0.1".into(), port);
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"PING".to_vec(),
            accept: Accept::ServerHello,
        };

        let cancelled = AtomicBool::new(false);
        let result = probe_trigger(
            &target,
            &trigger,
            &[],
            Duration::ZERO,
            Duration::from_secs(7),
            Some(0),
            true,
            None,
            Some(&cancelled),
        );

        let outcome = result.unwrap();
        assert_eq!(outcome, ProbeOutcome::Accepted);
        server.join().unwrap();

        let row = format!(
            "probe_verdict={}",
            if outcome == ProbeOutcome::Accepted {
                "accepted"
            } else {
                "other"
            }
        );
        if let Ok(path) = std::env::var("R2O_RESPONSE_TIMEOUT_DIFF_OUTPUT") {
            std::fs::write(path, format!("{row}\n")).unwrap();
        }
        println!("{row}");
    }

    #[test]
    fn socket_split_stops_before_the_next_segment_when_cancelled() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).unwrap();
            received
        });
        let target = ProbeTarget::new("127.0.0.1".into(), port);
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: Accept::Any,
        };
        let cancelled = AtomicBool::new(true);
        let result = probe_trigger(
            &target,
            &trigger,
            &[2],
            Duration::from_millis(1),
            Duration::from_millis(100),
            Some(0),
            true,
            None,
            Some(&cancelled),
        );

        assert!(matches!(result, Err(ProbeError::Local(error)) if error == "context canceled"));
        assert_eq!(server.join().unwrap(), b"AB");
    }

    #[test]
    fn отмена_прерывает_ожидание_ответа_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cancelled = Arc::new(AtomicBool::new(false));
        let server_cancelled = Arc::clone(&cancelled);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(8)))
                .unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(request, *b"PING");
            thread::sleep(Duration::from_millis(80));
            let cancelled_at = Instant::now();
            server_cancelled.store(true, Ordering::Relaxed);
            assert_eq!(stream.read(&mut request).unwrap(), 0);
            cancelled_at.elapsed()
        });
        let target = ProbeTarget::new("127.0.0.1".into(), port);
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"PING".to_vec(),
            accept: Accept::ServerHello,
        };

        let result = probe_trigger(
            &target,
            &trigger,
            &[],
            Duration::ZERO,
            Duration::from_secs(6),
            Some(0),
            true,
            None,
            Some(&cancelled),
        );
        let remaining = server.join().unwrap();

        println!("TCP_CANCEL_CLOSE_MS={}", remaining.as_millis());
        assert!(matches!(result, Err(ProbeError::Local(error)) if error == "context canceled"));
        assert!(remaining < Duration::from_secs(2), "{remaining:?}");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn отмена_прерывает_ожидание_tcp_подключения() {
        проверка_отмены_tcp_при_полной_очереди(
            |address, cancelled| {
                probe_trigger(
                    &ProbeTarget::new(address.ip().to_string(), address.port()),
                    &Trigger {
                        name: "fixture".into(),
                        payload: b"PING".to_vec(),
                        accept: Accept::Any,
                    },
                    &[],
                    Duration::ZERO,
                    Duration::from_secs(6),
                    Some(0),
                    true,
                    None,
                    Some(cancelled),
                )
            },
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn отмена_прерывает_контрольное_tcp_подключение() {
        проверка_отмены_tcp_при_полной_очереди(
            |address, cancelled| {
                crate::classify::ProbeBackend::tcp_control_peer(
                    &mut crate::classify::TcpProbeBackend,
                    address,
                    "",
                    Duration::from_secs(6),
                    Some(0),
                    Some(cancelled),
                )
            },
        );
    }

    #[cfg(target_os = "linux")]
    fn проверка_отмены_tcp_при_полной_очереди<T>(
        run: impl FnOnce(std::net::SocketAddr, &AtomicBool) -> Result<T, ProbeError>,
    ) {
        use std::net::TcpStream;
        use std::os::fd::AsRawFd;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let _queued = TcpStream::connect(address).unwrap();
        let saturated = TcpStream::connect_timeout(&address, Duration::from_millis(150));
        assert_eq!(saturated.unwrap_err().kind(), std::io::ErrorKind::TimedOut);

        let cancelled = AtomicBool::new(false);
        let (result, delay) = thread::scope(|scope| {
            let cancel = scope.spawn(|| {
                thread::sleep(Duration::from_millis(200));
                let at = Instant::now();
                cancelled.store(true, Ordering::Relaxed);
                at
            });
            let result = run(address, &cancelled);
            let completed = Instant::now();
            (
                result,
                completed.saturating_duration_since(cancel.join().unwrap()),
            )
        });

        println!("TCP_CONNECT_CANCEL_MS={}", delay.as_millis());
        assert!(matches!(result, Err(ProbeError::Local(error)) if error == "context canceled"));
        assert!(delay < Duration::from_secs(2), "{delay:?}");
    }

    #[test]
    fn socket_split_gap_counts_against_the_donor_probe_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).unwrap();
            received
        });
        let target = ProbeTarget::new("127.0.0.1".into(), port);
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: Accept::Any,
        };
        let result = probe_trigger(
            &target,
            &trigger,
            &[2],
            Duration::from_millis(250),
            Duration::from_millis(100),
            Some(0),
            true,
            None,
            None,
        );
        let received = server.join().unwrap();
        let bytes = received
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let row = format!("SOCKET_SPLIT_DEADLINE result=deadline bytes={bytes}");

        assert!(matches!(
            result,
            Err(ProbeError::Transport(error)) if error == "context deadline exceeded"
        ));
        assert_eq!(received, b"AB");
        if let Ok(c_output) = std::env::var("R2O_SOCKET_SPLIT_DEADLINE_C_OUTPUT") {
            let c_rows =
                std::fs::read_to_string(c_output).expect("read R2O socket split deadline output");
            let c_row = c_rows
                .lines()
                .find(|line| line.starts_with("SOCKET_SPLIT_DEADLINE "))
                .expect("R2O socket split deadline result");
            assert_eq!(row, c_row, "C/Rust socket split deadline differs");
        }
        println!("{row}");
    }

    #[test]
    fn socket_probe_accepts_response_within_the_configured_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).unwrap();
            thread::sleep(Duration::from_millis(4_000));
            stream.write_all(b"x").unwrap();
        });
        let target = ProbeTarget::new("127.0.0.1".into(), port);
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"PING".to_vec(),
            accept: Accept::Any,
        };

        let result = probe_trigger(
            &target,
            &trigger,
            &[],
            Duration::ZERO,
            Duration::from_secs(6),
            Some(0),
            true,
            None,
            None,
        );

        assert_eq!(result.unwrap(), crate::classify::ProbeOutcome::Accepted);
        server.join().unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn production_socket_probe_mark_setsockopt_result() {
        use std::os::fd::AsRawFd;

        const MARK: u32 = 0x2d;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).unwrap();
            stream.write_all(b"x").unwrap();
        });
        let target = ProbeTarget::new("127.0.0.1".into(), port);
        let trigger = Trigger {
            name: "mark-fixture".into(),
            payload: b"PING".to_vec(),
            accept: Accept::Any,
        };

        let socket = probe_socket("127.0.0.1:0".parse().unwrap(), MARK).unwrap();
        let socket_marked = get_socket_mark(socket.as_raw_fd()).ok() == Some(MARK as libc::c_int);
        drop(socket);

        let outcome = probe_trigger(
            &target,
            &trigger,
            &[],
            Duration::ZERO,
            Duration::from_secs(1),
            Some(MARK),
            true,
            None,
            None,
        )
        .unwrap();
        let marked = matches!(outcome, ProbeOutcome::Accepted);
        assert!(matches!(
            outcome,
            ProbeOutcome::Accepted | ProbeOutcome::AcceptedUnmarked
        ));
        assert_eq!(marked, socket_marked);
        server.join().unwrap();

        let row = format!("marked={} accepted=1", u8::from(marked));
        if let Ok(path) = std::env::var("R2O_RESPONSE_MARK_DIFF_OUTPUT") {
            std::fs::write(path, format!("{row}\n")).unwrap();
        }
        println!("{row}");
    }

    #[test]
    fn response_verdict_names_match_donor() {
        use super::ResponseVerdict;
        assert_eq!(ResponseVerdict::Clear.as_str(), "clear");
        assert_eq!(ResponseVerdict::Blocked.as_str(), "blocked");
        assert_eq!(ResponseVerdict::Flaky.as_str(), "flaky");
        assert_eq!(ResponseVerdict::NotApplicable.as_str(), "not_applicable");
    }

    #[test]
    fn neutral_sni_fallback_matches_c_vector() {
        let random = super::neutral_sni_fallback(1_700_000_000, 123_456_789, 4321, 1);
        let hex: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        // Вектор снят с C `r2o_neutral_sni` fallback при тех же sec/nsec/pid/counter.
        assert_eq!(hex, "d5cb5d70a46d1b95f18f");
    }

    #[test]
    fn neutral_sni_reads_partial_urandom_like_c() {
        struct Chunks {
            data: Vec<u8>,
            position: usize,
            chunk: usize,
        }
        impl Read for Chunks {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let remaining = self.data.len().saturating_sub(self.position);
                let length = remaining.min(self.chunk).min(buffer.len());
                buffer[..length].copy_from_slice(&self.data[self.position..self.position + length]);
                self.position += length;
                Ok(length)
            }
        }

        let mut out = [0_u8; 10];
        let mut chunks = Chunks {
            data: b"0123456789".to_vec(),
            position: 0,
            chunk: 3,
        };
        assert!(super::read_random_bytes(&mut chunks, &mut out));
        assert_eq!(&out, b"0123456789");

        let mut short = Chunks {
            data: b"0123".to_vec(),
            position: 0,
            chunk: 3,
        };
        let mut out = [0_u8; 10];
        assert!(!super::read_random_bytes(&mut short, &mut out));
    }

    #[test]
    fn require_mark_failure_matches_c() {
        use super::require_mark_failed;
        assert!(require_mark_failed(true, 0x2d, false));
        assert!(!require_mark_failed(true, 0, false));
        assert!(!require_mark_failed(true, 0x2d, true));
        assert!(!require_mark_failed(false, 0x2d, false));
    }

    #[test]
    fn mark_real_sets_so_mark_like_c() {
        use std::os::fd::AsRawFd;

        let socket: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let fd = super::probe_socket(socket, 0).unwrap();
        match super::r2o_mark_real(fd.as_raw_fd(), 0x2d) {
            Ok(()) => {
                assert_eq!(
                    super::get_socket_mark(fd.as_raw_fd()).unwrap(),
                    libc::c_int::from(0x2d)
                );
                // C приводит u32→int; значение 0 — валидная метка.
                super::r2o_mark_real(fd.as_raw_fd(), 0).unwrap();
                assert_eq!(super::get_socket_mark(fd.as_raw_fd()).unwrap(), 0);
            }
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                // Без CAP_NET_ADMIN ядро отказывает — как C `setsockopt` → -1.
                assert_eq!(super::get_socket_mark(fd.as_raw_fd()).unwrap(), 0);
            }
            Err(error) => panic!("неожиданная ошибка SO_MARK: {error}"),
        }
    }

    #[test]
    fn local_connect_errors_are_not_transport_failures() {
        use super::probe_error_from_io;
        use crate::classify::ProbeError;

        for error in [
            std::io::Error::from_raw_os_error(libc::ENETUNREACH),
            std::io::Error::from_raw_os_error(libc::EHOSTUNREACH),
            std::io::Error::from_raw_os_error(libc::EADDRNOTAVAIL),
        ] {
            assert!(
                matches!(
                    probe_error_from_io(&error, "192.0.2.1:443"),
                    ProbeError::NoRoute(_)
                ),
                "{error}"
            );
        }
        for error in [
            std::io::Error::from_raw_os_error(libc::EMFILE),
            std::io::Error::from_raw_os_error(libc::EACCES),
        ] {
            assert!(
                matches!(
                    probe_error_from_io(&error, "192.0.2.1:443"),
                    ProbeError::Local(_)
                ),
                "{error}"
            );
        }
        assert!(matches!(
            probe_error_from_io(
                &std::io::Error::from_raw_os_error(libc::ECONNREFUSED),
                "192.0.2.1:443"
            ),
            ProbeError::Transport(_)
        ));
    }
}

#[cfg(test)]
mod first_flight_tests {
    use super::{HttpsProbeState, probe_https_state};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn https_first_flight_sends_donor_modern_client_hello() {
        let certificate = rcgen::generate_simple_self_signed(vec!["example.test".to_owned()])
            .expect("сертификат example.test");
        let cert = rustls::pki_types::CertificateDer::from(certificate.serialize_der().unwrap());
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.serialize_private_key_der());
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(
                std::sync::Arc::new(crate::ring_provider()),
            )
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap(),
        );
        let expected = crate::hello::modern_client_hello("example.test").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            // Первое соединение — donor `first_flight`: ровно его байты.
            let (mut first, _) = listener.accept().unwrap();
            let mut hello = vec![0_u8; expected.len()];
            first.read_exact(&mut hello).unwrap();
            assert_eq!(hello, expected);
            first.write_all(&[0x16, 0x03]).unwrap();

            // Второе — полное rustls-рукопожатие для имени.
            let (mut second, _) = listener.accept().unwrap();
            second
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            second
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut connection = rustls::ServerConnection::new(config).unwrap();
            while connection.is_handshaking() {
                if connection.complete_io(&mut second).is_err() {
                    break;
                }
            }
        });

        assert_eq!(
            probe_https_state("example.test", address, Some(0)),
            HttpsProbeState::Served
        );
        server.join().unwrap();
    }

    #[test]
    fn plain_http_first_flight_is_tls_blocked() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut hello = [0_u8; 5];
            stream.read_exact(&mut hello).unwrap();
            stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        });
        assert_eq!(
            probe_https_state("example.test", address, Some(0)),
            HttpsProbeState::TlsBlocked
        );
        server.join().unwrap();
    }

    #[test]
    fn empty_first_flight_prefix_stays_tls_blocked() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut hello = [0_u8; 5];
            stream.read_exact(&mut hello).unwrap();
            stream.write_all(&[0x17, 0x03]).unwrap();
        });
        assert_eq!(
            probe_https_state("example.test", address, Some(0)),
            HttpsProbeState::TlsBlocked
        );
        server.join().unwrap();
    }
}

#[cfg(test)]
mod connect_bounded_tests {
    use super::connect_until;
    use std::net::TcpListener;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;

    fn socket() -> OwnedFd {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        assert!(fd >= 0);
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    #[test]
    fn connect_bounded_matches_c() {
        // C `connect_bounded` (`core/meas.c:142-173`): неблокируемое соединение,
        // success/refused, затем poll+SO_ERROR. C-оракул —
        // `scripts/r2o-connect-bounded-differential.sh`.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut output = String::new();

        let fd = socket();
        let success = connect_until(fd.as_raw_fd(), address, Duration::from_millis(1000), None)
            .is_ok_and(|connected| connected);
        output.push_str(&format!("success {}\n", u8::from(success)));
        drop(fd);
        drop(listener);

        let refused_fd = socket();
        let refused = connect_until(
            refused_fd.as_raw_fd(),
            address,
            Duration::from_millis(1000),
            None,
        )
        .is_ok_and(|connected| connected);
        output.push_str(&format!("refused {}\n", if refused { 1 } else { -1 }));
        drop(refused_fd);

        let badfd = connect_until(-1, address, Duration::from_millis(1000), None)
            .is_ok_and(|connected| connected);
        output.push_str(&format!("badfd {}\n", if badfd { 1 } else { -1 }));

        if let Ok(path) = std::env::var("R2O_CONNECT_BOUNDED_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }
}

#[cfg(test)]
mod nap_tests {
    use super::r2o_nap_us;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    static ALARM_SEEN: AtomicBool = AtomicBool::new(false);

    extern "C" fn on_alarm(_: libc::c_int) {
        ALARM_SEEN.store(true, Ordering::SeqCst);
    }

    #[test]
    fn nap_us_matches_c() {
        // C `nap_us` (`core/meas.c:52-55`): nanosleep и игнорирование
        // результата. C-оракул — `scripts/r2o-nap-us-differential.sh`.
        let mut output = String::new();
        let started = Instant::now();
        r2o_nap_us(20_000);
        let normal_ms = started.elapsed().as_millis();
        output.push_str(&format!(
            "nap20_ok {}\n",
            u8::from((15..2000).contains(&normal_ms))
        ));

        // C-стенд ставит обработчик через sigaction с sa_flags=0; glibc
        // `signal` включает SA_RESTART, поэтому используем sigaction, иначе
        // nanosleep продолжится после сигнала и тест перестанет быть C-ветвью.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = on_alarm as *const () as libc::sighandler_t;
        action.sa_flags = 0;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
        }
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigaction(libc::SIGALRM, &action, &mut previous);
        }
        // setitimer доставляет SIGALRM произвольному потоку процесса, а
        // тестовый harness многопоточен: signal может уйти не спящему
        // потоку. Шлём его адресно в текущий поток, как это делает
        // однопоточный C-стенд.
        // musl представляет pthread_t как непрозрачный указатель.
        let thread = unsafe { libc::pthread_self() } as usize;
        let kick = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            unsafe {
                libc::pthread_kill(thread as libc::pthread_t, libc::SIGALRM);
            }
        });
        let started = Instant::now();
        r2o_nap_us(100_000);
        let interrupted_ms = started.elapsed().as_millis();
        kick.join().unwrap();
        unsafe {
            libc::sigaction(libc::SIGALRM, &previous, std::ptr::null_mut());
        }
        output.push_str(&format!(
            "nap100_eintr_ok {}\n",
            u8::from((10..80).contains(&interrupted_ms))
        ));
        output.push_str(&format!(
            "nap100_seen {}\n",
            u8::from(ALARM_SEEN.load(Ordering::SeqCst))
        ));

        if let Ok(path) = std::env::var("R2O_NAP_US_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod hello_ack_transport_tests {
    use super::{ClientHelloAck, probe_client_hello_ack};
    use crate::classify::ProbeTarget;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};
    use std::thread;
    use std::time::Duration;

    fn target(listener: &TcpListener) -> ProbeTarget {
        ProbeTarget::new("127.0.0.1".into(), listener.local_addr().unwrap().port())
    }

    fn valid_server_hello() -> Vec<u8> {
        // TLS record: handshake (0x16), legacy version 3.3, record length 42;
        // ServerHello handshake header with body length 38.
        let mut record = vec![0x16, 0x03, 0x03, 0x00, 42, 0x02, 0x00, 0x00, 38];
        record.extend_from_slice(&[0x03, 0x03]);
        record.extend_from_slice(&[0x11; 32]);
        record.extend_from_slice(&[0, 0x13, 0x01, 0, 0, 0, 0, 0]);
        record
    }

    #[test]
    fn hello_ack_reports_reply_instead_of_ack() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = target(&listener);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_nodelay(true).unwrap();
            stream.write_all(&valid_server_hello()).unwrap();
            let mut hello = [0_u8; 512];
            let _ = stream.read(&mut hello);
            thread::sleep(Duration::from_millis(100));
        });

        let ack = probe_client_hello_ack(
            &target,
            b"client-hello-fixture",
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(ack, ClientHelloAck::Replied);
    }

    #[test]
    fn hello_ack_rejects_alert_other_protocol_and_partial_header() {
        let cases = [
            (
                vec![0x15, 0x03, 0x03, 0x00, 2, 2, 40],
                ClientHelloAck::TlsAlert,
            ),
            (
                b"HTTP/1.1 403 Forbidden\r\n".to_vec(),
                ClientHelloAck::OtherProtocol,
            ),
            (vec![0x16, 0x03, 0x03, 0x00, 42], ClientHelloAck::Incomplete),
        ];
        for (payload, expected) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let target = target(&listener);
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.write_all(&payload);
                let mut hello = [0_u8; 512];
                let _ = stream.read(&mut hello);
                thread::sleep(Duration::from_millis(100));
            });
            let ack = probe_client_hello_ack(
                &target,
                b"client-hello-fixture",
                Duration::from_secs(2),
                None,
                None,
            )
            .unwrap();
            server.join().unwrap();
            assert_eq!(ack, expected);
        }
    }

    #[test]
    fn hello_ack_accepts_fragmented_server_hello_on_same_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = target(&listener);
        let hello = valid_server_hello();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_nodelay(true).unwrap();
            stream.write_all(&hello[..4]).unwrap();
            thread::sleep(Duration::from_millis(30));
            stream.write_all(&hello[4..]).unwrap();
            let mut request = [0_u8; 512];
            let _ = stream.read(&mut request);
            thread::sleep(Duration::from_millis(50));
        });
        let ack = probe_client_hello_ack(
            &target,
            b"client-hello-fixture",
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(ack, ClientHelloAck::Replied);
    }

    #[test]
    fn hello_ack_does_not_confirm_nine_byte_header_with_fin() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = target(&listener);
        let hello = valid_server_hello();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_nodelay(true).unwrap();
            // Девять байт заголовков записи и handshake, затем FIN.
            stream.write_all(&hello[..9]).unwrap();
            let _ = stream.shutdown(Shutdown::Write);
            let mut request = [0_u8; 512];
            let _ = stream.read(&mut request);
            thread::sleep(Duration::from_millis(50));
        });
        let ack = probe_client_hello_ack(
            &target,
            b"client-hello-fixture",
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(ack, ClientHelloAck::Incomplete);
    }

    #[test]
    fn hello_ack_reassembles_server_hello_fragmented_across_tls_records() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = target(&listener);
        let whole = valid_server_hello();
        let handshake = &whole[5..];
        let split = 12;
        let mut first = vec![0x16, 0x03, 0x03, 0x00, split as u8];
        first.extend_from_slice(&handshake[..split]);
        let rest = &handshake[split..];
        let mut second = vec![0x16, 0x03, 0x03];
        second.extend_from_slice(&(rest.len() as u16).to_be_bytes());
        second.extend_from_slice(rest);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_nodelay(true).unwrap();
            stream.write_all(&first).unwrap();
            thread::sleep(Duration::from_millis(25));
            stream.write_all(&second).unwrap();
            let mut request = [0_u8; 512];
            let _ = stream.read(&mut request);
            thread::sleep(Duration::from_millis(50));
        });
        let ack = probe_client_hello_ack(
            &target,
            b"client-hello-fixture",
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(ack, ClientHelloAck::Replied);
    }

    #[test]
    fn hello_ack_respects_overall_deadline_for_partial_server_hello() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = target(&listener);
        let hello = valid_server_hello();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_nodelay(true).unwrap();
            let _ = stream.write_all(&hello[..9]);
            thread::sleep(Duration::from_millis(400));
            let _ = stream.shutdown(Shutdown::Both);
        });
        let started = std::time::Instant::now();
        let ack = probe_client_hello_ack(
            &target,
            b"client-hello-fixture",
            Duration::from_millis(120),
            None,
            None,
        )
        .unwrap();
        let elapsed = started.elapsed();
        server.join().unwrap();
        assert_eq!(ack, ClientHelloAck::Incomplete);
        assert!(elapsed < Duration::from_millis(600), "elapsed={elapsed:?}");
    }

    #[test]
    fn hello_ack_rejects_incomplete_server_hello_body() {
        let mut malformed = valid_server_hello();
        // Нулевой cipher suite не бывает у настоящего ServerHello.
        malformed[44] = 0;
        malformed[45] = 0;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = target(&listener);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.write_all(&malformed);
            let mut request = [0_u8; 512];
            let _ = stream.read(&mut request);
            thread::sleep(Duration::from_millis(50));
        });
        let ack = probe_client_hello_ack(
            &target,
            b"client-hello-fixture",
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(ack, ClientHelloAck::OtherProtocol);
    }

    #[test]
    fn hello_ack_reports_close_instead_of_ack() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = target(&listener);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.shutdown(Shutdown::Both);
            thread::sleep(Duration::from_millis(100));
        });

        let ack = probe_client_hello_ack(
            &target,
            b"client-hello-fixture",
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(ack, ClientHelloAck::Closed);
    }

    #[test]
    fn hello_ack_keeps_clean_tcp_ack() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = target(&listener);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut hello = [0_u8; 512];
            let _ = stream.read(&mut hello);
            thread::sleep(Duration::from_millis(300));
        });

        let ack = probe_client_hello_ack(
            &target,
            b"client-hello-fixture",
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(ack, ClientHelloAck::Acked);
    }
}
