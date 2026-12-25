#![allow(deprecated)] // rustls 0.23.49: R2O сознательно использует ring без пост-квантовых алгоритмов
use crate::{
    duration_ms,
    inner_tcp::Stream,
    invalid,
    transport::{Account, Tunnel},
};
use r2o_core::http_response::HttpResponseParser;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const HOST: &str = "speed.cloudflare.com";
const SPEED_BYTES: usize = 2 * 1024 * 1024;
const HEAD_LIMIT: usize = 8192;
const METADATA_LIMIT: usize = 8192;
const TRACE_LIMIT: usize = 2048;
const TRACE_BUDGET: Duration = Duration::from_secs(2);
const IO_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct Probe {
    addresses: Vec<SocketAddr>,
    tls: Arc<ClientConfig>,
}

#[derive(Deserialize)]
pub(crate) struct Metadata {
    pub country: String,
    pub colo: Colo,
}

#[derive(Deserialize)]
pub(crate) struct Colo {
    pub iata: String,
    pub city: String,
    pub cca2: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ObservedExit {
    pub ip: IpAddr,
    pub country: String,
}

impl ObservedExit {
    pub fn is_foreign(&self) -> bool {
        self.country != "RU" && self.valid()
    }

    fn valid(&self) -> bool {
        public_exit_ip(self.ip) && iso_country(&self.country)
    }
}

impl Probe {
    pub fn new() -> io::Result<Self> {
        // Используем системный резолвер шлюза для выбора адреса. HTTPS идёт через туннель.
        let addresses = probe_addresses((HOST, 443).to_socket_addrs()?);
        if addresses.is_empty() {
            return Err(io::Error::other(
                "DNS-политика или пустой ответ для сервиса проверки WARP",
            ));
        }
        Ok(Self {
            addresses,
            tls: probe_tls()?,
        })
    }

    pub fn metadata(
        &self,
        tunnel: &mut Tunnel,
        account: &Account,
    ) -> io::Result<(Duration, Metadata)> {
        self.metadata_with_targets(tunnel, account, self.targets(account)?, IO_TIMEOUT)
    }

    #[cfg(target_os = "linux")]
    pub fn metadata_ipv4(
        &self,
        tunnel: &mut Tunnel,
        account: &Account,
    ) -> io::Result<(Duration, Metadata)> {
        self.metadata_with_targets(tunnel, account, self.family_targets(false)?, IO_TIMEOUT)
    }

    fn family_targets(&self, ipv6: bool) -> io::Result<(SocketAddr, Option<SocketAddr>)> {
        let mut addresses = self
            .addresses
            .iter()
            .copied()
            .filter(|address| address.is_ipv6() == ipv6);
        let first = addresses
            .next()
            .ok_or_else(|| io::Error::other("нет адреса проверки для семейства туннеля"))?;
        Ok((first, addresses.next()))
    }

    pub fn observed_exit(
        &self,
        tunnel: &mut Tunnel,
        account: &Account,
        ipv6: bool,
        deadline: Instant,
    ) -> io::Result<ObservedExit> {
        let (first, alternate) = self.family_targets(ipv6)?;
        let budget = deadline
            .saturating_duration_since(Instant::now())
            .min(TRACE_BUDGET);
        let deadline = Instant::now() + budget;
        let trace = |tunnel: &mut Tunnel, address, deadline| {
            let body = self.read_response(
                tunnel,
                account,
                address,
                "/cdn-cgi/trace",
                TRACE_LIMIT,
                deadline,
            )?;
            parse_trace(&body, ipv6)
        };
        if let Some(alternate) = alternate {
            if let Ok(exit) = trace(tunnel, first, deadline - budget * 2 / 5) {
                return Ok(exit);
            }
            return trace(tunnel, alternate, deadline);
        }
        trace(tunnel, first, deadline)
    }

    fn metadata_with_targets(
        &self,
        tunnel: &mut Tunnel,
        account: &Account,
        (first, alternate): (SocketAddr, Option<SocketAddr>),
        timeout: Duration,
    ) -> io::Result<(Duration, Metadata)> {
        let deadline = Instant::now() + timeout;
        if let Some(alternate) = alternate {
            // Часть общего бюджета оставляем другому адресу.
            if let Ok(result) = self.metadata_at(tunnel, account, first, deadline - timeout * 2 / 5)
            {
                return Ok(result);
            }
            return self.metadata_at(tunnel, account, alternate, deadline);
        }
        self.metadata_at(tunnel, account, first, deadline)
    }

    fn metadata_at(
        &self,
        tunnel: &mut Tunnel,
        account: &Account,
        address: SocketAddr,
        deadline: Instant,
    ) -> io::Result<(Duration, Metadata)> {
        let start = Instant::now();
        let body =
            self.read_response(tunnel, account, address, "/meta", METADATA_LIMIT, deadline)?;
        let metadata: Metadata = serde_json::from_slice(&body).map_err(io::Error::other)?;
        if !valid_upper(&metadata.country, 2)
            || !valid_upper(&metadata.colo.iata, 3)
            || !valid_upper(&metadata.colo.cca2, 2)
            || metadata.colo.city.len() > 128
        {
            return Err(invalid("в ответе Cloudflare отсутствует узел или регион"));
        }
        Ok((start.elapsed(), metadata))
    }

    fn read_response(
        &self,
        tunnel: &mut Tunnel,
        account: &Account,
        address: SocketAddr,
        path: &str,
        body_limit: usize,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        let mut stream = self.open(tunnel, account, address, path, deadline)?;
        let mut raw = Vec::with_capacity(4096);
        let mut buffer = [0; 4096];
        let mut parser = HttpResponseParser::with_verify_header_capacity(false, HEAD_LIMIT - 1);
        while !parser.is_complete() && !parser.is_invalid() {
            let size = stream.read(&mut buffer)?;
            if size > HEAD_LIMIT + body_limit - raw.len() {
                return Err(invalid("превышен размер ответа проверки WARP"));
            }
            parser.feed(&buffer[..size], size == 0);
            raw.extend_from_slice(&buffer[..size]);
            if size == 0 {
                break;
            }
        }
        if parser.status() != 200 || !parser.is_complete() || parser.is_invalid() {
            return Err(invalid("неполный HTTPS-ответ проверки WARP"));
        }
        let delimiter = raw
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .ok_or_else(|| invalid("в HTTPS-ответе отсутствуют заголовки"))?;
        let body = &raw[delimiter + 4..];
        let head = std::str::from_utf8(&raw[..delimiter]).map_err(io::Error::other)?;
        if head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .any(|(key, value)| {
                key.eq_ignore_ascii_case("transfer-encoding")
                    && value.trim().eq_ignore_ascii_case("chunked")
            })
        {
            decode_chunks(body, body_limit)
        } else {
            if body.len() > body_limit {
                return Err(invalid("превышен размер тела ответа проверки WARP"));
            }
            raw.drain(..delimiter + 4);
            Ok(raw)
        }
    }

    pub fn speed(&self, tunnel: &mut Tunnel, account: &Account) -> io::Result<u64> {
        let path = format!("/__down?bytes={SPEED_BYTES}");
        let (address, _) = self.targets(account)?;
        let mut stream = self.open(
            tunnel,
            account,
            address,
            &path,
            Instant::now() + Duration::from_secs(10),
        )?;
        let start = Instant::now();
        let mut bytes_read = 0;
        let mut buffer = [0; 8192];
        let mut parser = HttpResponseParser::with_verify_header_capacity(false, HEAD_LIMIT - 1);
        while bytes_read < SPEED_BYTES + HEAD_LIMIT && !parser.is_complete() && !parser.is_invalid()
        {
            let size = stream.read(&mut buffer)?;
            parser.feed(&buffer[..size], size == 0);
            bytes_read += size;
            if size == 0 {
                break;
            }
        }
        if parser.status() != 200
            || !parser.is_complete()
            || parser.is_invalid()
            || parser.body_bytes() != SPEED_BYTES as u64
        {
            return Err(invalid("неполный ответ теста скорости WARP"));
        }
        Ok((SPEED_BYTES as u64 * 8 * 1000) / duration_ms(start.elapsed()).max(1))
    }

    fn targets(&self, account: &Account) -> io::Result<(SocketAddr, Option<SocketAddr>)> {
        let has_ipv6 = account.ipv6().is_some();
        let mut addresses = self
            .addresses
            .iter()
            .copied()
            .filter(|address| address.is_ipv4() || has_ipv6);
        let first = addresses
            .next()
            .ok_or_else(|| io::Error::other("нет адреса проверки для семейства туннеля"))?;
        let alternate = addresses
            .clone()
            .find(|address| address.is_ipv4() != first.is_ipv4())
            .or_else(|| addresses.find(|address| *address != first));
        Ok((first, alternate))
    }

    fn open<'a>(
        &self,
        tunnel: &'a mut Tunnel,
        account: &Account,
        address: SocketAddr,
        path: &str,
        deadline: Instant,
    ) -> io::Result<StreamOwned<ClientConnection, Stream<'a>>> {
        let stream = Stream::connect(tunnel, account, address, deadline)?;
        let name = rustls::pki_types::ServerName::try_from(HOST).map_err(io::Error::other)?;
        let client = ClientConnection::new(self.tls.clone(), name).map_err(io::Error::other)?;
        let mut stream = StreamOwned::new(client, stream);
        // Без Referer сервис возвращает HTTP 403 даже через рабочий туннель.
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {HOST}\r\nReferer: https://{HOST}\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n"
        )?;
        stream.flush()?;
        Ok(stream)
    }
}

fn probe_tls() -> io::Result<Arc<ClientConfig>> {
    static TLS: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(tls) = TLS.get() {
        return Ok(Arc::clone(tls));
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?;
    Ok(Arc::clone(TLS.get_or_init(|| {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(builder.with_root_certificates(roots).with_no_client_auth())
    })))
}

fn probe_addresses(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut addresses = Vec::with_capacity(4);
    let mut per_family = [0; 2];
    for address in addrs {
        let ip = address.ip();
        let count = &mut per_family[usize::from(address.is_ipv6())];
        if *count == 2
            || ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || addresses.contains(&address)
        {
            continue;
        }
        addresses.push(address);
        *count += 1;
        if addresses.len() == 4 {
            break;
        }
    }
    addresses.sort_by_key(SocketAddr::is_ipv6);
    addresses
}

fn valid_upper(value: &str, n: usize) -> bool {
    value.len() == n && value.bytes().all(|byte| byte.is_ascii_uppercase())
}

fn decode_chunks(mut body: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = body
            .windows(2)
            .position(|pair| pair == b"\r\n")
            .ok_or_else(|| invalid("ошибка chunked-кодирования метаданных WARP"))?;
        let size = body[..end]
            .split(|&byte| byte == b';')
            .next()
            .unwrap_or_default();
        let size = usize::from_str_radix(std::str::from_utf8(size).map_err(io::Error::other)?, 16)
            .map_err(io::Error::other)?;
        if size == 0 {
            return Ok(out);
        }
        body = &body[end + 2..];
        if size > limit - out.len() || body.get(size..size + 2) != Some(b"\r\n") {
            return Err(invalid("некорректный размер блока метаданных WARP"));
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

fn parse_trace(body: &[u8], ipv6: bool) -> io::Result<ObservedExit> {
    let text = std::str::from_utf8(body).map_err(io::Error::other)?;
    let (mut ip, mut loc, mut warp) = (None, None, None);
    for (key, value) in text.lines().filter_map(|line| line.split_once('=')) {
        let slot = match key {
            "ip" => &mut ip,
            "loc" => &mut loc,
            "warp" => &mut warp,
            _ => continue,
        };
        if slot.replace(value).is_some() {
            return Err(invalid("Cloudflare повторил поле проверки выхода WARP"));
        }
    }
    if !matches!(warp, Some("on" | "plus")) {
        return Err(invalid("Cloudflare не подтвердил выход через WARP"));
    }
    let ip: IpAddr = ip
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| invalid("Cloudflare не вернул публичный IP выхода WARP"))?;
    let exit = ObservedExit {
        ip,
        country: loc.unwrap_or_default().into(),
    };
    if ip.is_ipv6() != ipv6 || !exit.valid() {
        return Err(invalid("публичный IP и страна выхода WARP не подтверждены"));
    }
    Ok(exit)
}

fn public_exit_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            matches!(ip.segments(), [0x2000..=0x3fff, ..])
                && !matches!(ip.segments(), [0x2001, 0xdb8, ..] | [0x3fff, 0..=0xfff, ..])
        }
    }
}

pub(crate) fn iso_country(code: &str) -> bool {
    const ISO_3166: &str = concat!(
        "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ ",
        "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR ",
        "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP ",
        "KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ ",
        "NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ ",
        "TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW"
    );
    ISO_3166.split_ascii_whitespace().any(|known| known == code)
}

#[cfg(test)]
#[path = "inner_tcp_tests.rs"]
mod tests;
