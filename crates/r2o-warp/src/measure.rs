use crate::{
    duration_ms,
    inner_tcp::Stream,
    invalid,
    transport::{Account, Tunnel},
};
use r2o_core::http_response::HttpResponseParser;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::Deserialize;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HOST: &str = "speed.cloudflare.com";
const SPEED_BYTES: usize = 2 * 1024 * 1024;
const HEAD_LIMIT: usize = 8192;
const METADATA_LIMIT: usize = 8192;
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

impl Probe {
    pub fn new() -> io::Result<Self> {
        // Используем системный резолвер шлюза для выбора адреса. HTTPS идёт через туннель.
        let addresses = probe_addresses((HOST, 443).to_socket_addrs()?);
        if addresses.is_empty() {
            return Err(io::Error::other(
                "DNS-политика или пустой ответ для сервиса проверки WARP",
            ));
        }
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Self {
            addresses,
            tls: Arc::new(tls),
        })
    }

    pub fn metadata(
        &self,
        tunnel: &mut Tunnel,
        account: &Account,
    ) -> io::Result<(Duration, Metadata)> {
        let (first, alternate) = self.targets(account)?;
        let deadline = Instant::now() + IO_TIMEOUT;
        if let Some(alternate) = alternate {
            // Последние две секунды общего бюджета оставляем другому адресу.
            if let Ok(result) =
                self.metadata_at(tunnel, account, first, deadline - Duration::from_secs(2))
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
        let mut stream = self.open(tunnel, account, address, "/meta", deadline)?;
        let mut raw = Vec::with_capacity(4096);
        let mut buffer = [0; 4096];
        let mut parser = HttpResponseParser::with_verify_header_capacity(false, HEAD_LIMIT - 1);
        while !parser.is_complete() && !parser.is_invalid() {
            let size = stream.read(&mut buffer)?;
            if size > HEAD_LIMIT + METADATA_LIMIT - raw.len() {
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
        let metadata: Metadata =
            if head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .any(|(key, value)| {
                    key.eq_ignore_ascii_case("transfer-encoding")
                        && value.trim().eq_ignore_ascii_case("chunked")
                })
            {
                serde_json::from_slice(&decode_metadata_chunks(body)?).map_err(io::Error::other)?
            } else {
                if body.len() > METADATA_LIMIT {
                    return Err(invalid("превышен размер метаданных проверки WARP"));
                }
                serde_json::from_slice(body).map_err(io::Error::other)?
            };
        if !valid_upper(&metadata.country, 2)
            || !valid_upper(&metadata.colo.iata, 3)
            || !valid_upper(&metadata.colo.cca2, 2)
            || metadata.colo.city.len() > 128
        {
            return Err(invalid("в ответе Cloudflare отсутствует узел или регион"));
        }
        Ok((start.elapsed(), metadata))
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

fn decode_metadata_chunks(mut body: &[u8]) -> io::Result<Vec<u8>> {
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
        if size > METADATA_LIMIT - out.len() || body.get(size..size + 2) != Some(b"\r\n") {
            return Err(invalid("некорректный размер блока метаданных WARP"));
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

#[cfg(test)]
#[path = "inner_tcp_tests.rs"]
mod tests;
