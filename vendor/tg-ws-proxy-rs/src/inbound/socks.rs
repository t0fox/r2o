//! Вход SOCKS5 только для Telegram в существующий мост MTProto/WSS.
//!
//! SOCKS переносит пункт назначения отдельно от MTProto. В отличие от MTProxy, обычные клиенты не
//! хешируют свой ключ обфускации с секретом прокси; необфусцированные транспорты вообще не
//! переносят DC. Определите пункт назначения, используя явную карту DC — или, для адреса Telegram,
//! который карта не догнала, DC и запутанные имена заголовков — затем нормализуйте любой транспорт
//! для общей восходящей лестницы. Никогда не отправляйте молча в неизвестное место назначения через
//! необработанный TCP.

use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use super::{ClientReader, ClientWriter, Inbound, Link, MtprotoTransport, Reject, Session};
use crate::config::Config;
use crate::crypto::{AesCtr256, ProtoTag, apply_keystream, build_raw_ciphers, make_cipher};
use crate::inbound;
use crate::pool::WsPool;
use crate::runtime::Runtime;

#[derive(Clone, Debug)]
pub struct DcMapping {
    pub dc: i16,
    pub ip: IpAddr,
}

pub fn parse_dc_mapping(value: &str) -> Result<DcMapping, String> {
    let (dc, ip) = value.split_once(':').ok_or("expected signed DC:IP")?;
    let dc: i16 = dc.parse().map_err(|_| "invalid DC")?;
    if !is_production_dc(dc) {
        return Err("DC must be 1..5 or 203; use a negative value for media".into());
    }
    let ip: IpAddr = ip.parse().map_err(|_| "expected an IPv4 or IPv6 address")?;
    // Сопоставляется с каноническими адресами запросов, такими как встроенная карта.
    Ok(DcMapping {
        dc,
        ip: ip.to_canonical(),
    })
}

/// Подписанный индекс ДК, обозначающий производственный ДК: 1..5 или 203, отрицательный для СМИ.
fn is_production_dc(dc: i16) -> bool {
    matches!(dc.unsigned_abs(), 1..=5 | 203)
}

// Ссылка на общие конечные точки DC/медиа IPv4:
// https://github.com/AlexMelanFromRingo/tg-proxy/blob/main/src/ip_map.rs Записи IPv6 — это рабочие
// адреса, встроенные в оба официальных клиента (tdesktop mtproto_dc_options.cpp, Android tgnet
// ConnectionsManager.cpp); медиа-адреса IPv6 поступают только через help.getConfig, поэтому их
// здесь нет. Точные адреса назначения, а не целые подсети Telegram: в подсети может размещаться
// несколько контроллеров домена. Неизвестные/новые/CDN конечные точки требуют явного сопоставления
// --socks-dc.
pub const DC_IPS: &[(i16, IpAddr)] = &[
    (1, v4(149, 154, 175, 50)),
    (1, v4(149, 154, 175, 51)),
    (1, v4(149, 154, 175, 53)),
    (1, v4(149, 154, 175, 54)),
    (-1, v4(149, 154, 175, 52)),
    (2, v4(149, 154, 167, 41)),
    (2, v4(149, 154, 167, 50)),
    (2, v4(149, 154, 167, 51)),
    (2, v4(149, 154, 167, 220)),
    (2, v4(95, 161, 76, 100)),
    (-2, v4(149, 154, 167, 151)),
    (-2, v4(149, 154, 167, 222)),
    (-2, v4(149, 154, 167, 223)),
    (-2, v4(149, 154, 162, 123)),
    (3, v4(149, 154, 175, 100)),
    (3, v4(149, 154, 175, 101)),
    (-3, v4(149, 154, 175, 102)),
    (4, v4(149, 154, 167, 91)),
    (4, v4(149, 154, 167, 92)),
    (-4, v4(149, 154, 164, 250)),
    (-4, v4(149, 154, 166, 120)),
    (-4, v4(149, 154, 166, 121)),
    (-4, v4(149, 154, 167, 118)),
    (-4, v4(149, 154, 165, 111)),
    (-4, v4(149, 154, 165, 136)),
    (5, v4(91, 108, 56, 100)),
    (5, v4(91, 108, 56, 101)),
    (5, v4(91, 108, 56, 116)),
    (5, v4(91, 108, 56, 126)),
    (5, v4(149, 154, 171, 5)),
    (-5, v4(91, 108, 56, 102)),
    (-5, v4(91, 108, 56, 128)),
    (-5, v4(91, 108, 56, 147)),
    (-5, v4(91, 108, 56, 151)),
    (203, v4(91, 105, 192, 100)),
    (
        1,
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xb28, 0xf23d, 0xf001, 0, 0, 0, 0xa)),
    ),
    (
        2,
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x67c, 0x4e8, 0xf002, 0, 0, 0, 0xa)),
    ),
    (
        3,
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xb28, 0xf23d, 0xf003, 0, 0, 0, 0xa)),
    ),
    (
        4,
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x67c, 0x4e8, 0xf004, 0, 0, 0, 0xa)),
    ),
    (
        5,
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xb28, 0xf23f, 0xf005, 0, 0, 0, 0xa)),
    ),
];

const fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

const fn v6(a: u16, b: u16, c: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0))
}

/// Опубликованные диапазоны адресов Telegram, https://core.telegram.org/resources/cidr.txt. Точная
/// карта выше отстает от адресов, которые раздает `help.getConfig`; в нем отсутствует пункт
/// назначения, но внутри него все еще находится Telegram, и он маршрутизируется контроллером домена
/// по именам транспортных заголовков.
pub(crate) const TELEGRAM_RANGES: &[(IpAddr, u8)] = &[
    (v4(91, 108, 56, 0), 22),
    (v4(91, 108, 4, 0), 22),
    (v4(91, 108, 8, 0), 22),
    (v4(91, 108, 16, 0), 22),
    (v4(91, 108, 12, 0), 22),
    (v4(149, 154, 160, 0), 20),
    (v4(91, 105, 192, 0), 23),
    (v4(91, 108, 20, 0), 22),
    (v4(185, 76, 151, 0), 24),
    (v6(0x2001, 0xb28, 0xf23d), 48),
    (v6(0x2001, 0xb28, 0xf23f), 48),
    (v6(0x2001, 0x67c, 0x4e8), 48),
    (v6(0x2001, 0xb28, 0xf23c), 48),
    (v6(0x2a0a, 0xf280, 0), 32),
];

pub fn is_telegram(ip: IpAddr) -> bool {
    TELEGRAM_RANGES.iter().any(|&(net, len)| match (net, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            u32::from(net) >> (32 - len) == u32::from(ip) >> (32 - len)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            u128::from(net) >> (128 - len) == u128::from(ip) >> (128 - len)
        }
        _ => false,
    })
}

pub(crate) fn destination_dc(ip: IpAddr, config: &Config) -> Option<i16> {
    config
        .socks_dc
        .iter()
        .rev()
        .find(|m| m.ip == ip)
        .map(|m| m.dc)
        .or_else(|| {
            DC_IPS
                .iter()
                .find(|(_, known)| *known == ip)
                .map(|(dc, _)| *dc)
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReportKind {
    NotTelegram,
    HeaderDc,
    MissingDc,
}

/// Telegram повторяет попытку отказанного контроллера домена каждые несколько секунд, поэтому
/// отчеты ограничиваются и дедуплицируются по адресу и результату. Успешный поиск заголовка не
/// должен подавлять более позднее предупреждение, когда другой клиент не может назвать контроллер
/// домена.
static REPORTED_UNKNOWN: Mutex<VecDeque<(IpAddr, ReportKind)>> = Mutex::new(VecDeque::new());
const REPORTED_UNKNOWN_CAP: usize = 64;

fn first_report(ip: IpAddr, kind: ReportKind) -> bool {
    let mut reported = REPORTED_UNKNOWN
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if reported.contains(&(ip, kind)) {
        return false;
    }
    if reported.len() == REPORTED_UNKNOWN_CAP {
        reported.pop_front();
    }
    reported.push_back((ip, kind));
    true
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

async fn reply(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// Ответьте на запрос SOCKS, вернув пункт назначения и DC, который известен карте. Несопоставленный
/// адрес Telegram принимается с помощью `None`: его DC может исходить только из следующего
/// транспортного заголовка.
async fn negotiate(stream: &mut TcpStream, config: &Config) -> io::Result<(IpAddr, Option<i16>)> {
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Err(invalid("expected SOCKS5"));
    }
    let mut methods = [0; 255];
    let methods = &mut methods[..usize::from(greeting[1])];
    stream.read_exact(methods).await?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 255]).await?;
        return Err(invalid("SOCKS5 no-auth method required"));
    }
    stream.write_all(&[5, 0]).await?;
    // Прочитайте весь запрос перед ответом: закрытие с еще непрочитанными байтами запроса
    // заставляет ядро   отправлять RST вместо FIN, а клиент — особенно Windows — затем отбрасывает
    // ответ, который он собирался прочитать.
    let mut request = [0; 4];
    stream.read_exact(&mut request).await?;
    let host: Option<IpAddr> = match request[3] {
        1 => {
            let mut bytes = [0; 4];
            stream.read_exact(&mut bytes).await?;
            Some(Ipv4Addr::from(bytes).into())
        }
        4 => {
            let mut bytes = [0; 16];
            stream.read_exact(&mut bytes).await?;
            Some(Ipv6Addr::from(bytes).into())
        }
        3 => {
            let len = usize::from(stream.read_u8().await?);
            let mut bytes = [0; 255];
            stream.read_exact(&mut bytes[..len]).await?;
            // Примите IP-адрес в кодировке DOMAIN, но не разрешайте произвольные имена хостов и не
            // принимайте FakeIP за пункт назначения Telegram DC.
            std::str::from_utf8(&bytes[..len])
                .ok()
                .and_then(|s| s.parse().ok())
        }
        _ => {
            // Его длина неизвестна, поэтому прочитать его до конца невозможно.
            reply(stream, 8).await?;
            return Err(invalid("unsupported SOCKS address type"));
        }
    };
    // Только для журналов: мост достигает DC по своим собственным маршрутам, поэтому порт, который
    // запросил клиент, никогда не решает, куда что-то подключается.
    let port = stream.read_u16().await?;
    if request[0] != 5 || request[2] != 0 {
        reply(stream, 1).await?;
        return Err(invalid("invalid SOCKS5 request"));
    }
    if request[1] != 1 {
        reply(stream, 7).await?;
        return Err(invalid("only SOCKS5 CONNECT is supported (no UDP/BIND)"));
    }
    let Some(host) = host else {
        reply(stream, 4).await?;
        return Err(invalid("SOCKS destination must be a mapped Telegram IP"));
    };
    // Пункт назначения IPv4 может прибыть с отображением IPv4 из сокета с двойным стеком.
    let ip = host.to_canonical();
    let dc = destination_dc(ip, config);
    if dc.is_none() && !is_telegram(ip) {
        if first_report(ip, ReportKind::NotTelegram) {
            warn!(
                "SOCKS destination {}:{} is not a Telegram address; check what the \
                 router sends here (repeats for this address are logged at debug level)",
                ip, port
            );
        } else {
            debug!(
                "SOCKS destination {}:{} is not a Telegram address",
                ip, port
            );
        }
        reply(stream, 2).await?;
        return Err(invalid("not a Telegram destination"));
    }
    // Telegram отправляет свой транспортный заголовок только после успешного завершения SOCKS
    // CONNECT. Маршрут WSS выбирается, как только этот заголовок раскрывает протокол кадрирования.
    reply(stream, 0).await?;
    Ok((ip, dc))
}

/// Транспортный заголовок MTProto, следующий за CONNECT.
pub(super) struct Transport {
    pub(super) proto: ProtoTag,
    /// Обфускация клиента как `(decrypt, encrypt)`, если она запутана.
    pub(super) obfuscation: Option<(AesCtr256, AesCtr256)>,
    /// Производственный DC имеет запутанные имена заголовков, если он их называет.
    pub(super) named_dc: Option<i16>,
}

pub(super) struct TransportHeader {
    bytes: [u8; 64],
    len: usize,
}

impl TransportHeader {
    pub(super) fn new() -> Self {
        Self {
            bytes: [0; 64],
            len: 0,
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    async fn read_to(&mut self, stream: &mut TcpStream, end: usize) -> io::Result<()> {
        while self.len < end {
            let n = stream.read(&mut self.bytes[self.len..end]).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.len += n;
        }
        Ok(())
    }
}

pub(super) async fn read_transport(
    stream: &mut TcpStream,
    header: &mut TransportHeader,
    allow_opaque: bool,
) -> io::Result<Transport> {
    let plain = |proto| Transport {
        proto,
        obfuscation: None,
        named_dc: None,
    };
    header.read_to(stream, 1).await?;
    if header.bytes[0] == 0xef {
        return Ok(plain(ProtoTag::Abridged));
    }
    header.read_to(stream, 4).await?;
    if let Some(proto) = ProtoTag::from_bytes(&header.bytes[..4]) {
        return Ok(plain(proto));
    }
    if allow_opaque
        && matches!(
            &header.bytes[..4],
            [0x16, 0x03, 0..=4, 0..=0x40]
                | b"GET "
                | b"POST"
                | b"HEAD"
                | b"OPTI"
                | b"CONN"
                | b"PUT "
                | b"DELE"
                | b"PATC"
        )
    {
        return Err(invalid("plain HTTP or TLS"));
    }
    if allow_opaque {
        header.read_to(stream, 8).await?;
        // Полное начинается с нулевого порядкового номера. Obfuscated2 запрещает использование
        // этого байтового шаблона в той же позиции заголовка.
        if header.bytes[4..8] == [0; 4] {
            return Err(invalid("plain MTProto Full"));
        }
    }
    header.read_to(stream, 64).await?;
    let mut decrypted = header.bytes;
    apply_keystream(
        &mut make_cipher(&header.bytes[8..40], &header.bytes[40..56]),
        &mut decrypted,
    );
    let proto = ProtoTag::from_bytes(&decrypted[56..60]).ok_or_else(|| {
        invalid("unsupported MTProto transport (HTTP, Full and FakeTLS are not supported)")
    })?;
    // Telegram Desktop записывает сюда подписанный DC даже без прокси, но его никто не проверяет, а
    // Android заполняет его случайным образом без секрета: сопоставленный пункт назначения остается
    // авторитетным, это всего лишь запасной вариант.
    let named_dc = i16::from_le_bytes([decrypted[60], decrypted[61]]);
    Ok(Transport {
        proto,
        obfuscation: Some(build_raw_ciphers(&header.bytes)),
        named_dc: is_production_dc(named_dc).then_some(named_dc),
    })
}

/// `DC4` или `DC4 media`, так как в журналах называется подписанный контроллер домена.
fn dc_label(dc: i16) -> String {
    format!(
        "DC{}{}",
        dc.unsigned_abs(),
        if dc < 0 { " media" } else { "" }
    )
}

fn rejected(peer: SocketAddr, error: io::Error) -> Reject {
    debug!("[{}] SOCKS handshake rejected: {}", peer, error);
    Reject::Close
}

/// Слушатель SOCKS5 (`--socks-enabled`).
pub(crate) struct Socks5;

impl Inbound for Socks5 {
    const NAME: &'static str = "SOCKS5";

    async fn handshake(
        &self,
        mut stream: TcpStream,
        peer: SocketAddr,
        config: &Config,
        _runtime: &crate::runtime::Runtime,
    ) -> Result<Session, Reject> {
        let (ip, mapped) = negotiate(&mut stream, config)
            .await
            .map_err(|error| rejected(peer, error))?;
        let transport = read_transport(&mut stream, &mut TransportHeader::new(), false)
            .await
            .map_err(|error| rejected(peer, error))?;
        let dc_idx = match (mapped, transport.named_dc) {
            (Some(dc), _) => dc,
            (None, Some(dc)) => {
                if first_report(ip, ReportKind::HeaderDc) {
                    info!(
                        "SOCKS destination {} is not in the DC map; routing it as {} by \
                         its transport header (pin it with --socks-dc {}:{})",
                        ip,
                        dc_label(dc),
                        dc,
                        ip
                    );
                }
                dc
            }
            (None, None) => {
                if first_report(ip, ReportKind::MissingDc) {
                    warn!(
                        "SOCKS destination {} is a Telegram address missing from the DC map, \
                         and its transport names no DC: these connections fail, often as \
                         media that never loads. Add its DC with --socks-dc DC:{} \
                         (negative DC for media)",
                        ip, ip
                    );
                }
                return Err(rejected(peer, invalid("unmapped Telegram destination")));
            }
        };
        let (reader, writer) = stream.into_split();
        Ok(Session::mtproto(
            ClientReader::new(reader, None),
            ClientWriter::new(writer, false),
            MtprotoTransport {
                dc_idx,
                proto: transport.proto,
                obfuscation: transport.obfuscation,
            },
        ))
    }

    /// `socks5://` URL для службы маршрутизации на этом компьютере и — если не привязана к шлейфу,
    /// к которому не может подключиться ни одно другое устройство — ссылка `tg://socks` для
    /// приложений Telegram в сети.
    fn links(&self, addr: SocketAddr, config: &Config) -> Vec<Link> {
        let local = if addr.ip().is_unspecified() {
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), addr.port())
        } else {
            addr
        };
        let mut links = vec![Link {
            inbound: Self::NAME,
            label: "Router service",
            url: format!("socks5://{local}"),
        }];
        if !addr.ip().is_loopback() {
            let host = if addr.ip().is_unspecified() {
                config.link_host()
            } else {
                addr.ip().to_string()
            };
            links.push(Link {
                inbound: Self::NAME,
                label: "Telegram",
                url: format!("tg://socks?server={}&port={}", host, addr.port()),
            });
        }
        links
    }
}

/// Комплексное обслуживание одного клиента SOCKS5: аналог SOCKS
/// [`crate::proxy::handle_client_with_runtime`].
pub async fn handle_client(
    stream: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    pool: Arc<WsPool>,
    runtime: Arc<Runtime>,
) {
    inbound::serve(&Socks5, stream, peer, config, pool, runtime).await;
}

#[cfg(test)]
mod tests;
