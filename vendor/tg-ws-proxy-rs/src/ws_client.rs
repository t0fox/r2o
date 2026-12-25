//! Клиент WebSocket для подключений Telegram DC.
//!
//! Telegram предоставляет конечные точки WebSocket по адресу `wss://kwsN.web.telegram.org/apiws`
//! (где N — идентификатор контроллера домена). Прокси-сервер подключает TCP к настроенному
//! **IP-адресу**, используя **домен** в качестве хоста TLS SNI / HTTP, что соответствует эталонной
//! реализации Python.
//!
//! Номера контроллеров домена, у которых нет выделенных имен хостов WebSocket (например, DC 203,
//! тестовый контроллер домена), переназначаются на их канонический аналог через
//! `config::websocket_dc()` до создания домена, поэтому сертификат TLS, представленный серверами
//! Telegram, остается действительным.
//!
//! Проверка сертификата TLS контролируется `Config::skip_tls_verify`. Если отключено (по
//! умолчанию), проверка использует встроенное корневое хранилище WebPKI. При включении (через
//! `--danger-accept-invalid-certs`) используется бездействующий верификатор, соответствующий
//! эталонной реализации Python, которая всегда проходит проверку `verify_mode = CERT_NONE`.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::websocket_dc;
use crate::outbound::OutboundConnector;
use crate::tls_split::{SplitTcpStream, TlsSplitMode};

use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    DigitallySignedStruct, Error as TlsError, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, client_async_tls_with_config,
    client_async_with_config,
    tungstenite::{client::IntoClientRequest, http::HeaderValue},
};
use tracing::{debug, info, warn};
use tungstenite::Error as WsError;
use tungstenite::Message;
use tungstenite::protocol::WebSocketConfig;

/// Живое соединение WebSocket с Telegram DC.
pub type TgWsStream = WebSocketStream<MaybeTlsStream<SplitTcpStream>>;

/// Суффикс, который отмечает медиа-DC в строках журнала (`DC2` или `DC2m`).
///
/// Каждый контроллер домена регистрируется вместе со своим медиа-флагом, поэтому аргументы формата
/// остаются читаемыми примерно на 30 сайтах вызовов через прокси.
pub(crate) fn media_tag(is_media: bool) -> &'static str {
    if is_media { "m" } else { "" }
}

// ─── Предпочитаемые IP-адреса Cloudflare Edge (--cf-ip) ────────────────────────────────

/// Счетчик циклического перебора для `--cf-ip`, общий для всех узлов набора, поэтому нагрузка
/// распределяется по предпочтительным краям, а не забивает первый.
static CF_IP_ROTATION: AtomicUsize = AtomicUsize::new(0);

pub(crate) struct CooldownMap<K> {
    entries: StdMutex<Option<HashMap<K, Instant>>>,
}

impl<K: Eq + Hash> CooldownMap<K> {
    pub(crate) const fn new() -> Self {
        Self {
            entries: StdMutex::new(None),
        }
    }

    pub(crate) fn set(&self, key: K, cooldown: Duration) {
        self.entries
            .lock()
            .unwrap()
            .get_or_insert_with(HashMap::new)
            .insert(key, Instant::now() + cooldown);
    }

    pub(crate) fn clear<Q>(&self, key: &Q)
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if let Some(entries) = self.entries.lock().unwrap().as_mut() {
            entries.remove(key);
        }
    }

    pub(crate) fn active<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let entries = self.entries.lock().unwrap();
        match entries.as_ref().and_then(|entries| entries.get(key)) {
            Some(&until) => Instant::now() < until,
            None => false,
        }
    }
}

static CF_EDGE_TLS_FAIL: CooldownMap<IpAddr> = CooldownMap::new();
static CF_EDGE_PLAINTEXT_FAIL: CooldownMap<IpAddr> = CooldownMap::new();

/// Настройки набора номера, специфичные для Cloudflare, общие для путей прокси-сервера, рабочего
/// процесса и пула.
#[derive(Clone, Copy)]
pub struct CfDialOpts<'a> {
    pub cf_ips: &'a [IpAddr],
    pub disable_tls: bool,
    pub fail_cooldown: Duration,
}

impl CfDialOpts<'_> {
    const DEFAULT: Self = Self {
        cf_ips: &[],
        disable_tls: false,
        fail_cooldown: Duration::ZERO,
    };
}

/// Начальный индекс для одного логического соединения Cloudflare. Каждый настроенный IP-адрес
/// по-прежнему проверяется перед сбоем; вращаются только те спреды, которые получают первый шанс.
pub(crate) fn cf_ip_start(ips: &[IpAddr]) -> usize {
    if ips.len() <= 1 {
        return 0;
    }
    CF_IP_ROTATION.fetch_add(1, AtomicOrdering::Relaxed) % ips.len()
}

fn cf_ip_attempts<F>(
    ips: &[IpAddr],
    first: usize,
    cooldowns: &CooldownMap<IpAddr>,
    uses_cooldown: F,
) -> Vec<IpAddr>
where
    F: Fn(IpAddr) -> bool,
{
    let entries = cooldowns.entries.lock().unwrap();
    let now = Instant::now();
    let is_cooling = |ip: &IpAddr| {
        uses_cooldown(*ip)
            && entries
                .as_ref()
                .and_then(|entries| entries.get(ip))
                .is_some_and(|&until| now < until)
    };
    let all_cooling = ips.iter().all(is_cooling);
    let limit = if all_cooling { 1 } else { ips.len() };
    (0..ips.len())
        .map(move |offset| ips[(first + offset) % ips.len()])
        .filter(|ip| all_cooling || !is_cooling(ip))
        .take(limit)
        .collect()
}

/// Домены WebSocket для данного DC.
///
/// Telegram предоставляет два имени хоста для каждого DC; попытка обоих повышает устойчивость.
/// Медиа-DC в первую очередь предпочитают вариант `kwsN-1`.
///
/// Нестандартные номера DC (например, DC 203, тестовый/альтернативный DC) переназначаются на их
/// канонический DC WebSocket через `config::websocket_dc()`, чтобы проверка сертификата TLS прошла
/// успешно — сертификат подстановочного знака Telegram охватывает только реальные номера DC (1-5).
pub fn ws_domains(dc: u32, is_media: bool) -> Vec<String> {
    let effective_dc = websocket_dc(dc);

    ordered_records(
        format!("kws{}.web.telegram.org", effective_dc),
        format!("kws{}-1.web.telegram.org", effective_dc),
        is_media,
    )
}

/// Заказывайте пару записей `kws{N}`/`kws{N}-1` по предпочтениям: медиа-DC предпочитают вариант
/// `-1`, все остальные предпочитают базовую запись.
fn ordered_records(base: String, dash_one: String, is_media: bool) -> Vec<String> {
    if is_media {
        vec![dash_one, base]
    } else {
        vec![base, dash_one]
    }
}

/// Результат попытки подключения WebSocket.
#[derive(Debug)]
// Оставьте успешный поток распакованным, чтобы сохранить общедоступный API.
#[allow(clippy::large_enum_variant)]
pub enum WsConnectResult {
    /// Успешное обновление WebSocket.
    Connected(TgWsStream),
    /// Сервер вернул перенаправление (301/302/303/307/308). Telegram иногда делает это, когда WS
    /// недоступен — вызывающему абоненту следует вернуться к прямому TCP.
    Redirect(u16),
    /// Любой другой код состояния, отличный от 101, или ошибка транспорта.
    Failed(String),
    /// Время соединения TCP истекло: на `ip:443` ничего не ответило.
    ///
    /// Отличается от [`Self::TimedOut`], поскольку оба требуют противоположных ответов. Здесь нет
    /// ответа, поэтому адрес считается заблокированным и пропущенным — замена SNI не   может
    /// создать маршрут к нему.
    ConnectTimedOut(String),
    /// При рукопожатии TLS или обновлении WebSocket истекло время.
    ///
    /// Адрес *отвечал*, а затем рукопожатие застопорилось, как выглядит DPI на базе SNI — так что
    /// именно он запускает фронтинг домена.
    TimedOut,
}

struct WsUpgrade {
    outcome: WsConnectResult,
    retry_after: Option<Duration>,
}

impl From<WsConnectResult> for WsUpgrade {
    fn from(outcome: WsConnectResult) -> Self {
        Self {
            outcome,
            retry_after: None,
        }
    }
}

fn worker_retry_after(header: Option<&HeaderValue>, now: SystemTime) -> Duration {
    const DAY: u64 = 86_400;
    if let Some(value) = header.and_then(|h| h.to_str().ok()).map(str::trim)
        && !value.is_empty()
        && value.bytes().all(|c| c.is_ascii_digit())
    {
        return Duration::from_secs(value.parse::<u64>().unwrap_or(DAY).min(DAY));
    }
    let elapsed = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    Duration::from_secs(DAY - elapsed % DAY)
}

impl WsConnectResult {
    pub(crate) fn into_stream(self) -> Option<TgWsStream> {
        match self {
            Self::Connected(ws) => Some(ws),
            _ => None,
        }
    }
}

/// Результат прохождения имен хостов WebSocket одного контроллера домена.
///
/// Три флага — это то, от чего отказывается лестница маршрутизации, и они намеренно не сжимаются в
/// один бит «не удалось»: каждый указывает на отдельный запасной вариант (выход вперед, пропуск
/// адреса, простой TCP).
pub struct WsAttempt {
    pub ws: Option<TgWsStream>,
    /// Каждое имя хоста ответило перенаправлением — Telegram забрал путь WebSocket для этого DC, а
    /// не сеть заблокировала его.
    pub all_redirects: bool,
    /// Подтверждение TLS/upgrade застопорилось: адрес отвечает, согласование не завершается.
    /// Сигнатура, блокирующая SNI, для которой предназначен фронтинг домена.
    pub upgrade_timed_out: bool,
    /// Соединение TCP застопорилось: по адресу вообще ничего не ответило.
    pub connect_timed_out: bool,
}

impl WsAttempt {
    fn connected(ws: TgWsStream) -> Self {
        Self {
            ws: Some(ws),
            all_redirects: false,
            upgrade_timed_out: false,
            connect_timed_out: false,
        }
    }
}

/// Попробуйте установить соединение WebSocket с одним доменом Telegram DC.
///
/// Подключает TCP к `ip:443`, выполняет TLS с `domain` как SNI, затем выполняет обновление
/// WebSocket до `wss://{domain}/apiws`.
pub async fn connect_ws(
    ip: &str,
    domain: &str,
    skip_tls_verify: bool,
    timeout: Duration,
) -> WsConnectResult {
    connect_ws_with_outbound(
        ip,
        domain,
        skip_tls_verify,
        timeout,
        &OutboundConnector::direct(),
        None,
    )
    .await
}

/// То же, что и [`connect_ws`], но маршрутизирует соединение TCP через прилагаемый исходящий
/// разъем.
///
/// `sni_override`, если он установлен, представляет это имя хоста как TLS SNI вместо `domain`, при
/// этом по-прежнему используя `domain` как HTTP `Host` — почему и как см. [`connect_ws_with_path`].
pub async fn connect_ws_with_outbound(
    ip: &str,
    domain: &str,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    sni_override: Option<&str>,
) -> WsConnectResult {
    connect_ws_with_outbound_mode(
        ip,
        domain,
        skip_tls_verify,
        timeout,
        outbound,
        sni_override,
        false,
    )
    .await
}

/// То же, что и [`connect_ws_with_outbound`], опционально с использованием открытого текста `ws://`
/// на порту 80. Только уровни Cloudflare должны передавать `disable_tls = true`; Прямая конечная
/// точка Telegram WebSocket требует TLS.
pub async fn connect_ws_with_outbound_mode(
    ip: &str,
    domain: &str,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    sni_override: Option<&str>,
    disable_tls: bool,
) -> WsConnectResult {
    connect_ws_with_path(
        ip,
        domain,
        "/apiws",
        true,
        skip_tls_verify,
        timeout,
        outbound,
        sni_override,
        disable_tls,
    )
    .await
    .outcome
}

/// Подключитесь к конечной точке DC и выполните обновление WebSocket до
/// `{ws|wss}://{domain}{path}`.
///
/// Обычно TLS SNI — это `domain` (соответствует заголовку `Host`). Когда установлен `sni_override`,
/// рукопожатие TLS вместо этого представляет это несвязанное имя хоста как SNI — фронт домена — в
/// то время как запрос HTTP по-прежнему нацелен на `domain` как `Host`. DPI, который фильтрует по
/// SNI, видит имя на передней панели; фактический (зашифрованный TLS) запрос по-прежнему нормально
/// достигает реального `domain`. Поскольку реальный сертификат сервера никогда не может
/// соответствовать внешнему сертификату SNI, проверка сертификата в этом случае безоговорочно
/// пропускается, независимо от `skip_tls_verify`.
///
/// `disable_tls` (`--cf-disable-tls`) отключает весь уровень TLS: набор TCP переходит на порт 80, а
/// запрос на обновление создается для открытого текста `ws://`. Только уровни Cloudflare когда-либо
/// проходят его — край Cloudflare предоставляет открытый текст HTTP на 80 для проксируемых имен
/// хостов, режим SSL которых не требует использования HTTPS.
#[allow(clippy::too_many_arguments)]
async fn connect_ws_with_path(
    ip: &str,
    domain: &str,
    path: &str,
    request_binary_subprotocol: bool,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    sni_override: Option<&str>,
    disable_tls: bool,
) -> WsUpgrade {
    // ── TCP подключение к настроенному IP ──────────────────────────────
    let port = if disable_tls { 80 } else { 443 };
    let tcp = match outbound.connect(ip, port, timeout).await {
        Ok(s) => s,
        Err(e) if e.timed_out => return WsConnectResult::ConnectTimedOut(e.reason).into(),
        Err(e) => return WsConnectResult::Failed(e.reason).into(),
    };

    // Отключите алгоритм Нэгла для уменьшения задержки.
    let _ = tcp.set_nodelay(true);

    // ── Создание запроса WebSocket с заголовками, необходимыми для Telegram ───────────
    let scheme = if disable_tls { "ws" } else { "wss" };
    let url = format!("{}://{}{}", scheme, domain, path);
    let mut request = match url.into_client_request() {
        Ok(r) => r,
        Err(e) => return WsConnectResult::Failed(format!("bad URL: {}", e)).into(),
    };
    {
        let h = request.headers_mut();

        if request_binary_subprotocol {
            h.insert("Sec-WebSocket-Protocol", HeaderValue::from_static("binary"));
        }
        h.insert(
            "Origin",
            HeaderValue::from_static("https://web.telegram.org"),
        );
        h.insert(
            "User-Agent",
            HeaderValue::from_static(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
                 AppleWebKit/537.36 (KHTML, like Gecko) \
                 Chrome/131.0.0.0 Safari/537.36",
            ),
        );
    }

    // ── Рукопожатие TLS + обновление WebSocket ───────────────────────────────
    let upgrade = async {
        if disable_tls {
            // Plaintext ws:// — никакого рукопожатия TLS вообще, только обновление HTTP.
            // Обертывание в MaybeTlsStream::Plain сохраняет тип соединения для моста идентичным.
            client_async_with_config(
                request,
                MaybeTlsStream::Plain(SplitTcpStream::new(tcp, TlsSplitMode::Off)),
                Some(ws_config()),
            )
            .await
        } else {
            tls_handshake_and_upgrade(tcp, request, skip_tls_verify, sni_override).await
        }
    };
    // Обновление TLS содержит гораздо больше информации о состоянии, чем ожидающий набор TCP.
    // Держите его подальше от резервной лестницы, пока не появится сокет для обновления.
    let result = tokio::time::timeout(timeout, Box::pin(upgrade)).await;

    match result {
        Ok(Ok((ws, response))) => {
            let status = response.status().as_u16();

            if status == 101 {
                WsConnectResult::Connected(ws)
            } else if matches!(status, 301 | 302 | 303 | 307 | 308) {
                WsConnectResult::Redirect(status)
            } else {
                WsConnectResult::Failed(format!("unexpected HTTP status {}", status))
            }
        }
        Ok(Err(e)) => {
            // tungstenite возвращает `Error::Http(response)`, когда сервер отправляет ответ HTTP,
            // отличный от 101. Извлекайте код состояния из структурированной ошибки, а не
            // выполняйте хрупкое сопоставление строк.
            if let WsError::Http(ref resp) = e {
                let status = resp.status().as_u16();
                if matches!(status, 301 | 302 | 303 | 307 | 308) {
                    return WsConnectResult::Redirect(status).into();
                }
                if !request_binary_subprotocol && status == 429 {
                    return WsUpgrade {
                        outcome: WsConnectResult::Failed("HTTP 429 from server".into()),
                        retry_after: Some(worker_retry_after(
                            resp.headers().get(http::header::RETRY_AFTER),
                            SystemTime::now(),
                        )),
                    };
                }
                WsConnectResult::Failed(format!("HTTP {} from server", status))
            } else {
                WsConnectResult::Failed(e.to_string())
            }
        }
        Err(_) => WsConnectResult::TimedOut,
    }
    .into()
}

/// Подключитесь к имени хоста Cloudflare через настроенные предпочтительные ребра.
///
/// При отсутствии предпочтительных IP-адресов имя хоста набирается обычным образом, и DNS выбирает
/// границу произвольной рассылки Cloudflare. При использовании `--cf-ip` DNS никогда не
/// используется для назначения TCP: используется каждый настроенный адрес, начиная с вращающегося
/// смещения. `domain` остается TLS SNI и HTTP `Host` при каждой попытке.
#[allow(clippy::too_many_arguments)]
async fn connect_cf_with_path(
    domain: &str,
    path: &str,
    request_binary_subprotocol: bool,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    opts: CfDialOpts<'_>,
) -> WsUpgrade {
    if opts.cf_ips.is_empty() {
        return connect_ws_with_path(
            domain,
            domain,
            path,
            request_binary_subprotocol,
            skip_tls_verify,
            timeout,
            outbound,
            None,
            opts.disable_tls,
        )
        .await;
    }

    let first = cf_ip_start(opts.cf_ips);
    let port = if opts.disable_tls { 80 } else { 443 };
    let cooldowns = if opts.disable_tls {
        &CF_EDGE_PLAINTEXT_FAIL
    } else {
        &CF_EDGE_TLS_FAIL
    };
    let mut last_non_redirect = None;
    let mut last_redirect = None;

    for ip in cf_ip_attempts(opts.cf_ips, first, cooldowns, |ip| {
        outbound.connects_directly(&ip.to_string(), port)
    }) {
        let target = ip.to_string();
        let direct = outbound.connects_directly(&target, port);
        debug!("CF edge trying {} for {}", ip, domain);
        let upgrade = connect_ws_with_path(
            &target,
            domain,
            path,
            request_binary_subprotocol,
            skip_tls_verify,
            timeout,
            outbound,
            None,
            opts.disable_tls,
        )
        .await;
        // Квота Worker принадлежит его имени хоста, в том числе на предпочтительных ребрах.
        if upgrade.retry_after.is_some() {
            cooldowns.clear(&ip);
            return upgrade;
        }
        match upgrade.outcome {
            WsConnectResult::Connected(ws) => {
                cooldowns.clear(&ip);
                return WsConnectResult::Connected(ws).into();
            }
            WsConnectResult::Redirect(code) => {
                cooldowns.clear(&ip);
                last_redirect = Some(code);
            }
            WsConnectResult::Failed(reason) => {
                cooldowns.clear(&ip);
                last_non_redirect = Some(WsConnectResult::Failed(reason));
            }
            WsConnectResult::TimedOut => {
                cooldowns.clear(&ip);
                last_non_redirect = Some(WsConnectResult::TimedOut);
            }
            WsConnectResult::ConnectTimedOut(reason) => {
                if direct {
                    cooldowns.set(ip, opts.fail_cooldown);
                }
                last_non_redirect = Some(WsConnectResult::ConnectTimedOut(reason));
            }
        }
    }

    last_non_redirect
        .unwrap_or_else(|| {
            WsConnectResult::Redirect(last_redirect.expect("non-empty CF IP list attempted"))
        })
        .into()
}

/// Выполните подтверждение связи TLS (с дополнительным переопределением SNI) и обновление WebSocket
/// через уже подключенный поток TCP.
///
/// Отделиться от `connect_ws_with_path`, чтобы его можно было использовать в тестах с потоком,
/// подключенным к произвольному локальному порту — функции общедоступного подключения всегда
/// используют `:443`, настоящий WS-порт Telegram.
#[expect(
    clippy::result_large_err,
    reason = "passes tokio-tungstenite's own result through; the caller matches on it at once"
)]
async fn tls_handshake_and_upgrade<R>(
    tcp: TcpStream,
    request: R,
    skip_tls_verify: bool,
    sni_override: Option<&str>,
) -> Result<(TgWsStream, tungstenite::handshake::client::Response), WsError>
where
    R: IntoClientRequest + Unpin,
{
    if let Some(sni) = sni_override {
        // Фронт домена: TLS SNI = `sni`, Хост остается тем, что уже несет `request`. Здесь
        // требуется ручной TLS, поскольку `client_async_tls_with_config` всегда получает SNI от
        // собственного хоста запроса, без возможности его переопределить.
        let server_name = ServerName::try_from(sni)
            .map_err(|_| WsError::Url(tungstenite::error::UrlError::NoHostName))?
            .to_owned();
        let tls_connector = tokio_rustls::TlsConnector::from(no_verify_rustls_config());
        let tls_stream = tls_connector
            .connect(server_name, SplitTcpStream::new(tcp, TlsSplitMode::Off))
            .await
            .map_err(WsError::Io)?;
        client_async_with_config(
            request,
            MaybeTlsStream::Rustls(tls_stream),
            Some(ws_config()),
        )
        .await
    } else {
        let connector = build_tls_connector(skip_tls_verify);
        client_async_tls_with_config(
            request,
            SplitTcpStream::new(tcp, TlsSplitMode::Off),
            Some(ws_config()),
            Some(connector),
        )
        .await
    }
}

/// Потолок для одного входящего кадра WebSocket и его пересобранного сообщения.
///
/// В противном случае Tungstenite допускает 16 кадров MiB и 64 сообщения MiB, в то время как его
/// входной буфер сохраняет наибольшую емкость, достигаемую при соединении. Медиа-части Telegram
/// составляют не более 1 MiB, поэтому 4 MiB оставляют запас протокола, не позволяя одному
/// необычному кадру парковать десятки мегабайт на время существования сеанса.
const WS_MAX_FRAME: usize = 4 * 1024 * 1024;

/// Целевой размер буфера записи для каждого соединения вольфстенита.
///
/// Каждая отправка в мосте ожидается и сбрасывается перед следующим сообщением, поэтому цель
/// пакетной обработки по умолчанию 128 KiB только увеличивает сохраняемый объем.
const WS_WRITE_BUFFER: usize = 16 * 1024;

/// Буфер чтения WebSocket на одно соединение.
///
/// В tungstenite 0.25+ значение по умолчанию — 128 КиБ; для роутера с десятками
/// соединений это слишком много, поэтому ограничиваем его 8 КиБ.
const WS_READ_BUFFER: usize = 8 * 1024;

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(WS_READ_BUFFER)
        .write_buffer_size(WS_WRITE_BUFFER)
        .max_write_buffer_size(WS_MAX_FRAME + WS_WRITE_BUFFER)
        .max_frame_size(Some(WS_MAX_FRAME))
        .max_message_size(Some(WS_MAX_FRAME))
}

/// Путь, используемый Cloudflare Worker TCP-туннельным режимом.
///
/// Worker принимает WebSocket в `/apiws`, открывает необработанное соединение TCP с `dst:443` и
/// пересылает каждую полезную нагрузку сообщения WebSocket в виде байтов TCP.
pub fn cf_worker_path(dst: &str, dc: u32, is_media: bool) -> String {
    format!(
        "/apiws?dst={}&dc={}&media={}",
        dst,
        dc,
        if is_media { 1 } else { 0 }
    )
}

/// Попробуйте все домены DC по порядку; вернуть первый успех или последнюю ошибку. Соединение TCP,
/// по истечении которого истекло время, завершает прогулку: каждый домен имеет общий адрес.
///
/// Возвращает `(Some(stream), all_redirects)`:
/// - `all_redirects = true`, когда каждый домен возвращал перенаправление (WS
/// внесен в черный список этого DC Telegram).
pub async fn connect_ws_for_dc(
    ip: &str,
    dc: u32,
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
) -> (Option<TgWsStream>, bool) {
    let attempt = connect_ws_for_dc_with_outbound(
        ip,
        dc,
        is_media,
        skip_tls_verify,
        timeout,
        &OutboundConnector::direct(),
        None,
    )
    .await;

    (attempt.ws, attempt.all_redirects)
}

/// То же, что и [`connect_ws_for_dc`], но маршрутизирует каждое соединение TCP через прилагаемый
/// исходящий разъем.
///
/// `sni_override` пересылается при каждой попытке домена — см. [`connect_ws_with_path`], что он
/// делает. Возвращает [`WsAttempt`], флаги которого указывают, *как* попытка не удалась, и от чего
/// зависит следующий шаг вызывающего абонента (в отличие от перенаправления или другого сбоя) —
/// используется для запуска резервного перехода на фронт домена.
pub async fn connect_ws_for_dc_with_outbound(
    ip: &str,
    dc: u32,
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    sni_override: Option<&str>,
) -> WsAttempt {
    let domains = ws_domains(dc, is_media);
    let media = media_tag(is_media);
    let mut all_redirects = true;
    let mut any_upgrade_timed_out = false;
    let mut any_connect_timed_out = false;

    for domain in &domains {
        debug!("WS trying DC{}{} → {} via {}", dc, media, domain, ip);

        match connect_ws_with_outbound_mode(
            ip,
            domain,
            skip_tls_verify,
            timeout,
            outbound,
            sni_override,
            false,
        )
        .await
        {
            WsConnectResult::Connected(ws) => {
                return WsAttempt::connected(ws);
            }
            WsConnectResult::Redirect(code) => {
                warn!(
                    "WS DC{}{} got {} from {} (redirect)",
                    dc, media, code, domain
                );
                // Продолжайте пробовать следующий домен; по-прежнему считается all_redirects.
            }
            WsConnectResult::Failed(reason) => {
                warn!("WS DC{}{} failed on {}: {}", dc, media, domain, reason);

                all_redirects = false; // настоящая ошибка, а не просто перенаправление
            }
            WsConnectResult::TimedOut => {
                warn!("WS DC{}{} timed out on {}", dc, media, domain);

                all_redirects = false;
                any_upgrade_timed_out = true;
            }
            WsConnectResult::ConnectTimedOut(reason) => {
                warn!("WS DC{}{} failed on {}: {}", dc, media, domain, reason);

                all_redirects = false;
                any_connect_timed_out = true;

                // Каждая запись набирается по одному и тому же `ip` — имя хоста достигает заголовка
                // SNI и Host только после подключения TCP. Соединение, у которого истекло время,
                // снова истощит его для следующей записи, поэтому вторая попытка только удвоит
                // время, которое клиент ожидает, прежде чем резервная цепочка получит ход (# 148).
                break;
            }
        }
    }

    WsAttempt {
        ws: None,
        all_redirects,
        upgrade_timed_out: any_upgrade_timed_out,
        connect_timed_out: any_connect_timed_out,
    }
}

/// Домены WebSocket для данного DC при маршрутизации через один или несколько прокси-доменов
/// Cloudflare.
///
/// Каждая запись DNS `kws{N}.{cf_domain}` должна быть записью **оранжевого облака** (проксируемой)
/// A в Cloudflare, указывающей на соответствующий IP-адрес Telegram DC, с режимом зоны SSL/TLS,
/// установленным на **Гибкий**. Затем Cloudflare завершает TLS с нашей стороны и перенаправляет
/// трафик WebSocket в виде простого HTTP в Telegram.
///
/// В отличие от `ws_domains()`, необработанный номер DC используется **без** применения
/// переназначения `config::websocket_dc()`. Пользователь управляет зоной Cloudflare DNS и создает
/// явные записи для каждого DC, включая неканонические, такие как DC 203 (`kws203.{cf_domain}`).
/// Переназначение 203 → 2 будет неправильно направлять трафик на DC 2 вместо DC 203 (у них разные
/// IP-адреса/серверы).
///
/// Используется только базовая запись `kws{N}`, а не `kws{N}-1`. Через Cloudflare имя хоста
/// выбирает только исходный IP-адрес, и обе записи указывают на один и тот же DC, поэтому запись
/// `-1` ничего не покупает — в то время как общие зоны `--default-domains` вообще не определяют
/// его, что делает каждый поиск гарантированным NXDOMAIN. `is_media` принимается только для
/// совместимости с API.
///
/// Если задано несколько доменов CF, они возвращаются по порядку — первый домен имеет наивысший
/// приоритет.
pub fn cf_ws_domains(dc: u32, cf_domains: &[String], _is_media: bool) -> Vec<String> {
    cf_domains
        .iter()
        .map(|cf_domain| cf_record(dc, cf_domain))
        .collect()
}

/// Запись `kws{N}` одной зоны `--cf-domain` — единственное имя в зоне, которое когда-либо
/// набиралось.
pub(crate) fn cf_record(dc: u32, cf_domain: &str) -> String {
    format!("kws{}.{}", dc, cf_domain)
}

/// Политика заказа для цикла подключения Cloudflare.
///
/// Запись `kws{N}` каждого настроенного домена предпринимается дважды подряд, а повторяющиеся
/// домены пропускаются. Вторая попытка пропускается, когда время первой истекло — повторная попытка
/// просто покупает еще один тайм-аут полного соединения, прежде чем резервная цепочка сможет
/// продолжить работу.
///
/// Эта вторая попытка является несущей, а не случайностью. Раньше это происходило неявно, как
/// запасной вариант для отсутствующей записи `kws{N}-1`, и ее дедупликация заметно перемещала
/// соединения в (часто блокируемую) резервную копию TCP: в сети одного тестера доля резервной копии
/// почти удвоилась, 5,9% -> 11,4%, каждое из которых стоило полного `--tcp-fallback-timeout`.
struct CfAttempts<'a> {
    dc: u32,
    domains: &'a [String],
    first_domain: usize,
    next_ordinal: usize,
    /// Домен только что предпринял первую попытку, пока не настало время повторной попытки.
    pending_retry: Option<usize>,
}

impl<'a> CfAttempts<'a> {
    #[cfg(test)]
    fn new(dc: u32, domains: &'a [String]) -> Self {
        Self::with_offset(dc, domains, 0)
    }

    fn with_offset(dc: u32, domains: &'a [String], first_domain: usize) -> Self {
        Self {
            dc,
            domains,
            first_domain: if domains.is_empty() {
                0
            } else {
                first_domain % domains.len()
            },
            next_ordinal: 0,
            pending_retry: None,
        }
    }

    /// Следующая попытка установить рекорд.
    fn next_domain(&mut self) -> Option<String> {
        if let Some(domain_index) = self.pending_retry.take() {
            return Some(self.hostname(domain_index));
        }

        while self.next_ordinal < self.domains.len() {
            let ordinal = self.next_ordinal;
            self.next_ordinal += 1;
            let domain_index = (self.first_domain + ordinal) % self.domains.len();
            if (0..ordinal).any(|prior| {
                self.domains[(self.first_domain + prior) % self.domains.len()]
                    == self.domains[domain_index]
            }) {
                continue;
            }

            self.pending_retry = Some(domain_index);
            return Some(self.hostname(domain_index));
        }

        None
    }

    /// Запишите, что попытка, только что возвращенная `next_domain`, достигла тайм-аута соединения,
    /// поэтому она не повторяется.
    fn note_timed_out(&mut self) {
        self.pending_retry = None;
    }

    fn hostname(&self, domain_index: usize) -> String {
        cf_record(self.dc, &self.domains[domain_index])
    }
}

/// Попробуйте все домены Cloudflare-прокси для DC по порядку.
///
/// Имя хоста служит как местом назначения TCP (DNS преобразуется в произвольный IP-адрес
/// Cloudflare, а не непосредственно в Telegram), так и в качестве TLS SNI, поэтому отдельный
/// IP-адрес DC не требуется.
///
/// Возвращает `(Some(stream), record, all_redirects)`, где `record` — это расширенное имя
/// ответившего хоста `kws{N}` — вызывающий абонент может повторно подключиться напрямую к нему с
/// помощью [`connect_cf_record_with_outbound`] вместо повторного просмотра списка. `all_redirects`
/// имеет ту же семантику, что и [`connect_ws_for_dc`].
pub async fn connect_cf_ws_for_dc(
    dc: u32,
    cf_domains: &[String],
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
) -> (Option<TgWsStream>, Option<String>, bool) {
    connect_cf_ws_for_dc_with_outbound_mode(
        dc,
        cf_domains,
        is_media,
        skip_tls_verify,
        timeout,
        &OutboundConnector::direct(),
        false,
    )
    .await
}

/// То же, что и [`connect_cf_ws_for_dc`], но маршрутизирует каждое соединение TCP через прилагаемый
/// исходящий разъем.
pub async fn connect_cf_ws_for_dc_with_outbound(
    dc: u32,
    cf_domains: &[String],
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
) -> (Option<TgWsStream>, Option<String>, bool) {
    connect_cf_ws_for_dc_with_outbound_opts(
        dc,
        cf_domains,
        is_media,
        skip_tls_verify,
        timeout,
        outbound,
        CfDialOpts::DEFAULT,
    )
    .await
}

/// То же, что и [`connect_cf_ws_for_dc_with_outbound`], опционально с использованием открытого
/// текста `ws://` на порту 80.
#[allow(clippy::too_many_arguments)]
pub async fn connect_cf_ws_for_dc_with_outbound_mode(
    dc: u32,
    cf_domains: &[String],
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    disable_tls: bool,
) -> (Option<TgWsStream>, Option<String>, bool) {
    connect_cf_ws_for_dc_with_outbound_opts(
        dc,
        cf_domains,
        is_media,
        skip_tls_verify,
        timeout,
        outbound,
        CfDialOpts {
            disable_tls,
            ..CfDialOpts::DEFAULT
        },
    )
    .await
}

/// То же, что и [`connect_cf_ws_for_dc_with_outbound`], с опциями набора номера Cloudflare.
#[allow(clippy::too_many_arguments)]
pub async fn connect_cf_ws_for_dc_with_outbound_opts(
    dc: u32,
    cf_domains: &[String],
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    opts: CfDialOpts<'_>,
) -> (Option<TgWsStream>, Option<String>, bool) {
    connect_cf_ws_for_dc_with_outbound_ordered(
        dc,
        cf_domains,
        is_media,
        skip_tls_verify,
        timeout,
        outbound,
        0,
        opts,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_cf_ws_for_dc_with_outbound_ordered(
    dc: u32,
    cf_domains: &[String],
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    first_domain: usize,
    opts: CfDialOpts<'_>,
    http_fallback: bool,
) -> (Option<TgWsStream>, Option<String>, bool) {
    let media = media_tag(is_media);
    let mut all_redirects = true;
    let mut attempts = CfAttempts::with_offset(dc, cf_domains, first_domain);

    while let Some(domain) = attempts.next_domain() {
        debug!("CF WS trying DC{}{} → {}", dc, media, domain);

        match connect_cf_proxy_record(
            &domain,
            skip_tls_verify,
            timeout,
            outbound,
            opts,
            http_fallback,
        )
        .await
        {
            WsConnectResult::Connected(ws) => {
                return (Some(ws), Some(domain), false);
            }
            WsConnectResult::Redirect(code) => {
                warn!(
                    "CF WS DC{}{} got {} from {} (redirect)",
                    dc, media, code, domain
                );
            }
            WsConnectResult::Failed(reason) => {
                warn!("CF WS DC{}{} failed on {}: {}", dc, media, domain, reason);
                all_redirects = false;
            }
            WsConnectResult::TimedOut | WsConnectResult::ConnectTimedOut(_) => {
                warn!("CF WS DC{}{} timed out on {}", dc, media, domain);
                attempts.note_timed_out();
                all_redirects = false;
            }
        }
    }

    (None, None, all_redirects)
}

/// Повторно подключитесь к одной уже расширенной записи `kws{N}` Cloudflare.
///
/// Используется пулом для повторного открытия точного маршрута, который только что обслуживал
/// клиента, пропуская обход домена для каждого DC и повторную попытку, которую
/// [`connect_cf_ws_for_dc_with_outbound`] выполняет при холодном подключении.
pub async fn connect_cf_record_with_outbound(
    record: &str,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
) -> Option<TgWsStream> {
    connect_cf_record_with_outbound_opts(
        record,
        skip_tls_verify,
        timeout,
        outbound,
        CfDialOpts::DEFAULT,
    )
    .await
}

/// То же, что и [`connect_cf_record_with_outbound`], опционально с использованием открытого текста
/// `ws://` на порту 80.
pub async fn connect_cf_record_with_outbound_mode(
    record: &str,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    disable_tls: bool,
) -> Option<TgWsStream> {
    connect_cf_record_with_outbound_opts(
        record,
        skip_tls_verify,
        timeout,
        outbound,
        CfDialOpts {
            disable_tls,
            ..CfDialOpts::DEFAULT
        },
    )
    .await
}

/// То же, что и [`connect_cf_record_with_outbound`], с опциями набора номера Cloudflare.
pub async fn connect_cf_record_with_outbound_opts(
    record: &str,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    opts: CfDialOpts<'_>,
) -> Option<TgWsStream> {
    connect_cf_proxy_record(record, skip_tls_verify, timeout, outbound, opts, false)
        .await
        .into_stream()
}

pub(crate) async fn connect_cf_proxy_record(
    record: &str,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    opts: CfDialOpts<'_>,
    http_fallback: bool,
) -> WsConnectResult {
    let dial = |opts| {
        connect_cf_with_path(
            record,
            "/apiws",
            true,
            skip_tls_verify,
            timeout,
            outbound,
            opts,
        )
    };
    let initial = dial(opts).await.outcome;
    if http_fallback
        && !opts.disable_tls
        && matches!(
            initial,
            WsConnectResult::TimedOut | WsConnectResult::ConnectTimedOut(_)
        )
    {
        info!(
            "CF proxy {} timed out on port 443, retrying over plaintext WebSocket on port 80",
            record
        );
        let retry = dial(CfDialOpts {
            disable_tls: true,
            ..opts
        })
        .await
        .outcome;
        if matches!(retry, WsConnectResult::Connected(_)) {
            return retry;
        }
        // Сохраните исходный тайм-аут, чтобы обход домена продолжился после повторной попытки.
        debug!("CF proxy {} plaintext retry failed: {:?}", record, retry);
    }
    initial
}

/// Подключитесь через туннель Cloudflare Worker TCP.
///
/// В отличие от `--cf-domain`, Worker не предоставляет субдомены `kws{N}`. Мы подключаемся к домену
/// Worker и передаем реальный пункт назначения Telegram DC в строке запроса. Возвращенный поток —
/// это внешний WebSocket для Worker; Worker пересылает свои двоичные кадры в Telegram в виде
/// необработанных байтов TCP.
pub async fn connect_cf_worker_ws_for_dc(
    worker_domain: &str,
    dst: &str,
    dc: u32,
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
) -> Option<TgWsStream> {
    connect_cf_worker_ws_for_dc_with_outbound_mode(
        worker_domain,
        dst,
        dc,
        is_media,
        skip_tls_verify,
        timeout,
        &OutboundConnector::direct(),
        false,
    )
    .await
}

/// То же, что и [`connect_cf_worker_ws_for_dc`], но маршрутизирует соединение TCP через прилагаемый
/// исходящий разъем.
pub async fn connect_cf_worker_ws_for_dc_with_outbound(
    worker_domain: &str,
    dst: &str,
    dc: u32,
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
) -> Option<TgWsStream> {
    connect_cf_worker_ws_for_dc_with_outbound_opts(
        worker_domain,
        dst,
        dc,
        is_media,
        skip_tls_verify,
        timeout,
        outbound,
        CfDialOpts::DEFAULT,
    )
    .await
}

/// То же, что и [`connect_cf_worker_ws_for_dc_with_outbound`], опционально с использованием
/// открытого текста `ws://` на порту 80.
#[allow(clippy::too_many_arguments)]
pub async fn connect_cf_worker_ws_for_dc_with_outbound_mode(
    worker_domain: &str,
    dst: &str,
    dc: u32,
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    disable_tls: bool,
) -> Option<TgWsStream> {
    connect_cf_worker_ws_for_dc_with_outbound_opts(
        worker_domain,
        dst,
        dc,
        is_media,
        skip_tls_verify,
        timeout,
        outbound,
        CfDialOpts {
            disable_tls,
            ..CfDialOpts::DEFAULT
        },
    )
    .await
}

/// То же, что и [`connect_cf_worker_ws_for_dc_with_outbound`], с опциями набора номера Cloudflare.
#[allow(clippy::too_many_arguments)]
pub async fn connect_cf_worker_ws_for_dc_with_outbound_opts(
    worker_domain: &str,
    dst: &str,
    dc: u32,
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    opts: CfDialOpts<'_>,
) -> Option<TgWsStream> {
    connect_cf_worker(
        worker_domain,
        dst,
        dc,
        is_media,
        skip_tls_verify,
        timeout,
        outbound,
        opts,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_cf_worker(
    worker_domain: &str,
    dst: &str,
    dc: u32,
    is_media: bool,
    skip_tls_verify: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    opts: CfDialOpts<'_>,
    quotas: Option<&CooldownMap<String>>,
) -> Option<TgWsStream> {
    if quotas.is_some_and(|quotas| quotas.active(worker_domain)) {
        return None;
    }
    let path = cf_worker_path(dst, dc, is_media);
    let media = media_tag(is_media);
    debug!(
        "CF Worker trying DC{}{} → {} via {}",
        dc, media, dst, worker_domain
    );

    let upgrade = connect_cf_with_path(
        worker_domain,
        &path,
        false,
        skip_tls_verify,
        timeout,
        outbound,
        opts,
    )
    .await;
    if let (Some(delay), Some(quotas)) = (upgrade.retry_after, quotas) {
        quotas.set(worker_domain.to_owned(), delay);
        warn!(
            "CF Worker {} returned HTTP 429; retry in {}s",
            worker_domain,
            delay.as_secs()
        );
        return None;
    }
    match upgrade.outcome {
        WsConnectResult::Connected(ws) => Some(ws),
        WsConnectResult::Redirect(code) => {
            warn!(
                "CF Worker DC{}{} got {} from {} (redirect)",
                dc, media, code, worker_domain
            );
            None
        }
        WsConnectResult::Failed(reason) => {
            warn!(
                "CF Worker DC{}{} failed on {}: {}",
                dc, media, worker_domain, reason
            );
            None
        }
        WsConnectResult::TimedOut | WsConnectResult::ConnectTimedOut(_) => {
            warn!("CF Worker DC{}{} timed out on {}", dc, media, worker_domain);
            None
        }
    }
}

/// Отправьте двоичное сообщение WebSocket и выполните сброс.
pub async fn ws_send(ws: &mut TgWsStream, data: Vec<u8>) -> Result<(), String> {
    ws.send(Message::Binary(data.into()))
        .await
        .map_err(|e| e.to_string())
}

/// Получите следующее двоичное сообщение от WebSocket. Возвращает `None`, когда соединение
/// корректно закрывается.
#[allow(dead_code)]
pub async fn ws_recv(ws: &mut TgWsStream) -> Option<Vec<u8>> {
    loop {
        match ws.next().await {
            Some(Ok(Message::Binary(b))) => return Some(b.to_vec()),
            Some(Ok(Message::Text(t))) => return Some(t.as_str().as_bytes().to_vec()),
            Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
            Some(Ok(Message::Close(_))) | None => return None,
            Some(Err(_)) => return None,
            Some(Ok(_)) => continue,
        }
    }
}

// ─── TLS Помощники для разъемов ────────────────────────────────────────────────

// Обе конфигурации клиента создаются один раз и используются всеми соединениями.
//
// Их восстановление для каждого соединения — как это было раньше — каждый раз требует создания
// новой копии корневого хранилища WebPKI с ~150 записями и, что гораздо хуже, нового кэша сеансов
// TLS: `rustls` хранит билеты возобновления в `ClientConfig`, поэтому конфигурация, которая
// существует для одного соединения, никогда не сможет ничего возобновить. Таким образом, каждое
// отдельное соединение оплачивалось полным рукопожатием TLS 1.3. Совместное использование
// конфигурации позволяет вместо этого возобновлять повторные подключения к одному и тому же домену
// DC или CF, в чем разница между обменом ключами и проверкой сертификата и почти ничем —
// доминирующая стоимость CPU на маршрутизаторах и телефонах, на которых он работает.
//
// `ClientConfig` — это `Sync`, и его хранилище сеансов внутренне заблокировано, поэтому его
// предполагаемое использование является общим для всех подключений.
static VERIFYING_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
static NO_VERIFY_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

/// Сколько сеансов TLS следует сохранить для возобновления — собственное значение по умолчанию для
/// `rustls`, указанное явно, потому что легко предположить, что он слишком велик, и сжать его. Это
/// не так: он оставляет запас по сравнению с самой большой реалистичной конфигурацией.
///
/// Кэш содержит одну запись для каждого *имя_хоста*, и этот прокси-сервер дозванивается до многих
/// из них. Каждый домен CF вносит `kws{N}` для каждого контроллера домена в игре (медиа и немедиа
/// используют это имя), плюс `kws{1..5}[-1].web.telegram.org` для прямого пути и одного имени для
/// каждого работника. С `--default-domains` это примерно так:
///
/// ```text
///   21 домен × 3 DC + 10 + 1  ≈  75 имён
///   21 домен × 6 DC + 10 + 1  ≈ 140 имён
/// ```
///
/// и `--cf-balance` намеренно поддерживает температуру каждого из них. Уменьшение размера кэша —
/// худший возможный результат: память по-прежнему расходуется, а записи удаляются до того, как их
/// можно будет использовать повторно, поэтому рукопожатия возобновляются.
const TLS_SESSION_CACHE_SIZE: usize = 256;

fn build_tls_connector(skip_verify: bool) -> Connector {
    let config = if skip_verify {
        no_verify_rustls_config()
    } else {
        verifying_rustls_config()
    };

    Connector::Rustls(config)
}

/// Общая конфигурация клиента для проверки сертификатов с использованием встроенного корневого
/// хранилища WebPKI.
pub(crate) fn verifying_rustls_config() -> Arc<rustls::ClientConfig> {
    VERIFYING_CONFIG
        .get_or_init(|| {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

            let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                crate::ring_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_root_certificates(root_store)
            .with_no_client_auth();
            config.resumption =
                rustls::client::Resumption::in_memory_sessions(TLS_SESSION_CACHE_SIZE);

            Arc::new(config)
        })
        .clone()
}

/// Общий `rustls::ClientConfig`, который принимает любой сертификат, независимо от имени хоста или
/// цепочки доверия. Используется `--danger-accept-invalid-certs` и доменным путем, который *всегда*
/// нуждается в нем: настоящий сертификат, представленный Telegram, никогда не может совпадать с
/// фронтальным (поддельным) именем хоста SNI, поэтому проверка имени хоста не удастся даже для
/// легитимного сервера.
pub(crate) fn no_verify_rustls_config() -> Arc<rustls::ClientConfig> {
    NO_VERIFY_CONFIG
        .get_or_init(|| {
            let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                crate::ring_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
            config.resumption =
                rustls::client::Resumption::in_memory_sessions(TLS_SESSION_CACHE_SIZE);

            Arc::new(config)
        })
        .clone()
}

// ── Недействующий верификатор сертификата для `--danger-accept-invalid-certs` ──────────

#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests;
